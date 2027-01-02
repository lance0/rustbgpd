//! BGP inbound TCP listener.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU8, NonZeroUsize};
use std::sync::Arc;

use crate::config::{
    TCP_AO_MAX_INSPECT_KEYS, TcpAoConfig, TcpAoKeyring, TcpAoRotationGeneration,
    TcpAoRotationPhase, TcpAoRotationStatus,
};
use crate::socket_opts::TcpAoInfoSnapshot;
use lru::LruCache;
use rustbgpd_telemetry::LogThrottle;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, error, info, warn};

/// Match Tokio's default listener backlog.
const DEFAULT_LISTEN_BACKLOG: i32 = 1024;
const TCP_AO_ROTATION_CONTROL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// First backoff after an accept failure on exhausted resources.
pub const ACCEPT_BACKOFF_INITIAL: std::time::Duration = std::time::Duration::from_millis(100);
/// Backoff cap — the loop keeps probing at this cadence while the
/// exhaustion persists.
pub const ACCEPT_BACKOFF_CAP: std::time::Duration = std::time::Duration::from_secs(1);
/// Consecutive failures between repeated error logs once the backoff sits
/// at its cap: about one line per minute while exhaustion persists.
pub const ACCEPT_LOG_EVERY_FAILURES: u64 = 60;
/// Sources whose refused connections are throttled separately at once.
const REJECT_LOG_SOURCES: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

/// How the accept loop reacts to one `accept(2)` error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptErrorClass {
    /// Process/host resource exhaustion (EMFILE, ENFILE, ENOMEM,
    /// ENOBUFS): the condition outlives one accept call, so retrying
    /// immediately hot-spins. Back off before the next accept.
    ResourceExhausted,
    /// The listening socket is broken (EBADF, ENOTSOCK, EINVAL,
    /// EOPNOTSUPP): no future accept on this fd can succeed.
    Fatal,
    /// Per-connection failure (ECONNABORTED, EINTR, EPROTO, ...):
    /// the next accept is unaffected — continue immediately.
    Transient,
}

/// Classify one `accept(2)` error. Shared with the management-plane
/// listeners (gRPC, metrics) so every accept loop agrees on which errors
/// must back off.
#[must_use]
pub fn accept_error_class(err: &std::io::Error) -> AcceptErrorClass {
    match err.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS) => {
            AcceptErrorClass::ResourceExhausted
        }
        Some(libc::EBADF | libc::ENOTSOCK | libc::EINVAL | libc::EOPNOTSUPP) => {
            AcceptErrorClass::Fatal
        }
        _ => AcceptErrorClass::Transient,
    }
}

/// An accepted inbound TCP connection.
pub struct AcceptedConnection {
    /// The raw TCP stream for the accepted connection.
    pub stream: TcpStream,
    /// Socket address of the remote peer, including IPv6 scope when available.
    pub peer_addr: SocketAddr,
    /// Runtime TCP-AO socket information when the peer matched a configured
    /// listener MKT and Linux inspection succeeded.
    pub tcp_ao_info: Option<TcpAoInfoSnapshot>,
    /// Immutable listener generation against which this protected child was
    /// reconciled. `None` for plaintext/MD5 accepts.
    pub tcp_ao_generation: Option<TcpAoRotationGeneration>,
    /// VRF of the listener that accepted the connection, `None` for the
    /// global table. The peer's address is only unique within it.
    pub vrf: Option<Arc<str>>,
}

/// TCP-AO key to install on the inbound listener socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAoListenerKey {
    /// Configuration owner kind. This remains explicit even for host-length
    /// dynamic ranges so passive-open resolution never infers ownership from
    /// prefix length.
    pub owner: TcpAoListenerOwnerKind,
    /// Remote network address matched by this listener MKT.
    pub peer: IpAddr,
    /// Prefix length for the remote network.
    pub prefix_len: u8,
    /// TCP-AO key configuration for the peer.
    pub config: TcpAoKeyring,
}

/// Explicit listener owner selected for one accepted TCP-AO socket.
///
/// This identity is kept separate from the full covering-owner inventory so
/// same-prefix static and dynamic owners cannot be confused by ordering or a
/// longest-prefix-only heuristic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpAoSelectedOwner {
    pub owner: TcpAoListenerOwnerKind,
    pub peer: IpAddr,
    pub prefix_len: u8,
}

impl From<&TcpAoListenerKey> for TcpAoSelectedOwner {
    fn from(key: &TcpAoListenerKey) -> Self {
        Self {
            owner: key.owner,
            peer: key.peer,
            prefix_len: key.prefix_len,
        }
    }
}

/// Configuration owner of a listener MKT selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpAoListenerOwnerKind {
    /// Exact static-neighbor address.
    Static,
    /// Dynamic-neighbor prefix, including `/32` and `/128` ranges.
    Dynamic,
}

/// TCP MD5 (RFC 2385) key to install on the inbound listener socket.
///
/// Host-length selectors (`/32`, `/128`) key one static neighbor via
/// `TCP_MD5SIG`; shorter selectors key a dynamic-neighbor range via
/// `TCP_MD5SIG_EXT` + `TCP_MD5SIG_FLAG_PREFIX`. The kernel resolves
/// overlapping keys by longest prefix match and copies the matched key onto
/// each accepted child, so established inbound sessions keep verifying and
/// signing after listener inventory changes.
#[derive(Clone, PartialEq, Eq)]
pub struct Md5ListenerKey {
    /// Remote network address matched by this key.
    pub peer: IpAddr,
    /// Prefix length for the remote network.
    pub prefix_len: u8,
    /// MD5 password shared with the covered peers.
    pub password: crate::config::TransportAuthSecret,
    /// VRF of the covered peers, whose own listener takes the key.
    pub vrf: Option<Arc<str>>,
}

impl std::fmt::Debug for Md5ListenerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Md5ListenerKey")
            .field("peer", &self.peer)
            .field("prefix_len", &self.prefix_len)
            .field("password", &"<redacted>")
            .field("vrf", &self.vrf)
            .finish()
    }
}

/// GTSM (RFC 5082) enforcement selector for inbound accepts.
///
/// The listener carries one entry per configured static neighbor and dynamic
/// range — including `hops: None` entries — so a static neighbor without
/// `ttl_security` inside an enforcing dynamic range resolves to its own
/// policy: exact static match wins, then longest dynamic prefix match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtlSecurityListenerPolicy {
    /// Configuration owner kind for match precedence.
    pub owner: TcpAoListenerOwnerKind,
    /// Remote network address matched by this selector.
    pub peer: IpAddr,
    /// Prefix length for the remote network.
    pub prefix_len: u8,
    /// Maximum peer distance in IP hops. `None` disables GTSM for this match.
    pub hops: Option<NonZeroU8>,
    /// VRF of the covered peers, whose own listener takes the selector.
    pub vrf: Option<Arc<str>>,
}

/// GTSM for an interface-only neighbor's learned endpoint (ADR-0142):
/// connections from `address` arriving on interface `ifindex`. It is matched
/// before any configured selector, so it never applies to a neighbor on
/// another interface that shares the link-local address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LearnedTtlSecuritySelector {
    /// The learned IPv6 link-local peer address.
    pub address: std::net::Ipv6Addr,
    /// The arrival interface's index.
    pub ifindex: u32,
    /// Maximum peer distance in IP hops.
    pub hops: NonZeroU8,
}

/// Socket options installed before the BGP listener enters `listen(2)`.
#[derive(Clone, Default)]
pub struct ListenerSocketOptions {
    /// Static-neighbor TCP-AO MKTs for passive opens.
    pub tcp_ao_keys: Vec<TcpAoListenerKey>,
    /// TCP MD5 keys for passive opens: host keys for static neighbors,
    /// prefix keys for dynamic-neighbor ranges.
    pub md5_keys: Vec<Md5ListenerKey>,
    /// GTSM selectors applied to accepted children.
    pub ttl_security: Vec<TtlSecurityListenerPolicy>,
    /// Send Hop Limit 255 from the IPv6 listener from the start, before any
    /// selector asks for it: an interface-only neighbor with GTSM may be
    /// learned from its own inbound connection, and that peer drops a
    /// SYN-ACK below 255, so the handshake would never reach accept.
    pub gtsm_outbound_v6: bool,
    /// TCP maximum segment size clamp (`TCP_MAXSEG`) applied to IPv4
    /// listener sockets before listen; accepted IPv4 children inherit it.
    pub tcp_mss_v4: Option<u16>,
    /// TCP maximum segment size clamp (`TCP_MAXSEG`) applied to IPv6
    /// listener sockets before listen; accepted IPv6 children inherit it.
    pub tcp_mss_v6: Option<u16>,
    /// VRF served by this listener, reported with each accepted connection.
    pub vrf: Option<Arc<str>>,
    /// Linux VRF device the listener is bound to. Set exactly when `vrf` is:
    /// it then accepts connections arriving in that VRF and no others.
    pub vrf_device: Option<Arc<str>>,
}

impl ListenerSocketOptions {
    const fn tcp_mss_for(&self, is_v4: bool) -> Option<u16> {
        if is_v4 {
            self.tcp_mss_v4
        } else {
            self.tcp_mss_v6
        }
    }
}

/// One bound listening socket of a single address family. The listener
/// binds one per available family; every kernel auth operation (TCP-AO
/// MKTs, MD5 keys, GTSM verification receipts) is routed to the socket
/// whose family matches the key's peer selector.
struct FamilyListener {
    is_v4: bool,
    socket: TcpListener,
}

#[cfg(test)]
#[derive(Default)]
struct ListenerTestHooks {
    on_pending: Option<mpsc::UnboundedSender<SocketAddr>>,
    accept_errors:
        std::collections::VecDeque<(std::io::Error, Option<tokio::sync::oneshot::Sender<()>>)>,
}

/// BGP inbound listener. Accepts TCP connections and forwards them
/// to the `PeerManager` for matching against known peers.
///
/// One accept loop and one rotation/auth state machine serve up to two
/// per-family sockets (IPv4 and IPv6), so generations, statuses, and the
/// accept channel stay single-owner regardless of how many families bound.
pub struct BgpListener {
    listeners: Vec<FamilyListener>,
    accept_tx: mpsc::Sender<AcceptedConnection>,
    vrf: Option<Arc<str>>,
    /// The VRFs with a listener of their own. Empty on those listeners.
    vrfs: VrfListeners,
    tcp_ao_keys: TcpAoListenerKeyIndex,
    /// TCP MD5 keys currently installed on the listening socket, kept for
    /// reload-time inventory replacement.
    md5_keys: Vec<Md5ListenerKey>,
    /// GTSM selectors applied to accepted children.
    ttl_security: Vec<TtlSecurityListenerPolicy>,
    /// GTSM selectors of interface-only neighbors' learned endpoints, by
    /// interface name. Owned by the peer manager's bindings; a reload's
    /// inventory replacement leaves them alone.
    learned_ttl_security: std::collections::BTreeMap<String, LearnedTtlSecuritySelector>,
    /// Latest generation installed in the listener kernel inventory. This may
    /// lead the globally committed generation while sessions are applying.
    tcp_ao_generation: TcpAoRotationGeneration,
    /// Complete immediately previous listener generation retained only to
    /// reconcile children that completed before the last successful listener
    /// inventory flip. No older history is accepted.
    previous_tcp_ao_generation: Option<TcpAoPreviousListenerGeneration>,
    tcp_ao_committed_generation: TcpAoRotationGeneration,
    rotation_rx: mpsc::Receiver<TcpAoListenerCommand>,
    rotation_tx: mpsc::Sender<TcpAoListenerCommand>,
    rotation_status_tx: watch::Sender<TcpAoRotationStatus>,
    /// Exact desired inventory retained across a failed generation. A retry
    /// may reconcile partial kernel additions, but may not redefine what the
    /// generation means.
    pending_tcp_ao_generation: Option<TcpAoListenerGeneration>,
}

struct TcpAoPreviousListenerGeneration {
    generation: TcpAoRotationGeneration,
    keys: TcpAoListenerKeyIndex,
}

/// One immutable desired listener inventory for live TCP-AO rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAoListenerGeneration {
    /// Global immutable inventory identity.
    pub generation: TcpAoRotationGeneration,
    /// Complete desired listener owner/key inventory.
    pub keys: Arc<[TcpAoListenerKey]>,
}

impl TcpAoListenerGeneration {
    #[must_use]
    pub fn new(generation: TcpAoRotationGeneration, keys: Vec<TcpAoListenerKey>) -> Self {
        Self {
            generation,
            keys: keys.into(),
        }
    }
}

enum TcpAoListenerCommand {
    PreflightAddOnly {
        desired: TcpAoListenerGeneration,
        reply: oneshot::Sender<std::io::Result<()>>,
    },
    ApplyAddOnly {
        desired: TcpAoListenerGeneration,
        reply: oneshot::Sender<std::io::Result<TcpAoRotationStatus>>,
    },
    PreflightSelection {
        desired: TcpAoListenerGeneration,
        reply: oneshot::Sender<std::io::Result<()>>,
    },
    BeginSelection {
        desired: TcpAoListenerGeneration,
        reply: oneshot::Sender<std::io::Result<TcpAoRotationStatus>>,
    },
    FinalizeSelection {
        generation: TcpAoRotationGeneration,
        reply: oneshot::Sender<std::io::Result<TcpAoRotationStatus>>,
    },
    PreflightDelete {
        desired: TcpAoListenerGeneration,
        reply: oneshot::Sender<std::io::Result<()>>,
    },
    ApplyDelete {
        desired: TcpAoListenerGeneration,
        reply: oneshot::Sender<std::io::Result<TcpAoRotationStatus>>,
    },
    MarkAwaitingPeer {
        generation: TcpAoRotationGeneration,
        detail: String,
        reply: oneshot::Sender<std::io::Result<()>>,
    },
    MarkDependentFailure {
        generation: TcpAoRotationGeneration,
        error: String,
        reply: oneshot::Sender<std::io::Result<()>>,
    },
    AcknowledgeGlobalCommit {
        generation: TcpAoRotationGeneration,
        reply: oneshot::Sender<std::io::Result<TcpAoRotationStatus>>,
    },
    ReplaceInboundAuth {
        md5_keys: Vec<Md5ListenerKey>,
        ttl_security: Vec<TtlSecurityListenerPolicy>,
        reply: oneshot::Sender<std::io::Result<()>>,
    },
    SetLearnedTtlSecurity {
        interface: String,
        selector: Option<LearnedTtlSecuritySelector>,
        reply: oneshot::Sender<std::io::Result<()>>,
    },
    RaiseGtsmOutboundV6 {
        reply: oneshot::Sender<std::io::Result<()>>,
    },
}

/// Test-only record of the inbound inventory last requested through a
/// listener control handle, so reload tests can assert the restore target.
#[cfg(any(test, feature = "test-support"))]
type InboundAuthTap =
    Arc<std::sync::Mutex<Option<(Vec<Md5ListenerKey>, Vec<TtlSecurityListenerPolicy>)>>>;

/// The listeners of the VRFs, one per VRF, beside the global one.
///
/// The options a VRF wants outlive its listener: its device can be missing at
/// first or be created anew, and each new listener starts with the latest
/// options.
#[derive(Clone, Default)]
pub struct VrfListeners(Arc<std::sync::Mutex<std::collections::BTreeMap<Arc<str>, VrfListener>>>);

struct VrfListener {
    options: ListenerSocketOptions,
    bound: Option<TcpAoListenerHandle>,
    /// `bound` has not confirmed `options` yet.
    pending: bool,
}

impl VrfListeners {
    /// Keep listener options for the VRF that `options` names, unless it has
    /// some already. Without a VRF this does nothing.
    pub fn add(&self, options: ListenerSocketOptions) {
        if let Some(vrf) = options.vrf.clone() {
            self.lock().entry(vrf).or_insert(VrfListener {
                options,
                bound: None,
                pending: false,
            });
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<Arc<str>, VrfListener>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Bind the listener of `vrf` with its latest options. It replaces the
    /// VRF's previous listener, which the caller drops.
    ///
    /// # Errors
    ///
    /// As [`BgpListener::bind_dual_with_options`], or the VRF is unknown.
    pub async fn bind(
        &self,
        vrf: &str,
        v4_addr: SocketAddr,
        v6_addr: SocketAddr,
        accept_tx: mpsc::Sender<AcceptedConnection>,
    ) -> std::io::Result<BgpListener> {
        loop {
            let options = self.lock().get(vrf).map(|entry| entry.options.clone());
            let Some(options) = options else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("VRF {vrf:?} has no listener"),
                ));
            };
            let listener = BgpListener::bind_dual_with_options(
                v4_addr,
                v6_addr,
                accept_tx.clone(),
                options.clone(),
            )
            .await?;
            let mut entries = self.lock();
            let Some(entry) = entries.get_mut(vrf) else {
                continue;
            };
            // A replacement during the bind reached only the stored options.
            if entry.options.md5_keys == options.md5_keys
                && entry.options.ttl_security == options.ttl_security
            {
                entry.bound = Some(listener.tcp_ao_rotation_handle());
                entry.pending = false;
                return Ok(listener);
            }
        }
    }

    /// The VRF of `stream`'s connection if it is one of these. Linux binds the
    /// accepted socket to the VRF device the connection came through.
    fn vrf_of(&self, stream: &TcpStream) -> std::io::Result<Option<Arc<str>>> {
        let entries = self.lock();
        if entries.is_empty() {
            return Ok(None);
        }
        let Some(device) = crate::socket_opts::bound_device(&socket2::SockRef::from(stream))?
        else {
            return Ok(None);
        };
        Ok(entries.iter().find_map(|(vrf, entry)| {
            (entry.options.vrf_device.as_deref() == Some(device.as_str())).then(|| vrf.clone())
        }))
    }

    fn confirm(&self, options: &ListenerSocketOptions) {
        let mut entries = self.lock();
        let entry = (options.vrf.as_ref()).and_then(|vrf| entries.get_mut(vrf));
        if let Some(entry) = entry
            && entry.options.md5_keys == options.md5_keys
            && entry.options.ttl_security == options.ttl_security
        {
            entry.pending = false;
        }
    }

    /// Store each VRF's part of an inbound-auth inventory. Returns the bound
    /// listeners that have not confirmed theirs: a retry after a failure
    /// reaches them again.
    fn store(
        &self,
        md5_keys: &[Md5ListenerKey],
        ttl_security: &[TtlSecurityListenerPolicy],
    ) -> Vec<(TcpAoListenerHandle, ListenerSocketOptions)> {
        (self.lock().iter_mut())
            .filter_map(|(vrf, entry)| {
                let of_vrf = |other: &Option<Arc<str>>| other.as_ref() == Some(vrf);
                let md5_keys: Vec<_> = (md5_keys.iter())
                    .filter(|key| of_vrf(&key.vrf))
                    .cloned()
                    .collect();
                let ttl_security: Vec<_> = (ttl_security.iter())
                    .filter(|policy| of_vrf(&policy.vrf))
                    .cloned()
                    .collect();
                entry.pending |= entry.options.md5_keys != md5_keys
                    || entry.options.ttl_security != ttl_security;
                if !entry.pending {
                    return None;
                }
                entry.options.md5_keys = md5_keys;
                entry.options.ttl_security = ttl_security;
                Some((entry.bound.clone()?, entry.options.clone()))
            })
            .collect()
    }
}

/// Bounded control handle for listener-owned live TCP-AO rotation generations.
#[derive(Clone)]
pub struct TcpAoListenerHandle {
    tx: mpsc::Sender<TcpAoListenerCommand>,
    status_rx: watch::Receiver<TcpAoRotationStatus>,
    vrfs: VrfListeners,
    /// Test-only record of the inbound inventory last requested through this
    /// handle, so reload tests can assert the restore target.
    #[cfg(any(test, feature = "test-support"))]
    inbound_auth_tap: InboundAuthTap,
}

/// Typed delivery boundary for SIGHUP listener mutations.
#[derive(Debug)]
pub enum ReloadDispatch<T, E> {
    /// The actor definitely did not accept the command.
    NotAccepted(E),
    /// The actor returned an authoritative reply.
    Replied(T),
    /// The actor accepted the command but its reply was lost or late.
    AcknowledgementLost,
}

impl TcpAoListenerHandle {
    async fn dispatch<T, F>(
        &self,
        build: impl FnOnce(oneshot::Sender<std::io::Result<T>>) -> TcpAoListenerCommand,
        operation: &'static str,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<T>, std::io::Error>
    where
        F: FnOnce(),
    {
        let deadline = tokio::time::Instant::now() + TCP_AO_ROTATION_CONTROL_TIMEOUT;
        let permit = match tokio::time::timeout_at(deadline, self.tx.reserve()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                return ReloadDispatch::NotAccepted(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    format!("{operation} listener task exited before accepting command"),
                ));
            }
            Err(_) => {
                return ReloadDispatch::NotAccepted(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("{operation} timed out before listener accepted command"),
                ));
            }
        };
        let (reply, response) = oneshot::channel();
        let command = build(reply);
        before_dispatch();
        permit.send(command);
        match tokio::time::timeout_at(deadline, response).await {
            Ok(Ok(result)) => ReloadDispatch::Replied(result),
            Ok(Err(_)) | Err(_) => ReloadDispatch::AcknowledgementLost,
        }
    }

    /// Validate the complete desired listener inventory against kernel state
    /// without issuing a target-socket `setsockopt`.
    ///
    /// # Errors
    ///
    /// Returns an error when the listener task is unavailable, the control
    /// deadline expires, or metadata/kernel reconciliation fails closed.
    pub async fn preflight_add_only(
        &self,
        desired: TcpAoListenerGeneration,
    ) -> ReloadDispatch<std::io::Result<()>, std::io::Error> {
        self.dispatch(
            |reply| TcpAoListenerCommand::PreflightAddOnly { desired, reply },
            "TCP-AO listener preflight",
            || {},
        )
        .await
    }

    /// Apply one immutable successor generation. Current/RNext are untouched;
    /// removal, deprecation and owner-boundary changes are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error when the listener task is unavailable or times out,
    /// the candidate is not a strict add-only successor, an MKT cannot be
    /// installed, or the complete kernel inventory cannot be verified.
    pub async fn apply_add_only<F>(
        &self,
        desired: TcpAoListenerGeneration,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<TcpAoRotationStatus>, std::io::Error>
    where
        F: FnOnce(),
    {
        self.dispatch(
            |reply| TcpAoListenerCommand::ApplyAddOnly { desired, reply },
            "TCP-AO listener rotation",
            before_dispatch,
        )
        .await
    }

    /// Validate an already-installed successor-selection generation without
    /// mutating listener kernel state.
    ///
    /// # Errors
    ///
    /// Returns an error when the candidate is invalid or listener control
    /// delivery, acknowledgement, or completion times out.
    pub async fn preflight_selection(
        &self,
        desired: TcpAoListenerGeneration,
    ) -> ReloadDispatch<std::io::Result<()>, std::io::Error> {
        self.dispatch(
            |reply| TcpAoListenerCommand::PreflightSelection { desired, reply },
            "TCP-AO listener selection preflight",
            || {},
        )
        .await
    }

    /// Stage successor preference metadata for future accepted children.
    ///
    /// # Errors
    ///
    /// Returns an error when the candidate is invalid or listener control
    /// delivery, acknowledgement, or completion times out.
    pub async fn begin_selection<F>(
        &self,
        desired: TcpAoListenerGeneration,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<TcpAoRotationStatus>, std::io::Error>
    where
        F: FnOnce(),
    {
        self.dispatch(
            |reply| TcpAoListenerCommand::BeginSelection { desired, reply },
            "TCP-AO listener selection",
            before_dispatch,
        )
        .await
    }

    /// Commit final declaration metadata after every affected session has
    /// observed generation-relative successor traffic.
    ///
    /// # Errors
    ///
    /// Returns an error when the generation cannot commit or listener control
    /// delivery, acknowledgement, or completion times out.
    pub async fn finalize_selection<F>(
        &self,
        generation: TcpAoRotationGeneration,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<TcpAoRotationStatus>, std::io::Error>
    where
        F: FnOnce(),
    {
        self.dispatch(
            |reply| TcpAoListenerCommand::FinalizeSelection { generation, reply },
            "TCP-AO listener metadata commit",
            before_dispatch,
        )
        .await
    }

    /// Validate a strict current-to-survivor listener generation without
    /// mutating the listener.
    ///
    /// # Errors
    ///
    /// Returns an error when owner identity changes, a survivor is reordered
    /// or redefined, a non-deprecated/selected key would be removed, or the
    /// exact kernel inventory cannot be proved before the control deadline.
    pub async fn preflight_delete(
        &self,
        desired: TcpAoListenerGeneration,
    ) -> ReloadDispatch<std::io::Result<()>, std::io::Error> {
        self.dispatch(
            |reply| TcpAoListenerCommand::PreflightDelete { desired, reply },
            "TCP-AO listener deletion preflight",
            || {},
        )
        .await
    }

    /// Remove one immutable set of deprecated, unselected listener MKTs and
    /// retain the exact adjacent old inventory for queued-child repair.
    ///
    /// # Errors
    ///
    /// Returns an error when control fails or exact pre/post-delete kernel
    /// inventory cannot be proved.
    pub async fn apply_delete<F>(
        &self,
        desired: TcpAoListenerGeneration,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<TcpAoRotationStatus>, std::io::Error>
    where
        F: FnOnce(),
    {
        self.dispatch(
            |reply| TcpAoListenerCommand::ApplyDelete { desired, reply },
            "TCP-AO listener deletion",
            before_dispatch,
        )
        .await
    }

    /// Publish a one-shot observation miss without polling in the actor.
    ///
    /// # Errors
    ///
    /// Returns an error when the generation is invalid or listener control
    /// delivery, acknowledgement, or completion times out.
    pub async fn mark_awaiting_peer<F>(
        &self,
        generation: TcpAoRotationGeneration,
        detail: String,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<()>, std::io::Error>
    where
        F: FnOnce(),
    {
        self.dispatch(
            |reply| TcpAoListenerCommand::MarkAwaitingPeer {
                generation,
                detail,
                reply,
            },
            "TCP-AO listener awaiting-peer marker",
            before_dispatch,
        )
        .await
    }

    /// Latest secret-free desired/applied listener status.
    #[must_use]
    pub fn status(&self) -> TcpAoRotationStatus {
        self.status_rx.borrow().clone()
    }

    /// Replace the listener's TCP MD5 kernel inventory and GTSM selector set
    /// with the reload-desired state. Established children are unaffected;
    /// converging replacement semantics make a retry of a partial failure
    /// safe.
    ///
    /// # Errors
    ///
    /// Returns an error when the listener task is unavailable, the control
    /// deadline expires, or a kernel key install/remove fails (a partial
    /// application is safe to retry with the identical inventory).
    pub async fn replace_inbound_auth<F>(
        &self,
        md5_keys: Vec<Md5ListenerKey>,
        ttl_security: Vec<TtlSecurityListenerPolicy>,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<()>, std::io::Error>
    where
        F: FnOnce(),
    {
        #[cfg(any(test, feature = "test-support"))]
        if let Ok(mut tap) = self.inbound_auth_tap.lock() {
            *tap = Some((md5_keys.clone(), ttl_security.clone()));
        }
        let (global_keys, vrf_keys) = md5_keys.into_iter().partition(|key| key.vrf.is_none());
        let (global_ttl, vrf_ttl) =
            (ttl_security.into_iter()).partition(|policy| policy.vrf.is_none());
        let replace = |md5_keys, ttl_security| {
            move |reply| TcpAoListenerCommand::ReplaceInboundAuth {
                md5_keys,
                ttl_security,
                reply,
            }
        };
        let operation = "BGP listener inbound-auth replacement";
        let mut outcome = self
            .dispatch(replace(global_keys, global_ttl), operation, before_dispatch)
            .await;
        if !matches!(outcome, ReloadDispatch::Replied(Ok(()))) {
            // The caller refuses the inventory: a VRF's next listener must not
            // start with it.
            return outcome;
        }
        for (listener, options) in self.vrfs.store(&vrf_keys, &vrf_ttl) {
            if !matches!(outcome, ReloadDispatch::Replied(Ok(()))) {
                break;
            }
            let of_vrf = listener
                .dispatch(
                    replace(options.md5_keys.clone(), options.ttl_security.clone()),
                    operation,
                    || {},
                )
                .await;
            // A listener that ended has no socket left to converge, and the
            // VRF's next one starts with the options stored above.
            if !listener.tx.is_closed() {
                outcome = of_vrf;
            }
            if matches!(outcome, ReloadDispatch::Replied(Ok(()))) {
                self.vrfs.confirm(&options);
            }
        }
        outcome
    }

    /// Test-only record of the inbound inventory most recently requested
    /// through this handle, or `None` before the first request. Compiled
    /// only with the `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn last_inbound_auth_request(
        &self,
    ) -> Option<(Vec<Md5ListenerKey>, Vec<TtlSecurityListenerPolicy>)> {
        self.inbound_auth_tap
            .lock()
            .ok()
            .and_then(|tap| tap.clone())
    }

    /// Install, replace or (`None`) remove the GTSM selector of the
    /// interface-only neighbor on `interface` (ADR-0142). A reload's
    /// [`Self::replace_inbound_auth`] leaves these selectors alone.
    ///
    /// # Errors
    ///
    /// As [`Self::replace_inbound_auth`]: the listener task is unavailable,
    /// the control deadline expires, or the outbound Hop Limit cannot be
    /// raised.
    pub async fn set_learned_ttl_security(
        &self,
        interface: String,
        selector: Option<LearnedTtlSecuritySelector>,
    ) -> ReloadDispatch<std::io::Result<()>, std::io::Error> {
        self.dispatch(
            |reply| TcpAoListenerCommand::SetLearnedTtlSecurity {
                interface,
                selector,
                reply,
            },
            "BGP listener learned GTSM selector update",
            || {},
        )
        .await
    }

    /// Raise the IPv6 listener's outbound Hop Limit to 255, as
    /// [`ListenerSocketOptions::gtsm_outbound_v6`] does at bind, so a GTSM
    /// interface-only peer accepts its SYN-ACKs before any selector for it
    /// is learned. Never lowered.
    ///
    /// # Errors
    ///
    /// As [`Self::set_learned_ttl_security`].
    pub async fn raise_gtsm_outbound_v6(
        &self,
    ) -> ReloadDispatch<std::io::Result<()>, std::io::Error> {
        self.dispatch(
            |reply| TcpAoListenerCommand::RaiseGtsmOutboundV6 { reply },
            "BGP listener IPv6 outbound Hop Limit raise",
            || {},
        )
        .await
    }

    /// Mark a later global phase (currently established-session apply) failed
    /// after this listener installed but did not globally commit the desired
    /// generation. A retry reuses the same immutable generation.
    ///
    /// # Errors
    ///
    /// Returns an error when the listener task is unavailable, the control
    /// deadline expires, or the generation is stale/already committed.
    pub async fn mark_dependent_failure<F>(
        &self,
        generation: TcpAoRotationGeneration,
        error: String,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<()>, std::io::Error>
    where
        F: FnOnce(),
    {
        self.dispatch(
            |reply| TcpAoListenerCommand::MarkDependentFailure {
                generation,
                error,
                reply,
            },
            "TCP-AO listener dependent-failure marker",
            before_dispatch,
        )
        .await
    }

    /// Publish a listener generation as applied only after every established
    /// session has acknowledged the same immutable global generation.
    ///
    /// # Errors
    ///
    /// Returns an error when the listener task is unavailable, the control
    /// deadline expires, or the installed inventory does not exactly match
    /// the generation being committed.
    pub async fn acknowledge_global_commit<F>(
        &self,
        generation: TcpAoRotationGeneration,
        before_dispatch: F,
    ) -> ReloadDispatch<std::io::Result<TcpAoRotationStatus>, std::io::Error>
    where
        F: FnOnce(),
    {
        self.dispatch(
            |reply| TcpAoListenerCommand::AcknowledgeGlobalCommit { generation, reply },
            "TCP-AO listener commit acknowledgement",
            before_dispatch,
        )
        .await
    }
}

/// Immutable, family-split owner index for listener MKTs.
///
/// Resolution is deterministic: static exact match first, otherwise dynamic
/// longest-prefix match. Owner kind is explicit so a dynamic `/32` or `/128`
/// remains dynamic and cannot shadow a static neighbor by insertion order.
struct TcpAoListenerKeyIndex {
    keys: Vec<TcpAoListenerKey>,
    v4: Vec<HashMap<u32, Vec<usize>>>,
    v6: Vec<HashMap<u128, Vec<usize>>>,
}

impl TcpAoListenerKeyIndex {
    fn new(keys: Vec<TcpAoListenerKey>) -> Self {
        let mut index = Self {
            v4: (0..=32).map(|_| HashMap::new()).collect(),
            v6: (0..=128).map(|_| HashMap::new()).collect(),
            keys,
        };
        for (key_index, key) in index.keys.iter().enumerate() {
            match key.peer {
                IpAddr::V4(addr) if key.prefix_len <= 32 => {
                    index.v4[usize::from(key.prefix_len)]
                        .entry(mask_v4(addr.into(), key.prefix_len))
                        .or_default()
                        .push(key_index);
                }
                IpAddr::V6(addr) if key.prefix_len <= 128 => {
                    index.v6[usize::from(key.prefix_len)]
                        .entry(mask_v6(addr.into(), key.prefix_len))
                        .or_default()
                        .push(key_index);
                }
                _ => {}
            }
        }
        index
    }

    fn resolve(&self, addr: IpAddr) -> Option<&TcpAoListenerKey> {
        let (static_exact, dynamic) = match addr {
            IpAddr::V4(addr) => {
                let value = u32::from(addr);
                let static_exact = self.v4[32]
                    .get(&value)
                    .into_iter()
                    .flatten()
                    .find(|index| self.keys[**index].owner == TcpAoListenerOwnerKind::Static)
                    .copied();
                let dynamic = self
                    .v4
                    .iter()
                    .enumerate()
                    .rev()
                    .find_map(|(prefix_len, bucket)| {
                        bucket
                            .get(&mask_v4(
                                value,
                                u8::try_from(prefix_len).expect("IPv4 index is bounded to 32"),
                            ))
                            .into_iter()
                            .flatten()
                            .find(|index| {
                                self.keys[**index].owner == TcpAoListenerOwnerKind::Dynamic
                            })
                            .copied()
                    });
                (static_exact, dynamic)
            }
            IpAddr::V6(addr) => {
                let value = u128::from(addr);
                let static_exact = self.v6[128]
                    .get(&value)
                    .into_iter()
                    .flatten()
                    .find(|index| self.keys[**index].owner == TcpAoListenerOwnerKind::Static)
                    .copied();
                let dynamic = self
                    .v6
                    .iter()
                    .enumerate()
                    .rev()
                    .find_map(|(prefix_len, bucket)| {
                        bucket
                            .get(&mask_v6(
                                value,
                                u8::try_from(prefix_len).expect("IPv6 index is bounded to 128"),
                            ))
                            .into_iter()
                            .flatten()
                            .find(|index| {
                                self.keys[**index].owner == TcpAoListenerOwnerKind::Dynamic
                            })
                            .copied()
                    });
                (static_exact, dynamic)
            }
        };
        static_exact
            .or(dynamic)
            .and_then(|index| self.keys.get(index))
    }

    /// Return every configured protected owner whose selector covers `addr`.
    /// Every returned owner's MKT inventory is expected on an accepted child;
    /// the resolved owner controls Current/RNext selection.
    fn owned_union(&self, addr: IpAddr) -> Vec<&TcpAoListenerKey> {
        match addr {
            IpAddr::V4(addr) => self
                .v4
                .iter()
                .enumerate()
                .flat_map(|(prefix_len, bucket)| {
                    bucket
                        .get(&mask_v4(
                            addr.into(),
                            u8::try_from(prefix_len).expect("IPv4 index is bounded to 32"),
                        ))
                        .into_iter()
                        .flatten()
                })
                .filter_map(|index| self.keys.get(*index))
                .collect(),
            IpAddr::V6(addr) => self
                .v6
                .iter()
                .enumerate()
                .flat_map(|(prefix_len, bucket)| {
                    bucket
                        .get(&mask_v6(
                            addr.into(),
                            u8::try_from(prefix_len).expect("IPv6 index is bounded to 128"),
                        ))
                        .into_iter()
                        .flatten()
                })
                .filter_map(|index| self.keys.get(*index))
                .collect(),
        }
    }
}

/// The learned-endpoint selector matching an inbound connection's source
/// address and arrival interface.
fn resolve_learned_ttl_security(
    selectors: &std::collections::BTreeMap<String, LearnedTtlSecuritySelector>,
    peer: SocketAddr,
) -> Option<NonZeroU8> {
    let SocketAddr::V6(peer) = peer else {
        return None;
    };
    selectors
        .values()
        .find(|selector| selector.address == *peer.ip() && selector.ifindex == peer.scope_id())
        .map(|selector| selector.hops)
}

/// Resolve whether GTSM is enforced for one inbound peer address, matching
/// accept-time neighbor resolution: an exact static selector wins, otherwise
/// the longest covering dynamic selector, otherwise no enforcement.
fn resolve_ttl_security(policies: &[TtlSecurityListenerPolicy], addr: IpAddr) -> Option<NonZeroU8> {
    let covers = |policy: &TtlSecurityListenerPolicy| match (policy.peer, addr) {
        (IpAddr::V4(network), IpAddr::V4(addr)) if policy.prefix_len <= 32 => {
            mask_v4(network.into(), policy.prefix_len) == mask_v4(addr.into(), policy.prefix_len)
        }
        (IpAddr::V6(network), IpAddr::V6(addr)) if policy.prefix_len <= 128 => {
            mask_v6(network.into(), policy.prefix_len) == mask_v6(addr.into(), policy.prefix_len)
        }
        _ => false,
    };
    let host_len = if addr.is_ipv4() { 32 } else { 128 };
    let static_exact = policies.iter().find(|policy| {
        policy.owner == TcpAoListenerOwnerKind::Static
            && policy.prefix_len == host_len
            && covers(policy)
    });
    let dynamic_longest = policies
        .iter()
        .filter(|policy| policy.owner == TcpAoListenerOwnerKind::Dynamic && covers(policy))
        .max_by_key(|policy| policy.prefix_len);
    static_exact
        .or(dynamic_longest)
        .and_then(|policy| policy.hops)
}

fn mask_v4(addr: u32, prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        addr & (u32::MAX << (32 - prefix_len))
    }
}

fn mask_v6(addr: u128, prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        addr & (u128::MAX << (128 - prefix_len))
    }
}

impl BgpListener {
    /// Create a new listener bound to the given address.
    ///
    /// # Errors
    ///
    /// Returns an error if binding fails.
    #[allow(
        clippy::unused_async,
        reason = "preserve the existing async public API for callers"
    )]
    pub async fn bind(
        addr: SocketAddr,
        accept_tx: mpsc::Sender<AcceptedConnection>,
    ) -> std::io::Result<Self> {
        Self::bind_with_options(addr, accept_tx, ListenerSocketOptions::default()).await
    }

    /// Create a new listener with explicit pre-listen socket options.
    ///
    /// # Errors
    ///
    /// Returns an error if binding or pre-listen option installation fails.
    #[allow(unknown_lints, reason = "Clippy 1.97 predates this lint")]
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "preserve the existing async public API for callers"
    )]
    pub async fn bind_with_options(
        addr: SocketAddr,
        accept_tx: mpsc::Sender<AcceptedConnection>,
        options: ListenerSocketOptions,
    ) -> std::io::Result<Self> {
        let socket = bind_socket2_listener(addr, &options)?;
        log_bound_family(&socket, addr, &options);
        Ok(Self::from_sockets(
            vec![FamilyListener {
                is_v4: addr.is_ipv4(),
                socket,
            }],
            accept_tx,
            options,
        ))
    }

    /// Bind every explicitly configured endpoint as one atomic listener.
    /// Unlike the default dual-wildcard constructor, any bind failure closes
    /// already-created sockets and fails startup.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an empty endpoint set, or the first socket
    /// creation, option, bind, or listen error.
    #[allow(unknown_lints, reason = "Clippy 1.97 predates this lint")]
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "match the async bind API of the other listener constructors"
    )]
    pub async fn bind_strict_with_options(
        addresses: Vec<SocketAddr>,
        accept_tx: mpsc::Sender<AcceptedConnection>,
        options: ListenerSocketOptions,
    ) -> std::io::Result<Self> {
        if addresses.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "strict listener requires at least one endpoint",
            ));
        }
        let mut sockets = Vec::with_capacity(addresses.len());
        for addr in addresses {
            let socket = bind_socket2_listener(addr, &options)?;
            log_bound_family(&socket, addr, &options);
            sockets.push(FamilyListener {
                is_v4: addr.is_ipv4(),
                socket,
            });
        }
        Ok(Self::from_sockets(sockets, accept_tx, options))
    }

    /// Bind the daemon's dual-family listener pair: one IPv4 and one IPv6
    /// socket sharing a single accept loop, rotation state machine, and
    /// accept channel. `IPV6_V6ONLY` is always set on the IPv6 socket, so
    /// v4-mapped connections can only arrive through the IPv4 socket and
    /// each family's kernel auth inventory is installed on exactly one
    /// socket.
    ///
    /// A family whose bind fails (for example IPv6 disabled on the host, or
    /// the address family unavailable) is logged with a warning and skipped;
    /// the listener keeps serving the family that did bind.
    ///
    /// # Errors
    ///
    /// Returns an error only when neither family can be bound, or when
    /// pre-listen option installation fails on a bindable socket.
    #[allow(unknown_lints, reason = "Clippy 1.97 predates this lint")]
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "match the async bind API of the single-family constructors"
    )]
    pub async fn bind_dual_with_options(
        v4_addr: SocketAddr,
        v6_addr: SocketAddr,
        accept_tx: mpsc::Sender<AcceptedConnection>,
        options: ListenerSocketOptions,
    ) -> std::io::Result<Self> {
        debug_assert!(v4_addr.is_ipv4() && v6_addr.is_ipv6());
        let mut sockets = Vec::new();
        let mut failures = Vec::new();
        for addr in [v4_addr, v6_addr] {
            let family = if addr.is_ipv4() { "IPv4" } else { "IPv6" };
            match bind_socket2_listener(addr, &options) {
                Ok(socket) => {
                    log_bound_family(&socket, addr, &options);
                    sockets.push(FamilyListener {
                        is_v4: addr.is_ipv4(),
                        socket,
                    });
                }
                Err(error) => {
                    warn!(
                        %addr,
                        family,
                        error = %error,
                        "failed to bind the BGP listener for this address family; \
                         inbound BGP sessions of this family will not be accepted"
                    );
                    failures.push((family, error));
                }
            }
        }
        if sockets.is_empty() {
            let detail = failures
                .iter()
                .map(|(family, error)| format!("{family}: {error}"))
                .collect::<Vec<_>>()
                .join("; ");
            let kind = failures
                .first()
                .map_or(std::io::ErrorKind::AddrNotAvailable, |(_, error)| {
                    error.kind()
                });
            return Err(std::io::Error::new(
                kind,
                format!("failed to bind the BGP listener on both address families ({detail})"),
            ));
        }
        Ok(Self::from_sockets(sockets, accept_tx, options))
    }

    fn from_sockets(
        listeners: Vec<FamilyListener>,
        accept_tx: mpsc::Sender<AcceptedConnection>,
        options: ListenerSocketOptions,
    ) -> Self {
        let (rotation_tx, rotation_rx) = mpsc::channel(4);
        let (rotation_status_tx, _) = watch::channel(TcpAoRotationStatus::default());
        Self {
            listeners,
            accept_tx,
            vrf: options.vrf,
            vrfs: VrfListeners::default(),
            tcp_ao_keys: TcpAoListenerKeyIndex::new(options.tcp_ao_keys),
            md5_keys: options.md5_keys,
            ttl_security: options.ttl_security,
            learned_ttl_security: std::collections::BTreeMap::new(),
            tcp_ao_generation: TcpAoRotationGeneration::STARTUP,
            previous_tcp_ao_generation: None,
            tcp_ao_committed_generation: TcpAoRotationGeneration::STARTUP,
            rotation_rx,
            rotation_tx,
            rotation_status_tx,
            pending_tcp_ao_generation: None,
        }
    }

    /// Control handle used by the serialized reload coordinator.
    #[must_use]
    pub fn tcp_ao_rotation_handle(&self) -> TcpAoListenerHandle {
        TcpAoListenerHandle {
            tx: self.rotation_tx.clone(),
            status_rx: self.rotation_status_tx.subscribe(),
            vrfs: self.vrfs.clone(),
            #[cfg(any(test, feature = "test-support"))]
            inbound_auth_tap: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Keep the connections of `vrfs` off this listener, and let its handle's
    /// [`TcpAoListenerHandle::replace_inbound_auth`] reach their listeners.
    ///
    /// With `net.ipv4.tcp_l3mdev_accept = 1` Linux gives the listener without
    /// a device the connections of every VRF. Such a peer can have the address
    /// of a neighbor of the global table, and would become that neighbor.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: VrfListeners) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// Return the local socket address of the first bound socket (IPv4
    /// first when both families bound).
    ///
    /// This is primarily useful for tests that bind port `0`; production
    /// callers already know the configured listen address.
    ///
    /// # Errors
    ///
    /// Returns an error if the OS cannot report the listener's local address.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listeners
            .first()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "no bound listener socket")
            })?
            .socket
            .local_addr()
    }

    /// Local addresses of every bound family socket, in bind order (IPv4
    /// first when both families bound).
    #[must_use]
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.listeners
            .iter()
            .filter_map(|family| family.socket.local_addr().ok())
            .collect()
    }

    fn prepare_accepted_connection(
        &self,
        socket_index: usize,
        stream: TcpStream,
        peer_addr: SocketAddr,
        reject_logs: &mut LruCache<IpAddr, LogThrottle>,
    ) -> Option<AcceptedConnection> {
        let peer_ip = peer_addr.ip();
        debug!(peer = %peer_ip, "inbound TCP connection");
        match self.vrfs.vrf_of(&stream) {
            Ok(None) => {}
            Ok(Some(vrf)) => {
                if let Some(suppressed) = reject_log_due(reject_logs, peer_ip) {
                    warn!(peer = %peer_ip, %vrf, suppressed, "rejecting inbound connection: it came through a VRF to the listener of the global table; set net.ipv4.tcp_l3mdev_accept to 0");
                }
                return None;
            }
            Err(err) => {
                if let Some(suppressed) = reject_log_due(reject_logs, peer_ip) {
                    warn!(peer = %peer_ip, error = %err, suppressed, "rejecting inbound connection: its VRF could not be read");
                }
                return None;
            }
        }
        // With `net.ipv4.tcp_reflect_tos` Linux gives the socket the peer's
        // class instead of the listener's.
        crate::socket_opts::set_network_control(&socket2::SockRef::from(&stream), peer_addr);
        // GTSM before any byte of this connection is handed to the peer
        // manager. The shared listener socket cannot carry per-peer IP_MINTTL,
        // so the accepted child gets it here. Segments queued between the
        // handshake and this setsockopt are held unread by `PeerSession`'s
        // inbound GTSM OPEN-ACK gate until Linux `TCP_INFO.tcpi_bytes_acked`
        // proves the peer acknowledged our outbound OPEN through this filter.
        if let Some(hops) = resolve_learned_ttl_security(&self.learned_ttl_security, peer_addr)
            .or_else(|| resolve_ttl_security(&self.ttl_security, peer_ip))
            && let Err(err) =
                crate::socket_opts::set_gtsm(&socket2::SockRef::from(&stream), peer_addr, hops)
        {
            if let Some(suppressed) = reject_log_due(reject_logs, peer_ip) {
                warn!(peer = %peer_ip, error = %err, suppressed, "rejecting inbound connection: GTSM TTL policy could not be installed");
            }
            return None;
        }
        let tcp_ao_info = match self.inspect_tcp_ao_accept(
            &self.listeners[socket_index].socket,
            &stream,
            peer_ip,
        ) {
            Ok(info) => info,
            Err(err) => {
                if let Some(suppressed) = reject_log_due(reject_logs, peer_ip) {
                    warn!(peer = %peer_ip, error = %err, suppressed, "rejecting TCP-AO-protected inbound connection");
                }
                return None;
            }
        };
        Some(AcceptedConnection {
            stream,
            peer_addr,
            tcp_ao_generation: tcp_ao_info.as_ref().map(|_| self.tcp_ao_generation),
            tcp_ao_info,
            vrf: self.vrf.clone(),
        })
    }

    /// Run the accept loop until the channel is closed.
    pub async fn run(self) {
        #[cfg(not(test))]
        self.run_loop().await;
        #[cfg(test)]
        self.run_loop(ListenerTestHooks::default()).await;
    }

    #[cfg(test)]
    async fn run_with_test_hooks(self, hooks: ListenerTestHooks) {
        self.run_loop(hooks).await;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "biased select loop coordinates control commands, pending-connection backpressure, backoff, and accept"
    )]
    async fn run_loop(mut self, #[cfg(test)] mut hooks: ListenerTestHooks) {
        let mut accept_backoff = ACCEPT_BACKOFF_INITIAL;
        let mut transient_accept_log = LogThrottle::default();
        let mut reject_logs = LruCache::new(REJECT_LOG_SOURCES);
        let mut exhausted_log = LogThrottle::default();
        let mut accept_failures = 0u64;
        let mut rotation_open = true;
        let mut pending_conn: Option<AcceptedConnection> = None;
        let mut backoff_sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            tokio::select! {
                biased;
                command = self.rotation_rx.recv(), if rotation_open => {
                    if let Some(command) = command {
                        self.handle_rotation_command(command);
                    } else {
                        // Every external handle was dropped. Accept service
                        // remains valid at the last applied generation.
                        rotation_open = false;
                    }
                }
                permit = self.accept_tx.clone().reserve_owned(), if pending_conn.is_some() => {
                    if let Ok(permit) = permit {
                        if let Some(conn) = pending_conn.take() {
                            permit.send(conn);
                        }
                    } else {
                        info!("accept channel closed, listener shutting down");
                        return;
                    }
                }
                () = async {
                    if let Some(sleep) = backoff_sleep.as_mut() {
                        sleep.await;
                    }
                }, if backoff_sleep.is_some() => {
                    backoff_sleep = None;
                }
                (socket_index, accepted) = async {
                    #[cfg(test)]
                    if let Some((err, notify)) = hooks.accept_errors.pop_front() {
                        if let Some(tx) = notify {
                            let _ = tx.send(());
                        }
                        return (0, Err(err));
                    }
                    accept_any(&self.listeners).await
                },
                    if pending_conn.is_none() && backoff_sleep.is_none() =>
                {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            accept_backoff = ACCEPT_BACKOFF_INITIAL;
                            accept_failures = 0;
                            let Some(conn) =
                                self.prepare_accepted_connection(socket_index, stream, peer_addr, &mut reject_logs)
                            else {
                                continue;
                            };
                            match self.accept_tx.try_send(conn) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(conn)) => {
                                    #[cfg(test)]
                                    if let Some(tx) = hooks.on_pending.as_ref() {
                                        let _ = tx.send(conn.peer_addr);
                                    }
                                    pending_conn = Some(conn);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    info!("accept channel closed, listener shutting down");
                                    return;
                                }
                            }
                        }
                        Err(e) => match accept_error_class(&e) {
                            AcceptErrorClass::ResourceExhausted => {
                                // EMFILE/ENFILE/ENOMEM/ENOBUFS persist until the
                                // process (or host) sheds load — an immediate
                                // re-accept would hot-spin the loop and flood the
                                // log. Progressive backoff, reset on the next
                                // successful accept. Parked in `backoff_sleep` so
                                // control commands remain responsive.
                                if let Some(suppressed) = exhausted_accept_log_due(
                                    &mut exhausted_log,
                                    &mut accept_failures,
                                ) {
                                    error!(
                                        error = %e,
                                        backoff_ms = u64::try_from(accept_backoff.as_millis())
                                            .unwrap_or(u64::MAX),
                                        failures = accept_failures,
                                        suppressed,
                                        "BGP listener accept failed on exhausted resources; backing off"
                                    );
                                }
                                backoff_sleep = Some(Box::pin(tokio::time::sleep(accept_backoff)));
                                accept_backoff = (accept_backoff * 2).min(ACCEPT_BACKOFF_CAP);
                            }
                            AcceptErrorClass::Fatal => {
                                // The listening socket itself is unusable
                                // (EBADF/ENOTSOCK/EINVAL/EOPNOTSUPP) — accept can
                                // never succeed again on this fd. Drop it and
                                // keep serving any remaining family socket.
                                let dropped = self.listeners.remove(socket_index);
                                error!(
                                    error = %e,
                                    addr = ?dropped.socket.local_addr().ok(),
                                    "BGP listener socket unusable; removing it from the accept loop"
                                );
                                if self.listeners.is_empty() {
                                    error!(
                                        "no usable BGP listener socket remains; accept loop exiting"
                                    );
                                    return;
                                }
                            }
                            AcceptErrorClass::Transient => {
                                // Per-connection failures (ECONNABORTED, EINTR,
                                // EPROTO, ...) — the next accept is unaffected.
                                log_transient_accept_error(&mut transient_accept_log, &e);
                            }
                        },
                    }
                }
            }
        }
    }

    fn handle_rotation_command(&mut self, command: TcpAoListenerCommand) {
        match command {
            TcpAoListenerCommand::PreflightAddOnly { desired, reply } => {
                let _ = reply.send(self.preflight_add_only_generation(&desired));
            }
            TcpAoListenerCommand::ApplyAddOnly { desired, reply } => {
                let _ = reply.send(self.apply_add_only_generation(&desired));
            }
            TcpAoListenerCommand::PreflightSelection { desired, reply } => {
                let _ = reply.send(self.preflight_selection_generation(&desired));
            }
            TcpAoListenerCommand::BeginSelection { desired, reply } => {
                let _ = reply.send(self.begin_selection_generation(&desired));
            }
            TcpAoListenerCommand::FinalizeSelection { generation, reply } => {
                let _ = reply.send(self.finalize_selection_generation(generation));
            }
            TcpAoListenerCommand::PreflightDelete { desired, reply } => {
                let _ = reply.send(self.preflight_delete_generation(&desired));
            }
            TcpAoListenerCommand::ApplyDelete { desired, reply } => {
                let _ = reply.send(self.apply_delete_generation(&desired));
            }
            TcpAoListenerCommand::MarkAwaitingPeer {
                generation,
                detail,
                reply,
            } => {
                let _ = reply.send(self.mark_awaiting_peer_generation(generation, detail));
            }
            TcpAoListenerCommand::ReplaceInboundAuth {
                md5_keys,
                ttl_security,
                reply,
            } => {
                let _ = reply.send(self.replace_inbound_auth(md5_keys, ttl_security));
            }
            TcpAoListenerCommand::SetLearnedTtlSecurity {
                interface,
                selector,
                reply,
            } => {
                let _ = reply.send(self.set_learned_ttl_security(interface, selector));
            }
            TcpAoListenerCommand::RaiseGtsmOutboundV6 { reply } => {
                let _ = reply.send(self.raise_gtsm_outbound_v6());
            }
            TcpAoListenerCommand::MarkDependentFailure {
                generation,
                error,
                reply,
            } => {
                let result = self.mark_dependent_failure_generation(generation, error);
                let _ = reply.send(result);
            }
            TcpAoListenerCommand::AcknowledgeGlobalCommit { generation, reply } => {
                let _ = reply.send(self.acknowledge_global_commit_generation(generation));
            }
        }
    }

    fn mark_dependent_failure_generation(
        &mut self,
        generation: TcpAoRotationGeneration,
        error: String,
    ) -> std::io::Result<()> {
        if generation != self.tcp_ao_generation || generation == self.tcp_ao_committed_generation {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO dependent-failure generation is not the installed uncommitted generation",
            ));
        }
        let mut status = self.rotation_status_tx.borrow().clone();
        status.desired = generation;
        status.applied = self.tcp_ao_committed_generation;
        status.phase = match status.phase {
            TcpAoRotationPhase::Selecting
            | TcpAoRotationPhase::AwaitingPeer
            | TcpAoRotationPhase::SelectionFailed => TcpAoRotationPhase::SelectionFailed,
            TcpAoRotationPhase::Deleting | TcpAoRotationPhase::DeleteFailed => {
                TcpAoRotationPhase::DeleteFailed
            }
            _ => TcpAoRotationPhase::AddOnlyFailed,
        };
        status.last_error = Some(error);
        self.rotation_status_tx.send_replace(status);
        Ok(())
    }

    fn preflight_selection_generation(
        &self,
        desired: &TcpAoListenerGeneration,
    ) -> std::io::Result<()> {
        if self
            .pending_tcp_ao_generation
            .as_ref()
            .is_some_and(|retained| retained != desired)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO selection retry changed its immutable listener inventory",
            ));
        }
        if desired.generation == self.tcp_ao_generation {
            if self.pending_tcp_ao_generation.as_ref() != Some(desired) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "TCP-AO selection retry lacks its retained listener generation",
                ));
            }
            validate_selection_progress(&self.tcp_ao_keys.keys, desired.keys.as_ref())?;
        } else {
            drop(plan_selection_listener_generation(
                &self.tcp_ao_keys.keys,
                desired.keys.as_ref(),
                self.tcp_ao_generation,
                desired.generation,
            )?);
        }
        for family in &self.listeners {
            let owners = family_mkt_owners(desired.keys.as_ref(), family.is_v4);
            verify_complete_listener_inventory(&family.socket, &owners)?;
        }
        Ok(())
    }

    fn begin_selection_generation(
        &mut self,
        desired: &TcpAoListenerGeneration,
    ) -> std::io::Result<TcpAoRotationStatus> {
        if desired.generation == self.tcp_ao_generation {
            self.preflight_selection_generation(desired)?;
        } else {
            let staged = plan_selection_listener_generation(
                &self.tcp_ao_keys.keys,
                desired.keys.as_ref(),
                self.tcp_ao_generation,
                desired.generation,
            )?;
            retain_pending_listener_generation(&mut self.pending_tcp_ao_generation, desired)?;
            for family in &self.listeners {
                let owners = family_mkt_owners(desired.keys.as_ref(), family.is_v4);
                verify_complete_listener_inventory(&family.socket, &owners)?;
            }
            self.tcp_ao_keys = TcpAoListenerKeyIndex::new(staged);
            self.previous_tcp_ao_generation = None;
            self.tcp_ao_generation = desired.generation;
        }
        retain_pending_listener_generation(&mut self.pending_tcp_ao_generation, desired)?;
        let status = TcpAoRotationStatus {
            desired: desired.generation,
            applied: self.tcp_ao_committed_generation,
            phase: TcpAoRotationPhase::Selecting,
            last_error: None,
        };
        self.rotation_status_tx.send_replace(status.clone());
        Ok(status)
    }

    fn finalize_selection_generation(
        &mut self,
        generation: TcpAoRotationGeneration,
    ) -> std::io::Result<TcpAoRotationStatus> {
        if generation != self.tcp_ao_generation || generation == self.tcp_ao_committed_generation {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO selection metadata commit is not the installed uncommitted generation",
            ));
        }
        let desired = self.pending_tcp_ao_generation.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO selection metadata commit lacks its retained listener generation",
            )
        })?;
        validate_selection_progress(&self.tcp_ao_keys.keys, desired.keys.as_ref())?;
        for family in &self.listeners {
            let owners = family_mkt_owners(desired.keys.as_ref(), family.is_v4);
            verify_complete_listener_inventory(&family.socket, &owners)?;
        }
        self.tcp_ao_keys = TcpAoListenerKeyIndex::new(desired.keys.to_vec());
        let status = TcpAoRotationStatus {
            desired: generation,
            applied: self.tcp_ao_committed_generation,
            phase: TcpAoRotationPhase::Selecting,
            last_error: None,
        };
        self.rotation_status_tx.send_replace(status.clone());
        Ok(status)
    }

    fn mark_awaiting_peer_generation(
        &mut self,
        generation: TcpAoRotationGeneration,
        detail: String,
    ) -> std::io::Result<()> {
        if generation != self.tcp_ao_generation
            || generation == self.tcp_ao_committed_generation
            || self.pending_tcp_ao_generation.is_none()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO awaiting-peer marker is not the installed uncommitted selection",
            ));
        }
        self.rotation_status_tx.send_replace(TcpAoRotationStatus {
            desired: generation,
            applied: self.tcp_ao_committed_generation,
            phase: TcpAoRotationPhase::AwaitingPeer,
            last_error: Some(detail),
        });
        Ok(())
    }

    fn preflight_delete_generation(
        &self,
        desired: &TcpAoListenerGeneration,
    ) -> std::io::Result<()> {
        self.preflight_delete_generation_with(desired, verify_complete_listener_inventory)
    }

    fn preflight_delete_generation_with<F>(
        &self,
        desired: &TcpAoListenerGeneration,
        mut verify_exact: F,
    ) -> std::io::Result<()>
    where
        F: FnMut(&TcpListener, &[crate::socket_opts::TcpAoMktOwner<'_>]) -> std::io::Result<()>,
    {
        if desired.generation == self.tcp_ao_generation
            && desired.keys.as_ref() == self.tcp_ao_keys.keys.as_slice()
        {
            if self.pending_tcp_ao_generation.as_ref() != Some(desired) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "TCP-AO deletion retry lacks its retained listener generation",
                ));
            }
            return self.verify_exact_per_family(desired, &mut verify_exact);
        }
        if self.tcp_ao_generation.next() == Some(desired.generation)
            && desired.keys.as_ref() == self.tcp_ao_keys.keys.as_slice()
        {
            if self
                .pending_tcp_ao_generation
                .as_ref()
                .is_some_and(|retained| retained != desired)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "TCP-AO deletion retry changed its immutable listener inventory",
                ));
            }
            return self.verify_exact_per_family(desired, &mut verify_exact);
        }
        if self
            .pending_tcp_ao_generation
            .as_ref()
            .is_some_and(|retained| retained != desired)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO deletion retry changed its immutable listener inventory",
            ));
        }
        plan_delete_listener_generation(
            &self.tcp_ao_keys.keys,
            desired.keys.as_ref(),
            self.tcp_ao_generation,
            desired.generation,
        )?;
        for family in &self.listeners {
            let current = family_mkt_owners(&self.tcp_ao_keys.keys, family.is_v4);
            let desired_owners = family_mkt_owners(desired.keys.as_ref(), family.is_v4);
            if current.is_empty() && desired_owners.is_empty() {
                continue;
            }
            crate::socket_opts::preflight_tcp_ao_delete(
                &family.socket,
                &current,
                &desired_owners,
                None,
            )
            .map(drop)?;
        }
        Ok(())
    }

    fn verify_exact_per_family<F>(
        &self,
        desired: &TcpAoListenerGeneration,
        verify_exact: &mut F,
    ) -> std::io::Result<()>
    where
        F: FnMut(&TcpListener, &[crate::socket_opts::TcpAoMktOwner<'_>]) -> std::io::Result<()>,
    {
        for family in &self.listeners {
            // Verify even an empty family subset: this socket must then own
            // no MKTs at all, and the verifier tolerates the no-AO case.
            let owners = family_mkt_owners(desired.keys.as_ref(), family.is_v4);
            verify_exact(&family.socket, &owners)?;
        }
        Ok(())
    }

    fn apply_delete_generation(
        &mut self,
        desired: &TcpAoListenerGeneration,
    ) -> std::io::Result<TcpAoRotationStatus> {
        self.apply_delete_generation_with(desired, verify_complete_listener_inventory)
    }

    fn apply_delete_generation_with<F>(
        &mut self,
        desired: &TcpAoListenerGeneration,
        verify_exact: F,
    ) -> std::io::Result<TcpAoRotationStatus>
    where
        F: FnMut(&TcpListener, &[crate::socket_opts::TcpAoMktOwner<'_>]) -> std::io::Result<()>,
    {
        self.apply_delete_generation_with_operations(
            desired,
            verify_exact,
            |listener, current, desired| {
                crate::socket_opts::preflight_tcp_ao_delete(listener, current, desired, None)
                    .map_err(crate::socket_opts::TcpAoDeleteApplyError::before_mutation)
            },
            |listener, preflight, desired| {
                crate::socket_opts::apply_tcp_ao_delete(listener, preflight, desired).map(
                    |snapshot| match snapshot {
                        None => (),
                        Some(_) => {
                            unreachable!("listener deletion cannot return a connected snapshot")
                        }
                    },
                )
            },
            |listener, current| {
                crate::socket_opts::preflight_tcp_ao_add_only(listener, &[], current, None)
            },
            |listener, preflight, current| {
                crate::socket_opts::apply_tcp_ao_add_only(listener, preflight, current, None)
                    .map(drop)
                    .map_err(crate::socket_opts::TcpAoAddOnlyApplyError::into_inner)
            },
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "listener deletion keeps exact apply, adjacent-generation retention, and prior-inventory restoration in one transaction boundary"
    )]
    fn apply_delete_generation_with_operations<F, P, D, RP, RA, T, RT>(
        &mut self,
        desired: &TcpAoListenerGeneration,
        verify_exact: F,
        mut preflight_delete: P,
        mut apply_delete: D,
        mut preflight_restore: RP,
        mut apply_restore: RA,
    ) -> std::io::Result<TcpAoRotationStatus>
    where
        F: FnMut(&TcpListener, &[crate::socket_opts::TcpAoMktOwner<'_>]) -> std::io::Result<()>,
        P: FnMut(
            &TcpListener,
            &[crate::socket_opts::TcpAoMktOwner<'_>],
            &[crate::socket_opts::TcpAoMktOwner<'_>],
        ) -> Result<T, crate::socket_opts::TcpAoDeleteApplyError>,
        D: FnMut(
            &TcpListener,
            T,
            &[crate::socket_opts::TcpAoMktOwner<'_>],
        ) -> Result<(), crate::socket_opts::TcpAoDeleteApplyError>,
        RP: FnMut(&TcpListener, &[crate::socket_opts::TcpAoMktOwner<'_>]) -> std::io::Result<RT>,
        RA: FnMut(
            &TcpListener,
            RT,
            &[crate::socket_opts::TcpAoMktOwner<'_>],
        ) -> std::io::Result<()>,
    {
        if desired.generation == self.tcp_ao_generation
            && desired.keys.as_ref() == self.tcp_ao_keys.keys.as_slice()
        {
            self.preflight_delete_generation_with(desired, verify_exact)?;
            let status = TcpAoRotationStatus {
                desired: desired.generation,
                applied: self.tcp_ao_committed_generation,
                phase: TcpAoRotationPhase::Deleting,
                last_error: None,
            };
            self.rotation_status_tx.send_replace(status.clone());
            return Ok(status);
        }
        if self.tcp_ao_generation.next() == Some(desired.generation)
            && desired.keys.as_ref() == self.tcp_ao_keys.keys.as_slice()
        {
            self.preflight_delete_generation_with(desired, verify_exact)?;
            retain_pending_listener_generation(&mut self.pending_tcp_ao_generation, desired)?;
            self.previous_tcp_ao_generation = None;
            self.tcp_ao_generation = desired.generation;
            let status = TcpAoRotationStatus {
                desired: desired.generation,
                applied: self.tcp_ao_committed_generation,
                phase: TcpAoRotationPhase::Deleting,
                last_error: None,
            };
            self.rotation_status_tx.send_replace(status.clone());
            return Ok(status);
        }

        plan_delete_listener_generation(
            &self.tcp_ao_keys.keys,
            desired.keys.as_ref(),
            self.tcp_ao_generation,
            desired.generation,
        )?;
        retain_pending_listener_generation(&mut self.pending_tcp_ao_generation, desired)?;
        // Per-family delete: each socket sees only its family's owner
        // subsets. Sockets already fully deleted before a later family
        // failed are restored below alongside the partially mutated one, so
        // the identical generation remains retryable from the exact prior
        // inventory.
        let mut mutated: Vec<&FamilyListener> = Vec::new();
        let mut result = Ok(());
        for family in &self.listeners {
            let current = family_mkt_owners(&self.tcp_ao_keys.keys, family.is_v4);
            let desired_owners = family_mkt_owners(desired.keys.as_ref(), family.is_v4);
            if current.is_empty() && desired_owners.is_empty() {
                continue;
            }
            match preflight_delete(&family.socket, &current, &desired_owners)
                .and_then(|preflight| apply_delete(&family.socket, preflight, &desired_owners))
            {
                Ok(()) => mutated.push(family),
                Err(error) => {
                    if error.mutation_started() {
                        mutated.push(family);
                    }
                    result = Err(error);
                    break;
                }
            }
        }

        match result {
            Ok(()) => {
                let previous_keys = std::mem::replace(
                    &mut self.tcp_ao_keys,
                    TcpAoListenerKeyIndex::new(desired.keys.to_vec()),
                );
                self.previous_tcp_ao_generation = Some(TcpAoPreviousListenerGeneration {
                    generation: self.tcp_ao_generation,
                    keys: previous_keys,
                });
                self.tcp_ao_generation = desired.generation;
                let status = TcpAoRotationStatus {
                    desired: desired.generation,
                    applied: self.tcp_ao_committed_generation,
                    phase: TcpAoRotationPhase::Deleting,
                    last_error: None,
                };
                self.rotation_status_tx.send_replace(status.clone());
                Ok(status)
            }
            Err(error) => {
                let mut detail = error.into_inner().to_string();
                // Reconstitute the exact old listener inventory before
                // returning whenever possible — on every socket that
                // mutated, including sockets whose family already deleted
                // completely before a later family failed. The removed MKTs
                // were already deprecated and unselected; restoring them
                // keeps the last committed generation usable and makes the
                // identical deletion retryable.
                for family in mutated {
                    let current = family_mkt_owners(&self.tcp_ao_keys.keys, family.is_v4);
                    let recovery = preflight_restore(&family.socket, &current)
                        .and_then(|preflight| apply_restore(&family.socket, preflight, &current));
                    if let Err(recovery) = recovery {
                        detail = format!(
                            "{detail}; failed to restore the exact prior listener inventory: \
                             {recovery}; the exact prior inventory must be re-established and \
                             verified before retry; restart the daemon if the kernel inventory \
                             remains partial or cannot be proven exact"
                        );
                    }
                }
                let status = TcpAoRotationStatus {
                    desired: desired.generation,
                    applied: self.tcp_ao_committed_generation,
                    phase: TcpAoRotationPhase::DeleteFailed,
                    last_error: Some(detail.clone()),
                };
                self.rotation_status_tx.send_replace(status);
                Err(std::io::Error::other(detail))
            }
        }
    }

    fn apply_add_only_generation(
        &mut self,
        desired: &TcpAoListenerGeneration,
    ) -> std::io::Result<TcpAoRotationStatus> {
        if desired.generation == self.tcp_ao_generation
            && desired.keys.as_ref() == self.tcp_ao_keys.keys.as_slice()
        {
            retain_pending_listener_generation(&mut self.pending_tcp_ao_generation, desired)?;
            let status = TcpAoRotationStatus {
                desired: desired.generation,
                applied: self.tcp_ao_committed_generation,
                phase: TcpAoRotationPhase::AddOnly,
                last_error: None,
            };
            self.rotation_status_tx.send_replace(status.clone());
            return Ok(status);
        }

        let mut status = TcpAoRotationStatus {
            desired: desired.generation,
            applied: self.tcp_ao_committed_generation,
            phase: TcpAoRotationPhase::AddOnly,
            last_error: None,
        };
        self.rotation_status_tx.send_replace(status.clone());

        let apply = (|| {
            let _additions = plan_add_only_listener_generation(
                &self.tcp_ao_keys.keys,
                desired.keys.as_ref(),
                self.tcp_ao_generation,
                desired.generation,
            )?;
            retain_pending_listener_generation(&mut self.pending_tcp_ao_generation, desired)?;
            for family in &self.listeners {
                let current_owners = family_mkt_owners(&self.tcp_ao_keys.keys, family.is_v4);
                let desired_owners = family_mkt_owners(desired.keys.as_ref(), family.is_v4);
                if current_owners.is_empty() && desired_owners.is_empty() {
                    continue;
                }
                let preflight = crate::socket_opts::preflight_tcp_ao_add_only(
                    &family.socket,
                    &current_owners,
                    &desired_owners,
                    None,
                )?;
                crate::socket_opts::apply_tcp_ao_add_only(
                    &family.socket,
                    preflight,
                    &desired_owners,
                    None,
                )
                .map_err(|error| {
                    let mutation_started = error.mutation_started();
                    let error = error.into_inner();
                    if mutation_started {
                        std::io::Error::new(
                            error.kind(),
                            format!(
                                "{error}; listener mutation may be partial, so affected protected passive accepts may reject until this generation is retried or the daemon restarts"
                            ),
                        )
                    } else {
                        error
                    }
                })?;
            }
            Ok::<(), std::io::Error>(())
        })();

        match apply {
            Ok(()) => {
                let previous_keys = std::mem::replace(
                    &mut self.tcp_ao_keys,
                    TcpAoListenerKeyIndex::new(desired.keys.to_vec()),
                );
                self.previous_tcp_ao_generation = Some(TcpAoPreviousListenerGeneration {
                    generation: self.tcp_ao_generation,
                    keys: previous_keys,
                });
                self.tcp_ao_generation = desired.generation;
                status.applied = self.tcp_ao_committed_generation;
                status.phase = TcpAoRotationPhase::AddOnly;
                self.rotation_status_tx.send_replace(status.clone());
                Ok(status)
            }
            Err(error) => {
                status.phase = TcpAoRotationPhase::AddOnlyFailed;
                status.last_error = Some(error.to_string());
                self.rotation_status_tx.send_replace(status);
                Err(error)
            }
        }
    }

    fn preflight_add_only_generation(
        &self,
        desired: &TcpAoListenerGeneration,
    ) -> std::io::Result<()> {
        let already_installed = desired.generation == self.tcp_ao_generation
            && desired.keys.as_ref() == self.tcp_ao_keys.keys.as_slice();
        if !already_installed {
            let _ = plan_add_only_listener_generation(
                &self.tcp_ao_keys.keys,
                desired.keys.as_ref(),
                self.tcp_ao_generation,
                desired.generation,
            )?;
        }
        if self
            .pending_tcp_ao_generation
            .as_ref()
            .is_some_and(|retained| retained != desired)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO failed generation retry changed its immutable listener inventory",
            ));
        }
        for family in &self.listeners {
            let current = family_mkt_owners(&self.tcp_ao_keys.keys, family.is_v4);
            let desired_owners = family_mkt_owners(desired.keys.as_ref(), family.is_v4);
            if current.is_empty() && desired_owners.is_empty() {
                continue;
            }
            crate::socket_opts::preflight_tcp_ao_add_only(
                &family.socket,
                &current,
                &desired_owners,
                None,
            )
            .map(drop)?;
        }
        Ok(())
    }

    fn acknowledge_global_commit_generation(
        &mut self,
        generation: TcpAoRotationGeneration,
    ) -> std::io::Result<TcpAoRotationStatus> {
        self.acknowledge_global_commit_generation_with(generation, |listener, is_v4, desired| {
            let owners = family_mkt_owners(desired.keys.as_ref(), is_v4);
            verify_complete_listener_inventory(listener, &owners)
        })
    }

    fn acknowledge_global_commit_generation_with<F>(
        &mut self,
        generation: TcpAoRotationGeneration,
        mut verify_inventory: F,
    ) -> std::io::Result<TcpAoRotationStatus>
    where
        F: FnMut(&TcpListener, bool, &TcpAoListenerGeneration) -> std::io::Result<()>,
    {
        if generation == self.tcp_ao_committed_generation {
            let status = self.rotation_status_tx.borrow().clone();
            if status.phase == TcpAoRotationPhase::Idle
                && status.desired == generation
                && status.applied == generation
            {
                return Ok(status);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "stale TCP-AO commit acknowledgement does not match current listener status",
            ));
        }
        if generation != self.tcp_ao_generation {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO global commit does not match installed listener generation",
            ));
        }
        let desired = self.pending_tcp_ao_generation.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO listener has no retained uncommitted generation",
            )
        })?;
        for family in &self.listeners {
            verify_inventory(&family.socket, family.is_v4, desired)?;
        }
        self.tcp_ao_committed_generation = generation;
        self.pending_tcp_ao_generation = None;
        let status = TcpAoRotationStatus {
            desired: generation,
            applied: generation,
            phase: TcpAoRotationPhase::Idle,
            last_error: None,
        };
        self.rotation_status_tx.send_replace(status.clone());
        Ok(status)
    }

    /// Replace the listener MD5 kernel inventory and the GTSM selector set
    /// with the reload-desired state. MD5 password changes are inherently
    /// session-disruptive (both ends must move together), so unlike TCP-AO
    /// rotation this is a plain converging replacement: adds are kernel
    /// replaces and a retried partial application converges.
    fn replace_inbound_auth(
        &mut self,
        md5_keys: Vec<Md5ListenerKey>,
        ttl_security: Vec<TtlSecurityListenerPolicy>,
    ) -> std::io::Result<()> {
        // Converge each family socket from its family's current subset to
        // its family's desired subset. A key whose family has no bound
        // socket is unreachable by definition (that family accepts no
        // inbound connections at all) and is skipped.
        // Raise every required outbound hop value before mutating any MD5
        // inventory, so an option failure leaves the current keys intact.
        for family in &self.listeners {
            enable_listener_gtsm_outbound(
                &socket2::SockRef::from(&family.socket),
                family.is_v4,
                &ttl_security,
            )?;
        }
        for family in &self.listeners {
            let current: Vec<Md5ListenerKey> = self
                .md5_keys
                .iter()
                .filter(|key| key.peer.is_ipv4() == family.is_v4)
                .cloned()
                .collect();
            let desired: Vec<Md5ListenerKey> = md5_keys
                .iter()
                .filter(|key| key.peer.is_ipv4() == family.is_v4)
                .cloned()
                .collect();
            apply_md5_inventory(&socket2::SockRef::from(&family.socket), &current, &desired)?;
        }
        self.md5_keys = md5_keys;
        self.ttl_security = ttl_security;
        Ok(())
    }

    /// Install, replace or (`None`) remove the GTSM selector of the
    /// interface-only neighbor on `interface`. A selector raises the IPv6
    /// listener's outbound Hop Limit to 255 first, so its SYN-ACKs pass the
    /// peer's own check.
    fn set_learned_ttl_security(
        &mut self,
        interface: String,
        selector: Option<LearnedTtlSecuritySelector>,
    ) -> std::io::Result<()> {
        let Some(selector) = selector else {
            self.learned_ttl_security.remove(&interface);
            return Ok(());
        };
        self.raise_gtsm_outbound_v6()?;
        self.learned_ttl_security.insert(interface, selector);
        Ok(())
    }

    fn raise_gtsm_outbound_v6(&self) -> std::io::Result<()> {
        for family in self.listeners.iter().filter(|family| !family.is_v4) {
            crate::socket_opts::set_gtsm_outbound(&socket2::SockRef::from(&family.socket), false)?;
        }
        Ok(())
    }

    fn inspect_tcp_ao_accept(
        &self,
        accepting_socket: &TcpListener,
        stream: &TcpStream,
        peer_ip: IpAddr,
    ) -> std::io::Result<Option<TcpAoInfoSnapshot>> {
        let Some(owner) = self.tcp_ao_keys.resolve(peer_ip) else {
            return Ok(None);
        };
        let key = owner;
        let covering_owners = self.tcp_ao_keys.owned_union(peer_ip);
        let previous_delete_owners = accepted_previous_delete_owners(
            &covering_owners,
            self.previous_tcp_ao_generation.as_ref(),
            self.tcp_ao_generation,
        );
        let previous_key_counts = accepted_previous_key_counts(
            &covering_owners,
            self.previous_tcp_ao_generation.as_ref(),
            self.tcp_ao_generation,
        );
        let receipt_owners = covering_owners
            .iter()
            .map(|owned| crate::socket_opts::TcpAoMktOwner {
                owner: owned.owner,
                peer: owned.peer,
                prefix_len: owned.prefix_len,
                keyring: &owned.config,
            })
            .collect::<Vec<_>>();

        // Compare the accepted child's inventory to the union of every
        // configured owner whose selector covers this peer. No secret-bearing
        // receipt survives this accept operation.
        let receipt = crate::socket_opts::capture_tcp_ao_accepted_generation_receipt(
            accepting_socket,
            &receipt_owners,
            previous_key_counts.as_deref(),
        )?;
        let accepted =
            crate::socket_opts::inspect_tcp_ao_accepted_generation(stream, &receipt, peer_ip);
        let (initial, reconcile_previous) = resolve_accepted_tcp_ao_generation(
            accepted,
            previous_delete_owners.as_deref(),
            |previous| {
                self.reconcile_queued_tcp_ao_deletion(stream, peer_ip, previous, &receipt_owners)
            },
        )?;
        // Validate the handshake-selected Current and initial RNext before
        // mutating either selection. Both must identify the resolved owner's
        // inherited MKT; a deprecated key remains valid when peer-selected.
        ensure_accepted_tcp_ao_info_valid(&initial, key, false)?;
        if reconcile_previous {
            let repaired = crate::socket_opts::reconcile_tcp_ao_accepted_previous(
                stream,
                &receipt,
                &receipt_owners,
                peer_ip,
                &initial,
            )
            .map_err(crate::socket_opts::TcpAoAddOnlyApplyError::into_inner)?;
            ensure_accepted_tcp_ao_info_valid(&repaired, key, false)?;
            info!(
                peer = %peer_ip,
                generation = self.tcp_ao_generation.as_u64(),
                "reconciled queued TCP-AO child to current listener generation"
            );
        }

        let selected_key = key.config.selected().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "TCP-AO listener keyring has no selectable non-deprecated key",
            )
        })?;
        crate::socket_opts::set_tcp_ao_rnext(stream, selected_key.recv_id)?;
        let info = crate::socket_opts::get_tcp_ao_info_for_accepted_generation_receipt(
            stream, &receipt, peer_ip,
        )?;
        ensure_accepted_tcp_ao_info_valid(&info, key, true)?;
        info!(
            peer = %peer_ip,
            current_key = info.current_key,
            rnext_key = info.rnext_key,
            has_current_key = info.has_current_key,
            has_rnext_key = info.has_rnext_key,
            ao_required = info.ao_required,
            accept_icmps = info.accept_icmps,
            pkt_good = info.pkt_good,
            pkt_bad = info.pkt_bad,
            pkt_key_not_found = info.pkt_key_not_found,
            pkt_ao_required = info.pkt_ao_required,
            pkt_dropped_icmp = info.pkt_dropped_icmp,
            "TCP-AO accepted socket inspected"
        );
        Ok(Some(info))
    }

    fn reconcile_queued_tcp_ao_deletion(
        &self,
        stream: &TcpStream,
        peer_ip: IpAddr,
        previous: &[&TcpAoListenerKey],
        desired: &[crate::socket_opts::TcpAoMktOwner<'_>],
    ) -> std::io::Result<TcpAoInfoSnapshot> {
        let previous_owners = previous
            .iter()
            .map(|owned| crate::socket_opts::TcpAoMktOwner {
                owner: owned.owner,
                peer: owned.peer,
                prefix_len: owned.prefix_len,
                keyring: &owned.config,
            })
            .collect::<Vec<_>>();
        let preflight = crate::socket_opts::preflight_tcp_ao_delete(
            stream,
            &previous_owners,
            desired,
            Some(peer_ip),
        )?;
        let repaired = crate::socket_opts::apply_tcp_ao_delete(stream, preflight, desired)
            .map_err(crate::socket_opts::TcpAoDeleteApplyError::into_inner)?
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "TCP-AO queued-child deletion returned no connected snapshot",
                )
            })?;
        info!(
            peer = %peer_ip,
            generation = self.tcp_ao_generation.as_u64(),
            "reconciled queued TCP-AO child through adjacent deletion generation"
        );
        Ok(repaired)
    }
}

fn verify_complete_listener_inventory(
    listener: &TcpListener,
    owners: &[crate::socket_opts::TcpAoMktOwner<'_>],
) -> std::io::Result<()> {
    match crate::socket_opts::capture_tcp_ao_complete_owned_receipt(listener, owners) {
        Ok(_) => Ok(()),
        Err(error) if owners.is_empty() && error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn resolve_accepted_tcp_ao_generation<F>(
    accepted: std::io::Result<crate::socket_opts::TcpAoAcceptedGeneration>,
    previous_delete_owners: Option<&[&TcpAoListenerKey]>,
    repair_deleted_child: F,
) -> std::io::Result<(TcpAoInfoSnapshot, bool)>
where
    F: FnOnce(&[&TcpAoListenerKey]) -> std::io::Result<TcpAoInfoSnapshot>,
{
    match accepted {
        Ok(crate::socket_opts::TcpAoAcceptedGeneration::Current(info)) => Ok((info, false)),
        Ok(crate::socket_opts::TcpAoAcceptedGeneration::Previous(info)) => Ok((info, true)),
        Err(current_error) => {
            let Some(previous) = previous_delete_owners else {
                return Err(current_error);
            };
            repair_deleted_child(previous).map(|repaired| (repaired, false))
        }
    }
}

fn accepted_previous_key_counts(
    current: &[&TcpAoListenerKey],
    previous: Option<&TcpAoPreviousListenerGeneration>,
    current_generation: TcpAoRotationGeneration,
) -> Option<Vec<usize>> {
    let previous = previous?;
    if previous.generation.next() != Some(current_generation) {
        return None;
    }
    current
        .iter()
        .map(|owner| {
            let identity = listener_owner_identity(owner);
            let mut matches = previous
                .keys
                .keys
                .iter()
                .filter(|candidate| listener_owner_identity(candidate) == identity);
            let prior = matches.next()?;
            if matches.next().is_some() || !owner.config.0.starts_with(&prior.config.0) {
                return None;
            }
            Some(prior.config.0.len())
        })
        .collect()
}

fn accepted_previous_delete_owners<'a>(
    current: &[&TcpAoListenerKey],
    previous: Option<&'a TcpAoPreviousListenerGeneration>,
    current_generation: TcpAoRotationGeneration,
) -> Option<Vec<&'a TcpAoListenerKey>> {
    let previous = previous?;
    if previous.generation.next() != Some(current_generation) {
        return None;
    }
    let previous_covering = previous
        .keys
        .keys
        .iter()
        .filter(|owner| {
            current.iter().any(|candidate| {
                listener_owner_identity(candidate) == listener_owner_identity(owner)
            })
        })
        .collect::<Vec<_>>();
    if previous_covering.len() != current.len() {
        return None;
    }
    let mut removed = false;
    for current_owner in current {
        let mut matches = previous_covering.iter().filter(|previous_owner| {
            listener_owner_identity(previous_owner) == listener_owner_identity(current_owner)
        });
        let previous_owner = *matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let survivors =
            deletion_survivor_indices(&previous_owner.config, &current_owner.config).ok()?;
        removed |= survivors.len() != previous_owner.config.0.len();
    }
    removed.then_some(previous_covering)
}

fn listener_owner_identity(key: &TcpAoListenerKey) -> (TcpAoListenerOwnerKind, IpAddr, u8) {
    (key.owner, key.peer, key.prefix_len)
}

fn retain_pending_listener_generation(
    retained: &mut Option<TcpAoListenerGeneration>,
    desired: &TcpAoListenerGeneration,
) -> std::io::Result<()> {
    match retained {
        Some(current) if current == desired => Ok(()),
        Some(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO failed generation retry changed its immutable listener inventory",
        )),
        None => {
            *retained = Some(desired.clone());
            Ok(())
        }
    }
}

fn tcp_ao_key_core_eq(current: &TcpAoConfig, desired: &TcpAoConfig) -> bool {
    current.key == desired.key
        && current.send_id == desired.send_id
        && current.recv_id == desired.recv_id
        && current.algorithm == desired.algorithm
}

fn selected_key_index(keyring: &TcpAoKeyring) -> Option<usize> {
    let selected = keyring.selected()?;
    keyring
        .iter()
        .position(|candidate| std::ptr::eq(candidate, selected))
}

fn validate_selection_progress(
    current: &[TcpAoListenerKey],
    desired: &[TcpAoListenerKey],
) -> std::io::Result<()> {
    if current.len() != desired.len()
        || current
            .iter()
            .map(listener_owner_identity)
            .collect::<HashSet<_>>()
            != desired
                .iter()
                .map(listener_owner_identity)
                .collect::<HashSet<_>>()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO selection may not add, remove, move, or duplicate listener owners",
        ));
    }
    for owner in current {
        let desired_owner = desired
            .iter()
            .find(|candidate| listener_owner_identity(candidate) == listener_owner_identity(owner))
            .expect("owner identity sets were compared");
        if owner.config.0.len() != desired_owner.config.0.len()
            || !owner
                .config
                .iter()
                .zip(desired_owner.config.iter())
                .all(|(current, desired)| {
                    tcp_ao_key_core_eq(current, desired)
                        && (!current.deprecated || desired.deprecated)
                        && current.preferred == desired.preferred
                })
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO selection progress changed kernel MKT identity or successor preference",
            ));
        }
    }
    Ok(())
}

fn deletion_survivor_indices(
    current: &TcpAoKeyring,
    desired: &TcpAoKeyring,
) -> std::io::Result<Vec<usize>> {
    if desired.0.is_empty() || desired.0.len() > current.0.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO deletion requires a nonempty survivor keyring",
        ));
    }
    let mut survivors = Vec::with_capacity(desired.0.len());
    let mut search_from = 0;
    for desired_key in &desired.0 {
        let matches = current
            .0
            .iter()
            .enumerate()
            .skip(search_from)
            .filter(|(_, current_key)| *current_key == desired_key)
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO deletion reorders, redefines, duplicates, or adds an MKT",
            ));
        }
        survivors.push(matches[0]);
        search_from = matches[0] + 1;
    }
    if current.selected() != desired.selected() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO deletion may not remove or change the selected MKT",
        ));
    }
    if current
        .0
        .iter()
        .enumerate()
        .any(|(index, key)| !survivors.contains(&index) && !key.deprecated)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO deletion may remove only deprecated MKTs",
        ));
    }
    Ok(survivors)
}

fn plan_delete_listener_generation(
    current: &[TcpAoListenerKey],
    desired: &[TcpAoListenerKey],
    applied_generation: TcpAoRotationGeneration,
    desired_generation: TcpAoRotationGeneration,
) -> std::io::Result<()> {
    if applied_generation.next() != Some(desired_generation) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO deletion generation is not the immediate applied successor",
        ));
    }
    let current_identities = current
        .iter()
        .map(listener_owner_identity)
        .collect::<HashSet<_>>();
    let desired_identities = desired
        .iter()
        .map(listener_owner_identity)
        .collect::<HashSet<_>>();
    if current_identities.len() != current.len()
        || desired_identities.len() != desired.len()
        || current_identities != desired_identities
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO deletion may not add, remove, move, or duplicate listener owners",
        ));
    }
    let mut removed = false;
    for current_owner in current {
        let desired_owner = desired
            .iter()
            .find(|candidate| {
                listener_owner_identity(candidate) == listener_owner_identity(current_owner)
            })
            .expect("owner identity sets were compared");
        let survivors = deletion_survivor_indices(&current_owner.config, &desired_owner.config)?;
        removed |= survivors.len() != current_owner.config.0.len();
    }
    if !removed {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO deletion generation does not remove an MKT",
        ));
    }
    Ok(())
}

fn plan_selection_listener_generation(
    current: &[TcpAoListenerKey],
    desired: &[TcpAoListenerKey],
    applied_generation: TcpAoRotationGeneration,
    desired_generation: TcpAoRotationGeneration,
) -> std::io::Result<Vec<TcpAoListenerKey>> {
    if applied_generation.next() != Some(desired_generation) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO selection generation is not the immediate applied successor",
        ));
    }
    if current.len() != desired.len()
        || current
            .iter()
            .map(listener_owner_identity)
            .collect::<HashSet<_>>()
            != desired
                .iter()
                .map(listener_owner_identity)
                .collect::<HashSet<_>>()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO selection may not add, remove, move, or duplicate listener owners",
        ));
    }
    let mut staged = desired.to_vec();
    let mut changed_owner = false;
    for current_owner in current {
        let desired_owner = desired
            .iter()
            .find(|candidate| {
                listener_owner_identity(candidate) == listener_owner_identity(current_owner)
            })
            .expect("owner identity sets were compared");
        if current_owner.config == desired_owner.config {
            continue;
        }
        changed_owner = true;
        if current_owner.config.0.len() != desired_owner.config.0.len()
            || !current_owner
                .config
                .iter()
                .zip(desired_owner.config.iter())
                .all(|(current, desired)| {
                    tcp_ao_key_core_eq(current, desired)
                        && (!current.deprecated || desired.deprecated)
                })
            || selected_key_index(&current_owner.config)
                == selected_key_index(&desired_owner.config)
            || selected_key_index(&desired_owner.config)
                .is_none_or(|index| !desired_owner.config.0[index].preferred)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO selection must keep the exact installed MKT order and select an already-installed successor",
            ));
        }
        let staged_owner = staged
            .iter_mut()
            .find(|candidate| {
                listener_owner_identity(candidate) == listener_owner_identity(current_owner)
            })
            .expect("owner identity sets were compared");
        for (staged_key, current_key) in staged_owner
            .config
            .0
            .iter_mut()
            .zip(&current_owner.config.0)
        {
            staged_key.deprecated = current_key.deprecated;
        }
    }
    if !changed_owner {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO selection generation does not select a successor",
        ));
    }
    Ok(staged)
}

fn plan_add_only_listener_generation<'a>(
    current: &'a [TcpAoListenerKey],
    desired: &'a [TcpAoListenerKey],
    applied_generation: TcpAoRotationGeneration,
    desired_generation: TcpAoRotationGeneration,
) -> std::io::Result<Vec<(&'a TcpAoListenerKey, &'a TcpAoConfig)>> {
    if applied_generation.next() != Some(desired_generation) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO listener generation is not the immediate applied successor",
        ));
    }
    let desired_identities = desired
        .iter()
        .map(listener_owner_identity)
        .collect::<HashSet<_>>();
    if desired_identities.len() != desired.len()
        || current
            .iter()
            .map(listener_owner_identity)
            .collect::<HashSet<_>>()
            != desired_identities
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO add-only generation may not add, remove, or duplicate listener owners",
        ));
    }

    for is_v4 in [true, false] {
        validate_listener_tcp_ao_capacity(family_tcp_ao_keys(desired, is_v4))?;
    }
    let mut additions = Vec::new();
    for old_owner in current {
        let identity = listener_owner_identity(old_owner);
        let new_owner = desired
            .iter()
            .find(|candidate| listener_owner_identity(candidate) == identity)
            .expect("owner identity sets were compared");
        if !new_owner.config.0.starts_with(&old_owner.config.0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO add-only generation may only append to each owner keyring",
            ));
        }
        if old_owner.config.selected() != new_owner.config.selected() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO add-only generation may not change selected-key policy",
            ));
        }
        for key in &new_owner.config.0[old_owner.config.0.len()..] {
            if key.preferred {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "TCP-AO add-only successor keys may not be preferred before selection phase",
                ));
            }
            additions.push((new_owner, key));
        }
    }
    Ok(additions)
}

fn ensure_accepted_tcp_ao_info_valid(
    info: &TcpAoInfoSnapshot,
    owner: &TcpAoListenerKey,
    require_nondeprecated_rnext: bool,
) -> std::io::Result<()> {
    if accepted_tcp_ao_info_is_valid(info, owner, require_nondeprecated_rnext) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "TCP-AO accepted socket state is inconsistent: has_current_key={}, current_key={}, has_rnext_key={}, rnext_key={}, pkt_bad={}, pkt_key_not_found={}, pkt_ao_required={}",
                info.has_current_key,
                info.current_key,
                info.has_rnext_key,
                info.rnext_key,
                info.pkt_bad,
                info.pkt_key_not_found,
                info.pkt_ao_required
            ),
        ))
    }
}

fn accepted_tcp_ao_info_is_valid(
    info: &TcpAoInfoSnapshot,
    owner: &TcpAoListenerKey,
    require_nondeprecated_rnext: bool,
) -> bool {
    let selected_rnext = owner.config.selected().map(|key| key.recv_id);
    let belongs_to_owner = |state: &&crate::TcpAoKeyState| {
        owner.config.iter().any(|config| {
            config.send_id == state.send_id
                && config.recv_id == state.recv_id
                && config.algorithm == state.algorithm
        })
    };
    let current = info
        .keys
        .iter()
        .filter(|key| {
            key.peer == owner.peer
                && key.prefix_len == owner.prefix_len
                && key.is_current
                && key.send_id == info.current_key
                && belongs_to_owner(key)
        })
        .take(2)
        .count();
    let rnext = info
        .keys
        .iter()
        .filter(|key| {
            key.is_rnext
                && key.peer == owner.peer
                && key.prefix_len == owner.prefix_len
                && key.recv_id == info.rnext_key
                && belongs_to_owner(key)
                && (!require_nondeprecated_rnext
                    || (!key.deprecated && selected_rnext == Some(key.recv_id)))
        })
        .take(2)
        .count();
    info.has_current_key
        && info.has_rnext_key
        && info.pkt_bad == 0
        && info.pkt_key_not_found == 0
        && info.pkt_ao_required == 0
        && current == 1
        && rnext == 1
        && info.keys.iter().all(|key| key.pkt_bad == 0)
}

#[cfg(test)]
impl TcpAoListenerKey {
    fn covers(&self, addr: IpAddr) -> bool {
        match (self.peer, addr) {
            (IpAddr::V4(network), IpAddr::V4(addr)) if self.prefix_len <= 32 => {
                mask_v4(network.into(), self.prefix_len) == mask_v4(addr.into(), self.prefix_len)
            }
            (IpAddr::V6(network), IpAddr::V6(addr)) if self.prefix_len <= 128 => {
                mask_v6(network.into(), self.prefix_len) == mask_v6(addr.into(), self.prefix_len)
            }
            _ => false,
        }
    }
}

/// Throttle the line about a refused connection for each source, so that one
/// neighbor's attempts do not hide another's. Only a source with configured
/// TTL security or TCP-AO keys gets here.
fn reject_log_due(logs: &mut LruCache<IpAddr, LogThrottle>, source: IpAddr) -> Option<u64> {
    logs.get_or_insert_mut(source, LogThrottle::default)
        .should_log()
}

/// Log a transient accept error, throttled: a remote that aborts its
/// handshakes repeats one at will.
fn log_transient_accept_error(log: &mut LogThrottle, err: &std::io::Error) {
    if let Some(suppressed) = log.should_log() {
        warn!(error = %err, suppressed, "BGP listener accept error");
    }
}

/// Count an accept failure on exhausted resources. Its line is due for the
/// first failure of an episode, then about once a minute at the backoff cap.
/// Episodes can follow each other quickly, so the first line is throttled
/// too; it is then left to the episode's next failure.
fn exhausted_accept_log_due(log: &mut LogThrottle, failures: &mut u64) -> Option<u64> {
    let next = *failures + 1;
    let due = next == 1 || next.is_multiple_of(ACCEPT_LOG_EVERY_FAILURES);
    let suppressed = if due { log.should_log() } else { None };
    if !due || suppressed.is_some() {
        *failures = next;
    }
    suppressed
}

/// Wait for an inbound connection on any bound family socket, returning the
/// index of the socket that accepted alongside the accept result.
///
/// Cancellation-safe: `TcpListener::accept` is cancel-safe, so no connection
/// is lost when another `select!` branch wins.
async fn accept_any(
    listeners: &[FamilyListener],
) -> (usize, std::io::Result<(TcpStream, SocketAddr)>) {
    match listeners {
        [only] => (0, only.socket.accept().await),
        [first, second] => tokio::select! {
            accepted = first.socket.accept() => (0, accepted),
            accepted = second.socket.accept() => (1, accepted),
        },
        // Zero sockets ends the accept loop before this is polled again, and
        // more than two families cannot be constructed.
        _ => std::future::pending().await,
    }
}

/// The subset of an owner/key inventory whose peer family matches one bound
/// socket, in kernel-op owner form.
///
/// A rotation generation never adds or removes owners, so a family whose
/// subset is empty for the desired inventory is empty for the current one
/// too: that socket carries no TCP-AO inventory at all and per-family kernel
/// operations skip it.
fn family_mkt_owners(
    keys: &[TcpAoListenerKey],
    is_v4: bool,
) -> Vec<crate::socket_opts::TcpAoMktOwner<'_>> {
    family_tcp_ao_keys(keys, is_v4)
        .map(|owner| crate::socket_opts::TcpAoMktOwner {
            owner: owner.owner,
            peer: owner.peer,
            prefix_len: owner.prefix_len,
            keyring: &owner.config,
        })
        .collect()
}

fn log_bound_family(
    socket: &TcpListener,
    requested_addr: SocketAddr,
    options: &ListenerSocketOptions,
) {
    let is_v4 = requested_addr.is_ipv4();
    let bound_addr = socket.local_addr().unwrap_or(requested_addr);
    info!(
        addr = %bound_addr,
        requested_addr = %requested_addr,
        tcp_ao_keys = options
            .tcp_ao_keys
            .iter()
            .filter(|key| key.peer.is_ipv4() == is_v4)
            .count(),
        md5_keys = options
            .md5_keys
            .iter()
            .filter(|key| key.peer.is_ipv4() == is_v4)
            .count(),
        ttl_security_selectors = options
            .ttl_security
            .iter()
            .filter(|policy| policy.hops.is_some() && policy.peer.is_ipv4() == is_v4)
            .count(),
        tcp_mss = options.tcp_mss_for(is_v4),
        vrf = options.vrf.as_deref(),
        "BGP listener bound"
    );
}

fn bind_socket2_listener(
    addr: SocketAddr,
    options: &ListenerSocketOptions,
) -> std::io::Result<TcpListener> {
    bind_socket2_listener_with(addr, options, install_listener_tcp_ao_key)
}

fn bind_socket2_listener_with<F>(
    addr: SocketAddr,
    options: &ListenerSocketOptions,
    mut install_tcp_ao: F,
) -> std::io::Result<TcpListener>
where
    F: FnMut(&Socket, &TcpAoListenerKey, &TcpAoConfig) -> std::io::Result<()>,
{
    let family_keys = family_tcp_ao_keys(&options.tcp_ao_keys, addr.is_ipv4());
    validate_listener_tcp_ao_capacity(family_keys.clone())?;
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        // Never rely on the host's `net.ipv6.bindv6only` default: the IPv6
        // socket must not race the sibling IPv4 listener for v4-mapped
        // connections, whose kernel MD5/GTSM/TCP-AO inventory lives on the
        // IPv4 socket.
        socket.set_only_v6(true)?;
    }
    // Must precede bind(). The daemon is normally the active closer at
    // shutdown, so on an ordinary restart-under-traffic a connection the
    // previous generation accepted still holds the listen port in
    // FIN_WAIT/TIME_WAIT and the bind fails EADDRINUSE. `socket2` builds a
    // raw socket, so it does not get the SO_REUSEADDR that `std`/`mio`
    // apply for us on the gRPC and metrics listeners.
    //
    // SO_REUSEADDR only, never SO_REUSEPORT: SO_REUSEPORT permits
    // concurrent binds, which would let two daemon generations serve the
    // listen port at once and split inbound sessions between them.
    socket.set_reuse_address(true)?;
    // Before bind(), so the address is free if only another VRF listens on it.
    if let Some(device) = &options.vrf_device {
        crate::socket_opts::bind_to_vrf_device(&socket, device)?;
    }
    socket.bind(&SockAddr::from(addr))?;
    // Before listen(): the SYN-ACK carries it, and accepted sockets copy it.
    crate::socket_opts::set_network_control(&socket, addr);
    // Keys whose peer family cannot reach this socket belong to the sibling
    // family listener and are installed there.
    for key in family_keys {
        // This installs a peer-specific MKT, not the socket-wide
        // `ao_required` bit. Linux tcp_ao_required() returns true for either
        // ao_info->ao_required or a matching MKT, and tcp_inbound_hash()
        // rejects unsigned packets in that case. A global requirement would
        // also reject non-AO peers on the shared BGP listener.
        for config in &key.config {
            install_tcp_ao(&socket, key, config)
                .map_err(|err| listener_tcp_ao_error(key, config, &err))?;
            debug!(peer = %key.peer, send_id = config.send_id, "TCP-AO listener key configured");
        }
    }
    for key in options
        .md5_keys
        .iter()
        .filter(|key| key.peer.is_ipv4() == addr.is_ipv4())
    {
        // Like the MKTs above, these are peer/prefix-scoped: an inbound peer
        // covered by a key must sign (unsigned segments are dropped in the
        // kernel before the handshake completes), while uncovered peers on
        // the shared listener are unaffected. The kernel copies the matched
        // key onto each accepted child, so established sessions keep
        // verifying and signing without per-accept work here.
        install_listener_md5_key(&socket, key)?;
        debug!(peer = %key.peer, prefix_len = key.prefix_len, "TCP MD5 listener key configured");
    }
    enable_listener_gtsm_outbound(&socket, addr.is_ipv4(), &options.ttl_security)?;
    if options.gtsm_outbound_v6 && addr.is_ipv6() {
        crate::socket_opts::set_gtsm_outbound(&socket, false)?;
    }
    // Listener-wide by construction: the clamp is negotiated in the SYN-ACK,
    // so it must precede listen() and cannot be scoped per accepted peer.
    // Partitioned by address family so IPv4 tunnel constraints do not
    // down-clamp IPv6 listeners.
    if let Some(mss) = options.tcp_mss_for(addr.is_ipv4()) {
        socket.set_tcp_mss(u32::from(mss))?;
    }
    socket.listen(DEFAULT_LISTEN_BACKLOG)?;
    socket.set_nonblocking(true)?;

    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// Install one listener MD5 key: host-length selectors through `TCP_MD5SIG`,
/// range selectors through `TCP_MD5SIG_EXT` prefix keying. Reinstalling an
/// existing selector replaces its password.
fn install_listener_md5_key(socket: &Socket, key: &Md5ListenerKey) -> std::io::Result<()> {
    let host_len = if key.peer.is_ipv4() { 32 } else { 128 };
    let result = if key.prefix_len >= host_len {
        crate::socket_opts::set_tcp_md5sig(
            socket,
            SocketAddr::new(key.peer, 0),
            key.password.as_ref(),
        )
    } else {
        crate::socket_opts::set_tcp_md5sig_prefix(
            socket,
            key.peer,
            key.prefix_len,
            key.password.as_ref(),
        )
    };
    result.map_err(|err| {
        std::io::Error::new(
            err.kind(),
            format!(
                "failed to install listener TCP MD5 key for {}/{}: {err}",
                key.peer, key.prefix_len
            ),
        )
    })
}

/// Converge the listening socket's kernel MD5 inventory from `current` to
/// `desired`: install new or re-passworded selectors (kernel add is a
/// replace), then delete selectors no longer present. Deleting a key does not
/// affect established children, which own kernel copies of the key they were
/// accepted under.
fn apply_md5_inventory(
    socket: &Socket,
    current: &[Md5ListenerKey],
    desired: &[Md5ListenerKey],
) -> std::io::Result<()> {
    for key in desired {
        if !current.contains(key) {
            install_listener_md5_key(socket, key)?;
        }
    }
    for key in current {
        let selector_retained = desired
            .iter()
            .any(|kept| kept.peer == key.peer && kept.prefix_len == key.prefix_len);
        if !selector_retained {
            crate::socket_opts::remove_tcp_md5sig(socket, key.peer, key.prefix_len).map_err(
                |err| {
                    std::io::Error::new(
                        err.kind(),
                        format!(
                            "failed to remove listener TCP MD5 key for {}/{}: {err}",
                            key.peer, key.prefix_len
                        ),
                    )
                },
            )?;
        }
    }
    Ok(())
}

fn enable_listener_gtsm_outbound(
    socket: &Socket,
    is_v4: bool,
    policies: &[TtlSecurityListenerPolicy],
) -> std::io::Result<()> {
    if listener_gtsm_outbound_required(is_v4, policies) {
        crate::socket_opts::set_gtsm_outbound(socket, is_v4).map_err(|error| {
            let family = if is_v4 { "IPv4" } else { "IPv6" };
            std::io::Error::new(
                error.kind(),
                format!("failed to set {family} listener outbound GTSM TTL/Hop Limit 255: {error}"),
            )
        })?;
    }
    Ok(())
}

fn listener_gtsm_outbound_required(is_v4: bool, policies: &[TtlSecurityListenerPolicy]) -> bool {
    policies
        .iter()
        .any(|policy| policy.hops.is_some() && policy.peer.is_ipv4() == is_v4)
}

fn family_tcp_ao_keys(
    keys: &[TcpAoListenerKey],
    is_v4: bool,
) -> impl Iterator<Item = &TcpAoListenerKey> + Clone {
    keys.iter().filter(move |key| key.peer.is_ipv4() == is_v4)
}

fn validate_listener_tcp_ao_capacity<'a>(
    mut keys: impl Iterator<Item = &'a TcpAoListenerKey>,
) -> std::io::Result<()> {
    let key_count = keys.try_fold(0usize, |count, owner| {
        count.checked_add(owner.config.0.len()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TCP-AO listener key count overflow",
            )
        })
    })?;
    if key_count > TCP_AO_MAX_INSPECT_KEYS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "TCP-AO listener key count {key_count} exceeds inspection limit \
                 {TCP_AO_MAX_INSPECT_KEYS}"
            ),
        ));
    }
    Ok(())
}

fn install_listener_tcp_ao_key(
    socket: &Socket,
    key: &TcpAoListenerKey,
    config: &TcpAoConfig,
) -> std::io::Result<()> {
    crate::socket_opts::set_tcp_ao_config(
        socket,
        key.peer,
        key.prefix_len,
        config,
        crate::socket_opts::TcpAoSocketRole::Listener,
    )
}

fn listener_tcp_ao_error(
    key: &TcpAoListenerKey,
    config: &TcpAoConfig,
    err: &std::io::Error,
) -> std::io::Error {
    std::io::Error::new(
        err.kind(),
        format!(
            "failed to install TCP-AO listener key for peer {}/{} \
             (send_id={}, recv_id={}, algorithm={}): {err}",
            key.peer,
            key.prefix_len,
            config.send_id,
            config.recv_id,
            config.algorithm.linux_name()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TcpAoAlgorithm, TcpAoConfig};
    use std::cell::RefCell;
    use std::net::Ipv4Addr;

    /// A learned endpoint's selector matches only its address on its
    /// interface, and wins over a configured selector for that address.
    #[test]
    fn learned_ttl_security_matches_address_and_interface() {
        let hops = NonZeroU8::MIN;
        let selectors = std::collections::BTreeMap::from([(
            "swp1".to_string(),
            LearnedTtlSecuritySelector {
                address: "fe80::2".parse().unwrap(),
                ifindex: 7,
                hops,
            },
        )]);
        let source = |address: &str, scope| {
            SocketAddr::V6(std::net::SocketAddrV6::new(
                address.parse().unwrap(),
                179,
                0,
                scope,
            ))
        };
        assert_eq!(
            resolve_learned_ttl_security(&selectors, source("fe80::2", 7)),
            Some(hops)
        );
        // Mutation-red: matching by address alone reaches another interface.
        assert_eq!(
            resolve_learned_ttl_security(&selectors, source("fe80::2", 8)),
            None
        );
        assert_eq!(
            resolve_learned_ttl_security(&selectors, source("fe80::3", 7)),
            None
        );
        assert_eq!(
            resolve_learned_ttl_security(&selectors, "192.0.2.1:179".parse().unwrap()),
            None
        );
    }

    #[tokio::test]
    async fn reload_dispatch_distinguishes_rejection_from_lost_acknowledgement() {
        let phase_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel(1);
        let (_status_tx, status_rx) = watch::channel(TcpAoRotationStatus::default());
        let rejected = TcpAoListenerHandle {
            vrfs: VrfListeners::default(),
            tx,
            status_rx,
            inbound_auth_tap: Arc::new(std::sync::Mutex::new(None)),
        };
        drop(rx);
        let rejected_phase = phase_calls.clone();
        assert!(matches!(
            rejected
                .replace_inbound_auth(Vec::new(), Vec::new(), move || {
                    rejected_phase.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })
                .await,
            ReloadDispatch::NotAccepted(_)
        ));
        assert_eq!(phase_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        let (tx, mut rx) = mpsc::channel(1);
        let (_status_tx, status_rx) = watch::channel(TcpAoRotationStatus::default());
        let accepted = TcpAoListenerHandle {
            vrfs: VrfListeners::default(),
            tx,
            status_rx,
            inbound_auth_tap: Arc::new(std::sync::Mutex::new(None)),
        };
        let handler_phase = phase_calls.clone();
        let actor = tokio::spawn(async move {
            let command = rx.recv().await.expect("accepted listener command");
            assert_eq!(handler_phase.load(std::sync::atomic::Ordering::SeqCst), 1);
            drop(command);
        });
        let accepted_phase = phase_calls.clone();
        assert!(matches!(
            accepted
                .replace_inbound_auth(Vec::new(), Vec::new(), move || {
                    accepted_phase.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })
                .await,
            ReloadDispatch::AcknowledgementLost
        ));
        assert_eq!(phase_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        actor.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn reload_dispatch_uses_one_deadline_across_admission_and_reply() {
        let (tx, mut rx) = mpsc::channel(1);
        let (_status_tx, status_rx) = watch::channel(TcpAoRotationStatus::default());
        let handle = TcpAoListenerHandle {
            vrfs: VrfListeners::default(),
            tx: tx.clone(),
            status_rx,
            inbound_auth_tap: Arc::new(std::sync::Mutex::new(None)),
        };
        let (blocking_reply, _blocking_response) = oneshot::channel();
        tx.send(TcpAoListenerCommand::ReplaceInboundAuth {
            md5_keys: Vec::new(),
            ttl_security: Vec::new(),
            reply: blocking_reply,
        })
        .await
        .unwrap();

        let started = tokio::time::Instant::now();
        let pending = tokio::spawn(async move {
            handle
                .replace_inbound_auth(Vec::new(), Vec::new(), || {})
                .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(
            TCP_AO_ROTATION_CONTROL_TIMEOUT
                .checked_sub(std::time::Duration::from_millis(100))
                .expect("timeout exceeds the test margin"),
        )
        .await;
        assert!(!pending.is_finished());

        drop(rx.recv().await.expect("blocking command"));
        tokio::task::yield_now().await;
        let accepted = rx.recv().await.expect("admitted reload command");
        tokio::time::advance(std::time::Duration::from_millis(100)).await;
        tokio::task::yield_now().await;

        assert!(matches!(
            pending.await.unwrap(),
            ReloadDispatch::AcknowledgementLost
        ));
        assert_eq!(started.elapsed(), TCP_AO_ROTATION_CONTROL_TIMEOUT);
        drop(accepted);
    }

    #[test]
    fn accept_errors_classify_by_errno() {
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::ENOBUFS] {
            assert_eq!(
                accept_error_class(&std::io::Error::from_raw_os_error(errno)),
                AcceptErrorClass::ResourceExhausted,
                "errno {errno} must back off"
            );
        }
        for errno in [libc::EBADF, libc::ENOTSOCK, libc::EINVAL, libc::EOPNOTSUPP] {
            assert_eq!(
                accept_error_class(&std::io::Error::from_raw_os_error(errno)),
                AcceptErrorClass::Fatal,
                "errno {errno} must stop the loop"
            );
        }
        for errno in [libc::ECONNABORTED, libc::EINTR, libc::EPROTO] {
            assert_eq!(
                accept_error_class(&std::io::Error::from_raw_os_error(errno)),
                AcceptErrorClass::Transient,
                "errno {errno} must continue immediately"
            );
        }
        // Errors with no OS errno (e.g. synthesized) never stall or stop
        // the loop.
        assert_eq!(
            accept_error_class(&std::io::Error::other("synthetic")),
            AcceptErrorClass::Transient
        );
    }

    /// Transient accept errors in one interval emit one line; the next line
    /// carries the count of the rest. Red proof: logging every error leaves
    /// the throttle untouched, so the next line reports none suppressed.
    #[tokio::test(start_paused = true)]
    async fn transient_accept_error_log_is_throttled() {
        let mut log = LogThrottle::default();
        let err = std::io::Error::from_raw_os_error(libc::ECONNABORTED);
        for _ in 0..5 {
            log_transient_accept_error(&mut log, &err);
        }
        tokio::time::advance(rustbgpd_telemetry::LOG_THROTTLE_INTERVAL).await;
        assert_eq!(log.should_log(), Some(4));
    }

    #[tokio::test(start_paused = true)]
    async fn refused_connections_of_one_source_do_not_hide_another() {
        let mut logs = LruCache::new(REJECT_LOG_SOURCES);
        let [source, other] = ["192.0.2.1", "192.0.2.2"].map(|ip| ip.parse::<IpAddr>().unwrap());
        assert_eq!(reject_log_due(&mut logs, source), Some(0));
        assert_eq!(reject_log_due(&mut logs, source), None);
        assert_eq!(reject_log_due(&mut logs, other), Some(0));
        tokio::time::advance(rustbgpd_telemetry::LOG_THROTTLE_INTERVAL).await;
        assert_eq!(reject_log_due(&mut logs, source), Some(1));
    }

    /// A long episode logs its first failure and then each sixtieth; an
    /// episode that starts within a second of a line logs its next failure.
    #[tokio::test(start_paused = true)]
    async fn exhausted_accept_log_is_first_then_once_a_minute() {
        let mut log = LogThrottle::default();
        let mut failures = 0;
        let mut logged = Vec::new();
        for _ in 1..=130 {
            if exhausted_accept_log_due(&mut log, &mut failures).is_some() {
                logged.push(failures);
            }
            tokio::time::advance(ACCEPT_BACKOFF_CAP).await;
        }
        assert_eq!(logged, [1, 60, 120]);

        failures = 0;
        assert_eq!(exhausted_accept_log_due(&mut log, &mut failures), Some(0));
        failures = 0;
        assert_eq!(exhausted_accept_log_due(&mut log, &mut failures), None);
        tokio::time::advance(ACCEPT_BACKOFF_CAP).await;
        assert_eq!(exhausted_accept_log_due(&mut log, &mut failures), Some(1));
        assert_eq!(failures, 1);
    }

    #[test]
    fn listener_gtsm_outbound_policy_is_enforcing_and_family_scoped() {
        let policies = [
            TtlSecurityListenerPolicy {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "192.0.2.1".parse().unwrap(),
                prefix_len: 32,
                hops: None,
                vrf: None,
            },
            TtlSecurityListenerPolicy {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "2001:db8::".parse().unwrap(),
                prefix_len: 32,
                hops: Some(std::num::NonZeroU8::MIN),
                vrf: None,
            },
        ];

        assert!(!listener_gtsm_outbound_required(true, &policies));
        assert!(listener_gtsm_outbound_required(false, &policies));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gtsm_option_failure_precedes_all_live_md5_mutation() {
        let options = ListenerSocketOptions::default();
        let v4_socket = bind_socket2_listener("127.0.0.1:0".parse().unwrap(), &options).unwrap();
        let v4_addr = v4_socket.local_addr().unwrap();
        let wrong_family_socket =
            bind_socket2_listener("127.0.0.1:0".parse().unwrap(), &options).unwrap();
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::from_sockets(
            vec![
                FamilyListener {
                    is_v4: true,
                    socket: v4_socket,
                },
                FamilyListener {
                    is_v4: false,
                    socket: wrong_family_socket,
                },
            ],
            accept_tx,
            options,
        );

        let error = listener
            .replace_inbound_auth(
                vec![Md5ListenerKey {
                    peer: "127.0.0.1".parse().unwrap(),
                    prefix_len: 32,
                    password: "must-not-be-installed".into(),
                    vrf: None,
                }],
                vec![TtlSecurityListenerPolicy {
                    owner: TcpAoListenerOwnerKind::Static,
                    peer: "::1".parse().unwrap(),
                    prefix_len: 128,
                    hops: Some(std::num::NonZeroU8::MIN),
                    vrf: None,
                }],
            )
            .expect_err("IPv6 hop-limit option on an IPv4 test socket must fail");
        assert!(
            error
                .to_string()
                .contains("failed to set IPv6 listener outbound GTSM TTL/Hop Limit 255"),
            "unexpected error: {error}"
        );

        std::net::TcpStream::connect_timeout(&v4_addr, std::time::Duration::from_secs(1))
            .expect("GTSM option failure must leave the IPv4 listener without the desired MD5 key");
    }

    /// RFC 4271 Appendix E on the passive side. The listening socket marks the
    /// SYN-ACK. Linux copies its class to accepted sockets unless
    /// `net.ipv4.tcp_reflect_tos` is set, so each accepted socket sets its own.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn listening_and_accepted_sockets_send_network_control() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let (accept_tx, _accept_rx) = mpsc::channel(1);
            let listener = BgpListener::bind(bind.parse().unwrap(), accept_tx)
                .await
                .unwrap();
            let socket = &listener.listeners[0].socket;
            let class = |socket: socket2::SockRef<'_>| {
                if bind.starts_with('[') {
                    socket.tclass_v6().unwrap()
                } else {
                    socket.tos_v4().unwrap()
                }
            };
            assert_eq!(class(socket2::SockRef::from(socket)), 0xC0, "{bind}");

            // Stand in for a kernel that does not copy the class.
            socket2::SockRef::from(socket).set_tos_v4(0).unwrap();
            if bind.starts_with('[') {
                socket2::SockRef::from(socket).set_tclass_v6(0).unwrap();
            }
            let _client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (stream, peer) = socket.accept().await.unwrap();
            assert_eq!(class(socket2::SockRef::from(&stream)), 0, "{bind}");
            let accepted = listener
                .prepare_accepted_connection(
                    0,
                    stream,
                    peer,
                    &mut LruCache::new(REJECT_LOG_SOURCES),
                )
                .unwrap();
            assert_eq!(
                class(socket2::SockRef::from(&accepted.stream)),
                0xC0,
                "{bind}"
            );
        }
    }

    fn tcp_ao_config() -> TcpAoKeyring {
        TcpAoConfig {
            key: "secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        }
        .into()
    }

    fn tcp_ao_owner() -> TcpAoListenerKey {
        let mut config = tcp_ao_config();
        config.0[0].send_id = 7;
        config.0[0].recv_id = 9;
        TcpAoListenerKey {
            owner: TcpAoListenerOwnerKind::Static,
            peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            prefix_len: 32,
            config,
        }
    }

    fn tcp_ao_delete_generations() -> (TcpAoListenerKey, TcpAoListenerGeneration) {
        let mut current = tcp_ao_owner();
        current.config.0[0].deprecated = true;

        let mut successor = current.config.0[0].clone();
        successor.key = "successor".into();
        successor.send_id = 11;
        successor.recv_id = 13;
        successor.preferred = true;
        successor.deprecated = false;

        let mut retired_tail = current.config.0[0].clone();
        retired_tail.key = "retired-tail".into();
        retired_tail.send_id = 17;
        retired_tail.recv_id = 19;
        current.config.0.push(successor.clone());
        current.config.0.push(retired_tail);

        let mut desired = current.clone();
        desired.config = TcpAoKeyring(vec![successor]);
        (
            current,
            TcpAoListenerGeneration::new(TcpAoRotationGeneration::new(2).unwrap(), vec![desired]),
        )
    }

    fn listener_owner_inventory(
        owners: &[crate::socket_opts::TcpAoMktOwner<'_>],
    ) -> Vec<TcpAoListenerKey> {
        owners
            .iter()
            .map(|owner| TcpAoListenerKey {
                owner: owner.owner,
                peer: owner.peer,
                prefix_len: owner.prefix_len,
                config: owner.keyring.clone(),
            })
            .collect()
    }

    fn listener_options_with_key_count(key_count: usize) -> ListenerSocketOptions {
        let tcp_ao_keys = (0..key_count.div_ceil(256))
            .map(|owner_index| {
                let owner_key_count = (key_count - owner_index * 256).min(256);
                let config = (0..owner_key_count)
                    .map(|key_id| TcpAoConfig {
                        key: "secret".into(),
                        send_id: u8::try_from(key_id).expect("owner key count is bounded to 256"),
                        recv_id: u8::try_from(key_id).expect("owner key count is bounded to 256"),
                        algorithm: TcpAoAlgorithm::HmacSha256,
                        preferred: false,
                        deprecated: false,
                    })
                    .collect();
                TcpAoListenerKey {
                    owner: TcpAoListenerOwnerKind::Static,
                    peer: IpAddr::V4(Ipv4Addr::new(
                        192,
                        0,
                        2,
                        u8::try_from(owner_index + 1).expect("test owner index fits IPv4"),
                    )),
                    prefix_len: 32,
                    config: TcpAoKeyring(config),
                }
            })
            .collect();
        ListenerSocketOptions {
            tcp_ao_keys,
            ..ListenerSocketOptions::default()
        }
    }

    #[test]
    fn add_only_generation_appends_without_changing_selection() {
        let old = tcp_ao_owner();
        let mut new = old.clone();
        let mut successor = new.config.0[0].clone();
        successor.key = "successor".into();
        successor.send_id = 11;
        successor.recv_id = 13;
        successor.preferred = false;
        new.config.0.push(successor);
        let additions = plan_add_only_listener_generation(
            std::slice::from_ref(&old),
            std::slice::from_ref(&new),
            TcpAoRotationGeneration::STARTUP,
            TcpAoRotationGeneration::new(2).unwrap(),
        )
        .unwrap();
        assert_eq!(additions.len(), 1);
        assert_eq!(additions[0].1.send_id, 11);
    }

    #[test]
    fn selection_generation_stages_deprecation_until_observation_commit() {
        let mut current = tcp_ao_owner();
        let mut successor = current.config.0[0].clone();
        successor.key = "successor".into();
        successor.send_id = 11;
        successor.recv_id = 13;
        current.config.0.push(successor);

        let mut desired = current.clone();
        desired.config.0[0].deprecated = true;
        desired.config.0[1].preferred = true;
        let staged = plan_selection_listener_generation(
            std::slice::from_ref(&current),
            std::slice::from_ref(&desired),
            TcpAoRotationGeneration::STARTUP,
            TcpAoRotationGeneration::new(2).unwrap(),
        )
        .unwrap();
        assert!(staged[0].config.0[1].preferred);
        assert!(!staged[0].config.0[0].deprecated);
        validate_selection_progress(&staged, std::slice::from_ref(&desired)).unwrap();

        let mut add_and_select = desired.clone();
        let mut third = add_and_select.config.0[1].clone();
        third.key = "third".into();
        third.send_id = 12;
        third.recv_id = 14;
        third.preferred = false;
        add_and_select.config.0.push(third);
        assert!(
            plan_selection_listener_generation(
                &[current],
                &[add_and_select],
                TcpAoRotationGeneration::STARTUP,
                TcpAoRotationGeneration::new(2).unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn accepted_child_fallback_requires_exact_adjacent_owner_prefix() {
        let old = tcp_ao_owner();
        let mut current = old.clone();
        let mut successor = current.config.0[0].clone();
        successor.key = "successor".into();
        successor.send_id = 11;
        successor.recv_id = 13;
        successor.preferred = false;
        current.config.0.push(successor);
        let current_index = TcpAoListenerKeyIndex::new(vec![current]);
        let current_union = current_index.owned_union(old.peer);
        let previous = TcpAoPreviousListenerGeneration {
            generation: TcpAoRotationGeneration::STARTUP,
            keys: TcpAoListenerKeyIndex::new(vec![old.clone()]),
        };
        let generation_two = TcpAoRotationGeneration::new(2).unwrap();
        assert_eq!(
            accepted_previous_key_counts(&current_union, Some(&previous), generation_two),
            Some(vec![1])
        );

        assert_eq!(
            accepted_previous_key_counts(
                &current_union,
                Some(&previous),
                TcpAoRotationGeneration::new(3).unwrap()
            ),
            None,
            "an N-2 inventory must not be treated as the adjacent predecessor"
        );

        let mut redefined = old;
        redefined.config.0[0].key = "redefined".into();
        let redefined_previous = TcpAoPreviousListenerGeneration {
            generation: TcpAoRotationGeneration::STARTUP,
            keys: TcpAoListenerKeyIndex::new(vec![redefined]),
        };
        assert_eq!(
            accepted_previous_key_counts(&current_union, Some(&redefined_previous), generation_two),
            None
        );
    }

    #[test]
    fn deletion_generation_keeps_owner_and_selection_and_removes_only_deprecated_keys() {
        let mut current = tcp_ao_owner();
        current.config.0[0].deprecated = true;
        let mut successor = current.config.0[0].clone();
        successor.key = "successor".into();
        successor.send_id = 11;
        successor.recv_id = 13;
        successor.deprecated = false;
        successor.preferred = true;
        current.config.0.push(successor.clone());
        let mut desired = current.clone();
        desired.config.0.remove(0);

        plan_delete_listener_generation(
            std::slice::from_ref(&current),
            std::slice::from_ref(&desired),
            TcpAoRotationGeneration::STARTUP,
            TcpAoRotationGeneration::new(2).unwrap(),
        )
        .unwrap();

        let mut unsafe_current = current.clone();
        unsafe_current.config.0[0].deprecated = false;
        assert!(
            plan_delete_listener_generation(
                &[unsafe_current],
                std::slice::from_ref(&desired),
                TcpAoRotationGeneration::STARTUP,
                TcpAoRotationGeneration::new(2).unwrap(),
            )
            .is_err()
        );
        let mut moved = desired;
        moved.peer = "192.0.2.2".parse().unwrap();
        assert!(
            plan_delete_listener_generation(
                &[current],
                &[moved],
                TcpAoRotationGeneration::STARTUP,
                TcpAoRotationGeneration::new(2).unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn accepted_deletion_fallback_retains_complete_overlapping_owner_superset() {
        let accepted_peer: IpAddr = "192.0.2.9".parse().unwrap();
        let mut covering = TcpAoListenerKey {
            owner: TcpAoListenerOwnerKind::Dynamic,
            peer: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
            config: tcp_ao_config(),
        };
        covering.config.0[0].deprecated = true;
        let mut covering_successor = covering.config.0[0].clone();
        covering_successor.key = "covering-successor".into();
        covering_successor.send_id = 2;
        covering_successor.recv_id = 2;
        covering_successor.deprecated = false;
        covering_successor.preferred = true;
        covering.config.0.push(covering_successor);

        let mut exact = tcp_ao_owner();
        exact.peer = accepted_peer;
        exact.config.0[0].send_id = 7;
        exact.config.0[0].recv_id = 9;
        let previous_keys = vec![covering.clone(), exact.clone()];
        let mut desired_covering = covering;
        desired_covering.config.0.remove(0);
        let current_index = TcpAoListenerKeyIndex::new(vec![desired_covering, exact.clone()]);
        let current_union = current_index.owned_union(accepted_peer);
        assert_eq!(
            current_union.len(),
            2,
            "the current receipt must be a union"
        );
        let previous = TcpAoPreviousListenerGeneration {
            generation: TcpAoRotationGeneration::STARTUP,
            keys: TcpAoListenerKeyIndex::new(previous_keys),
        };
        let fallback = accepted_previous_delete_owners(
            &current_union,
            Some(&previous),
            TcpAoRotationGeneration::new(2).unwrap(),
        )
        .expect("the exact adjacent superset must remain repairable");
        assert_eq!(fallback.len(), 2);
        assert_eq!(
            fallback
                .iter()
                .map(|owner| owner.config.0.len())
                .sum::<usize>(),
            3
        );

        let incomplete_previous = TcpAoPreviousListenerGeneration {
            generation: TcpAoRotationGeneration::STARTUP,
            keys: TcpAoListenerKeyIndex::new(vec![exact]),
        };
        assert!(
            accepted_previous_delete_owners(
                &current_union,
                Some(&incomplete_previous),
                TcpAoRotationGeneration::new(2).unwrap(),
            )
            .is_none(),
            "dropping a covering owner must make the adjacent repair fail closed"
        );
    }

    #[test]
    fn accepted_child_bridge_invokes_exact_adjacent_deletion_repair() {
        let covering = TcpAoListenerKey {
            owner: TcpAoListenerOwnerKind::Dynamic,
            peer: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
            config: tcp_ao_config(),
        };
        let exact = tcp_ao_owner();
        let previous = vec![&covering, &exact];
        let called = std::cell::Cell::new(false);
        let expected = tcp_ao_info(2, 41);

        let (repaired, reconcile_add_only) = resolve_accepted_tcp_ao_generation(
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "child is not the current deletion generation",
            )),
            Some(&previous),
            |owners| {
                called.set(true);
                assert_eq!(
                    owners.len(),
                    2,
                    "repair must receive the complete owner union"
                );
                Ok(expected.clone())
            },
        )
        .unwrap();
        assert!(called.get());
        assert_eq!(repaired, expected);
        assert!(!reconcile_add_only);

        let without_adjacent = resolve_accepted_tcp_ao_generation(
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "child is not current",
            )),
            None,
            |_| panic!("repair must not run without an exact adjacent inventory"),
        );
        assert!(without_adjacent.is_err());
    }

    #[test]
    fn add_only_generation_rejects_preferred_successor_and_owner_replacement() {
        let old = tcp_ao_owner();
        let mut preferred = old.clone();
        let mut successor = preferred.config.0[0].clone();
        successor.send_id = 11;
        successor.recv_id = 13;
        successor.preferred = true;
        preferred.config.0.push(successor);
        assert!(
            plan_add_only_listener_generation(
                std::slice::from_ref(&old),
                std::slice::from_ref(&preferred),
                TcpAoRotationGeneration::STARTUP,
                TcpAoRotationGeneration::new(2).unwrap(),
            )
            .is_err()
        );

        let mut replacement = old.clone();
        replacement.peer = "192.0.2.2".parse().unwrap();
        assert!(
            plan_add_only_listener_generation(
                &[old],
                &[replacement],
                TcpAoRotationGeneration::STARTUP,
                TcpAoRotationGeneration::new(2).unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn add_only_generation_rejects_gap_removal_and_existing_key_redefinition() {
        let old = tcp_ao_owner();
        let generation_two = TcpAoRotationGeneration::new(2).unwrap();
        assert!(
            plan_add_only_listener_generation(
                std::slice::from_ref(&old),
                std::slice::from_ref(&old),
                TcpAoRotationGeneration::STARTUP,
                TcpAoRotationGeneration::new(3).unwrap(),
            )
            .is_err()
        );
        assert!(
            plan_add_only_listener_generation(
                std::slice::from_ref(&old),
                &[],
                TcpAoRotationGeneration::STARTUP,
                generation_two,
            )
            .is_err()
        );

        let mut redefined = old.clone();
        redefined.config.0[0].key = "different-secret".into();
        assert!(
            plan_add_only_listener_generation(
                &[old],
                &[redefined],
                TcpAoRotationGeneration::STARTUP,
                generation_two,
            )
            .is_err()
        );
    }

    #[test]
    fn partial_apply_retry_cannot_redefine_failed_generation_inventory() {
        let mut desired_owner = tcp_ao_owner();
        let mut successor = desired_owner.config.0[0].clone();
        successor.key = "first-successor".into();
        successor.send_id = 11;
        successor.recv_id = 13;
        successor.preferred = false;
        desired_owner.config.0.push(successor);
        let generation = TcpAoRotationGeneration::new(2).unwrap();
        let desired = TcpAoListenerGeneration::new(generation, vec![desired_owner]);
        let mut retained = None;
        retain_pending_listener_generation(&mut retained, &desired).unwrap();

        let mut changed = desired.clone();
        Arc::make_mut(&mut changed.keys)[0].config.0[1].key = "different-successor".into();
        assert!(retain_pending_listener_generation(&mut retained, &changed).is_err());
        assert_eq!(retained.as_ref(), Some(&desired));
    }

    #[tokio::test]
    async fn deletion_generation_advances_when_only_opposite_family_static_socket_changes() {
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        let startup = TcpAoRotationGeneration::STARTUP;
        let generation = TcpAoRotationGeneration::new(2).unwrap();
        let desired = TcpAoListenerGeneration::new(generation, Vec::new());
        let verification_calls = std::cell::Cell::new(0_u8);

        listener
            .preflight_delete_generation_with(&desired, |_socket, owners| {
                verification_calls.set(verification_calls.get() + 1);
                assert!(owners.is_empty());
                Ok(())
            })
            .unwrap();
        let staged = listener
            .apply_delete_generation_with(&desired, |_socket, owners| {
                verification_calls.set(verification_calls.get() + 1);
                assert!(owners.is_empty());
                Ok(())
            })
            .unwrap();
        assert_eq!(verification_calls.get(), 2);
        assert_eq!(listener.tcp_ao_generation, generation);
        assert_eq!(listener.tcp_ao_committed_generation, startup);
        assert_eq!(listener.pending_tcp_ao_generation.as_ref(), Some(&desired));
        assert!(listener.previous_tcp_ao_generation.is_none());
        assert_eq!(staged.desired, generation);
        assert_eq!(staged.applied, startup);
        assert_eq!(staged.phase, TcpAoRotationPhase::Deleting);

        let committed = listener
            .acknowledge_global_commit_generation_with(generation, |_socket, _is_v4, _desired| {
                Ok(())
            })
            .unwrap();
        assert_eq!(committed.applied, generation);
        assert_eq!(committed.phase, TcpAoRotationPhase::Idle);

        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let mut rejected = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        let injected = || std::io::Error::other("injected exact-inventory rejection");
        assert!(
            rejected
                .preflight_delete_generation_with(&desired, |_socket, _owners| Err(injected()))
                .is_err()
        );
        assert!(
            rejected
                .apply_delete_generation_with(&desired, |_socket, _owners| Err(injected()))
                .is_err()
        );
        assert_eq!(rejected.tcp_ao_generation, startup);
        assert_eq!(rejected.tcp_ao_committed_generation, startup);
        assert!(rejected.pending_tcp_ao_generation.is_none());
        assert_eq!(
            rejected.rotation_status_tx.borrow().phase,
            TcpAoRotationPhase::Idle
        );
    }

    /// Load-bearing: removing the mutating-failure restoration makes the
    /// same-generation retry fail its exact-current assertion.
    #[tokio::test]
    async fn partial_listener_deletion_restores_exact_inventory_before_retry() {
        let (current, desired) = tcp_ao_delete_generations();
        let prior_inventory = vec![current.clone()];
        let desired_inventory = desired.keys.to_vec();
        assert_eq!(
            prior_inventory[0]
                .config
                .iter()
                .map(|config| config.send_id)
                .collect::<Vec<_>>(),
            vec![7, 11, 17]
        );

        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        listener.tcp_ao_keys = TcpAoListenerKeyIndex::new(vec![current]);

        let kernel_inventory = RefCell::new(prior_inventory.clone());
        let delete_mutations = std::cell::Cell::new(0_u8);
        let restore_preflights = std::cell::Cell::new(0_u8);
        let restore_applies = std::cell::Cell::new(0_u8);
        let error = listener
            .apply_delete_generation_with_operations(
                &desired,
                |_, _| panic!("real deletion must not take the metadata-only path"),
                |_, current, desired| {
                    assert_eq!(listener_owner_inventory(current), prior_inventory);
                    assert_eq!(listener_owner_inventory(desired), desired_inventory);
                    assert_eq!(*kernel_inventory.borrow(), prior_inventory);
                    Ok(())
                },
                |_, (), _| {
                    delete_mutations.set(delete_mutations.get() + 1);
                    kernel_inventory.borrow_mut()[0].config.0.remove(0);
                    Err(crate::socket_opts::TcpAoDeleteApplyError::after_mutation(
                        std::io::Error::other("injected second deletion failure"),
                    ))
                },
                |_, current| {
                    restore_preflights.set(restore_preflights.get() + 1);
                    assert_eq!(
                        listener_owner_inventory(current),
                        prior_inventory,
                        "restore preflight lost owner or key declaration order"
                    );
                    Ok(())
                },
                |_, (), current| {
                    restore_applies.set(restore_applies.get() + 1);
                    *kernel_inventory.borrow_mut() = listener_owner_inventory(current);
                    Ok(())
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("second deletion failure"));
        assert_eq!(restore_preflights.get(), 1);
        assert_eq!(restore_applies.get(), 1);
        assert_eq!(*kernel_inventory.borrow(), prior_inventory);
        assert_eq!(listener.tcp_ao_generation, TcpAoRotationGeneration::STARTUP);
        assert_eq!(listener.pending_tcp_ao_generation.as_ref(), Some(&desired));

        let status = listener
            .apply_delete_generation_with_operations(
                &desired,
                |_, _| panic!("retry must not take the metadata-only path"),
                |_, current, desired| {
                    assert_eq!(listener_owner_inventory(current), prior_inventory);
                    assert_eq!(
                        *kernel_inventory.borrow(),
                        prior_inventory,
                        "retry did not begin from the restored exact inventory"
                    );
                    assert_eq!(listener_owner_inventory(desired), desired_inventory);
                    Ok(())
                },
                |_, (), desired| {
                    delete_mutations.set(delete_mutations.get() + 1);
                    *kernel_inventory.borrow_mut() = listener_owner_inventory(desired);
                    Ok(())
                },
                |_, _| -> std::io::Result<()> {
                    panic!("successful retry must not preflight restoration")
                },
                |_, (), _| panic!("successful retry must not apply restoration"),
            )
            .unwrap();
        assert_eq!(delete_mutations.get(), 2);
        assert_eq!(*kernel_inventory.borrow(), desired_inventory);
        assert_eq!(status.phase, TcpAoRotationPhase::Deleting);
        assert_eq!(listener.tcp_ao_generation, desired.generation);
        assert_eq!(listener.tcp_ao_keys.keys.as_slice(), desired.keys.as_ref());
    }

    /// Load-bearing: removing the recovery diagnostic or bypassing the retry's
    /// exact-current preflight makes this test fail.
    #[tokio::test]
    async fn failed_listener_restoration_requires_exact_reinspection_before_retry() {
        let (current, desired) = tcp_ao_delete_generations();
        let prior_inventory = vec![current.clone()];
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        listener.tcp_ao_keys = TcpAoListenerKeyIndex::new(vec![current]);

        let kernel_inventory = RefCell::new(prior_inventory.clone());
        let delete_preflights = std::cell::Cell::new(0_u8);
        let delete_mutations = std::cell::Cell::new(0_u8);
        let restore_preflights = std::cell::Cell::new(0_u8);
        let restore_applies = std::cell::Cell::new(0_u8);
        let error = listener
            .apply_delete_generation_with_operations(
                &desired,
                |_, _| panic!("real deletion must not take the metadata-only path"),
                |_, current, _| {
                    delete_preflights.set(delete_preflights.get() + 1);
                    assert_eq!(listener_owner_inventory(current), prior_inventory);
                    assert_eq!(*kernel_inventory.borrow(), prior_inventory);
                    Ok(())
                },
                |_, (), _| {
                    delete_mutations.set(delete_mutations.get() + 1);
                    kernel_inventory.borrow_mut()[0].config.0.remove(0);
                    Err(crate::socket_opts::TcpAoDeleteApplyError::after_mutation(
                        std::io::Error::other("injected partial deletion"),
                    ))
                },
                |_, current| {
                    restore_preflights.set(restore_preflights.get() + 1);
                    assert_eq!(listener_owner_inventory(current), prior_inventory);
                    Ok(())
                },
                |_, (), current| {
                    restore_applies.set(restore_applies.get() + 1);
                    assert_eq!(listener_owner_inventory(current), prior_inventory);
                    Err(std::io::Error::other("injected restoration refusal"))
                },
            )
            .unwrap_err();
        let detail = error.to_string();
        assert!(detail.contains("failed to restore the exact prior listener inventory"));
        assert!(detail.contains("must be re-established and verified before retry"));
        assert!(detail.contains("restart the daemon if the kernel inventory remains partial"));
        assert_eq!(delete_mutations.get(), 1);
        assert_eq!(restore_preflights.get(), 1);
        assert_eq!(restore_applies.get(), 1);

        let retry = listener
            .apply_delete_generation_with_operations(
                &desired,
                |_, _| panic!("retry must not take the metadata-only path"),
                |_, current, _| {
                    delete_preflights.set(delete_preflights.get() + 1);
                    if *kernel_inventory.borrow() != listener_owner_inventory(current) {
                        return Err(crate::socket_opts::TcpAoDeleteApplyError::before_mutation(
                            std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "injected exact-current preflight rejection",
                            ),
                        ));
                    }
                    Ok(())
                },
                |_, (), _| {
                    delete_mutations.set(delete_mutations.get() + 1);
                    Err(crate::socket_opts::TcpAoDeleteApplyError::after_mutation(
                        std::io::Error::other(
                            "injected exact-current preflight rejection was bypassed; partial \
                             inventory reached a second deletion mutation",
                        ),
                    ))
                },
                |_, _| Ok(()),
                |_, (), _| Ok(()),
            )
            .unwrap_err();
        assert!(retry.to_string().contains("exact-current preflight"));
        assert_eq!(delete_preflights.get(), 2);
        assert_eq!(delete_mutations.get(), 1);
        assert_eq!(restore_preflights.get(), 1);
        assert_eq!(restore_applies.get(), 1);
        assert_eq!(listener.tcp_ao_generation, TcpAoRotationGeneration::STARTUP);
        assert_eq!(listener.pending_tcp_ao_generation.as_ref(), Some(&desired));
    }

    #[tokio::test]
    async fn staged_generation_failure_and_retry_keep_old_applied_generation() {
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        let generation = TcpAoRotationGeneration::new(2).unwrap();
        let desired = TcpAoListenerGeneration::new(generation, Vec::new());
        listener.tcp_ao_generation = generation;
        listener.pending_tcp_ao_generation = Some(desired.clone());
        listener
            .rotation_status_tx
            .send_replace(TcpAoRotationStatus {
                desired: generation,
                applied: TcpAoRotationGeneration::STARTUP,
                phase: TcpAoRotationPhase::AddOnly,
                last_error: None,
            });
        let handle = listener.tcp_ao_rotation_handle();
        let task = tokio::spawn(listener.run());

        let outcome = handle
            .mark_dependent_failure(generation, "session apply failed".to_string(), || {})
            .await;
        assert!(matches!(outcome, ReloadDispatch::Replied(Ok(()))));
        assert_eq!(handle.status().phase, TcpAoRotationPhase::AddOnlyFailed);
        assert_eq!(handle.status().applied, TcpAoRotationGeneration::STARTUP);
        assert_eq!(
            handle.status().last_error.as_deref(),
            Some("session apply failed")
        );

        let ReloadDispatch::Replied(Ok(status)) = handle.apply_add_only(desired, || {}).await
        else {
            panic!("same-generation retry must return an authoritative success");
        };
        assert_eq!(status.phase, TcpAoRotationPhase::AddOnly);
        assert_eq!(status.desired, generation);
        assert_eq!(status.applied, TcpAoRotationGeneration::STARTUP);
        assert!(status.last_error.is_none());

        task.abort();
    }

    #[tokio::test]
    async fn dropped_dependent_failure_reply_keeps_same_generation_retryable() {
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        let generation = TcpAoRotationGeneration::new(2).unwrap();
        let desired = TcpAoListenerGeneration::new(generation, Vec::new());
        listener.tcp_ao_generation = generation;
        listener.pending_tcp_ao_generation = Some(desired);
        listener
            .rotation_status_tx
            .send_replace(TcpAoRotationStatus {
                desired: generation,
                applied: TcpAoRotationGeneration::STARTUP,
                phase: TcpAoRotationPhase::AddOnly,
                last_error: None,
            });
        let handle = listener.tcp_ao_rotation_handle();
        let mut status = handle.status_rx.clone();
        let task = tokio::spawn(listener.run());
        let (reply, response) = oneshot::channel();
        drop(response);
        handle
            .tx
            .send(TcpAoListenerCommand::MarkDependentFailure {
                generation,
                error: "injected lost marker reply".to_string(),
                reply,
            })
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), status.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.borrow().phase, TcpAoRotationPhase::AddOnlyFailed);
        assert_eq!(status.borrow().desired, generation);
        assert_eq!(status.borrow().applied, TcpAoRotationGeneration::STARTUP);

        task.abort();
    }

    #[tokio::test]
    async fn rejected_commit_ack_retries_same_installed_generation() {
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        let generation = TcpAoRotationGeneration::new(2).unwrap();
        let desired = TcpAoListenerGeneration::new(generation, Vec::new());
        listener.tcp_ao_generation = generation;
        listener.previous_tcp_ao_generation = Some(TcpAoPreviousListenerGeneration {
            generation: TcpAoRotationGeneration::STARTUP,
            keys: TcpAoListenerKeyIndex::new(Vec::new()),
        });
        listener.pending_tcp_ao_generation = Some(desired.clone());
        listener
            .rotation_status_tx
            .send_replace(TcpAoRotationStatus {
                desired: generation,
                applied: TcpAoRotationGeneration::STARTUP,
                phase: TcpAoRotationPhase::AddOnly,
                last_error: None,
            });

        let rejected = listener
            .acknowledge_global_commit_generation_with(generation, |_socket, _is_v4, _desired| {
                Err(std::io::Error::other("injected inventory rejection"))
            });
        assert!(rejected.is_err());
        assert_eq!(
            listener.rotation_status_tx.borrow().phase,
            TcpAoRotationPhase::AddOnly
        );
        assert_eq!(
            listener.rotation_status_tx.borrow().applied,
            TcpAoRotationGeneration::STARTUP
        );

        let staged = listener.apply_add_only_generation(&desired).unwrap();
        assert_eq!(staged.desired, generation);
        assert_eq!(staged.applied, TcpAoRotationGeneration::STARTUP);
        assert_eq!(staged.phase, TcpAoRotationPhase::AddOnly);
        assert_eq!(
            listener
                .previous_tcp_ao_generation
                .as_ref()
                .map(|previous| previous.generation),
            Some(TcpAoRotationGeneration::STARTUP),
            "same-generation retry must not replace the queued-child predecessor"
        );
        let committed = listener
            .acknowledge_global_commit_generation_with(generation, |_socket, _is_v4, _desired| {
                Ok(())
            })
            .unwrap();
        assert_eq!(committed.desired, generation);
        assert_eq!(committed.applied, generation);
        assert_eq!(committed.phase, TcpAoRotationPhase::Idle);
        assert!(listener.pending_tcp_ao_generation.is_none());
        assert_eq!(
            listener
                .previous_tcp_ao_generation
                .as_ref()
                .map(|previous| previous.generation),
            Some(TcpAoRotationGeneration::STARTUP),
            "global commit must retain the predecessor for children still queued in the kernel"
        );
    }

    #[tokio::test]
    async fn lost_commit_ack_remains_lost_when_status_looks_committed() {
        let generation = TcpAoRotationGeneration::new(2).unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let (status_tx, status_rx) = watch::channel(TcpAoRotationStatus {
            desired: generation,
            applied: TcpAoRotationGeneration::STARTUP,
            phase: TcpAoRotationPhase::AddOnly,
            last_error: None,
        });
        let handle = TcpAoListenerHandle {
            vrfs: VrfListeners::default(),
            tx,
            status_rx,
            inbound_auth_tap: Arc::new(std::sync::Mutex::new(None)),
        };
        let task = tokio::spawn(async move {
            let Some(TcpAoListenerCommand::AcknowledgeGlobalCommit {
                generation: requested,
                reply,
            }) = rx.recv().await
            else {
                panic!("expected listener commit acknowledgement command");
            };
            assert_eq!(requested, generation);
            status_tx.send_replace(TcpAoRotationStatus {
                desired: generation,
                applied: generation,
                phase: TcpAoRotationPhase::Idle,
                last_error: None,
            });
            drop(reply);
        });

        let status = handle.acknowledge_global_commit(generation, || {}).await;
        assert!(matches!(status, ReloadDispatch::AcknowledgementLost));
        let status = handle.status();
        assert_eq!(status.phase, TcpAoRotationPhase::Idle);
        assert_eq!(status.applied, generation);
        task.await.unwrap();
    }

    fn tcp_ao_info(current_key: u8, pkt_good: u64) -> TcpAoInfoSnapshot {
        TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: false,
            ao_required: false,
            accept_icmps: false,
            current_key,
            rnext_key: 0,
            pkt_good,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: vec![crate::TcpAoKeyState {
                peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                prefix_len: 32,
                send_id: current_key,
                recv_id: 9,
                algorithm: TcpAoAlgorithm::HmacSha256,
                is_current: true,
                is_rnext: true,
                preferred: false,
                deprecated: false,
                vrf_ifindex: None,
                pkt_good,
                pkt_bad: 0,
            }],
        }
    }

    #[test]
    fn prefix_mkt_matching_covers_v4_and_v6_without_cross_family_matches() {
        let config = tcp_ao_config();
        let v4 = TcpAoListenerKey {
            owner: TcpAoListenerOwnerKind::Dynamic,
            peer: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
            config: config.clone(),
        };
        let v6 = TcpAoListenerKey {
            owner: TcpAoListenerOwnerKind::Dynamic,
            peer: "2001:db8::".parse().unwrap(),
            prefix_len: 32,
            config,
        };
        assert!(v4.covers("192.0.2.200".parse().unwrap()));
        assert!(!v4.covers("192.0.3.1".parse().unwrap()));
        assert!(v6.covers("2001:db8:ffff::1".parse().unwrap()));
        assert!(!v6.covers("2001:db9::1".parse().unwrap()));
        assert!(!v6.covers("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn listener_key_index_matches_linear_lookup_for_exact_prefix_miss_and_families() {
        let config = tcp_ao_config();
        let keys = vec![
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "192.0.2.9".parse().unwrap(),
                prefix_len: 32,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "198.51.100.0".parse().unwrap(),
                prefix_len: 24,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "2001:db8:1::".parse().unwrap(),
                prefix_len: 48,
                config,
            },
        ];
        let probes = [
            "192.0.2.9",
            "192.0.2.10",
            "198.51.100.254",
            "198.51.101.1",
            "2001:db8:1::1234",
            "2001:db8:2::1",
        ];
        let index = TcpAoListenerKeyIndex::new(keys.clone());

        for probe in probes.map(|probe| probe.parse::<IpAddr>().unwrap()) {
            let linear = keys.iter().position(|key| key.covers(probe));
            let indexed = index
                .resolve(probe)
                .and_then(|owner| index.keys.iter().position(|key| std::ptr::eq(key, owner)));
            assert_eq!(indexed, linear, "{probe}");
        }
    }

    #[test]
    fn listener_owner_resolution_prefers_host_prefix_then_shorter_lpm() {
        let config = tcp_ao_config();
        let keys = vec![
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "10.0.0.0".parse().unwrap(),
                prefix_len: 8,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "10.20.0.0".parse().unwrap(),
                prefix_len: 16,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "10.20.30.40".parse().unwrap(),
                prefix_len: 32,
                config,
            },
        ];
        let index = TcpAoListenerKeyIndex::new(keys.clone());

        for (probe, expected, exact) in [
            ("10.20.30.40", 2, true),
            ("10.20.30.41", 1, false),
            ("10.21.0.1", 0, false),
        ] {
            let owner = index.resolve(probe.parse().unwrap()).unwrap();
            let actual = index
                .keys
                .iter()
                .position(|key| std::ptr::eq(key, owner))
                .unwrap();
            assert_eq!(actual, expected, "{probe}");
            assert_eq!(owner.owner == TcpAoListenerOwnerKind::Static, exact);
        }
        assert!(index.resolve("203.0.113.1".parse().unwrap()).is_none());
    }

    #[test]
    fn listener_owner_identity_keeps_host_length_dynamic_below_static_exact() {
        let config = tcp_ao_config();
        let keys = vec![
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "192.0.2.9".parse().unwrap(),
                prefix_len: 32,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "192.0.2.9".parse().unwrap(),
                prefix_len: 32,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "2001:db8::9".parse().unwrap(),
                prefix_len: 128,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "2001:db8::9".parse().unwrap(),
                prefix_len: 128,
                config,
            },
        ];
        let index = TcpAoListenerKeyIndex::new(keys);
        let reversed = TcpAoListenerKeyIndex::new(index.keys.iter().cloned().rev().collect());
        for candidate in [&index, &reversed] {
            for address in ["192.0.2.9", "2001:db8::9"] {
                let owner = candidate.resolve(address.parse().unwrap()).unwrap();
                assert_eq!(owner.owner, TcpAoListenerOwnerKind::Static, "{address}");
                assert_eq!(candidate.owned_union(address.parse().unwrap()).len(), 2);
            }
        }
    }

    #[test]
    fn listener_owner_index_retains_same_selector_keys_and_covering_union() {
        let config = tcp_ao_config();
        let keys = vec![
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "10.0.0.0".parse().unwrap(),
                prefix_len: 8,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "10.20.0.0".parse().unwrap(),
                prefix_len: 16,
                config: config.clone(),
            },
            TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "10.20.0.0".parse().unwrap(),
                prefix_len: 16,
                config,
            },
        ];
        let index = TcpAoListenerKeyIndex::new(keys);
        let union = index.owned_union("10.20.30.40".parse().unwrap());
        assert_eq!(union.len(), 3, "all covering owners/MKTs must be retained");
        assert_eq!(union.iter().filter(|key| key.prefix_len == 16).count(), 2);
    }

    #[test]
    fn protected_accept_requires_expected_keys_and_clean_auth_counters() {
        let owner = tcp_ao_owner();
        let mut valid = tcp_ao_info(7, 0);
        valid.has_rnext_key = true;
        valid.rnext_key = 9;
        assert!(accepted_tcp_ao_info_is_valid(&valid, &owner, false));
        assert!(accepted_tcp_ao_info_is_valid(&valid, &owner, true));
        let mut bad = valid.clone();
        bad.pkt_bad = 1;
        assert!(!accepted_tcp_ao_info_is_valid(&bad, &owner, false));
        let mut missing = valid;
        missing.pkt_key_not_found = 1;
        assert!(!accepted_tcp_ao_info_is_valid(&missing, &owner, false));

        let mut wrong_current = tcp_ao_info(7, 0);
        wrong_current.has_rnext_key = true;
        wrong_current.rnext_key = 9;
        wrong_current.current_key = 8;
        assert!(!accepted_tcp_ao_info_is_valid(
            &wrong_current,
            &owner,
            false
        ));

        let mut wrong_rnext = tcp_ao_info(7, 0);
        wrong_rnext.has_rnext_key = true;
        wrong_rnext.rnext_key = 8;
        assert!(!accepted_tcp_ao_info_is_valid(&wrong_rnext, &owner, false));
    }

    #[test]
    fn protected_accept_initial_validation_allows_deprecated_current() {
        let owner = tcp_ao_owner();
        let mut info = tcp_ao_info(7, 0);
        info.has_rnext_key = true;
        info.rnext_key = 9;
        info.keys[0].deprecated = true;
        assert!(accepted_tcp_ao_info_is_valid(&info, &owner, false));
        assert!(!accepted_tcp_ao_info_is_valid(&info, &owner, true));
    }

    #[test]
    fn protected_accept_allows_deprecated_current_but_requires_selected_final_rnext() {
        let mut owner = tcp_ao_owner();
        owner.config.0[0].deprecated = true;
        owner.config.0.push(TcpAoConfig {
            key: "selected".into(),
            send_id: 8,
            recv_id: 10,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: true,
            deprecated: false,
        });
        owner.config.0.push(TcpAoConfig {
            key: "other".into(),
            send_id: 9,
            recv_id: 11,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        });
        let mut info = tcp_ao_info(7, 0);
        info.has_rnext_key = true;
        info.rnext_key = 11;
        info.keys[0].deprecated = true;
        info.keys.push(crate::TcpAoKeyState {
            peer: info.keys[0].peer,
            prefix_len: info.keys[0].prefix_len,
            send_id: 9,
            recv_id: 11,
            algorithm: TcpAoAlgorithm::HmacSha256,
            is_current: false,
            is_rnext: true,
            preferred: false,
            deprecated: false,
            vrf_ifindex: None,
            pkt_good: 0,
            pkt_bad: 0,
        });
        info.keys.push(crate::TcpAoKeyState {
            peer: info.keys[0].peer,
            prefix_len: info.keys[0].prefix_len,
            send_id: 8,
            recv_id: 10,
            algorithm: TcpAoAlgorithm::HmacSha256,
            is_current: false,
            is_rnext: false,
            preferred: true,
            deprecated: false,
            vrf_ifindex: None,
            pkt_good: 0,
            pkt_bad: 0,
        });
        info.keys[0].is_rnext = false;
        assert!(accepted_tcp_ao_info_is_valid(&info, &owner, false));
        assert!(
            !accepted_tcp_ao_info_is_valid(&info, &owner, true),
            "an unselected non-deprecated RNext must not satisfy final validation"
        );

        info.rnext_key = 10;
        info.keys[1].is_rnext = false;
        info.keys[2].is_rnext = true;
        assert!(accepted_tcp_ao_info_is_valid(&info, &owner, true));
    }

    #[test]
    fn protected_accept_selection_must_belong_to_resolved_owner() {
        let owner = tcp_ao_owner();
        let mut info = tcp_ao_info(7, 0);
        info.has_rnext_key = true;
        info.rnext_key = 9;
        info.keys[0].peer = "192.0.2.0".parse().unwrap();
        info.keys[0].prefix_len = 24;
        assert!(
            !accepted_tcp_ao_info_is_valid(&info, &owner, false),
            "Current/RNext selected from a covering owner must not satisfy the static owner"
        );

        info.keys.push(crate::TcpAoKeyState {
            peer: owner.peer,
            prefix_len: owner.prefix_len,
            send_id: 8,
            recv_id: 10,
            algorithm: TcpAoAlgorithm::HmacSha256,
            is_current: false,
            is_rnext: false,
            preferred: true,
            deprecated: false,
            vrf_ifindex: None,
            pkt_good: 0,
            pkt_bad: 0,
        });
        assert!(!accepted_tcp_ao_info_is_valid(&info, &owner, false));
    }

    #[test]
    fn protected_accept_same_selector_selection_must_match_static_owner_keyring() {
        let owner = tcp_ao_owner();
        let mut info = tcp_ao_info(2, 0);
        info.has_rnext_key = true;
        info.rnext_key = 10;
        info.keys[0].send_id = 2;
        info.keys[0].recv_id = 10;
        assert_eq!(info.keys[0].peer, owner.peer);
        assert_eq!(info.keys[0].prefix_len, owner.prefix_len);
        assert!(
            !accepted_tcp_ao_info_is_valid(&info, &owner, false),
            "a same-selector dynamic owner's key must not satisfy static-owner selection"
        );
    }

    #[tokio::test]
    async fn bind_socket2_listener_installs_tcp_ao_keys_before_listen() {
        let installed = RefCell::new(Vec::new());
        let mut second = tcp_ao_config().0.remove(0);
        second.send_id = 2;
        second.recv_id = 2;
        let options = ListenerSocketOptions {
            tcp_ao_keys: vec![TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Static,
                peer: IpAddr::from(Ipv4Addr::new(192, 0, 2, 1)),
                prefix_len: 32,
                config: TcpAoKeyring(vec![tcp_ao_config().0.remove(0), second]),
            }],
            ..ListenerSocketOptions::default()
        };

        let listener = bind_socket2_listener_with(
            "127.0.0.1:0".parse().unwrap(),
            &options,
            |_socket, _key, config| {
                installed.borrow_mut().push(config.send_id);
                Ok(())
            },
        )
        .unwrap();

        assert!(listener.local_addr().unwrap().port() > 0);
        assert_eq!(installed.into_inner(), vec![1, 2]);
        tokio::task::yield_now().await;
    }

    /// The clamp is negotiated in the SYN-ACK, so it must be on the listening
    /// socket before `listen()`; the accepted child and the peer's send MSS
    /// both land on it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bind_socket2_listener_installs_tcp_mss_before_listen_and_children_inherit_it() {
        let options = ListenerSocketOptions {
            tcp_mss_v4: Some(1000),
            ..ListenerSocketOptions::default()
        };
        let listener = bind_socket2_listener("127.0.0.1:0".parse().unwrap(), &options).unwrap();
        assert_eq!(socket2::SockRef::from(&listener).tcp_mss().unwrap(), 1000);

        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        // An established socket reports its effective payload MSS: the
        // negotiated 1000 minus TCP option bytes (12 with timestamps), far
        // below the ~65k a clampless loopback session negotiates.
        for (label, mss) in [
            (
                "accepted child",
                socket2::SockRef::from(&accepted).tcp_mss().unwrap(),
            ),
            (
                "peer send MSS",
                socket2::SockRef::from(&client).tcp_mss().unwrap(),
            ),
        ] {
            assert!(
                (960..=1000).contains(&mss),
                "{label} must negotiate at most the clamp: {mss}"
            );
        }
    }

    /// TCP MSS clamps are partitioned by address family so an IPv4 neighbor
    /// with a reduced tunnel MTU does not down-clamp IPv6 listeners.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bind_socket2_listener_partitions_tcp_mss_by_address_family() {
        let options = ListenerSocketOptions {
            tcp_mss_v4: Some(1000),
            tcp_mss_v6: Some(1220),
            ..ListenerSocketOptions::default()
        };
        let v4_listener = bind_socket2_listener("127.0.0.1:0".parse().unwrap(), &options).unwrap();
        let v6_listener = bind_socket2_listener("[::1]:0".parse().unwrap(), &options).unwrap();
        assert_eq!(
            socket2::SockRef::from(&v4_listener).tcp_mss().unwrap(),
            1000
        );
        assert_eq!(
            socket2::SockRef::from(&v6_listener).tcp_mss().unwrap(),
            1220
        );

        // Setting only IPv4 clamp must leave IPv6 listener unclamped (not polluted with 1000).
        let v4_only_options = ListenerSocketOptions {
            tcp_mss_v4: Some(1000),
            tcp_mss_v6: None,
            ..ListenerSocketOptions::default()
        };
        let v4_only =
            bind_socket2_listener("127.0.0.1:0".parse().unwrap(), &v4_only_options).unwrap();
        let v6_unclamped =
            bind_socket2_listener("[::1]:0".parse().unwrap(), &v4_only_options).unwrap();
        let v6_baseline = bind_socket2_listener(
            "[::1]:0".parse().unwrap(),
            &ListenerSocketOptions::default(),
        )
        .unwrap();
        assert_eq!(socket2::SockRef::from(&v4_only).tcp_mss().unwrap(), 1000);
        assert_eq!(
            socket2::SockRef::from(&v6_unclamped).tcp_mss().unwrap(),
            socket2::SockRef::from(&v6_baseline).tcp_mss().unwrap(),
            "IPv6 listener must retain its unclamped baseline"
        );
    }

    /// Each address family resolves its own listener clamp.
    #[test]
    fn listener_socket_options_resolve_tcp_mss_by_family() {
        let options = ListenerSocketOptions {
            tcp_mss_v4: Some(1000),
            tcp_mss_v6: Some(1220),
            ..ListenerSocketOptions::default()
        };
        assert_eq!(options.tcp_mss_for(true), Some(1000));
        assert_eq!(options.tcp_mss_for(false), Some(1220));

        let v4_only = ListenerSocketOptions {
            tcp_mss_v4: Some(1000),
            ..ListenerSocketOptions::default()
        };
        assert_eq!(v4_only.tcp_mss_for(true), Some(1000));
        assert_eq!(v4_only.tcp_mss_for(false), None);
    }

    /// Restart-under-traffic: the daemon is the active closer at shutdown,
    /// so a connection it accepted on the listen port lingers in
    /// `FIN_WAIT`/`TIME_WAIT` while the next generation binds. Without
    /// `SO_REUSEADDR` on both generations that bind fails `EADDRINUSE`.
    ///
    /// A non-listening `SO_REUSEADDR` socket keeps the port out of the
    /// ephemeral pool without keeping either listener alive.
    #[tokio::test]
    async fn bind_socket2_listener_rebinds_over_a_lingering_accepted_connection() {
        let options = ListenerSocketOptions::default();
        let reservation = tokio::net::TcpSocket::new_v4().unwrap();
        reservation.set_reuseaddr(true).unwrap();
        reservation.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let addr = reservation.local_addr().unwrap();
        let listener = bind_socket2_listener(addr, &options).expect("first generation binds");

        let client = std::net::TcpStream::connect(addr).expect("inbound connection");
        let (accepted, _) = listener.accept().await.expect("accept the connection");

        // Close the accepted socket first (daemon-as-active-closer), then
        // the peer, then the listener: the accepted endpoint is left
        // holding `addr` in a post-close state.
        drop(accepted);
        drop(client);
        drop(listener);

        bind_socket2_listener(addr, &options)
            .expect("second generation rebinds over the lingering connection");
    }

    /// The accepted socket is bound to the device of its VRF, as Linux does
    /// for a listener without one under `tcp_l3mdev_accept`. `lo` stands for it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_global_listener_refuses_the_connections_of_vrfs() {
        let blue = |device: &str| {
            let vrfs = VrfListeners::default();
            vrfs.add(ListenerSocketOptions {
                vrf: Some("blue".into()),
                vrf_device: Some(device.into()),
                ..ListenerSocketOptions::default()
            });
            vrfs
        };
        for (device, refused) in [("lo", true), ("vrf-blue", false)] {
            let (accept_tx, mut accept_rx) = mpsc::channel(1);
            let listener = BgpListener::bind_with_options(
                "127.0.0.1:0".parse().unwrap(),
                accept_tx,
                ListenerSocketOptions {
                    vrf_device: Some("lo".into()),
                    ..ListenerSocketOptions::default()
                },
            )
            .await
            .unwrap()
            .with_vrfs(blue(device));
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(listener.run());
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut end = [0];
            let accepted = tokio::select! {
                connection = accept_rx.recv() => {
                    assert!(connection.unwrap().vrf.is_none());
                    true
                }
                _ = tokio::io::AsyncReadExt::read(&mut client, &mut end) => false,
            };
            assert_eq!(accepted, !refused, "{device}");
            task.abort();
        }
    }

    /// A reload that the global listener did not take is refused, so the
    /// VRF's next listener keeps the keys in force.
    #[tokio::test]
    async fn a_refused_inventory_leaves_the_options_of_vrfs() {
        let vrfs = VrfListeners::default();
        vrfs.add(ListenerSocketOptions {
            vrf: Some("blue".into()),
            ..ListenerSocketOptions::default()
        });
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        let listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap()
            .with_vrfs(vrfs.clone());
        let handle = listener.tcp_ao_rotation_handle();
        let policy = TtlSecurityListenerPolicy {
            owner: TcpAoListenerOwnerKind::Static,
            peer: "192.0.2.2".parse().unwrap(),
            prefix_len: 32,
            hops: None,
            vrf: Some("blue".into()),
        };
        let hops = || vrfs.lock()["blue"].options.ttl_security.len();
        drop(listener);
        let outcome = handle
            .replace_inbound_auth(Vec::new(), vec![policy], || {})
            .await;
        assert!(!matches!(outcome, ReloadDispatch::Replied(Ok(()))));
        assert_eq!(hops(), 0);
    }

    // Any device binds like a VRF device does; `lo` exists on every host.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn vrf_listener_binds_its_device_and_names_the_vrf_of_each_accept() {
        let options = |device: &str| ListenerSocketOptions {
            vrf: Some("blue".into()),
            vrf_device: Some(device.into()),
            ..ListenerSocketOptions::default()
        };
        let any = "127.0.0.1:0".parse().unwrap();
        let (accept_tx, mut accept_rx) = mpsc::channel(1);
        let listener = BgpListener::bind_with_options(any, accept_tx.clone(), options("lo"))
            .await
            .unwrap();
        assert_eq!(
            socket2::SockRef::from(&listener.listeners[0].socket)
                .device()
                .unwrap()
                .as_deref(),
            Some(&b"lo"[..])
        );
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(listener.run());
        let _client = TcpStream::connect(addr).await.unwrap();
        let accepted = accept_rx.recv().await.unwrap();
        assert_eq!(accepted.vrf.as_deref(), Some("blue"));
        task.abort();

        for (device, reason) in [("no-such-vrf", "no-such-vrf"), ("", "is empty")] {
            let error = BgpListener::bind_with_options(any, accept_tx.clone(), options(device))
                .await
                .err()
                .expect("a missing device must not leave a listener on every interface");
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    #[tokio::test]
    async fn bind_socket2_listener_fails_when_tcp_ao_key_install_fails() {
        let installed = RefCell::new(Vec::new());
        let mut second = tcp_ao_config().0.remove(0);
        second.send_id = 2;
        second.recv_id = 2;
        let options = ListenerSocketOptions {
            tcp_ao_keys: vec![TcpAoListenerKey {
                owner: TcpAoListenerOwnerKind::Static,
                peer: IpAddr::from(Ipv4Addr::new(192, 0, 2, 1)),
                prefix_len: 32,
                config: TcpAoKeyring(vec![tcp_ao_config().0.remove(0), second]),
            }],
            ..ListenerSocketOptions::default()
        };

        let err = bind_socket2_listener_with(
            "127.0.0.1:0".parse().unwrap(),
            &options,
            |_socket, _key, config| {
                installed.borrow_mut().push(config.send_id);
                if config.send_id == 2 {
                    Err(std::io::Error::other("tcp-ao install failed"))
                } else {
                    Ok(())
                }
            },
        )
        .expect_err("listener bind must fail when TCP-AO key install fails");

        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        let message = err.to_string();
        assert!(message.contains("192.0.2.1"), "{message}");
        assert!(message.contains("send_id=2"), "{message}");
        assert!(message.contains("recv_id=2"), "{message}");
        assert!(message.contains("hmac(sha256)"), "{message}");
        assert_eq!(installed.into_inner(), vec![1, 2]);
        tokio::task::yield_now().await;
    }

    #[tokio::test]
    async fn listener_tcp_ao_capacity_is_per_bound_family() {
        let mut options = listener_options_with_key_count(TCP_AO_MAX_INSPECT_KEYS);
        let mut v6 = tcp_ao_owner();
        v6.peer = "::1".parse().unwrap();
        v6.prefix_len = 128;
        options.tcp_ao_keys.push(v6);
        for (addr, expected) in [("127.0.0.1:0", TCP_AO_MAX_INSPECT_KEYS), ("[::1]:0", 1)] {
            let mut installed = 0;
            bind_socket2_listener_with(addr.parse().unwrap(), &options, |_, _, _| {
                installed += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(installed, expected);
        }
    }

    #[test]
    fn listener_tcp_ao_capacity_allows_mixed_family_append() {
        let mut desired = listener_options_with_key_count(TCP_AO_MAX_INSPECT_KEYS);
        let mut v6 = tcp_ao_owner();
        v6.peer = "::1".parse().unwrap();
        v6.prefix_len = 128;
        desired.tcp_ao_keys.push(v6);
        let mut current = desired.tcp_ao_keys.clone();
        current[0].config.0.pop();
        let additions = plan_add_only_listener_generation(
            &current,
            &desired.tcp_ao_keys,
            TcpAoRotationGeneration::STARTUP,
            TcpAoRotationGeneration::new(2).unwrap(),
        )
        .unwrap();
        assert_eq!(additions.len(), 1);
        assert_eq!(additions[0].1.send_id, 255);
    }

    #[test]
    fn listener_tcp_ao_capacity_accepts_4096_and_rejects_4097_before_install() {
        let at_limit = listener_options_with_key_count(TCP_AO_MAX_INSPECT_KEYS);
        validate_listener_tcp_ao_capacity(at_limit.tcp_ao_keys.iter())
            .expect("4,096 listener MKTs must be valid");

        let over_limit = listener_options_with_key_count(TCP_AO_MAX_INSPECT_KEYS + 1);
        let installed = RefCell::new(0usize);
        let err = bind_socket2_listener_with(
            "127.0.0.1:0".parse().unwrap(),
            &over_limit,
            |_socket, _key, _config| {
                *installed.borrow_mut() += 1;
                Ok(())
            },
        )
        .expect_err("4,097 listener MKTs must fail before socket programming");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("4097"), "{err}");
        assert_eq!(*installed.borrow(), 0);
    }

    /// Deterministic Linux accept-queue receipt: complete the TCP-AO handshake
    /// through a dynamic `/24` owner before the listener actor accepts the
    /// child, then flip the listener to its add-only successor. Linux leaves
    /// the queued child at the previous inventory, so accept must reconcile it
    /// forward without changing key selection or dropping authenticated
    /// traffic.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires a Linux kernel with CONFIG_TCP_AO=y"]
    #[expect(
        clippy::too_many_lines,
        reason = "kernel receipt keeps the queued handshake, listener flip, exact inventory, and traffic proof together"
    )]
    async fn queued_tcp_ao_child_reconciles_immediate_listener_successor() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let owner_prefix = Ipv4Addr::new(127, 0, 0, 0);
        let peer_ip = Ipv4Addr::new(127, 0, 0, 2);
        let current = TcpAoConfig {
            key: "queued-child-current-secret".into(),
            send_id: 21,
            recv_id: 31,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: true,
            deprecated: false,
        };
        let current_ring = TcpAoKeyring(vec![current.clone()]);
        let owner = TcpAoListenerKey {
            owner: TcpAoListenerOwnerKind::Dynamic,
            peer: owner_prefix.into(),
            prefix_len: 24,
            config: current_ring.clone(),
        };
        let (accept_tx, mut accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::bind_with_options(
            "127.0.0.1:0".parse().unwrap(),
            accept_tx,
            ListenerSocketOptions {
                tcp_ao_keys: vec![owner.clone()],
                ..ListenerSocketOptions::default()
            },
        )
        .await
        .unwrap();
        let destination = listener.local_addr().unwrap();

        let client = tokio::task::spawn_blocking(move || -> std::io::Result<Socket> {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            socket.bind(&SockAddr::from(SocketAddr::new(peer_ip.into(), 0)))?;
            let client_key = TcpAoConfig {
                send_id: current.recv_id,
                recv_id: current.send_id,
                ..current
            };
            crate::socket_opts::set_tcp_ao_config(
                &socket,
                destination.ip(),
                32,
                &client_key,
                crate::socket_opts::TcpAoSocketRole::ActiveOpen,
            )?;
            socket.connect_timeout(&SockAddr::from(destination), Duration::from_secs(2))?;
            Ok(socket)
        })
        .await
        .unwrap()
        .unwrap();

        let mut desired_owner = owner;
        desired_owner.config.0.push(TcpAoConfig {
            key: "queued-child-successor-secret".into(),
            send_id: 22,
            recv_id: 32,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        });
        let generation = TcpAoRotationGeneration::new(2).unwrap();
        listener
            .apply_add_only_generation(&TcpAoListenerGeneration::new(
                generation,
                vec![desired_owner],
            ))
            .unwrap();
        assert_eq!(listener.tcp_ao_generation, generation);
        assert_eq!(
            listener
                .previous_tcp_ao_generation
                .as_ref()
                .map(|previous| previous.generation),
            Some(TcpAoRotationGeneration::STARTUP)
        );

        let task = tokio::spawn(listener.run());
        let mut accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.tcp_ao_generation, Some(generation));
        let info = accepted.tcp_ao_info.as_ref().unwrap();
        assert_eq!(info.keys.len(), 2);
        assert_eq!(info.current_key, 21);
        assert_eq!(info.rnext_key, 31);
        assert_eq!(info.pkt_bad, 0);
        assert_eq!(info.pkt_key_not_found, 0);
        assert_eq!(info.pkt_ao_required, 0);
        // The production snapshot accepts either the configured selector or a
        // kernel-normalized connected-host selector, then restores the logical
        // dynamic-owner metadata exposed to the session.
        assert!(info.keys.iter().any(|key| {
            key.peer == IpAddr::V4(owner_prefix)
                && key.prefix_len == 24
                && key.send_id == 22
                && key.recv_id == 32
        }));

        let std_client: std::net::TcpStream = client.into();
        std_client.set_nonblocking(true).unwrap();
        let mut client = TcpStream::from_std(std_client).unwrap();
        client
            .write_all(b"previous-generation traffic")
            .await
            .unwrap();
        let mut inbound = vec![0; b"previous-generation traffic".len()];
        tokio::time::timeout(
            Duration::from_secs(2),
            accepted.stream.read_exact(&mut inbound),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(inbound, b"previous-generation traffic");
        accepted
            .stream
            .write_all(b"reconciled traffic")
            .await
            .unwrap();
        let mut outbound = vec![0; b"reconciled traffic".len()];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut outbound))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outbound, b"reconciled traffic");

        drop((client, accepted));
        task.abort();
    }

    /// Bounded privileged/kernel receipt for GitHub #158. Run on a Linux host
    /// with `CONFIG_TCP_AO=y`:
    /// `cargo test -p rustbgpd-transport overlapping_tcp_ao_owned_union_kernel_receipt -- --ignored`
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires a Linux kernel with CONFIG_TCP_AO=y"]
    #[expect(
        clippy::too_many_lines,
        reason = "privileged receipt covers overlapping owners and a two-key lifecycle"
    )]
    async fn overlapping_tcp_ao_owned_union_kernel_receipt() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn connect_from(
            source: Ipv4Addr,
            destination: SocketAddr,
            tcp_ao: Option<&TcpAoKeyring>,
        ) -> std::io::Result<Socket> {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            socket.bind(&SockAddr::from(SocketAddr::new(source.into(), 0)))?;
            if let Some(keyring) = tcp_ao {
                for (index, config) in keyring.startup_order().into_iter().enumerate() {
                    let role = if index == 0 {
                        crate::socket_opts::TcpAoSocketRole::ActiveOpen
                    } else {
                        crate::socket_opts::TcpAoSocketRole::Listener
                    };
                    crate::socket_opts::set_tcp_ao_config(
                        &socket,
                        destination.ip(),
                        32,
                        config,
                        role,
                    )?;
                }
            }
            socket.connect_timeout(&SockAddr::from(destination), Duration::from_secs(2))?;
            Ok(socket)
        }

        let covering_config = TcpAoKeyring(vec![TcpAoConfig {
            key: "kernel-receipt-covering-secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        }]);
        let static_config = TcpAoKeyring(vec![
            TcpAoConfig {
                key: "kernel-receipt-old-secret".into(),
                send_id: 2,
                recv_id: 2,
                algorithm: TcpAoAlgorithm::HmacSha256,
                preferred: false,
                deprecated: true,
            },
            TcpAoConfig {
                key: "kernel-receipt-next-secret".into(),
                send_id: 3,
                recv_id: 3,
                algorithm: TcpAoAlgorithm::HmacSha256,
                preferred: true,
                deprecated: false,
            },
        ]);
        let (accept_tx, mut accept_rx) = mpsc::channel(4);
        let listener = BgpListener::bind_with_options(
            "127.0.0.1:0".parse().unwrap(),
            accept_tx,
            ListenerSocketOptions {
                tcp_ao_keys: vec![
                    TcpAoListenerKey {
                        owner: TcpAoListenerOwnerKind::Dynamic,
                        peer: "127.0.0.0".parse().unwrap(),
                        prefix_len: 24,
                        config: covering_config.clone(),
                    },
                    TcpAoListenerKey {
                        owner: TcpAoListenerOwnerKind::Static,
                        peer: "127.0.0.2".parse().unwrap(),
                        prefix_len: 32,
                        config: static_config.clone(),
                    },
                ],
                ..ListenerSocketOptions::default()
            },
        )
        .await
        .unwrap();
        let destination = listener.local_addr().unwrap();
        let task = tokio::spawn(listener.run());

        let signed_config = static_config.clone();
        let signed = tokio::task::spawn_blocking(move || {
            connect_from(
                "127.0.0.2".parse().unwrap(),
                destination,
                Some(&signed_config),
            )
        })
        .await
        .unwrap()
        .unwrap();
        let mut accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            accepted.peer_addr.ip(),
            "127.0.0.2".parse::<IpAddr>().unwrap()
        );
        let info = accepted.tcp_ao_info.as_ref().expect("accepted AO snapshot");
        assert_eq!(info.current_key, 3);
        assert_eq!(info.rnext_key, 3);
        assert_eq!(
            info.keys.len(),
            3,
            "GET_KEYS must return the complete covering-owner union"
        );
        let find_key = |peer: &str, prefix_len, send_id, recv_id| {
            let peer = peer.parse::<IpAddr>().unwrap();
            info.keys
                .iter()
                .find(|key| {
                    key.peer == peer
                        && key.prefix_len == prefix_len
                        && key.send_id == send_id
                        && key.recv_id == recv_id
                })
                .unwrap_or_else(|| {
                    panic!(
                        "missing GET_KEYS entry {peer}/{prefix_len} \
                         send_id={send_id} recv_id={recv_id}: {:?}",
                        info.keys
                    )
                })
        };
        let covering = find_key("127.0.0.0", 24, 1, 1);
        assert_eq!(covering.algorithm, TcpAoAlgorithm::HmacSha256);
        assert!(!covering.is_current);
        assert!(!covering.is_rnext);
        let old = find_key("127.0.0.2", 32, 2, 2);
        assert_eq!(old.algorithm, TcpAoAlgorithm::HmacSha256);
        assert!(old.deprecated);
        assert!(!old.preferred);
        assert!(!old.is_current);
        assert!(!old.is_rnext);
        let selected = find_key("127.0.0.2", 32, 3, 3);
        assert_eq!(selected.algorithm, TcpAoAlgorithm::HmacSha256);
        assert!(selected.preferred);
        assert!(!selected.deprecated);
        assert!(selected.is_current);
        assert!(selected.is_rnext);
        let rendered = format!("{info:?}");
        assert!(!rendered.contains("kernel-receipt-covering-secret"));
        assert!(!rendered.contains("kernel-receipt-old-secret"));
        assert!(!rendered.contains("kernel-receipt-next-secret"));

        // Exercise the live connected-socket rotation path itself: complete
        // scratch normalization + INFO/GET_KEYS preflight, ADD_KEY, and final
        // INFO/GET_KEYS convergence without moving Current/RNext.
        let mut desired_static = static_config.clone();
        desired_static.0.push(TcpAoConfig {
            key: "kernel-receipt-live-successor".into(),
            send_id: 4,
            recv_id: 4,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        });
        let current_owners = [
            crate::socket_opts::TcpAoMktOwner {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "127.0.0.0".parse().unwrap(),
                prefix_len: 24,
                keyring: &covering_config,
            },
            crate::socket_opts::TcpAoMktOwner {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "127.0.0.2".parse().unwrap(),
                prefix_len: 32,
                keyring: &static_config,
            },
        ];
        let desired_owners = [
            crate::socket_opts::TcpAoMktOwner {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "127.0.0.0".parse().unwrap(),
                prefix_len: 24,
                keyring: &covering_config,
            },
            crate::socket_opts::TcpAoMktOwner {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "127.0.0.2".parse().unwrap(),
                prefix_len: 32,
                keyring: &desired_static,
            },
        ];
        let preflight = crate::socket_opts::preflight_tcp_ao_add_only(
            &accepted.stream,
            &current_owners,
            &desired_owners,
            Some("127.0.0.2".parse().unwrap()),
        )
        .unwrap();
        let rotated = crate::socket_opts::apply_tcp_ao_add_only(
            &accepted.stream,
            preflight,
            &desired_owners,
            Some("127.0.0.2".parse().unwrap()),
        )
        .unwrap()
        .expect("connected live mutation returns INFO");
        assert_eq!(rotated.keys.len(), 4);
        assert_eq!(rotated.current_key, 3);
        assert_eq!(rotated.rnext_key, 3);
        assert!(
            rotated
                .keys
                .iter()
                .any(|key| key.send_id == 4 && key.recv_id == 4)
        );

        // Select the newly installed static-exact successor on the accepted
        // socket while retaining the covering dynamic owner. The predecessor
        // remains non-deprecated through the one-shot peer-use proof; final
        // deprecation is an application-metadata-only commit afterward.
        let mut staged_static = desired_static.clone();
        staged_static.0[1].preferred = false;
        staged_static.0[1].deprecated = false;
        staged_static.0[2].preferred = true;
        let selected_owner = TcpAoSelectedOwner {
            owner: TcpAoListenerOwnerKind::Static,
            peer: "127.0.0.2".parse().unwrap(),
            prefix_len: 32,
        };
        let selection_owners = [
            crate::socket_opts::TcpAoMktOwner {
                owner: TcpAoListenerOwnerKind::Dynamic,
                peer: "127.0.0.0".parse().unwrap(),
                prefix_len: 24,
                keyring: &covering_config,
            },
            crate::socket_opts::TcpAoMktOwner {
                owner: TcpAoListenerOwnerKind::Static,
                peer: "127.0.0.2".parse().unwrap(),
                prefix_len: 32,
                keyring: &staged_static,
            },
        ];
        crate::socket_opts::seed_tcp_ao_noise(&accepted.stream, 1, 0);
        let selection_preflight = crate::socket_opts::preflight_tcp_ao_rnext(
            &accepted.stream,
            &selection_owners,
            selected_owner,
            "127.0.0.2".parse().unwrap(),
        )
        .unwrap();
        let selection = crate::socket_opts::apply_tcp_ao_rnext(
            &accepted.stream,
            &selection_preflight,
            selected_owner,
            "127.0.0.2".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(selection.snapshot.keys.len(), 4);
        assert_eq!(selection.snapshot.current_key, 3);
        assert_eq!(selection.snapshot.rnext_key, 4);
        assert_eq!(selection.snapshot.pkt_ao_required, 1);
        // Socket-wide failures during the wait must not turn a retryable
        // observation into a terminal error that resets the whole cohort.
        crate::socket_opts::seed_tcp_ao_noise(&accepted.stream, 2, 1);
        assert!(matches!(
            crate::socket_opts::observe_tcp_ao_successor(
                &accepted.stream,
                &selection_owners,
                selected_owner,
                selected_owner.peer,
                selection.successor_baseline,
            ),
            Err(crate::socket_opts::TcpAoSuccessorObservationError::AwaitingPeer(_))
        ));

        let client_successor = desired_static.0[2].clone();
        crate::socket_opts::set_tcp_ao_config(
            &signed,
            destination.ip(),
            32,
            &client_successor,
            crate::socket_opts::TcpAoSocketRole::Listener,
        )
        .unwrap();
        crate::socket_opts::set_tcp_ao_rnext(&signed, 4).unwrap();
        let std_signed: std::net::TcpStream = signed.into();
        std_signed.set_nonblocking(true).unwrap();
        let mut signed = TcpStream::from_std(std_signed).unwrap();

        // The first client packet carries RNext=4 so the server sends with
        // key 4. After receiving that response, the client sends one packet
        // authenticated with key 4, strictly increasing the server's target
        // key pkt_good counter beyond the pre-SET_RNEXT baseline.
        signed.write_all(b"request-successor").await.unwrap();
        let mut request = vec![0; b"request-successor".len()];
        tokio::time::timeout(
            Duration::from_secs(2),
            accepted.stream.read_exact(&mut request),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(request, b"request-successor");
        accepted
            .stream
            .write_all(b"server-uses-successor")
            .await
            .unwrap();
        let mut response = vec![0; b"server-uses-successor".len()];
        tokio::time::timeout(Duration::from_secs(2), signed.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, b"server-uses-successor");
        signed.write_all(b"verified-successor").await.unwrap();
        let mut verified = vec![0; b"verified-successor".len()];
        tokio::time::timeout(
            Duration::from_secs(2),
            accepted.stream.read_exact(&mut verified),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(verified, b"verified-successor");

        let observed = crate::socket_opts::observe_tcp_ao_successor(
            &accepted.stream,
            &selection_owners,
            selected_owner,
            "127.0.0.2".parse().unwrap(),
            selection.successor_baseline,
        )
        .unwrap_or_else(|error| panic!("successor observation failed: {error}"));
        assert_eq!(observed.current_key, 4);
        assert_eq!(observed.rnext_key, 4);
        assert_eq!(observed.keys.len(), 4);
        assert_eq!(
            observed
                .keys
                .iter()
                .map(|key| (key.peer, key.prefix_len, key.send_id, key.recv_id))
                .collect::<Vec<_>>(),
            vec![
                ("127.0.0.0".parse().unwrap(), 24, 1, 1),
                ("127.0.0.2".parse().unwrap(), 32, 2, 2),
                ("127.0.0.2".parse().unwrap(), 32, 3, 3),
                ("127.0.0.2".parse().unwrap(), 32, 4, 4),
            ]
        );
        assert_eq!(observed.pkt_bad, 0);
        assert_eq!(observed.pkt_key_not_found, 1);
        assert_eq!(observed.pkt_ao_required, 2);
        let predecessor = observed
            .keys
            .iter()
            .find(|key| key.send_id == 3 && key.recv_id == 3)
            .unwrap();
        assert!(!predecessor.is_rnext);
        assert!(!predecessor.deprecated);
        let successor = observed
            .keys
            .iter()
            .find(|key| key.send_id == 4 && key.recv_id == 4)
            .unwrap();
        assert!(successor.is_current);
        assert!(successor.is_rnext);
        assert!(
            successor.pkt_good > selection.successor_baseline.pkt_good,
            "successor traffic proof must be generation-relative"
        );
        let mut committed_static = staged_static.clone();
        committed_static.0[1].deprecated = true;
        assert!(
            committed_static.0[1].deprecated,
            "predecessor metadata becomes deprecated only after observation"
        );

        // A fresh connection with the right predecessor but wrong successor
        // material must fail selection, not wait indefinitely for adoption.
        let client_config = static_config.clone();
        let wrong = tokio::task::spawn_blocking(move || {
            connect_from(
                "127.0.0.2".parse().unwrap(),
                destination,
                Some(&client_config),
            )
        })
        .await
        .unwrap()
        .unwrap();
        let child = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let peer = child.peer_addr.ip();
        crate::socket_opts::set_tcp_ao_config(
            &socket2::SockRef::from(&child.stream),
            peer,
            32,
            &client_successor,
            crate::socket_opts::TcpAoSocketRole::Listener,
        )
        .unwrap();
        let proof = crate::socket_opts::preflight_tcp_ao_rnext(
            &child.stream,
            &selection_owners,
            selected_owner,
            peer,
        )
        .unwrap();
        let applied =
            crate::socket_opts::apply_tcp_ao_rnext(&child.stream, &proof, selected_owner, peer)
                .unwrap();
        let mut wrong_key = client_successor;
        wrong_key.key = "different-successor".into();
        crate::socket_opts::set_tcp_ao_config(
            &wrong,
            destination.ip(),
            32,
            &wrong_key,
            crate::socket_opts::TcpAoSocketRole::ActiveOpen,
        )
        .unwrap();
        assert_eq!(wrong.send(b"x").unwrap(), 1);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let info = crate::socket_opts::get_tcp_ao_info(&child.stream).unwrap();
                if info
                    .keys
                    .iter()
                    .any(|key| key.recv_id == 4 && key.pkt_bad > 0)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the kernel must attribute the mismatch to the successor");
        assert!(matches!(
            crate::socket_opts::observe_tcp_ao_successor(
                &child.stream,
                &selection_owners,
                selected_owner,
                peer,
                applied.successor_baseline,
            ),
            Err(crate::socket_opts::TcpAoSuccessorObservationError::Failed(error))
                if error.kind() == std::io::ErrorKind::PermissionDenied
        ));
        drop((wrong, child));

        let mut mismatched = static_config.clone();
        mismatched.0[1].key = "kernel-receipt-wrong-secret".into();
        let protected_mismatch = tokio::task::spawn_blocking(move || {
            connect_from("127.0.0.2".parse().unwrap(), destination, Some(&mismatched))
        })
        .await
        .unwrap();
        assert!(
            protected_mismatch.is_err(),
            "selected-key secret mismatch must fail closed"
        );

        let protected_unsigned = tokio::task::spawn_blocking(move || {
            connect_from("127.0.0.2".parse().unwrap(), destination, None)
        })
        .await
        .unwrap();
        assert!(protected_unsigned.is_err());

        let unprotected = tokio::task::spawn_blocking(move || {
            connect_from("127.0.1.2".parse().unwrap(), destination, None)
        })
        .await
        .unwrap()
        .unwrap();
        let accepted = tokio::time::timeout(Duration::from_secs(2), accept_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            accepted.peer_addr.ip(),
            "127.0.1.2".parse::<IpAddr>().unwrap()
        );
        assert!(accepted.tcp_ao_info.is_none());

        drop((signed, unprotected));
        task.abort();
    }

    /// Control commands (`replace_inbound_auth`) must still be served while
    /// the accept queue is full and one accepted connection is waiting; at
    /// most one accepted connection waits, and dropping the accept receiver
    /// while a connection is waiting ends the listener loop through
    /// `reserve_owned`.
    #[tokio::test(start_paused = true)]
    async fn listener_serves_control_commands_while_accept_queue_is_full() {
        use std::time::Duration;

        let (accept_tx, mut accept_rx) = mpsc::channel(1);
        let listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        let addr = listener.local_addrs()[0];
        let control = listener.tcp_ao_rotation_handle();
        let (pending_tx, mut pending_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(listener.run_with_test_hooks(ListenerTestHooks {
            on_pending: Some(pending_tx),
            accept_errors: std::collections::VecDeque::new(),
        }));

        // First connection fills the 1-slot accept channel; second parks in the
        // listener waiting for a slot. Wait until the listener explicitly
        // records c2 as pending before sending the control command.
        let c1 = TcpStream::connect(addr).await.unwrap();
        let c2 = TcpStream::connect(addr).await.unwrap();
        let waiting = tokio::time::timeout(Duration::from_secs(2), pending_rx.recv())
            .await
            .expect("second connection must park in pending_conn")
            .expect("pending channel open");
        assert_eq!(accept_rx.len(), 1, "first connection must fill accept_rx");
        assert_eq!(
            waiting,
            c2.local_addr().unwrap(),
            "second connection must be waiting in pending_conn before control command"
        );

        let started = tokio::time::Instant::now();
        let result = control.replace_inbound_auth(vec![], vec![], || {}).await;
        assert!(
            matches!(result, ReloadDispatch::Replied(Ok(()))),
            "replace_inbound_auth must succeed while accept queue is full: {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "control command must not stall behind a full accept queue: elapsed={:?}",
            started.elapsed()
        );

        // Draining delivers both accepted connections in order.
        let first = tokio::time::timeout(Duration::from_secs(1), accept_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(1), accept_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.peer_addr, c1.local_addr().unwrap());
        assert_eq!(second.peer_addr, c2.local_addr().unwrap());

        // Park one connection again and drop accept_rx while it waits:
        // reserve_owned returns Err and ends the loop cleanly.
        let c3 = TcpStream::connect(addr).await.unwrap();
        let c4 = TcpStream::connect(addr).await.unwrap();
        let waiting2 = tokio::time::timeout(Duration::from_secs(2), pending_rx.recv())
            .await
            .expect("fourth connection must park in pending_conn")
            .expect("pending channel open");
        assert_eq!(waiting2, c4.local_addr().unwrap());

        drop((c1, c2, c3, c4, accept_rx));
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("dropping accept_rx while a connection waits must end BgpListener::run")
            .unwrap();
    }

    /// Control commands must still be answered while the listener is parked in
    /// its accept-error (`ResourceExhausted`) backoff sleep, and accept must
    /// resume once the backoff expires.
    #[tokio::test(start_paused = true)]
    async fn listener_serves_control_commands_during_accept_backoff() {
        use std::time::Duration;

        let (accept_tx, mut accept_rx) = mpsc::channel(4);
        let listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        let addr = listener.local_addrs()[0];
        let control = listener.tcp_ao_rotation_handle();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let mut accept_errors = std::collections::VecDeque::new();
        accept_errors.push_back((
            std::io::Error::from_raw_os_error(libc::EMFILE),
            Some(entered_tx),
        ));
        let task = tokio::spawn(listener.run_with_test_hooks(ListenerTestHooks {
            on_pending: None,
            accept_errors,
        }));

        // Wait until the listener returns EMFILE and enters backoff_sleep.
        entered_rx.await.expect("injected EMFILE must run");
        tokio::task::yield_now().await;

        let started = tokio::time::Instant::now();
        let result = control.replace_inbound_auth(vec![], vec![], || {}).await;
        assert!(
            matches!(result, ReloadDispatch::Replied(Ok(()))),
            "replace_inbound_auth must succeed during accept backoff: {result:?}"
        );
        assert!(
            started.elapsed() < ACCEPT_BACKOFF_INITIAL,
            "control command must not wait for accept backoff ({:?}): elapsed={:?}",
            ACCEPT_BACKOFF_INITIAL,
            started.elapsed()
        );

        // Advance past the backoff window and confirm accept resumes.
        tokio::time::advance(ACCEPT_BACKOFF_INITIAL + Duration::from_millis(1)).await;
        let client = TcpStream::connect(addr).await.unwrap();
        let accepted = tokio::time::timeout(Duration::from_secs(1), accept_rx.recv())
            .await
            .expect("listener must resume accepting after backoff")
            .expect("accept channel open");
        assert_eq!(accepted.peer_addr, client.local_addr().unwrap());

        drop(client);
        task.abort();
    }

    /// A static neighbor without GTSM must not inherit the hop limit of a
    /// range that covers it, or its session would be dropped.
    #[test]
    fn ttl_security_uses_the_static_neighbor_then_the_longest_range() {
        let policy = |owner, peer: &str, prefix_len, hops| TtlSecurityListenerPolicy {
            owner,
            peer: peer.parse().unwrap(),
            prefix_len,
            hops: NonZeroU8::new(hops),
            vrf: None,
        };
        let policies = [
            policy(TcpAoListenerOwnerKind::Dynamic, "192.0.2.0", 24, 4),
            policy(TcpAoListenerOwnerKind::Dynamic, "192.0.2.16", 28, 2),
            policy(TcpAoListenerOwnerKind::Static, "192.0.2.9", 32, 0),
            policy(TcpAoListenerOwnerKind::Dynamic, "2001:db8::", 32, 3),
        ];
        for (peer, hops) in [
            ("192.0.2.20", 2),
            ("192.0.2.40", 4),
            ("192.0.2.9", 0),
            ("2001:db8::1", 3),
            ("198.51.100.1", 0),
        ] {
            assert_eq!(
                resolve_ttl_security(&policies, peer.parse().unwrap()),
                NonZeroU8::new(hops),
                "{peer}"
            );
        }
    }

    fn unbound_listener(tcp_ao_keys: Vec<TcpAoListenerKey>) -> BgpListener {
        let (accept_tx, _accept_rx) = mpsc::channel(1);
        BgpListener::from_sockets(
            Vec::new(),
            accept_tx,
            ListenerSocketOptions {
                tcp_ao_keys,
                ..ListenerSocketOptions::default()
            },
        )
    }

    /// One owner with two installed keys, and the generation that selects the
    /// second key and retires the first.
    fn tcp_ao_selection_generations() -> (TcpAoListenerKey, TcpAoListenerGeneration) {
        let mut current = tcp_ao_owner();
        let mut successor = current.config.0[0].clone();
        successor.key = "successor".into();
        successor.send_id = 11;
        successor.recv_id = 13;
        successor.preferred = false;
        current.config.0.push(successor);
        let mut desired = current.clone();
        desired.config.0[0].deprecated = true;
        desired.config.0[1].preferred = true;
        (
            current,
            TcpAoListenerGeneration::new(TcpAoRotationGeneration::new(2).unwrap(), vec![desired]),
        )
    }

    fn assert_refused<T: std::fmt::Debug>(result: std::io::Result<T>, reason: &str) {
        let error = result.expect_err(reason);
        assert!(error.to_string().contains(reason), "{reason}: {error}");
    }

    /// Passive sessions accept the old key until every session has used the
    /// new one, so the listener deprecates it only at the final step.
    #[test]
    fn selection_rotation_retires_the_old_key_only_when_finalized() {
        let (current, desired) = tcp_ao_selection_generations();
        let mut listener = unbound_listener(vec![current.clone()]);
        listener.previous_tcp_ao_generation = Some(TcpAoPreviousListenerGeneration {
            generation: TcpAoRotationGeneration::STARTUP,
            keys: TcpAoListenerKeyIndex::new(vec![current]),
        });
        let phase = |listener: &BgpListener| {
            let status = listener.rotation_status_tx.borrow().clone();
            (status.phase, status.applied, status.last_error)
        };

        listener.begin_selection_generation(&desired).unwrap();
        let keys = &listener.tcp_ao_keys.keys[0].config.0;
        assert!(keys[1].preferred && !keys[0].deprecated);
        assert!(listener.previous_tcp_ao_generation.is_none());
        assert_refused(
            listener.finalize_selection_generation(TcpAoRotationGeneration::STARTUP),
            "not the installed uncommitted generation",
        );
        listener
            .mark_awaiting_peer_generation(desired.generation, "waiting".into())
            .unwrap();
        assert_eq!(
            phase(&listener),
            (
                TcpAoRotationPhase::AwaitingPeer,
                TcpAoRotationGeneration::STARTUP,
                Some("waiting".into())
            )
        );

        listener
            .finalize_selection_generation(desired.generation)
            .unwrap();
        assert!(listener.tcp_ao_keys.keys[0].config.0[0].deprecated);
        assert_eq!(
            phase(&listener),
            (
                TcpAoRotationPhase::Selecting,
                TcpAoRotationGeneration::STARTUP,
                None
            )
        );
        listener
            .acknowledge_global_commit_generation(desired.generation)
            .unwrap();
        assert_eq!(
            phase(&listener),
            (TcpAoRotationPhase::Idle, desired.generation, None)
        );
        assert!(
            listener.pending_tcp_ao_generation.is_none(),
            "a retained generation would block the next rotation"
        );
        assert_refused(
            listener.mark_awaiting_peer_generation(desired.generation, "late".into()),
            "not the installed uncommitted selection",
        );
    }

    #[test]
    fn malformed_selection_and_deletion_generations_are_refused() {
        const FIRST: TcpAoRotationGeneration = TcpAoRotationGeneration::STARTUP;
        let next = TcpAoRotationGeneration::new(2).unwrap();
        let gap = TcpAoRotationGeneration::new(3).unwrap();

        let (current, desired) = tcp_ao_selection_generations();
        let current = [current];
        let edited = |edit: fn(&mut TcpAoKeyring)| {
            let mut keys = desired.keys.to_vec();
            edit(&mut keys[0].config);
            keys
        };
        let not_preferred = edited(|ring| ring.0[1].preferred = false);
        let redefined = edited(|ring| ring.0[0].send_id = 42);
        for (keys, generation, reason) in [
            (&*desired.keys, gap, "not the immediate applied successor"),
            (&[], next, "may not add, remove, move, or duplicate"),
            (&current, next, "does not select a successor"),
            (&not_preferred, next, "select an already-installed"),
        ] {
            assert_refused(
                plan_selection_listener_generation(&current, keys, FIRST, generation),
                reason,
            );
        }
        assert_refused(
            validate_selection_progress(&current, &redefined),
            "changed kernel MKT identity",
        );
        assert_refused(
            validate_selection_progress(&current, &[]),
            "may not add, remove, move, or duplicate",
        );

        let (current, desired) = tcp_ao_delete_generations();
        let current = [current];
        for (keys, generation, reason) in [
            (&*desired.keys, gap, "not the immediate applied successor"),
            (&current, next, "does not remove an MKT"),
        ] {
            assert_refused(
                plan_delete_listener_generation(&current, keys, FIRST, generation),
                reason,
            );
        }
    }

    /// A retry must carry the key list its first attempt was given. Otherwise
    /// the listener and the sessions could end on different keys.
    #[test]
    fn rotation_retries_refuse_a_changed_or_unknown_key_list() {
        const CHANGED: &str = "retry changed its immutable listener inventory";
        const UNKNOWN: &str = "retry lacks its retained listener generation";
        type Preflight = fn(&BgpListener, &TcpAoListenerGeneration) -> std::io::Result<()>;
        let selection: Preflight = BgpListener::preflight_selection_generation;
        let deletion: Preflight = BgpListener::preflight_delete_generation;
        for (name, (current, desired), preflight) in [
            ("selection", tcp_ao_selection_generations(), selection),
            ("deletion", tcp_ao_delete_generations(), deletion),
        ] {
            let mut changed = desired.clone();
            Arc::make_mut(&mut changed.keys)[0].config.0[0].key = "changed".into();
            let mut listener = unbound_listener(vec![current]);
            preflight(&listener, &desired).unwrap_or_else(|error| panic!("{name}: {error}"));

            listener.pending_tcp_ao_generation = Some(changed.clone());
            assert_refused(preflight(&listener, &desired), CHANGED);

            listener.tcp_ao_keys = TcpAoListenerKeyIndex::new(desired.keys.to_vec());
            assert_refused(preflight(&listener, &desired), CHANGED);

            listener.tcp_ao_generation = desired.generation;
            listener.pending_tcp_ao_generation = None;
            assert_refused(preflight(&listener, &desired), UNKNOWN);
        }
    }

    /// The failure phase tells the operator which rotation step to repeat.
    #[test]
    fn a_session_failure_is_reported_for_the_running_rotation_step() {
        let generation = TcpAoRotationGeneration::new(2).unwrap();
        let mut listener = unbound_listener(Vec::new());
        assert_refused(
            listener.mark_dependent_failure_generation(generation, "early".into()),
            "not the installed uncommitted generation",
        );
        assert_refused(
            listener.acknowledge_global_commit_generation(generation),
            "does not match installed listener generation",
        );

        listener.tcp_ao_generation = generation;
        for (phase, failed) in [
            (
                TcpAoRotationPhase::AwaitingPeer,
                TcpAoRotationPhase::SelectionFailed,
            ),
            (
                TcpAoRotationPhase::Deleting,
                TcpAoRotationPhase::DeleteFailed,
            ),
            (
                TcpAoRotationPhase::AddOnly,
                TcpAoRotationPhase::AddOnlyFailed,
            ),
        ] {
            listener
                .rotation_status_tx
                .send_modify(|status| status.phase = phase);
            // A repeated failure keeps the phase of the step.
            for _ in 0..2 {
                listener
                    .mark_dependent_failure_generation(generation, "session".into())
                    .unwrap();
                let status = listener.rotation_status_tx.borrow().clone();
                assert_eq!(status.phase, failed);
                assert_eq!(status.desired, generation);
                assert_eq!(status.applied, TcpAoRotationGeneration::STARTUP);
                assert_eq!(status.last_error.as_deref(), Some("session"));
            }
        }
    }

    /// One aborted connection ends nothing, and an unusable socket ends only
    /// its own family.
    #[tokio::test]
    async fn accept_errors_leave_the_remaining_listener_socket_serving() {
        let mut sockets = Vec::new();
        for _ in 0..2 {
            sockets.push(FamilyListener {
                is_v4: true,
                socket: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            });
        }
        let kept = sockets[1].socket.local_addr().unwrap();
        let (accept_tx, mut accept_rx) = mpsc::channel(1);
        let listener =
            BgpListener::from_sockets(sockets, accept_tx, ListenerSocketOptions::default());
        let error = |code| (std::io::Error::from_raw_os_error(code), None);
        let task = tokio::spawn(listener.run_with_test_hooks(ListenerTestHooks {
            on_pending: None,
            accept_errors: [error(libc::ECONNABORTED), error(libc::EBADF)].into(),
        }));
        let client = TcpStream::connect(kept).await.unwrap();
        let accepted = tokio::time::timeout(std::time::Duration::from_secs(10), accept_rx.recv())
            .await
            .expect("the usable socket keeps accepting")
            .expect("the accept loop still runs");
        assert_eq!(accepted.peer_addr, client.local_addr().unwrap());
        task.abort();
    }

    /// A connection from a protected peer without matching keys is closed,
    /// never handed on as an unprotected one.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_accept_without_its_tcp_ao_keys_is_closed() {
        use tokio::io::AsyncReadExt;

        let (accept_tx, mut accept_rx) = mpsc::channel(1);
        let mut listener = BgpListener::bind("127.0.0.1:0".parse().unwrap(), accept_tx)
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let mut key = tcp_ao_owner();
        key.peer = "127.0.0.1".parse().unwrap();
        listener.tcp_ao_keys = TcpAoListenerKeyIndex::new(vec![key]);
        let control = listener.tcp_ao_rotation_handle();
        let task = tokio::spawn(listener.run());
        let mut client = TcpStream::connect(addr).await.unwrap();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.read(&mut [0_u8; 1]),
        )
        .await
        .expect("the listener closes the connection");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        assert!(accept_rx.try_recv().is_err());
        assert!(
            matches!(
                control
                    .replace_inbound_auth(Vec::new(), Vec::new(), || {})
                    .await,
                ReloadDispatch::Replied(Ok(()))
            ),
            "the listener keeps running"
        );
        task.abort();
    }
}
