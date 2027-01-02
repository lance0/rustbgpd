//! Platform-specific socket options for BGP sessions.
//!
//! TCP MD5 authentication (RFC 2385) and GTSM / TTL security (RFC 5082)
//! require raw socket options that are only available on Linux. TCP-AO
//! (RFC 5925) uses the same boundary for `setsockopt` and `getsockopt`.
//!
//! This crate's `unsafe` blocks are isolated here because there is no safe Rust
//! API for `TCP_MD5SIG`, `IP_MINTTL`, or TCP-AO. See SECURITY.md for the full
//! project-wide unsafe-code posture.

use std::io;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::num::NonZeroU8;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::time::Duration;

use crate::config::{TCP_AO_MAX_INSPECT_KEYS, TcpAoAlgorithm};
#[cfg(target_os = "linux")]
use crate::config::{TcpAoConfig, TcpAoKeyring};
use socket2::Socket;
#[cfg(target_os = "linux")]
use zeroize::{Zeroize, Zeroizing};

/// The kernel's current index for an interface name (`if_nametoindex`), or
/// `None` when no interface has that name now (or the name is not a valid C
/// string).
pub(crate) fn interface_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: `name` is a valid NUL-terminated C string that outlives the
    // call; `if_nametoindex` only reads it and returns 0 on failure.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

/// DSCP CS6 (network control), the precedence `110` that RFC 4271 Appendix E
/// recommends for BGP connections. The two low bits belong to ECN: Linux
/// ignores them here and keeps its own for a TCP socket.
const NETWORK_CONTROL: u32 = 0xC0;

/// Mark the packets of a BGP socket as network control. `addr` selects the
/// socket's address family and names it in the log. A refusal changes only how
/// the network queues the packets, so the session goes on without it.
pub(crate) fn set_network_control(socket: &Socket, addr: SocketAddr) {
    let result = if addr.is_ipv4() {
        socket.set_tos_v4(NETWORK_CONTROL)
    } else {
        socket.set_tclass_v6(NETWORK_CONTROL)
    };
    if let Err(error) = result {
        tracing::debug!(%addr, %error, "could not set the network control traffic class (CS6)");
    }
}

/// Bind a BGP socket to a Linux VRF device: it then uses the routes of that
/// VRF and receives only what arrives there.
#[cfg(target_os = "linux")]
pub(crate) fn bind_to_vrf_device(socket: &Socket, device: &str) -> io::Result<()> {
    if device.is_empty() {
        // Linux would take an empty name as "no device": the global table.
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the name of the VRF device is empty",
        ));
    }
    socket.bind_device(Some(device.as_bytes())).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("failed to bind to VRF device {device:?}: {err}"),
        )
    })
}

/// The device `socket` is bound to, `None` without one.
#[cfg(target_os = "linux")]
pub(crate) fn bound_device(socket: &Socket) -> io::Result<Option<String>> {
    let device = socket.device()?;
    Ok(device.map(|name| String::from_utf8_lossy(&name).into_owned()))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn bound_device(_socket: &Socket) -> io::Result<Option<String>> {
    Ok(None)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn bind_to_vrf_device(_socket: &Socket, device: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("cannot bind to VRF device {device:?}: VRFs need Linux"),
    ))
}

/// Check an idle path without periodic BGP messages: six missed probes at a
/// ten-second interval expire a blackholed idle path after about two minutes.
/// Send-hold, not this option, bounds stalled writes.
#[cfg(target_os = "linux")]
pub(crate) fn arm_zero_hold_liveness(socket: &tokio::net::TcpStream) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10))
        .with_retries(6);
    socket.set_tcp_keepalive(&keepalive)
}

#[cfg(target_os = "linux")]
const TCP_MD5SIG_MAXKEYLEN: usize = 80;

fn validate_tcp_md5sig_key(password: &str) -> io::Result<()> {
    if password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MD5 password must not be empty",
        ));
    }
    Ok(())
}

/// Linux `tcp_md5sig`. The key buffer is populated only for the duration of
/// one `setsockopt` call and is scrubbed, together with its length, on drop.
#[cfg(target_os = "linux")]
#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "field names mirror the Linux tcp_md5sig ABI"
)]
struct TcpMd5Sig {
    tcpm_addr: libc::sockaddr_storage,
    tcpm_flags: u8,
    tcpm_prefixlen: u8,
    tcpm_keylen: u16,
    tcpm_ifindex: libc::c_int,
    tcpm_key: [u8; TCP_MD5SIG_MAXKEYLEN],
}

#[cfg(target_os = "linux")]
impl TcpMd5Sig {
    fn zeroed() -> Self {
        // SAFETY: this is a C UAPI record made entirely of integer/byte fields.
        unsafe { std::mem::zeroed() }
    }

    fn scrub(&mut self) {
        self.tcpm_key.zeroize();
        self.tcpm_keylen.zeroize();
    }
}

#[cfg(target_os = "linux")]
impl Drop for TcpMd5Sig {
    fn drop(&mut self) {
        self.scrub();
    }
}

/// `setsockopt` names from `include/uapi/linux/tcp.h`. `TCP_MD5SIG` keys one
/// exact peer address; `TCP_MD5SIG_EXT` (Linux >= 4.13) honors `tcpm_flags` /
/// `tcpm_prefixlen`, which is the only kernel form that can key a whole
/// dynamic-neighbor prefix on a listening socket.
#[cfg(target_os = "linux")]
const TCP_MD5SIG: libc::c_int = 14;
#[cfg(target_os = "linux")]
const TCP_MD5SIG_EXT: libc::c_int = 32;
#[cfg(target_os = "linux")]
const TCP_MD5SIG_FLAG_PREFIX: u8 = 0x1;

/// One `setsockopt(TCP_MD5SIG[_EXT])` call. An empty `key` deletes the
/// matching kernel MD5 key (that is the kernel's own deletion encoding).
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "Linux socket option ABI requires raw libc structs and socklen_t casts"
)]
fn tcp_md5sig_setsockopt(
    socket: &Socket,
    peer: SocketAddr,
    prefix_len: Option<u8>,
    key_bytes: &[u8],
) -> io::Result<()> {
    use std::mem;

    let peer_sa: socket2::SockAddr = peer.into();
    let mut sig = TcpMd5Sig::zeroed();

    // Copy the sockaddr into the struct
    let sa_bytes = peer_sa.as_ptr().cast::<u8>();
    let sa_len = peer_sa.len() as usize;
    let dst = (&raw mut sig.tcpm_addr).cast::<u8>();
    unsafe {
        std::ptr::copy_nonoverlapping(sa_bytes, dst, sa_len);
    }

    if key_bytes.len() > TCP_MD5SIG_MAXKEYLEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MD5 password exceeds 80 bytes",
        ));
    }
    // Safe: we checked key_bytes.len() <= 80, which fits in u16
    sig.tcpm_keylen = key_bytes.len() as u16;
    sig.tcpm_key[..key_bytes.len()].copy_from_slice(key_bytes);

    let optname = if let Some(prefix_len) = prefix_len {
        sig.tcpm_flags = TCP_MD5SIG_FLAG_PREFIX;
        sig.tcpm_prefixlen = prefix_len;
        TCP_MD5SIG_EXT
    } else {
        TCP_MD5SIG
    };

    let fd = socket.as_raw_fd();

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            optname,
            (&raw const sig).cast(),
            // Safe: size_of TcpMd5Sig is well under u32::MAX
            mem::size_of::<TcpMd5Sig>() as libc::socklen_t,
        )
    };

    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Set TCP MD5 signature on a socket for a specific peer.
///
/// This implements RFC 2385 by calling `setsockopt(TCP_MD5SIG)` on Linux.
/// The password is associated with a specific peer address.
///
/// # Errors
///
/// Returns the kernel `setsockopt` error, or `InvalidInput` when the
/// password is empty or exceeds the 80-byte kernel key limit.
#[cfg(target_os = "linux")]
pub fn set_tcp_md5sig(socket: &Socket, peer: SocketAddr, password: &str) -> io::Result<()> {
    validate_tcp_md5sig_key(password)?;
    tcp_md5sig_setsockopt(socket, peer, None, password.as_bytes())
}

/// Set a prefix-scoped TCP MD5 key (RFC 2385) covering every peer inside
/// `peer/prefix_len`, via `setsockopt(TCP_MD5SIG_EXT)` with
/// `TCP_MD5SIG_FLAG_PREFIX` (Linux >= 4.13). This is the listener-side form
/// used for dynamic-neighbor ranges: the kernel resolves overlapping keys by
/// longest prefix match, so an exact host key still wins over a range key.
///
/// # Errors
///
/// Returns the kernel `setsockopt` error (`ENOPROTOOPT` on kernels without
/// `TCP_MD5SIG_EXT`), or `InvalidInput` for an empty or oversized password.
#[cfg(target_os = "linux")]
pub fn set_tcp_md5sig_prefix(
    socket: &Socket,
    peer: IpAddr,
    prefix_len: u8,
    password: &str,
) -> io::Result<()> {
    validate_tcp_md5sig_key(password)?;
    tcp_md5sig_setsockopt(
        socket,
        SocketAddr::new(peer, 0),
        Some(prefix_len),
        password.as_bytes(),
    )
}

/// Remove the TCP MD5 key for `peer/prefix_len` from a socket. Host-length
/// selectors (`/32`, `/128`) delete through plain `TCP_MD5SIG`, matching how
/// they were installed. `ENOENT` (no such key) is treated as success so a
/// retried inventory replacement converges.
///
/// # Errors
///
/// Returns any kernel `setsockopt` error other than `ENOENT`.
#[cfg(target_os = "linux")]
pub fn remove_tcp_md5sig(socket: &Socket, peer: IpAddr, prefix_len: u8) -> io::Result<()> {
    let host_len = if peer.is_ipv4() { 32 } else { 128 };
    let prefix = (prefix_len < host_len).then_some(prefix_len);
    match tcp_md5sig_setsockopt(socket, SocketAddr::new(peer, 0), prefix, &[]) {
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        result => result,
    }
}

/// Stub for non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn set_tcp_md5sig(_socket: &Socket, _peer: SocketAddr, _password: &str) -> io::Result<()> {
    validate_tcp_md5sig_key(_password)?;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP MD5 authentication is only supported on Linux",
    ))
}

/// Stub for non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn set_tcp_md5sig_prefix(
    _socket: &Socket,
    _peer: std::net::IpAddr,
    _prefix_len: u8,
    _password: &str,
) -> io::Result<()> {
    validate_tcp_md5sig_key(_password)?;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP MD5 authentication is only supported on Linux",
    ))
}

/// Stub for non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn remove_tcp_md5sig(
    _socket: &Socket,
    _peer: std::net::IpAddr,
    _prefix_len: u8,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP MD5 authentication is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpAoSocketRole {
    ActiveOpen,
    Listener,
}

/// A single Linux TCP-AO Master Key Tuple for a peer address.
#[cfg(target_os = "linux")]
pub(crate) struct TcpAoKey<'a> {
    pub(crate) peer: IpAddr,
    pub(crate) scope_id: u32,
    pub(crate) prefix_len: u8,
    pub(crate) send_id: u8,
    pub(crate) recv_id: u8,
    pub(crate) algorithm: TcpAoAlgorithm,
    pub(crate) mac_len: u8,
    pub(crate) key: &'a [u8],
    pub(crate) set_current: bool,
    pub(crate) set_rnext: bool,
}

#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct TcpAoAdd {
    addr: libc::sockaddr_storage,
    alg_name: [u8; 64],
    ifindex: libc::c_int,
    flags: u32,
    reserved2: u16,
    prefix: u8,
    sndid: u8,
    rcvid: u8,
    maclen: u8,
    keyflags: u8,
    keylen: u8,
    key: [u8; 80],
}

/// Linux `tcp_ao_del`. Selection replacement fields deliberately remain
/// zero: rustbgpd never uses deletion to force Current or `RNext`.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct TcpAoDel {
    addr: libc::sockaddr_storage,
    ifindex: libc::c_int,
    flags: u32,
    reserved2: u16,
    prefix: u8,
    sndid: u8,
    rcvid: u8,
    current_key: u8,
    rnext: u8,
    keyflags: u8,
}

#[cfg(target_os = "linux")]
impl Drop for TcpAoAdd {
    fn drop(&mut self) {
        self.scrub();
    }
}

#[cfg(target_os = "linux")]
impl TcpAoAdd {
    fn scrub(&mut self) {
        self.alg_name.zeroize();
        self.key.zeroize();
        self.keylen.zeroize();
    }
}

#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct TcpAoInfoOpt {
    flags: u32,
    reserved2: u16,
    current_key: u8,
    rnext: u8,
    pkt_good: u64,
    pkt_bad: u64,
    pkt_key_not_found: u64,
    pkt_ao_required: u64,
    pkt_dropped_icmp: u64,
}

/// Linux `tcp_ao_getsockopt`. This raw type contains the MKT secret copied
/// back by the kernel, so it deliberately implements neither formatting nor
/// cloning and scrubs every secret-bearing byte on drop.
#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct TcpAoGetSockOpt {
    addr: libc::sockaddr_storage,
    alg_name: [u8; 64],
    key: [u8; 80],
    nkeys: u32,
    flags: u16,
    sndid: u8,
    rcvid: u8,
    prefix: u8,
    maclen: u8,
    keyflags: u8,
    keylen: u8,
    ifindex: libc::c_int,
    pkt_good: u64,
    pkt_bad: u64,
}

#[cfg(target_os = "linux")]
impl TcpAoGetSockOpt {
    fn zeroed() -> Self {
        // SAFETY: this is a C UAPI record made entirely of integer/byte fields.
        unsafe { std::mem::zeroed() }
    }
}

/// Secret-bearing, kernel-normalized MKT fields used only while reconciling
/// socket inventories. Selection flags and packet counters are intentionally
/// excluded: Linux may change those when a listener MKT is inherited by a
/// connected child, but the cryptographic identity must remain identical.
///
/// This type deliberately implements neither formatting nor cloning. Its
/// secret buffer is scrubbed when the short-lived reconciliation value drops.
#[cfg(target_os = "linux")]
struct TcpAoMktCore {
    send_id: u8,
    recv_id: u8,
    algorithm: TcpAoAlgorithm,
    mac_len: u8,
    key_flags: u8,
    vrf_ifindex: Option<u32>,
    // Heap-backed so moving a receipt relocates only the Vec pointer rather
    // than copying secret bytes through un-scrubbed stack locations.
    key: Zeroizing<Vec<u8>>,
}

#[cfg(target_os = "linux")]
struct TcpAoMktMetadata {
    owner: crate::listener::TcpAoListenerOwnerKind,
    peer: IpAddr,
    prefix_len: u8,
    preferred: bool,
    deprecated: bool,
}

/// One configured listener owner used to build an owned-union receipt.
#[cfg(target_os = "linux")]
pub(crate) struct TcpAoMktOwner<'a> {
    pub(crate) owner: crate::listener::TcpAoListenerOwnerKind,
    pub(crate) peer: IpAddr,
    pub(crate) prefix_len: u8,
    pub(crate) keyring: &'a TcpAoKeyring,
}

/// Opaque proof that a complete add-only inventory was normalized and
/// reconciled without mutating the target socket. Secret-bearing normalized
/// cores stay inside this module and are scrubbed on drop.
#[cfg(target_os = "linux")]
pub(crate) struct TcpAoAddOnlyPreflight {
    desired: TcpAoMktReceipt,
    present: Vec<bool>,
    selection: Option<TcpAoSelection>,
}

/// Opaque proof that successor selection targets one key in an exact,
/// unchanged owner-union inventory.
#[cfg(target_os = "linux")]
pub(crate) struct TcpAoRnextPreflight {
    desired: TcpAoMktReceipt,
    selected_index: usize,
    target_send_id: u8,
    target_recv_id: u8,
    target_algorithm: TcpAoAlgorithm,
}

#[cfg(target_os = "linux")]
struct TcpAoDeleteTarget {
    receipt_index: usize,
    command: TcpAoDel,
}

/// Opaque proof binding a delete attempt to one exact current inventory and
/// one exact survivor inventory. It is intentionally non-cloneable and
/// non-formatting; normalized key material remains inside its zeroizing
/// receipt until apply consumes the proof.
#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    reason = "opaque preflight proof is constructed and consumed only by live rotation"
)]
pub(crate) struct TcpAoDeletePreflight {
    current: TcpAoMktReceipt,
    survivor_indices: Vec<usize>,
    targets: Vec<TcpAoDeleteTarget>,
    selection: Option<TcpAoSelection>,
    connected_peer: Option<IpAddr>,
}

#[cfg(not(target_os = "linux"))]
#[allow(
    dead_code,
    reason = "non-Linux parity stub preserves the API; live deletion is Linux-only"
)]
pub(crate) struct TcpAoDeletePreflight;

#[cfg(not(target_os = "linux"))]
pub(crate) struct TcpAoRnextPreflight;

/// Counters on the exact successor MKT when selection starts. A socket
/// created for a pending selection starts at zero, before its first packet.
#[derive(Clone, Copy, Default)]
pub(crate) struct TcpAoSuccessorBaseline {
    #[cfg(target_os = "linux")]
    pub(crate) pkt_good: u64,
    #[cfg(target_os = "linux")]
    pub(crate) pkt_bad: u64,
}

/// Verified result of one nonblocking local `RNext` selection.
pub(crate) struct TcpAoRnextApplied {
    pub(crate) snapshot: TcpAoInfoSnapshot,
    pub(crate) successor_baseline: TcpAoSuccessorBaseline,
}

/// One-shot peer-convergence observation result.
pub(crate) enum TcpAoSuccessorObservationError {
    AwaitingPeer(String),
    Failed(io::Error),
}

impl std::fmt::Display for TcpAoSuccessorObservationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AwaitingPeer(error) => f.write_str(error),
            Self::Failed(error) => error.fmt(f),
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct TcpAoAddOnlyPreflight;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
struct TcpAoSelection {
    has_current: bool,
    current: u8,
    has_rnext: bool,
    rnext: u8,
}

/// A live add-only apply failure, annotated with whether target-socket
/// mutation may have begun. Callers must discard a connected stream whenever
/// `mutation_started` is true: a failed add or verification can leave an MKT
/// installed even though the generation did not commit.
pub(crate) struct TcpAoAddOnlyApplyError {
    error: io::Error,
    mutation_started: bool,
}

/// A live delete failure annotated with whether any `TCP_AO_DEL_KEY` syscall
/// may already have succeeded. The coordinator discards a connected stream
/// whenever mutation began rather than trusting a partially shrunk MKT
/// inventory.
pub(crate) struct TcpAoDeleteApplyError {
    error: io::Error,
    mutation_started: bool,
}

impl TcpAoDeleteApplyError {
    pub(crate) fn before_mutation(error: io::Error) -> Self {
        Self {
            error,
            mutation_started: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn after_mutation(error: io::Error) -> Self {
        Self {
            error,
            mutation_started: true,
        }
    }

    #[must_use]
    pub(crate) const fn mutation_started(&self) -> bool {
        self.mutation_started
    }

    pub(crate) fn into_inner(self) -> io::Error {
        self.error
    }
}

impl std::fmt::Display for TcpAoDeleteApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::fmt::Debug for TcpAoDeleteApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpAoDeleteApplyError")
            .field("error", &self.error)
            .field("mutation_started", &self.mutation_started)
            .finish()
    }
}

impl TcpAoAddOnlyApplyError {
    #[must_use]
    pub(crate) const fn mutation_started(&self) -> bool {
        self.mutation_started
    }

    pub(crate) fn into_inner(self) -> io::Error {
        self.error
    }
}

impl std::fmt::Display for TcpAoAddOnlyApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::fmt::Debug for TcpAoAddOnlyApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpAoAddOnlyApplyError")
            .field("error", &self.error)
            .field("mutation_started", &self.mutation_started)
            .finish()
    }
}

#[cfg(target_os = "linux")]
impl PartialEq for TcpAoMktCore {
    fn eq(&self, other: &Self) -> bool {
        self.send_id == other.send_id
            && self.recv_id == other.recv_id
            && self.algorithm == other.algorithm
            && self.mac_len == other.mac_len
            && self.key_flags == other.key_flags
            && self.vrf_ifindex == other.vrf_ifindex
            && tcp_ao_secret_eq(self.key.as_slice(), other.key.as_slice())
    }
}

#[cfg(target_os = "linux")]
impl Eq for TcpAoMktCore {}

/// A pre-connect MKT receipt. It is intentionally crate-private and cannot be
/// cloned or formatted, so key material cannot escape into session state or
/// logs. Active open retains it only across the connect syscall; passive open
/// obtains the equivalent listener receipt synchronously during accept.
#[cfg(target_os = "linux")]
pub(crate) struct TcpAoMktReceipt {
    cores: Vec<TcpAoMktCore>,
    metadata: Vec<TcpAoMktMetadata>,
}

/// Short-lived proof used to classify an accepted child against the complete
/// current listener inventory or its exact immediately previous inventory.
/// The previous mask is meaningful only while the listener retains the
/// adjacent generation that produced it.
#[cfg(target_os = "linux")]
pub(crate) struct TcpAoAcceptedGenerationReceipt {
    current: TcpAoMktReceipt,
    previous: Option<Vec<bool>>,
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct TcpAoAcceptedGenerationReceipt;

/// Exact generation relation proved from one accepted-child inventory read.
#[cfg(target_os = "linux")]
pub(crate) enum TcpAoAcceptedGeneration {
    Current(TcpAoInfoSnapshot),
    Previous(TcpAoInfoSnapshot),
}

#[cfg(not(target_os = "linux"))]
pub(crate) enum TcpAoAcceptedGeneration {
    Current(TcpAoInfoSnapshot),
    Previous(TcpAoInfoSnapshot),
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct TcpAoMktReceipt;

#[cfg(not(target_os = "linux"))]
pub(crate) struct TcpAoMktOwner<'a> {
    pub(crate) owner: crate::listener::TcpAoListenerOwnerKind,
    pub(crate) peer: std::net::IpAddr,
    pub(crate) prefix_len: u8,
    pub(crate) keyring: &'a crate::config::TcpAoKeyring,
}

#[cfg(target_os = "linux")]
impl Drop for TcpAoGetSockOpt {
    fn drop(&mut self) {
        self.scrub();
    }
}

#[cfg(target_os = "linux")]
impl TcpAoGetSockOpt {
    fn scrub(&mut self) {
        self.alg_name.zeroize();
        self.key.zeroize();
        self.keylen.zeroize();
    }
}

/// Redacted per-MKT Linux TCP-AO state. No key material, key length, or
/// key-derived identifier is retained in this projection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors independent Linux selection and local rollover flags"
)]
pub struct TcpAoKeyState {
    pub peer: std::net::IpAddr,
    pub prefix_len: u8,
    pub send_id: u8,
    pub recv_id: u8,
    pub algorithm: TcpAoAlgorithm,
    pub is_current: bool,
    pub is_rnext: bool,
    pub preferred: bool,
    pub deprecated: bool,
    /// VRF L3-master ifindex when Linux marks this MKT `TCP_AO_KEYF_IFINDEX`.
    /// This is not an IPv6 link-local scope ID.
    pub vrf_ifindex: Option<u32>,
    pub pkt_good: u64,
    pub pkt_bad: u64,
}

/// Runtime TCP-AO socket state returned by Linux `getsockopt(TCP_AO_INFO)`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors independent Linux TCP_AO_INFO flag bits"
)]
pub struct TcpAoInfoSnapshot {
    /// Whether Linux reports a valid current key ID.
    pub has_current_key: bool,
    /// Whether Linux reports a valid `RNext` key ID.
    pub has_rnext_key: bool,
    /// Whether the socket requires TCP-AO for matching packets.
    pub ao_required: bool,
    /// Whether incoming ICMPs are accepted for this TCP-AO socket.
    pub accept_icmps: bool,
    /// Current TCP-AO `KeyID`.
    pub current_key: u8,
    /// `RNext` TCP-AO `KeyID`.
    pub rnext_key: u8,
    /// Verified TCP-AO segments.
    pub pkt_good: u64,
    /// Segments that failed TCP-AO verification.
    pub pkt_bad: u64,
    /// Segments whose TCP-AO `KeyID` did not match an MKT.
    pub pkt_key_not_found: u64,
    /// Segments that were missing a required TCP-AO signature.
    pub pkt_ao_required: u64,
    /// ICMPs dropped by TCP-AO policy.
    pub pkt_dropped_icmp: u64,
    /// Ordered, redacted kernel MKT inventory for this socket.
    pub keys: Vec<TcpAoKeyState>,
}

/// Result of probing whether the running host supports Linux TCP-AO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpAoSupport {
    Supported,
    Unsupported,
    ProbeFailed(String),
}

#[cfg(target_os = "linux")]
const TCP_AO_ADD_KEY: libc::c_int = 38;
#[cfg(target_os = "linux")]
const TCP_AO_DEL_KEY: libc::c_int = 39;
#[cfg(target_os = "linux")]
const TCP_AO_INFO: libc::c_int = 40;
#[cfg(target_os = "linux")]
const TCP_AO_GET_KEYS: libc::c_int = 41;
#[cfg(target_os = "linux")]
const TCP_AO_MAXKEYLEN: usize = 80;
#[cfg(target_os = "linux")]
const TCP_AO_TARGET_BIG_ENDIAN: bool = cfg!(target_endian = "big");

/// Return the numeric mask for a bit in a Linux UAPI `u32` C bitfield word.
///
/// Linux big-endian C ABIs allocate the first declared bitfield from the most
/// significant bit; little-endian ABIs allocate it from the least significant
/// bit. The surrounding `repr(C)` records stay identical on both targets.
#[cfg(target_os = "linux")]
const fn tcp_ao_u32_bitfield_mask(index: u32, big_endian: bool) -> u32 {
    let shift = if big_endian {
        u32::BITS - 1 - index
    } else {
        index
    };
    1u32 << shift
}

/// Return the numeric mask for a bit in a Linux UAPI `u16` C bitfield word.
#[cfg(target_os = "linux")]
const fn tcp_ao_u16_bitfield_mask(index: u32, big_endian: bool) -> u16 {
    let shift = if big_endian {
        u16::BITS - 1 - index
    } else {
        index
    };
    1u16 << shift
}

#[cfg(target_os = "linux")]
const TCP_AO_ADD_SET_CURRENT: u32 = tcp_ao_u32_bitfield_mask(0, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_ADD_SET_RNEXT: u32 = tcp_ao_u32_bitfield_mask(1, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_DEL_ASYNC: u32 = tcp_ao_u32_bitfield_mask(2, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_INFO_SET_CURRENT: u32 = tcp_ao_u32_bitfield_mask(0, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_INFO_SET_RNEXT: u32 = tcp_ao_u32_bitfield_mask(1, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_INFO_AO_REQUIRED: u32 = tcp_ao_u32_bitfield_mask(2, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_INFO_SET_COUNTERS: u32 = tcp_ao_u32_bitfield_mask(3, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_INFO_ACCEPT_ICMPS: u32 = tcp_ao_u32_bitfield_mask(4, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_GET_IS_CURRENT: u16 = tcp_ao_u16_bitfield_mask(0, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_GET_IS_RNEXT: u16 = tcp_ao_u16_bitfield_mask(1, TCP_AO_TARGET_BIG_ENDIAN);
#[cfg(target_os = "linux")]
const TCP_AO_GET_ALL: u16 = tcp_ao_u16_bitfield_mask(2, TCP_AO_TARGET_BIG_ENDIAN);
// `keyflags` is an ordinary one-byte flag field, not a C bitfield word, so its
// numeric masks are endian-independent.
#[cfg(target_os = "linux")]
const TCP_AO_KEYF_IFINDEX: u8 = 1 << 0;
#[cfg(target_os = "linux")]
const TCP_AO_KEYF_EXCLUDE_OPT: u8 = 1 << 1;
#[cfg(target_os = "linux")]
const TCP_AO_KEY_QUERY_ATTEMPTS: usize = 3;

/// Add a TCP-AO key to a socket.
///
/// Active-open sockets install the selected key as both current and rnext so
/// the initial SYN is signed. Listener sockets and non-selected active-open
/// keyring entries install MKTs without current/rnext flags because Linux
/// rejects those flags on listening sockets and only one key may be selected.
///
/// Do not set `TCP_AO_INFO.ao_required` here. Linux treats peers matching an
/// MKT as TCP-AO candidates, while the global `ao_required` bit would require
/// TCP-AO from every inbound peer on rustbgpd's shared BGP listener, including
/// static neighbors that intentionally do not configure TCP-AO.
#[cfg(target_os = "linux")]
pub(crate) fn set_tcp_ao_config(
    socket: &Socket,
    peer: IpAddr,
    prefix_len: u8,
    config: &TcpAoConfig,
    role: TcpAoSocketRole,
) -> io::Result<()> {
    let key = tcp_ao_key_from_config(peer, prefix_len, config, role);
    set_tcp_ao_key(socket, &key)
}

#[cfg(target_os = "linux")]
fn tcp_ao_key_from_config(
    peer: IpAddr,
    prefix_len: u8,
    config: &TcpAoConfig,
    role: TcpAoSocketRole,
) -> TcpAoKey<'_> {
    TcpAoKey {
        peer,
        scope_id: 0,
        prefix_len,
        send_id: config.send_id,
        recv_id: config.recv_id,
        algorithm: config.algorithm,
        mac_len: 0,
        key: config.key.as_ref().as_bytes(),
        set_current: matches!(role, TcpAoSocketRole::ActiveOpen),
        set_rnext: matches!(role, TcpAoSocketRole::ActiveOpen),
    }
}

/// Stub for non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub(crate) fn set_tcp_ao_config(
    _socket: &Socket,
    _peer: std::net::IpAddr,
    _prefix_len: u8,
    _config: &crate::config::TcpAoConfig,
    _role: TcpAoSocketRole,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO authentication is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpAoSocketRole {
    ActiveOpen,
    Listener,
}

/// Add a TCP-AO key to a socket.
#[cfg(target_os = "linux")]
#[allow(
    dead_code,
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "TCP-AO key installation uses raw Linux socket-option ABI structs"
)]
pub(crate) fn set_tcp_ao_key(socket: &impl AsRawFd, key: &TcpAoKey<'_>) -> io::Result<()> {
    let add = build_tcp_ao_add(key)?;
    let fd = socket.as_raw_fd();

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_AO_ADD_KEY,
            std::ptr::from_ref(add.as_ref()).cast(),
            std::mem::size_of::<TcpAoAdd>() as libc::socklen_t,
        )
    };

    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn rotation_record_matches_owner(
    raw: &TcpAoGetSockOpt,
    peer: IpAddr,
    prefix_len: u8,
    connected_peer: Option<IpAddr>,
    config: &TcpAoConfig,
) -> io::Result<bool> {
    let state = decode_tcp_ao_key_state(raw)?;
    let connected_prefix = connected_peer.map(|peer| if peer.is_ipv4() { 32 } else { 128 });
    let selector_matches = (state.peer == peer && state.prefix_len == prefix_len)
        || connected_peer.is_some_and(|connected| {
            state.peer == connected && Some(state.prefix_len) == connected_prefix
        });
    Ok(selector_matches
        && state.send_id == config.send_id
        && state.recv_id == config.recv_id
        && state.algorithm == config.algorithm
        && state.vrf_ifindex.is_none()
        && raw.keyflags == 0)
}

#[cfg(target_os = "linux")]
fn matching_rotation_core(
    keys: &[TcpAoGetSockOpt],
    peer: IpAddr,
    prefix_len: u8,
    connected_peer: Option<IpAddr>,
    config: &TcpAoConfig,
) -> io::Result<Option<TcpAoMktCore>> {
    let mut matched = None;
    for raw in keys {
        if rotation_record_matches_owner(raw, peer, prefix_len, connected_peer, config)? {
            if matched.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TCP-AO kernel inventory contains duplicate rotation keys",
                ));
            }
            matched = Some(mkt_core(raw)?);
        }
    }
    Ok(matched)
}

#[cfg(target_os = "linux")]
fn normalized_config_core(
    peer: IpAddr,
    prefix_len: u8,
    config: &TcpAoConfig,
) -> io::Result<TcpAoMktCore> {
    let domain = if peer.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let scratch = Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    let key = tcp_ao_key_from_config(peer, prefix_len, config, TcpAoSocketRole::Listener);
    set_tcp_ao_key(&scratch, &key)?;
    let keys = get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(&scratch, entries))?;
    matching_rotation_core(&keys, peer, prefix_len, None, config)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO kernel did not return the normalized candidate key",
        )
    })
}

#[cfg(target_os = "linux")]
fn prefixes_overlap(left: IpAddr, left_len: u8, right: IpAddr, right_len: u8) -> bool {
    fn mask_v4(address: u32, prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            0
        } else {
            address & (u32::MAX << (32 - prefix_len))
        }
    }
    fn mask_v6(address: u128, prefix_len: u8) -> u128 {
        if prefix_len == 0 {
            0
        } else {
            address & (u128::MAX << (128 - prefix_len))
        }
    }

    let shared_len = left_len.min(right_len);
    match (left, right) {
        (IpAddr::V4(left), IpAddr::V4(right)) if shared_len <= 32 => {
            mask_v4(left.into(), shared_len) == mask_v4(right.into(), shared_len)
        }
        (IpAddr::V6(left), IpAddr::V6(right)) if shared_len <= 128 => {
            mask_v6(left.into(), shared_len) == mask_v6(right.into(), shared_len)
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn desired_add_only_receipt(
    owners: &[TcpAoMktOwner<'_>],
    connected_peer: Option<IpAddr>,
) -> io::Result<TcpAoMktReceipt> {
    let expected = owners
        .iter()
        .map(|owner| owner.keyring.0.len())
        .sum::<usize>();
    if expected > TCP_AO_MAX_INSPECT_KEYS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO desired inventory exceeds inspection capacity",
        ));
    }

    let flattened = owners
        .iter()
        .flat_map(|owner| {
            owner
                .keyring
                .iter()
                .map(move |config| (owner.peer, owner.prefix_len, config))
        })
        .collect::<Vec<_>>();
    for (index, (left_peer, left_prefix, left)) in flattened.iter().enumerate() {
        for (right_peer, right_prefix, right) in flattened.iter().skip(index + 1) {
            let selectors_overlap = connected_peer.is_some()
                || prefixes_overlap(*left_peer, *left_prefix, *right_peer, *right_prefix);
            if selectors_overlap && (left.send_id == right.send_id || left.recv_id == right.recv_id)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TCP-AO desired inventory has a directional KeyID collision on overlapping selectors",
                ));
            }
        }
    }

    let mut cores = Vec::with_capacity(expected);
    let mut metadata = Vec::with_capacity(expected);
    for owner in owners {
        for config in owner.keyring {
            cores.push(normalized_config_core(
                owner.peer,
                owner.prefix_len,
                config,
            )?);
            metadata.push(TcpAoMktMetadata {
                owner: owner.owner,
                peer: owner.peer,
                prefix_len: owner.prefix_len,
                preferred: config.preferred,
                deprecated: config.deprecated,
            });
        }
    }
    Ok(TcpAoMktReceipt { cores, metadata })
}

#[cfg(target_os = "linux")]
fn selection(info: &TcpAoInfoSnapshot) -> TcpAoSelection {
    TcpAoSelection {
        has_current: info.has_current_key,
        current: info.current_key,
        has_rnext: info.has_rnext_key,
        rnext: info.rnext_key,
    }
}

#[cfg(target_os = "linux")]
fn query_rotation_inventory(
    socket: &impl AsRawFd,
    connected_peer: Option<IpAddr>,
) -> io::Result<(Option<TcpAoInfoSnapshot>, Vec<TcpAoGetSockOpt>)> {
    if connected_peer.is_some() {
        let (info, keys) = get_tcp_ao_snapshot_with(
            || get_tcp_ao_info_only(socket),
            || get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(socket, entries)),
        )?;
        Ok((Some(info), keys))
    } else {
        Ok((
            None,
            get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(socket, entries))?,
        ))
    }
}

#[cfg(target_os = "linux")]
fn reconcile_add_only_subset(
    keys: &[TcpAoGetSockOpt],
    desired: &TcpAoMktReceipt,
    connected_peer: Option<IpAddr>,
) -> io::Result<Vec<bool>> {
    Ok(reconcile_receipt_records(keys, desired, connected_peer)?
        .into_iter()
        .map(|record| record.is_some())
        .collect())
}

#[cfg(target_os = "linux")]
fn reconcile_receipt_records(
    keys: &[TcpAoGetSockOpt],
    desired: &TcpAoMktReceipt,
    connected_peer: Option<IpAddr>,
) -> io::Result<Vec<Option<usize>>> {
    let mut matched_records = vec![None; desired.cores.len()];
    for (raw_index, raw) in keys.iter().enumerate() {
        let state = decode_tcp_ao_key_state(raw)?;
        let core = mkt_core(raw)?;
        let matches = desired
            .cores
            .iter()
            .zip(&desired.metadata)
            .enumerate()
            .filter(|(index, (candidate, metadata))| {
                matched_records[*index].is_none()
                    && match connected_peer {
                        Some(peer) => target_record_matches_receipt_entry(&state, peer, metadata),
                        None => {
                            state.peer == metadata.peer && state.prefix_len == metadata.prefix_len
                        }
                    }
                    && core == **candidate
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO target inventory contains a foreign, redefined, duplicate, or ambiguous MKT",
            ));
        }
        matched_records[matches[0]] = Some(raw_index);
    }
    Ok(matched_records)
}

#[cfg(target_os = "linux")]
fn require_current_subset(
    current: &[TcpAoMktOwner<'_>],
    desired: &[TcpAoMktOwner<'_>],
    present: &[bool],
) -> io::Result<()> {
    let desired_entries = desired
        .iter()
        .flat_map(|owner| {
            owner
                .keyring
                .iter()
                .map(move |config| (owner.peer, owner.prefix_len, config))
        })
        .collect::<Vec<_>>();
    for owner in current {
        for config in owner.keyring {
            let matches = desired_entries
                .iter()
                .enumerate()
                .filter(|(_, (peer, prefix_len, desired))| {
                    *peer == owner.peer
                        && *prefix_len == owner.prefix_len
                        && desired.send_id == config.send_id
                        && desired.recv_id == config.recv_id
                        && desired.algorithm == config.algorithm
                })
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            if matches.len() != 1 || !present[matches[0]] {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TCP-AO target inventory is missing or redefines a current-generation MKT",
                ));
            }
        }
    }
    Ok(())
}

/// Normalize every desired MKT and reconcile the complete target inventory
/// before the first live `setsockopt`. Existing target records must be an
/// exact cryptographic subset of the desired generation, and every current
/// record must already be present.
#[cfg(target_os = "linux")]
pub(crate) fn preflight_tcp_ao_add_only(
    socket: &impl AsRawFd,
    current: &[TcpAoMktOwner<'_>],
    desired: &[TcpAoMktOwner<'_>],
    connected_peer: Option<IpAddr>,
) -> io::Result<TcpAoAddOnlyPreflight> {
    let desired_receipt = desired_add_only_receipt(desired, connected_peer)?;
    let (info, keys) = query_rotation_inventory(socket, connected_peer)?;
    let present = reconcile_add_only_subset(&keys, &desired_receipt, connected_peer)?;
    require_current_subset(current, desired, &present)?;
    let selection = info.as_ref().map(selection);
    Ok(TcpAoAddOnlyPreflight {
        desired: desired_receipt,
        present,
        selection,
    })
}

#[cfg(target_os = "linux")]
fn apply_error(error: io::Error, mutation_started: bool) -> TcpAoAddOnlyApplyError {
    TcpAoAddOnlyApplyError {
        error,
        mutation_started,
    }
}

#[cfg(target_os = "linux")]
fn run_add_only_sequence<V, A>(
    present: &mut Vec<bool>,
    mut verify: V,
    mut add: A,
) -> Result<bool, TcpAoAddOnlyApplyError>
where
    V: FnMut() -> io::Result<Vec<bool>>,
    A: FnMut(usize) -> io::Result<()>,
{
    let mut mutation_started = false;
    *present = verify().map_err(|error| apply_error(error, false))?;
    for index in 0..present.len() {
        if present[index] {
            continue;
        }
        let before = verify().map_err(|error| apply_error(error, mutation_started))?;
        if before != *present {
            return Err(apply_error(
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "TCP-AO target inventory changed between add-only verification steps",
                ),
                mutation_started,
            ));
        }
        mutation_started = true;
        add(index).map_err(|error| apply_error(error, mutation_started))?;
        let after = verify().map_err(|error| apply_error(error, mutation_started))?;
        let mut expected = present.clone();
        expected[index] = true;
        if after != expected {
            return Err(apply_error(
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TCP-AO post-add inventory did not contain exactly the expected desired subset",
                ),
                mutation_started,
            ));
        }
        *present = after;
    }
    if present.iter().any(|present| !present) {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO add-only inventory did not converge",
            ),
            mutation_started,
        ));
    }
    let final_present = verify().map_err(|error| apply_error(error, mutation_started))?;
    if final_present != *present {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "TCP-AO target inventory changed after add-only convergence",
            ),
            mutation_started,
        ));
    }
    Ok(mutation_started)
}

/// Consume a complete preflight proof, revalidate it immediately before the
/// first mutation and around every add, and return the final connected-socket
/// snapshot when applicable.
#[cfg(target_os = "linux")]
pub(crate) fn apply_tcp_ao_add_only(
    socket: &impl AsRawFd,
    mut preflight: TcpAoAddOnlyPreflight,
    desired: &[TcpAoMktOwner<'_>],
    connected_peer: Option<IpAddr>,
) -> Result<Option<TcpAoInfoSnapshot>, TcpAoAddOnlyApplyError> {
    let configs = desired
        .iter()
        .flat_map(|owner| {
            owner
                .keyring
                .iter()
                .map(move |config| (owner.peer, owner.prefix_len, config))
        })
        .collect::<Vec<_>>();
    if configs.len() != preflight.desired.cores.len() {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP-AO apply inventory differs from its preflight proof",
            ),
            false,
        ));
    }
    for (index, (peer, prefix_len, config)) in configs.iter().enumerate() {
        let metadata = &preflight.desired.metadata[index];
        let normalized = normalized_config_core(*peer, *prefix_len, config)
            .map_err(|error| apply_error(error, false))?;
        if metadata.peer != *peer
            || metadata.prefix_len != *prefix_len
            || metadata.preferred != config.preferred
            || metadata.deprecated != config.deprecated
            || normalized != preflight.desired.cores[index]
        {
            return Err(apply_error(
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TCP-AO apply inventory differs from its normalized preflight proof",
                ),
                false,
            ));
        }
    }

    let desired_receipt = &preflight.desired;
    let expected_selection = preflight.selection;
    let verify = || -> io::Result<Vec<bool>> {
        let (info, keys) = query_rotation_inventory(socket, connected_peer)?;
        if info
            .as_ref()
            .map(selection)
            .zip(expected_selection)
            .is_some_and(|(actual, expected)| actual != expected)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO add-only generation changed Current/RNext selection",
            ));
        }
        reconcile_add_only_subset(&keys, desired_receipt, connected_peer)
    };
    // Exact desired additions made by a prior interrupted retry are safe; any
    // foreign or redefined record is rejected by `verify`.
    let mutation_started = run_add_only_sequence(&mut preflight.present, verify, |index| {
        let (peer, prefix_len, config) = configs[index];
        let key = tcp_ao_key_from_config(peer, prefix_len, config, TcpAoSocketRole::Listener);
        set_tcp_ao_key(socket, &key)
    })?;
    connected_peer
        .map(|peer| get_tcp_ao_info_for_receipt(socket, desired_receipt, peer))
        .transpose()
        .map_err(|error| apply_error(error, mutation_started))
}

#[cfg(target_os = "linux")]
fn delete_error(error: io::Error, mutation_started: bool) -> TcpAoDeleteApplyError {
    TcpAoDeleteApplyError {
        error,
        mutation_started,
    }
}

#[cfg(target_os = "linux")]
fn delete_metadata_eq(left: &TcpAoMktMetadata, right: &TcpAoMktMetadata) -> bool {
    left.owner == right.owner
        && left.peer == right.peer
        && left.prefix_len == right.prefix_len
        && left.preferred == right.preferred
        && left.deprecated == right.deprecated
}

/// Return the current-receipt indices retained by `desired`, preserving
/// declaration order and rejecting metadata edits disguised as deletion.
#[cfg(target_os = "linux")]
fn deletion_survivor_indices(
    current: &TcpAoMktReceipt,
    desired: &TcpAoMktReceipt,
) -> io::Result<Vec<usize>> {
    if desired.cores.is_empty() || desired.cores.len() >= current.cores.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO deletion requires a nonempty strict survivor inventory",
        ));
    }
    let mut survivors = Vec::with_capacity(desired.cores.len());
    for (desired_core, desired_metadata) in desired.cores.iter().zip(&desired.metadata) {
        let matches = current
            .cores
            .iter()
            .zip(&current.metadata)
            .enumerate()
            .filter(|(index, (current_core, current_metadata))| {
                !survivors.contains(index)
                    && *current_core == desired_core
                    && delete_metadata_eq(current_metadata, desired_metadata)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 || survivors.last().is_some_and(|last| *last >= matches[0]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP-AO survivor inventory reorders, redefines, duplicates, or adds an MKT",
            ));
        }
        survivors.push(matches[0]);
    }
    Ok(survivors)
}

#[cfg(target_os = "linux")]
fn build_tcp_ao_del(raw: &TcpAoGetSockOpt, listener: bool) -> io::Result<TcpAoDel> {
    decode_tcp_ao_key_state(raw)?;
    let mut command = TcpAoDel {
        // `sockaddr_storage` is a plain C value and contains no key material.
        addr: raw.addr,
        ifindex: raw.ifindex,
        flags: 0,
        reserved2: 0,
        prefix: raw.prefix,
        sndid: raw.sndid,
        rcvid: raw.rcvid,
        current_key: 0,
        rnext: 0,
        keyflags: raw.keyflags,
    };
    if listener {
        command.flags = TCP_AO_DEL_ASYNC;
    }
    Ok(command)
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "TCP-AO key deletion uses the raw Linux socket-option ABI"
)]
fn delete_tcp_ao_key(socket: &impl AsRawFd, command: &TcpAoDel) -> io::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_AO_DEL_KEY,
            std::ptr::from_ref(command).cast(),
            std::mem::size_of::<TcpAoDel>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn delete_inventory(
    socket: &impl AsRawFd,
    current: &TcpAoMktReceipt,
    connected_peer: Option<IpAddr>,
    expected_selection: Option<TcpAoSelection>,
) -> io::Result<(Vec<bool>, Vec<bool>)> {
    let (info, keys) = query_rotation_inventory(socket, connected_peer)?;
    if info
        .as_ref()
        .map(selection)
        .zip(expected_selection)
        .is_some_and(|(actual, expected)| actual != expected)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO deletion changed Current/RNext selection",
        ));
    }
    let records = reconcile_receipt_records(&keys, current, connected_peer)?;
    let mut selected = vec![false; records.len()];
    for (index, raw_index) in records.iter().enumerate() {
        if let Some(raw_index) = raw_index {
            selected[index] =
                keys[*raw_index].flags & (TCP_AO_GET_IS_CURRENT | TCP_AO_GET_IS_RNEXT) != 0;
        }
    }
    Ok((
        records.into_iter().map(|record| record.is_some()).collect(),
        selected,
    ))
}

/// Prove an exact current-to-survivor deletion without mutating the socket.
/// Connected targets use the selector returned by `GET_KEYS`, so inherited
/// covering-owner entries are deleted with the exact kernel-returned selector.
#[cfg(target_os = "linux")]
pub(crate) fn preflight_tcp_ao_delete(
    socket: &impl AsRawFd,
    current: &[TcpAoMktOwner<'_>],
    desired: &[TcpAoMktOwner<'_>],
    connected_peer: Option<IpAddr>,
) -> io::Result<TcpAoDeletePreflight> {
    let current_receipt = desired_add_only_receipt(current, connected_peer)?;
    let desired_receipt = desired_add_only_receipt(desired, connected_peer)?;
    let survivor_indices = deletion_survivor_indices(&current_receipt, &desired_receipt)?;
    let (info, keys) = query_rotation_inventory(socket, connected_peer)?;
    let records = reconcile_receipt_records(&keys, &current_receipt, connected_peer)?;
    if records.iter().any(Option::is_none) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO kernel inventory does not equal the declared current deletion inventory",
        ));
    }
    let mut targets = Vec::new();
    for (receipt_index, raw_index) in records.into_iter().enumerate() {
        if survivor_indices.contains(&receipt_index) {
            continue;
        }
        let raw = &keys[raw_index.expect("complete current inventory was checked")];
        if raw.flags & (TCP_AO_GET_IS_CURRENT | TCP_AO_GET_IS_RNEXT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to delete a TCP-AO Current or RNext MKT",
            ));
        }
        targets.push(TcpAoDeleteTarget {
            receipt_index,
            command: build_tcp_ao_del(raw, connected_peer.is_none())?,
        });
    }
    Ok(TcpAoDeletePreflight {
        current: current_receipt,
        survivor_indices,
        targets,
        selection: info.as_ref().map(selection),
        connected_peer,
    })
}

#[cfg(target_os = "linux")]
fn run_delete_sequence<V, D>(
    present: &mut Vec<bool>,
    survivor_mask: &[bool],
    target_indices: &[usize],
    mut verify: V,
    mut delete: D,
) -> Result<bool, TcpAoDeleteApplyError>
where
    V: FnMut() -> io::Result<(Vec<bool>, Vec<bool>)>,
    D: FnMut(usize) -> io::Result<()>,
{
    let mut mutation_started = false;
    let (initial, selected) = verify().map_err(|error| delete_error(error, false))?;
    if initial.iter().any(|entry| !entry) {
        return Err(delete_error(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO deletion did not begin from the exact current inventory",
            ),
            false,
        ));
    }
    *present = initial;
    for (target_position, receipt_index) in target_indices.iter().copied().enumerate() {
        if selected.get(receipt_index).copied().unwrap_or(true) {
            return Err(delete_error(
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to delete a TCP-AO Current or RNext MKT",
                ),
                mutation_started,
            ));
        }
        let (before, selected_now) =
            verify().map_err(|error| delete_error(error, mutation_started))?;
        if before != *present {
            return Err(delete_error(
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "TCP-AO target inventory changed between deletion steps",
                ),
                mutation_started,
            ));
        }
        if selected_now.get(receipt_index).copied().unwrap_or(true) {
            return Err(delete_error(
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to delete a TCP-AO Current or RNext MKT",
                ),
                mutation_started,
            ));
        }
        mutation_started = true;
        delete(target_position).map_err(|error| delete_error(error, true))?;
        let (after, _) = verify().map_err(|error| delete_error(error, true))?;
        let mut expected = present.clone();
        expected[receipt_index] = false;
        if after != expected {
            return Err(delete_error(
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TCP-AO post-delete inventory did not equal the expected survivor step",
                ),
                true,
            ));
        }
        *present = after;
    }
    let (final_present, _) = verify().map_err(|error| delete_error(error, mutation_started))?;
    if final_present != survivor_mask || final_present != *present {
        return Err(delete_error(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO deletion did not converge to the exact survivor inventory",
            ),
            mutation_started,
        ));
    }
    Ok(mutation_started)
}

/// Consume an exact deletion proof, revalidate Current/RNext immediately
/// before every syscall, and require the exact survivor inventory afterward.
#[cfg(target_os = "linux")]
pub(crate) fn apply_tcp_ao_delete(
    socket: &impl AsRawFd,
    preflight: TcpAoDeletePreflight,
    desired: &[TcpAoMktOwner<'_>],
) -> Result<Option<TcpAoInfoSnapshot>, TcpAoDeleteApplyError> {
    let TcpAoDeletePreflight {
        current,
        survivor_indices: preflight_survivors,
        targets,
        selection: expected_selection,
        connected_peer,
    } = preflight;
    let desired_receipt = desired_add_only_receipt(desired, connected_peer)
        .map_err(|error| delete_error(error, false))?;
    let survivor_indices = deletion_survivor_indices(&current, &desired_receipt)
        .map_err(|error| delete_error(error, false))?;
    if survivor_indices != preflight_survivors {
        return Err(delete_error(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP-AO apply survivor inventory differs from its preflight proof",
            ),
            false,
        ));
    }
    let survivor_mask = (0..current.cores.len())
        .map(|index| survivor_indices.contains(&index))
        .collect::<Vec<_>>();
    let target_indices = targets
        .iter()
        .map(|target| target.receipt_index)
        .collect::<Vec<_>>();
    let verify = || delete_inventory(socket, &current, connected_peer, expected_selection);
    let mut present = vec![true; current.cores.len()];
    let mutation_started = run_delete_sequence(
        &mut present,
        &survivor_mask,
        &target_indices,
        verify,
        |target_position| delete_tcp_ao_key(socket, &targets[target_position].command),
    )?;
    connected_peer
        .map(|peer| get_tcp_ao_info_for_receipt(socket, &desired_receipt, peer))
        .transpose()
        .map_err(|error| delete_error(error, mutation_started))
}

/// Inspect runtime TCP-AO socket state.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "TCP-AO inspection uses raw Linux getsockopt ABI structs"
)]
fn get_tcp_ao_info_only(socket: &impl AsRawFd) -> io::Result<TcpAoInfoSnapshot> {
    let mut info: TcpAoInfoOpt = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<TcpAoInfoOpt>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_AO_INFO,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };

    if ret < 0 {
        return Err(io::Error::last_os_error());
    }

    let returned_len = usize::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "TCP-AO info length does not fit usize",
        )
    })?;
    let expected_len = std::mem::size_of::<TcpAoInfoOpt>();
    if returned_len < expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("short TCP-AO info response: {returned_len} < {expected_len}"),
        ));
    }

    Ok(TcpAoInfoSnapshot::from_raw(&info))
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "TCP-AO key inventory uses the raw Linux getsockopt ABI"
)]
fn query_tcp_ao_keys(socket: &impl AsRawFd, entries: &mut [TcpAoGetSockOpt]) -> io::Result<usize> {
    let capacity = entries.len();
    let Some(first) = entries.first_mut() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty TCP-AO key dump buffer",
        ));
    };
    first.nkeys = u32::try_from(capacity).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO key dump capacity exceeds u32",
        )
    })?;
    first.flags = TCP_AO_GET_ALL;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<TcpAoGetSockOpt>())
        .expect("TCP-AO key record size fits socklen_t");
    let ret = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_AO_GET_KEYS,
            entries.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    let returned_len = usize::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "TCP-AO key record length does not fit usize",
        )
    })?;
    validate_tcp_ao_key_record_len(returned_len)?;
    usize::try_from(entries[0].nkeys).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "TCP-AO key count does not fit usize",
        )
    })
}

#[cfg(target_os = "linux")]
fn validate_tcp_ao_key_record_len(returned_len: usize) -> io::Result<()> {
    let known_len = std::mem::size_of::<TcpAoGetSockOpt>();
    if returned_len < known_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("short TCP-AO key record: {returned_len} < {known_len}"),
        ));
    }
    // Linux returns its current structure size for version negotiation. A
    // newer kernel may append fields; all fields consumed here are in the
    // known prefix and the input stride remains our userspace structure size.
    Ok(())
}

#[cfg(target_os = "linux")]
fn get_tcp_ao_keys_with<F>(mut query: F) -> io::Result<Vec<TcpAoGetSockOpt>>
where
    F: FnMut(&mut [TcpAoGetSockOpt]) -> io::Result<usize>,
{
    let mut capacity = 1;
    for _ in 0..TCP_AO_KEY_QUERY_ATTEMPTS {
        // Allocate the complete zero-only buffer before the syscall. Once the
        // kernel writes secrets, records remain stationary: retries drop this
        // Vec in place, and ordering is applied only to redacted projections.
        let mut raw = (0..capacity)
            .map(|_| TcpAoGetSockOpt::zeroed())
            .collect::<Vec<_>>();
        let matched = query(&mut raw)?;
        if matched > TCP_AO_MAX_INSPECT_KEYS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "TCP-AO key count {matched} exceeds safety limit {TCP_AO_MAX_INSPECT_KEYS}"
                ),
            ));
        }
        if matched > capacity {
            capacity = matched;
            continue;
        }
        raw.truncate(matched);
        for record in &raw {
            decode_tcp_ao_key_state(record)?;
        }
        return Ok(raw);
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "TCP-AO key inventory changed during bounded query",
    ))
}

#[cfg(target_os = "linux")]
fn decode_tcp_ao_key_state(raw: &TcpAoGetSockOpt) -> io::Result<TcpAoKeyState> {
    let peer = read_sockaddr(&raw.addr)?;
    let max_prefix = if peer.is_ipv4() { 32 } else { 128 };
    if raw.prefix > max_prefix {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP-AO key prefix",
        ));
    }
    let key_len = usize::from(raw.keylen);
    if key_len == 0 || key_len > TCP_AO_MAXKEYLEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP-AO key length",
        ));
    }
    let nul = raw
        .alg_name
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated TCP-AO algorithm name",
            )
        })?;
    let name = std::str::from_utf8(&raw.alg_name[..nul])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid TCP-AO algorithm name"))?;
    let canonical = if name == "cmac(aes)" {
        "cmac(aes128)"
    } else {
        name
    };
    let algorithm = TcpAoAlgorithm::from_linux_name(canonical)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown TCP-AO algorithm"))?;
    if raw.keyflags & !(TCP_AO_KEYF_IFINDEX | TCP_AO_KEYF_EXCLUDE_OPT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown TCP-AO key flags",
        ));
    }
    let vrf_ifindex = if raw.keyflags & TCP_AO_KEYF_IFINDEX != 0 {
        Some(u32::try_from(raw.ifindex).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid TCP-AO VRF ifindex")
        })?)
    } else {
        if raw.ifindex != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TCP-AO ifindex lacks TCP_AO_KEYF_IFINDEX",
            ));
        }
        None
    };
    Ok(TcpAoKeyState {
        peer,
        prefix_len: raw.prefix,
        send_id: raw.sndid,
        recv_id: raw.rcvid,
        algorithm,
        is_current: raw.flags & TCP_AO_GET_IS_CURRENT != 0,
        is_rnext: raw.flags & TCP_AO_GET_IS_RNEXT != 0,
        preferred: false,
        deprecated: false,
        vrf_ifindex,
        pkt_good: raw.pkt_good,
        pkt_bad: raw.pkt_bad,
    })
}

#[cfg(target_os = "linux")]
fn redacted_tcp_ao_keys(keys: &[TcpAoGetSockOpt]) -> io::Result<Vec<TcpAoKeyState>> {
    let mut states = keys
        .iter()
        .map(decode_tcp_ao_key_state)
        .collect::<io::Result<Vec<_>>>()?;
    states.sort_by_key(|key| (key.peer, key.prefix_len, key.send_id, key.recv_id));
    Ok(states)
}

#[cfg(target_os = "linux")]
fn tcp_ao_inventory_consistent(info: &TcpAoInfoSnapshot, keys: &[TcpAoGetSockOpt]) -> bool {
    let current = keys
        .iter()
        .filter(|key| key.flags & TCP_AO_GET_IS_CURRENT != 0)
        .collect::<Vec<_>>();
    let rnext = keys
        .iter()
        .filter(|key| key.flags & TCP_AO_GET_IS_RNEXT != 0)
        .collect::<Vec<_>>();
    (!info.has_current_key || (current.len() == 1 && current[0].sndid == info.current_key))
        && (!info.has_rnext_key || (rnext.len() == 1 && rnext[0].rcvid == info.rnext_key))
        && (info.has_current_key || current.is_empty())
        && (info.has_rnext_key || rnext.is_empty())
}

#[cfg(target_os = "linux")]
fn get_tcp_ao_snapshot_with<I, K>(
    mut info_query: I,
    mut key_query: K,
) -> io::Result<(TcpAoInfoSnapshot, Vec<TcpAoGetSockOpt>)>
where
    I: FnMut() -> io::Result<TcpAoInfoSnapshot>,
    K: FnMut() -> io::Result<Vec<TcpAoGetSockOpt>>,
{
    for _ in 0..TCP_AO_KEY_QUERY_ATTEMPTS {
        // Trailing INFO checks selection and supplies newer socket totals.
        // Rotation uses per-key counters as of GET_KEYS; INFO cannot reveal
        // a later failure on a particular key. A leading INFO read would
        // not rule out an ABA transition.
        let keys = key_query()?;
        let info = info_query()?;
        if tcp_ao_inventory_consistent(&info, &keys) {
            return Ok((info, keys));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "TCP-AO INFO and key inventory remained inconsistent",
    ))
}

/// Inspect socket-wide and per-key TCP-AO state as one all-or-none freshness
/// result. The two Linux syscalls are cross-checked and retried on a transition.
#[cfg(target_os = "linux")]
pub(crate) fn get_tcp_ao_info(socket: &impl AsRawFd) -> io::Result<TcpAoInfoSnapshot> {
    let (mut info, keys) = get_tcp_ao_snapshot_with(
        || get_tcp_ao_info_only(socket),
        || get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(socket, entries)),
    )?;
    info.keys = redacted_tcp_ao_keys(&keys)?;
    drop(keys);
    Ok(info)
}

#[cfg(target_os = "linux")]
fn mkt_core(raw: &TcpAoGetSockOpt) -> io::Result<TcpAoMktCore> {
    let state = decode_tcp_ao_key_state(raw)?;
    let key_len = usize::from(raw.keylen);
    Ok(TcpAoMktCore {
        send_id: state.send_id,
        recv_id: state.recv_id,
        algorithm: state.algorithm,
        mac_len: raw.maclen,
        key_flags: raw.keyflags,
        vrf_ifindex: state.vrf_ifindex,
        key: Zeroizing::new(raw.key[..key_len].to_vec()),
    })
}

#[cfg(target_os = "linux")]
fn raw_matches_owner(
    raw: &TcpAoGetSockOpt,
    peer: IpAddr,
    prefix_len: u8,
    config: &TcpAoConfig,
) -> io::Result<bool> {
    let state = decode_tcp_ao_key_state(raw)?;
    Ok(state.peer == peer
        && state.prefix_len == prefix_len
        && state.send_id == config.send_id
        && state.recv_id == config.recv_id
        // Compare the decoded canonical algorithm. Linux reports AES-CMAC as
        // `cmac(aes)` even though the add-key API accepts `cmac(aes128)`.
        && state.algorithm == config.algorithm
        && state.vrf_ifindex.is_none()
        && raw.keyflags == 0)
}

#[cfg(target_os = "linux")]
fn tcp_ao_secret_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    // Mirror the bearer-token comparison contract: include the length in the
    // accumulated difference and walk the longer input so neither the first
    // mismatching byte nor a length mismatch short-circuits comparison.
    let max_len = lhs.len().max(rhs.len());
    let mut diff = lhs.len() ^ rhs.len();
    for index in 0..max_len {
        let left = lhs.get(index).copied().unwrap_or(0);
        let right = rhs.get(index).copied().unwrap_or(0);
        diff |= usize::from(left ^ right);
    }
    diff == 0
}

#[cfg(target_os = "linux")]
fn keyring_receipt_from_raw_inventory(
    keys: &[TcpAoGetSockOpt],
    peer: IpAddr,
    prefix_len: u8,
    keyring: &TcpAoKeyring,
    exact_inventory: bool,
) -> io::Result<TcpAoMktReceipt> {
    let mut cores = Vec::with_capacity(keyring.0.len());
    let mut metadata = Vec::with_capacity(keyring.0.len());
    let mut used = vec![false; keys.len()];
    for config in keyring {
        let mut found = None;
        for (index, raw) in keys.iter().enumerate() {
            if !used[index] && raw_matches_owner(raw, peer, prefix_len, config)? {
                if found.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "TCP-AO kernel MKT inventory contains a duplicate configured key",
                    ));
                }
                found = Some(index);
            }
        }
        let index = found.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO kernel MKT inventory is missing a configured key",
            )
        })?;
        used[index] = true;
        cores.push(mkt_core(&keys[index])?);
        metadata.push(TcpAoMktMetadata {
            owner: crate::listener::TcpAoListenerOwnerKind::Static,
            peer,
            prefix_len,
            preferred: config.preferred,
            deprecated: config.deprecated,
        });
    }
    if exact_inventory && used.iter().any(|matched| !matched) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO kernel MKT inventory contains a foreign key",
        ));
    }
    Ok(TcpAoMktReceipt { cores, metadata })
}

#[cfg(target_os = "linux")]
fn owned_receipt_from_raw_inventory(
    keys: &[TcpAoGetSockOpt],
    owners: &[TcpAoMktOwner<'_>],
) -> io::Result<TcpAoMktReceipt> {
    let expected_len = owners.iter().map(|owner| owner.keyring.0.len()).sum();
    let mut cores = Vec::with_capacity(expected_len);
    let mut metadata = Vec::with_capacity(expected_len);
    let mut used = vec![false; keys.len()];
    for owner in owners {
        for config in owner.keyring {
            let mut found = None;
            for (index, raw) in keys.iter().enumerate() {
                if !used[index] && raw_matches_owner(raw, owner.peer, owner.prefix_len, config)? {
                    if found.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "TCP-AO listener inventory contains a duplicate owned key",
                        ));
                    }
                    found = Some(index);
                }
            }
            let index = found.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TCP-AO listener inventory is missing an owned key",
                )
            })?;
            used[index] = true;
            cores.push(mkt_core(&keys[index])?);
            metadata.push(TcpAoMktMetadata {
                owner: owner.owner,
                peer: owner.peer,
                prefix_len: owner.prefix_len,
                preferred: config.preferred,
                deprecated: config.deprecated,
            });
        }
    }
    Ok(TcpAoMktReceipt { cores, metadata })
}

/// Capture the kernel-normalized cryptographic identity of one configured
/// owner's keyring. The returned secret-bearing receipt must remain
/// short-lived.
#[cfg(target_os = "linux")]
pub(crate) fn capture_tcp_ao_keyring_receipt(
    socket: &impl AsRawFd,
    peer: IpAddr,
    prefix_len: u8,
    keyring: &TcpAoKeyring,
) -> io::Result<TcpAoMktReceipt> {
    let keys = get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(socket, entries))?;
    keyring_receipt_from_raw_inventory(&keys, peer, prefix_len, keyring, true)
}

/// Capture the complete current covering-owner receipt and, when the listener
/// can prove an adjacent predecessor, mark exactly the entries inherited by
/// that predecessor. `previous_key_counts` is aligned to `owners`; listener
/// code derives it with owner-kind-aware identity matching.
#[cfg(target_os = "linux")]
pub(crate) fn capture_tcp_ao_accepted_generation_receipt(
    socket: &impl AsRawFd,
    owners: &[TcpAoMktOwner<'_>],
    previous_key_counts: Option<&[usize]>,
) -> io::Result<TcpAoAcceptedGenerationReceipt> {
    let previous = previous_key_counts
        .map(|counts| {
            if counts.len() != owners.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TCP-AO previous listener inventory is not aligned to current owners",
                ));
            }
            let expected = owners
                .iter()
                .map(|owner| owner.keyring.0.len())
                .sum::<usize>();
            let mut mask = Vec::with_capacity(expected);
            for (owner, previous_count) in owners.iter().zip(counts) {
                if *previous_count > owner.keyring.0.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "TCP-AO previous listener keyring is not a current-keyring prefix",
                    ));
                }
                mask.extend((0..owner.keyring.0.len()).map(|index| index < *previous_count));
            }
            Ok(mask)
        })
        .transpose()?;
    let keys = get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(socket, entries))?;
    let current = owned_receipt_from_raw_inventory(&keys, owners)?;
    if previous
        .as_ref()
        .is_some_and(|mask| mask.len() != current.cores.len())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO previous listener inventory has an invalid receipt shape",
        ));
    }
    Ok(TcpAoAcceptedGenerationReceipt { current, previous })
}

/// Capture a complete listener-generation receipt. Unlike accepted-child
/// reconciliation (which asks for the covering-owner subset), generation
/// commit owns every listener MKT and therefore rejects any foreign record.
#[cfg(target_os = "linux")]
pub(crate) fn capture_tcp_ao_complete_owned_receipt(
    socket: &impl AsRawFd,
    owners: &[TcpAoMktOwner<'_>],
) -> io::Result<TcpAoMktReceipt> {
    let keys = get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(socket, entries))?;
    let expected = owners
        .iter()
        .map(|owner| owner.keyring.0.len())
        .sum::<usize>();
    if keys.len() != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO listener inventory contains keys outside the desired generation",
        ));
    }
    owned_receipt_from_raw_inventory(&keys, owners)
}

#[cfg(target_os = "linux")]
fn target_record_matches_receipt_entry(
    state: &TcpAoKeyState,
    connected_peer: IpAddr,
    metadata: &TcpAoMktMetadata,
) -> bool {
    let exact_prefix = if connected_peer.is_ipv4() { 32 } else { 128 };
    (state.peer == metadata.peer && state.prefix_len == metadata.prefix_len)
        || (state.peer == connected_peer && state.prefix_len == exact_prefix)
}

#[cfg(target_os = "linux")]
fn annotate_tcp_ao_receipt(
    info: &mut TcpAoInfoSnapshot,
    keys: &[TcpAoGetSockOpt],
    receipt: &TcpAoMktReceipt,
    connected_peer: IpAddr,
) -> io::Result<()> {
    annotate_tcp_ao_receipt_subset(info, keys, receipt, connected_peer, None)
}

#[cfg(target_os = "linux")]
fn annotate_tcp_ao_receipt_subset(
    info: &mut TcpAoInfoSnapshot,
    keys: &[TcpAoGetSockOpt],
    receipt: &TcpAoMktReceipt,
    connected_peer: IpAddr,
    expected: Option<&[bool]>,
) -> io::Result<()> {
    if expected.is_some_and(|mask| mask.len() != receipt.cores.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO accepted-generation receipt has an invalid mask shape",
        ));
    }
    let expected_entry = |index: usize| expected.is_none_or(|mask| mask[index]);
    let expected_len = expected.map_or(receipt.cores.len(), |mask| {
        mask.iter().filter(|included| **included).count()
    });
    let mut states = keys
        .iter()
        .map(decode_tcp_ao_key_state)
        .collect::<io::Result<Vec<_>>>()?;
    let mut matching = Vec::new();
    let mut expected_matched = vec![false; receipt.cores.len()];
    for (index, raw) in keys.iter().enumerate() {
        let core = mkt_core(raw)?;
        if let Some(expected_index) =
            receipt
                .cores
                .iter()
                .enumerate()
                .position(|(expected_index, expected)| {
                    expected_entry(expected_index)
                        && !expected_matched[expected_index]
                        && target_record_matches_receipt_entry(
                            &states[index],
                            connected_peer,
                            &receipt.metadata[expected_index],
                        )
                        && core == *expected
                })
        {
            expected_matched[expected_index] = true;
            matching.push((index, expected_index));
        }
    }
    // A connected socket must inherit exactly the complete expected-owned
    // keyring inventory. Missing, foreign, duplicated, or cryptographically
    // changed records all fail closed.
    if matching.len() != expected_len
        || keys.len() != expected_len
        || expected_matched
            .iter()
            .enumerate()
            .any(|(index, matched)| expected_entry(index) && !matched)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO connected-socket MKT inventory differs from its kernel-normalized source",
        ));
    }
    for (matched, expected) in matching {
        let metadata = &receipt.metadata[expected];
        states[matched].peer = metadata.peer;
        states[matched].prefix_len = metadata.prefix_len;
        states[matched].preferred = metadata.preferred;
        states[matched].deprecated = metadata.deprecated;
    }
    states.sort_by_key(|key| (key.peer, key.prefix_len, key.send_id, key.recv_id));
    info.keys = states;
    Ok(())
}

/// Read an accepted child once and classify only an exact current inventory or
/// an exact adjacent-previous inventory. Arbitrary prefixes, partial successor
/// applications, older generations, and foreign records all fail closed.
#[cfg(target_os = "linux")]
pub(crate) fn inspect_tcp_ao_accepted_generation(
    socket: &impl AsRawFd,
    receipt: &TcpAoAcceptedGenerationReceipt,
    connected_peer: IpAddr,
) -> io::Result<TcpAoAcceptedGeneration> {
    let (info, keys) = get_tcp_ao_snapshot_with(
        || get_tcp_ao_info_only(socket),
        || get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(socket, entries)),
    )?;
    if keys.len() == receipt.current.cores.len() {
        let mut current = info;
        annotate_tcp_ao_receipt(&mut current, &keys, &receipt.current, connected_peer)?;
        return Ok(TcpAoAcceptedGeneration::Current(current));
    }
    if let Some(previous) = receipt.previous.as_deref()
        && keys.len() == previous.iter().filter(|included| **included).count()
    {
        let mut previous_info = info;
        annotate_tcp_ao_receipt_subset(
            &mut previous_info,
            &keys,
            &receipt.current,
            connected_peer,
            Some(previous),
        )?;
        return Ok(TcpAoAcceptedGeneration::Previous(previous_info));
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "TCP-AO accepted socket matches neither current nor immediate previous listener inventory",
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn get_tcp_ao_info_for_accepted_generation_receipt(
    socket: &impl AsRawFd,
    receipt: &TcpAoAcceptedGenerationReceipt,
    connected_peer: IpAddr,
) -> io::Result<TcpAoInfoSnapshot> {
    get_tcp_ao_info_for_receipt(socket, &receipt.current, connected_peer)
}

/// Add only the current-generation suffix missing from an exact
/// adjacent-previous accepted child, then require one exact final inventory
/// and unchanged Current/RNext selection. The child is still exclusively
/// owned by the listener; callers must discard it on any error.
#[cfg(target_os = "linux")]
pub(crate) fn reconcile_tcp_ao_accepted_previous(
    socket: &impl AsRawFd,
    receipt: &TcpAoAcceptedGenerationReceipt,
    owners: &[TcpAoMktOwner<'_>],
    connected_peer: IpAddr,
    initial: &TcpAoInfoSnapshot,
) -> Result<TcpAoInfoSnapshot, TcpAoAddOnlyApplyError> {
    let Some(previous) = receipt.previous.as_deref() else {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP-AO accepted child has no adjacent previous-generation proof",
            ),
            false,
        ));
    };
    let configs = owners
        .iter()
        .flat_map(|owner| {
            owner
                .keyring
                .iter()
                .map(move |config| (owner.peer, owner.prefix_len, config))
        })
        .collect::<Vec<_>>();
    if configs.len() != receipt.current.cores.len() || previous.len() != configs.len() {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP-AO accepted-child repair inventory differs from its listener receipt",
            ),
            false,
        ));
    }
    let expected_selection = selection(initial);
    let mut mutation_started = false;
    for (index, (peer, prefix_len, config)) in configs.into_iter().enumerate() {
        if previous[index] {
            continue;
        }
        let metadata = &receipt.current.metadata[index];
        if metadata.peer != peer
            || metadata.prefix_len != prefix_len
            || metadata.preferred != config.preferred
            || metadata.deprecated != config.deprecated
        {
            return Err(apply_error(
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TCP-AO accepted-child repair metadata differs from its listener receipt",
                ),
                mutation_started,
            ));
        }
        mutation_started = true;
        let key = tcp_ao_key_from_config(peer, prefix_len, config, TcpAoSocketRole::Listener);
        set_tcp_ao_key(socket, &key).map_err(|error| apply_error(error, mutation_started))?;
    }
    let final_info = get_tcp_ao_info_for_receipt(socket, &receipt.current, connected_peer)
        .map_err(|error| apply_error(error, mutation_started))?;
    if selection(&final_info) != expected_selection {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO accepted-child repair changed Current/RNext selection",
            ),
            mutation_started,
        ));
    }
    Ok(final_info)
}

/// Reconcile a connected socket against a pre-connect/listener raw kernel MKT
/// receipt and return a redacted runtime snapshot. The receipt comparison is
/// unordered with respect to selection flags and counters; inventory and core
/// identity remain exact and fail closed.
#[cfg(target_os = "linux")]
pub(crate) fn get_tcp_ao_info_for_receipt(
    socket: &impl AsRawFd,
    receipt: &TcpAoMktReceipt,
    connected_peer: IpAddr,
) -> io::Result<TcpAoInfoSnapshot> {
    let (mut info, keys) = get_tcp_ao_snapshot_with(
        || get_tcp_ao_info_only(socket),
        || get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(socket, entries)),
    )?;
    annotate_tcp_ao_receipt(&mut info, &keys, receipt, connected_peer)?;
    Ok(info)
}

#[cfg(target_os = "linux")]
fn selected_owner_target<'a>(
    owners: &'a [TcpAoMktOwner<'_>],
    selected_owner: crate::listener::TcpAoSelectedOwner,
) -> io::Result<&'a TcpAoConfig> {
    let mut matching = owners.iter().filter(|owner| {
        owner.owner == selected_owner.owner
            && owner.peer == selected_owner.peer
            && owner.prefix_len == selected_owner.prefix_len
    });
    let owner = matching.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO selected owner is absent from the complete owner union",
        )
    })?;
    if matching.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO selected owner is duplicated in the complete owner union",
        ));
    }
    let target = owner.keyring.selected().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO selected owner has no selectable successor",
        )
    })?;
    if !target.preferred {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO live successor selection requires an explicitly preferred target",
        ));
    }
    Ok(target)
}

#[cfg(target_os = "linux")]
fn selected_key_state<'a>(
    info: &'a TcpAoInfoSnapshot,
    selected_owner: crate::listener::TcpAoSelectedOwner,
    target: &TcpAoConfig,
) -> io::Result<&'a TcpAoKeyState> {
    let mut matching = info.keys.iter().filter(|key| {
        key.peer == selected_owner.peer
            && key.prefix_len == selected_owner.prefix_len
            && key.send_id == target.send_id
            && key.recv_id == target.recv_id
            && key.algorithm == target.algorithm
    });
    let state = matching.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO selected successor is absent from the exact socket inventory",
        )
    })?;
    if matching.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO selected successor is duplicated in the exact socket inventory",
        ));
    }
    Ok(state)
}

#[cfg(target_os = "linux")]
fn current_key_is_installed(info: &TcpAoInfoSnapshot) -> bool {
    info.has_current_key
        && info
            .keys
            .iter()
            .filter(|key| key.is_current && key.send_id == info.current_key)
            .take(2)
            .count()
            == 1
}

#[cfg(target_os = "linux")]
pub(crate) fn check_successor_observation(
    info: &TcpAoInfoSnapshot,
    target_state: &TcpAoKeyState,
    target: &TcpAoConfig,
    baseline: TcpAoSuccessorBaseline,
) -> Result<(), TcpAoSuccessorObservationError> {
    if target_state.pkt_bad != baseline.pkt_bad {
        return Err(TcpAoSuccessorObservationError::Failed(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO successor authentication failure counter changed during selection",
        )));
    }
    if info.has_rnext_key
        && info.rnext_key == target.recv_id
        && target_state.is_rnext
        && info.has_current_key
        && info.current_key == target.send_id
        && target_state.is_current
        && target_state.pkt_good > baseline.pkt_good
    {
        return Ok(());
    }
    Err(TcpAoSuccessorObservationError::AwaitingPeer(format!(
        "TCP-AO successor observation is awaiting peer adoption: target_send_id={}, target_recv_id={}, current_key={}, rnext_key={}, successor_pkt_good={}, baseline={}",
        target.send_id,
        target.recv_id,
        info.current_key,
        info.rnext_key,
        target_state.pkt_good,
        baseline.pkt_good,
    )))
}

/// Reconcile the exact unchanged inventory and prove one explicit owner/key
/// target before any `TCP_AO_INFO` mutation.
#[cfg(target_os = "linux")]
pub(crate) fn preflight_tcp_ao_rnext(
    socket: &impl AsRawFd,
    owners: &[TcpAoMktOwner<'_>],
    selected_owner: crate::listener::TcpAoSelectedOwner,
    connected_peer: IpAddr,
) -> io::Result<TcpAoRnextPreflight> {
    let target = selected_owner_target(owners, selected_owner)?;
    let desired = desired_add_only_receipt(owners, Some(connected_peer))?;
    let info = get_tcp_ao_info_for_receipt(socket, &desired, connected_peer)?;
    let _ = selected_key_state(&info, selected_owner, target)?;
    if !current_key_is_installed(&info) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP-AO Current does not identify exactly one installed MKT",
        ));
    }
    let selected_indices = desired
        .metadata
        .iter()
        .enumerate()
        .filter(|(_, metadata)| {
            metadata.owner == selected_owner.owner
                && metadata.peer == selected_owner.peer
                && metadata.prefix_len == selected_owner.prefix_len
        })
        .filter_map(|(index, _)| {
            let core = &desired.cores[index];
            (core.send_id == target.send_id
                && core.recv_id == target.recv_id
                && core.algorithm == target.algorithm)
                .then_some(index)
        })
        .collect::<Vec<_>>();
    if selected_indices.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO selected successor is not unique in its explicit owner keyring",
        ));
    }
    Ok(TcpAoRnextPreflight {
        desired,
        selected_index: selected_indices[0],
        target_send_id: target.send_id,
        target_recv_id: target.recv_id,
        target_algorithm: target.algorithm,
    })
}

/// Set only `RNext`, then verify the exact inventory, selected target, installed
/// Current, and unchanged successor failure count in the trailing snapshot.
#[cfg(target_os = "linux")]
pub(crate) fn apply_tcp_ao_rnext(
    socket: &impl AsRawFd,
    preflight: &TcpAoRnextPreflight,
    selected_owner: crate::listener::TcpAoSelectedOwner,
    connected_peer: IpAddr,
) -> Result<TcpAoRnextApplied, TcpAoAddOnlyApplyError> {
    let before = get_tcp_ao_info_for_receipt(socket, &preflight.desired, connected_peer)
        .map_err(|error| apply_error(error, false))?;
    let metadata = &preflight.desired.metadata[preflight.selected_index];
    if metadata.owner != selected_owner.owner
        || metadata.peer != selected_owner.peer
        || metadata.prefix_len != selected_owner.prefix_len
    {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP-AO selected owner differs from its preflight proof",
            ),
            false,
        ));
    }
    let matches_target = |key: &&TcpAoKeyState| {
        key.peer == selected_owner.peer
            && key.prefix_len == selected_owner.prefix_len
            && key.send_id == preflight.target_send_id
            && key.recv_id == preflight.target_recv_id
            && key.algorithm == preflight.target_algorithm
    };
    let successor = before.keys.iter().find(matches_target).ok_or_else(|| {
        apply_error(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO selected successor disappeared before RNext mutation",
            ),
            false,
        )
    })?;
    let baseline = TcpAoSuccessorBaseline {
        pkt_good: successor.pkt_good,
        pkt_bad: successor.pkt_bad,
    };
    if !current_key_is_installed(&before) {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO selection precondition has invalid Current",
            ),
            false,
        ));
    }

    set_tcp_ao_rnext(socket, preflight.target_recv_id).map_err(|error| apply_error(error, true))?;
    let after = get_tcp_ao_info_for_receipt(socket, &preflight.desired, connected_peer)
        .map_err(|error| apply_error(error, true))?;
    let mut targets = after.keys.iter().filter(matches_target);
    if !after.has_rnext_key
        || after.rnext_key != preflight.target_recv_id
        || !targets
            .next()
            .is_some_and(|key| key.is_rnext && key.pkt_bad == baseline.pkt_bad)
        || targets.next().is_some()
        || !current_key_is_installed(&after)
    {
        return Err(apply_error(
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TCP-AO post-selection state lacks exact target RNext, installed Current, or unchanged successor failure count",
            ),
            true,
        ));
    }
    Ok(TcpAoRnextApplied {
        snapshot: after,
        successor_baseline: baseline,
    })
}

/// Observe peer-driven successor adoption once. `AwaitingPeer` is a normal,
/// retryable result for a later SIGHUP; all inventory/counter failures are
/// terminal for this attempt.
#[cfg(target_os = "linux")]
pub(crate) fn observe_tcp_ao_successor(
    socket: &impl AsRawFd,
    owners: &[TcpAoMktOwner<'_>],
    selected_owner: crate::listener::TcpAoSelectedOwner,
    connected_peer: IpAddr,
    baseline: TcpAoSuccessorBaseline,
) -> Result<TcpAoInfoSnapshot, TcpAoSuccessorObservationError> {
    let target = selected_owner_target(owners, selected_owner)
        .map_err(TcpAoSuccessorObservationError::Failed)?;
    let desired = desired_add_only_receipt(owners, Some(connected_peer))
        .map_err(TcpAoSuccessorObservationError::Failed)?;
    let info = get_tcp_ao_info_for_receipt(socket, &desired, connected_peer)
        .map_err(TcpAoSuccessorObservationError::Failed)?;
    let target_state = selected_key_state(&info, selected_owner, target)
        .map_err(TcpAoSuccessorObservationError::Failed)?;
    check_successor_observation(&info, target_state, target, baseline)?;
    Ok(info)
}

/// Select only `RNext` on an accepted child. `Current` is peer-selected by the
/// authenticated handshake and must never be overwritten by the passive side.
#[cfg(target_os = "linux")]
pub(crate) fn set_tcp_ao_rnext(socket: &impl AsRawFd, recv_id: u8) -> io::Result<()> {
    // Linux assigns ao_required and accept_icmps on every TCP_AO_INFO set,
    // even when only SET_RNEXT is requested. Preserve both settings with a
    // deliberate read-modify-write, while constructing a fresh setter so the
    // getter's Current/RNext presence bits can never force Current or counters.
    let current = get_tcp_ao_info_only(socket)?;
    set_tcp_ao_info(socket, &tcp_ao_rnext_update(recv_id, &current))
}

// Reproduce socket-wide noise on an established test connection without
// changing its selection or relying on the timing of a stray segment.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn seed_tcp_ao_noise(socket: &impl AsRawFd, unsigned: u64, unknown: u64) {
    let current = get_tcp_ao_info_only(socket).unwrap();
    let mut info = tcp_ao_rnext_update(current.rnext_key, &current);
    info.flags = (info.flags & !TCP_AO_INFO_SET_RNEXT) | TCP_AO_INFO_SET_COUNTERS;
    info.rnext = 0;
    info.pkt_good = current.pkt_good;
    info.pkt_ao_required = unsigned;
    info.pkt_key_not_found = unknown;
    set_tcp_ao_info(socket, &info).unwrap();
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "TCP-AO RNext selection uses the raw Linux TCP_AO_INFO ABI"
)]
fn set_tcp_ao_info(socket: &impl AsRawFd, info: &TcpAoInfoOpt) -> io::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_AO_INFO,
            std::ptr::from_ref(info).cast(),
            std::mem::size_of::<TcpAoInfoOpt>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn tcp_ao_rnext_update(recv_id: u8, current: &TcpAoInfoSnapshot) -> TcpAoInfoOpt {
    let mut flags = TCP_AO_INFO_SET_RNEXT;
    if current.ao_required {
        flags |= TCP_AO_INFO_AO_REQUIRED;
    }
    if current.accept_icmps {
        flags |= TCP_AO_INFO_ACCEPT_ICMPS;
    }
    debug_assert_eq!(flags & TCP_AO_INFO_SET_CURRENT, 0);
    debug_assert_eq!(flags & TCP_AO_INFO_SET_COUNTERS, 0);
    TcpAoInfoOpt {
        flags,
        reserved2: 0,
        current_key: 0,
        rnext: recv_id,
        pkt_good: 0,
        pkt_bad: 0,
        pkt_key_not_found: 0,
        pkt_ao_required: 0,
        pkt_dropped_icmp: 0,
    }
}

/// Inspect runtime TCP-AO socket state.
#[cfg(not(target_os = "linux"))]
pub(crate) fn get_tcp_ao_info<T>(_socket: &T) -> io::Result<TcpAoInfoSnapshot> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO inspection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn capture_tcp_ao_keyring_receipt<T>(
    _socket: &T,
    _peer: std::net::IpAddr,
    _prefix_len: u8,
    _keyring: &crate::config::TcpAoKeyring,
) -> io::Result<TcpAoMktReceipt> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO inspection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn capture_tcp_ao_accepted_generation_receipt<T>(
    _socket: &T,
    owners: &[TcpAoMktOwner<'_>],
    previous_key_counts: Option<&[usize]>,
) -> io::Result<TcpAoAcceptedGenerationReceipt> {
    for owner in owners {
        let _ = (owner.peer, owner.prefix_len, owner.keyring);
    }
    let _ = previous_key_counts;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO inspection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn capture_tcp_ao_complete_owned_receipt<T>(
    _socket: &T,
    owners: &[TcpAoMktOwner<'_>],
) -> io::Result<TcpAoMktReceipt> {
    for owner in owners {
        let _ = (owner.peer, owner.prefix_len, owner.keyring);
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO inspection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn get_tcp_ao_info_for_receipt<T>(
    _socket: &T,
    _receipt: &TcpAoMktReceipt,
    _connected_peer: std::net::IpAddr,
) -> io::Result<TcpAoInfoSnapshot> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO inspection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn inspect_tcp_ao_accepted_generation<T>(
    _socket: &T,
    _receipt: &TcpAoAcceptedGenerationReceipt,
    _connected_peer: std::net::IpAddr,
) -> io::Result<TcpAoAcceptedGeneration> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO inspection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn get_tcp_ao_info_for_accepted_generation_receipt<T>(
    _socket: &T,
    _receipt: &TcpAoAcceptedGenerationReceipt,
    _connected_peer: std::net::IpAddr,
) -> io::Result<TcpAoInfoSnapshot> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO inspection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn reconcile_tcp_ao_accepted_previous<T>(
    _socket: &T,
    _receipt: &TcpAoAcceptedGenerationReceipt,
    owners: &[TcpAoMktOwner<'_>],
    _connected_peer: std::net::IpAddr,
    _initial: &TcpAoInfoSnapshot,
) -> Result<TcpAoInfoSnapshot, TcpAoAddOnlyApplyError> {
    for owner in owners {
        let _ = (owner.peer, owner.prefix_len, owner.keyring);
    }
    Err(TcpAoAddOnlyApplyError {
        error: io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP-AO inspection is only supported on Linux",
        ),
        mutation_started: false,
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn set_tcp_ao_rnext<T>(_socket: &T, _recv_id: u8) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO RNext selection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn preflight_tcp_ao_rnext<T>(
    _socket: &T,
    owners: &[TcpAoMktOwner<'_>],
    _selected_owner: crate::listener::TcpAoSelectedOwner,
    _connected_peer: std::net::IpAddr,
) -> io::Result<TcpAoRnextPreflight> {
    for owner in owners {
        let _ = (owner.owner, owner.peer, owner.prefix_len, owner.keyring);
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO RNext selection is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_tcp_ao_rnext<T>(
    _socket: &T,
    _preflight: &TcpAoRnextPreflight,
    _selected_owner: crate::listener::TcpAoSelectedOwner,
    _connected_peer: std::net::IpAddr,
) -> Result<TcpAoRnextApplied, TcpAoAddOnlyApplyError> {
    Err(TcpAoAddOnlyApplyError {
        error: io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP-AO RNext selection is only supported on Linux",
        ),
        mutation_started: false,
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn observe_tcp_ao_successor<T>(
    _socket: &T,
    owners: &[TcpAoMktOwner<'_>],
    _selected_owner: crate::listener::TcpAoSelectedOwner,
    _connected_peer: std::net::IpAddr,
    _baseline: TcpAoSuccessorBaseline,
) -> Result<TcpAoInfoSnapshot, TcpAoSuccessorObservationError> {
    for owner in owners {
        let _ = (owner.owner, owner.peer, owner.prefix_len, owner.keyring);
    }
    Err(TcpAoSuccessorObservationError::Failed(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO successor observation is only supported on Linux",
    )))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn preflight_tcp_ao_add_only<T>(
    _socket: &T,
    current: &[TcpAoMktOwner<'_>],
    desired: &[TcpAoMktOwner<'_>],
    _connected_peer: Option<std::net::IpAddr>,
) -> io::Result<TcpAoAddOnlyPreflight> {
    for owner in current.iter().chain(desired) {
        let _ = (owner.peer, owner.prefix_len, owner.keyring);
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO live rotation is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
#[allow(
    dead_code,
    reason = "non-Linux parity stub preserves the API; live deletion is Linux-only"
)]
pub(crate) fn preflight_tcp_ao_delete<T>(
    _socket: &T,
    current: &[TcpAoMktOwner<'_>],
    desired: &[TcpAoMktOwner<'_>],
    _connected_peer: Option<std::net::IpAddr>,
) -> io::Result<TcpAoDeletePreflight> {
    for owner in current.iter().chain(desired) {
        let _ = (owner.owner, owner.peer, owner.prefix_len, owner.keyring);
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP-AO key deletion is only supported on Linux",
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_tcp_ao_add_only<T>(
    _socket: &T,
    _preflight: TcpAoAddOnlyPreflight,
    desired: &[TcpAoMktOwner<'_>],
    _connected_peer: Option<std::net::IpAddr>,
) -> Result<Option<TcpAoInfoSnapshot>, TcpAoAddOnlyApplyError> {
    for owner in desired {
        let _ = (owner.peer, owner.prefix_len, owner.keyring);
    }
    Err(TcpAoAddOnlyApplyError {
        error: io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP-AO live rotation is only supported on Linux",
        ),
        mutation_started: false,
    })
}

#[cfg(not(target_os = "linux"))]
#[allow(
    dead_code,
    reason = "non-Linux parity stub preserves the API; live deletion is Linux-only"
)]
pub(crate) fn apply_tcp_ao_delete<T>(
    _socket: &T,
    _preflight: TcpAoDeletePreflight,
    desired: &[TcpAoMktOwner<'_>],
) -> Result<Option<TcpAoInfoSnapshot>, TcpAoDeleteApplyError> {
    for owner in desired {
        let _ = (owner.owner, owner.peer, owner.prefix_len, owner.keyring);
    }
    Err(TcpAoDeleteApplyError {
        error: io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP-AO key deletion is only supported on Linux",
        ),
        mutation_started: false,
    })
}

#[cfg(target_os = "linux")]
impl TcpAoInfoSnapshot {
    fn from_raw(info: &TcpAoInfoOpt) -> Self {
        Self {
            has_current_key: info.flags & TCP_AO_INFO_SET_CURRENT != 0,
            has_rnext_key: info.flags & TCP_AO_INFO_SET_RNEXT != 0,
            ao_required: info.flags & TCP_AO_INFO_AO_REQUIRED != 0,
            accept_icmps: info.flags & TCP_AO_INFO_ACCEPT_ICMPS != 0,
            current_key: info.current_key,
            rnext_key: info.rnext,
            pkt_good: info.pkt_good,
            pkt_bad: info.pkt_bad,
            pkt_key_not_found: info.pkt_key_not_found,
            pkt_ao_required: info.pkt_ao_required,
            pkt_dropped_icmp: info.pkt_dropped_icmp,
            keys: Vec::new(),
        }
    }
}

/// Probe TCP-AO support without relying on distro package metadata.
#[cfg(target_os = "linux")]
#[must_use]
pub fn probe_tcp_ao_support() -> TcpAoSupport {
    use socket2::{Domain, Protocol, Type};

    let (socket, peer) = match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
        Ok(socket) => (socket, IpAddr::from([0, 0, 0, 0])),
        Err(ipv4_err) => match Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
            Ok(socket) => (socket, IpAddr::from([0u16; 8])),
            Err(ipv6_err) => {
                return TcpAoSupport::ProbeFailed(format!(
                    "IPv4 probe socket failed: {ipv4_err}; IPv6 probe socket failed: {ipv6_err}"
                ));
            }
        },
    };
    let key = TcpAoKey {
        peer,
        scope_id: 0,
        prefix_len: 0,
        send_id: 100,
        recv_id: 100,
        algorithm: TcpAoAlgorithm::HmacSha1,
        mac_len: 0,
        key: b"rustbgpd-tcp-ao-probe",
        set_current: false,
        set_rnext: false,
    };

    match set_tcp_ao_key(&socket, &key) {
        Ok(()) => TcpAoSupport::Supported,
        Err(err) if err.raw_os_error() == Some(libc::ENOPROTOOPT) => TcpAoSupport::Unsupported,
        Err(err) => TcpAoSupport::ProbeFailed(err.to_string()),
    }
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn probe_tcp_ao_support() -> TcpAoSupport {
    TcpAoSupport::Unsupported
}

#[cfg(target_os = "linux")]
fn build_tcp_ao_add(key: &TcpAoKey<'_>) -> io::Result<Box<TcpAoAdd>> {
    let max_prefix = match key.peer {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if key.prefix_len > max_prefix {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TCP-AO prefix length exceeds {max_prefix}"),
        ));
    }
    if key.key.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO key must not be empty",
        ));
    }
    if key.key.len() > TCP_AO_MAXKEYLEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO key exceeds 80 bytes",
        ));
    }

    // Allocate before copying the secret so the initialized raw record never
    // moves between stack/heap locations before its zeroizing Drop runs.
    let mut add = Box::new(unsafe { std::mem::zeroed::<TcpAoAdd>() });
    write_sockaddr(&mut add.addr, key.peer, key.scope_id);
    write_alg_name(&mut add.alg_name, key.algorithm.linux_name())?;
    if key.set_current {
        add.flags |= TCP_AO_ADD_SET_CURRENT;
    }
    if key.set_rnext {
        add.flags |= TCP_AO_ADD_SET_RNEXT;
    }
    add.prefix = key.prefix_len;
    add.sndid = key.send_id;
    add.rcvid = key.recv_id;
    add.maclen = key.mac_len;
    add.keylen = u8::try_from(key.key.len()).expect("TCP-AO key length was validated");
    add.key[..key.key.len()].copy_from_slice(key.key);

    Ok(add)
}

#[cfg(target_os = "linux")]
fn write_alg_name(dst: &mut [u8; 64], name: &str) -> io::Result<()> {
    if name.len() >= dst.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TCP-AO algorithm name exceeds Linux UAPI buffer",
        ));
    }
    dst[..name.len()].copy_from_slice(name.as_bytes());
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "encode an IP address in the Linux sockaddr_storage ABI"
)]
fn write_sockaddr(storage: &mut libc::sockaddr_storage, peer: IpAddr, scope_id: u32) {
    match peer {
        IpAddr::V4(addr) => {
            let sin = unsafe { &mut *(std::ptr::from_mut(storage).cast::<libc::sockaddr_in>()) };
            sin.sin_family =
                libc::sa_family_t::try_from(libc::AF_INET).expect("AF_INET fits sa_family_t");
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from(addr).to_be(),
            };
        }
        IpAddr::V6(addr) => {
            let sin6 = unsafe { &mut *(std::ptr::from_mut(storage).cast::<libc::sockaddr_in6>()) };
            sin6.sin6_family =
                libc::sa_family_t::try_from(libc::AF_INET6).expect("AF_INET6 fits sa_family_t");
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: addr.octets(),
            };
            sin6.sin6_scope_id = scope_id;
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "decode the address prefix shared with Linux sockaddr_in and sockaddr_in6"
)]
fn read_sockaddr(storage: &libc::sockaddr_storage) -> io::Result<IpAddr> {
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: AF_INET selects sockaddr_in, whose ABI-compatible prefix
            // is stored in this kernel-filled sockaddr_storage.
            let sin = unsafe { &*(std::ptr::from_ref(storage).cast::<libc::sockaddr_in>()) };
            Ok(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                sin.sin_addr.s_addr,
            ))))
        }
        libc::AF_INET6 => {
            // SAFETY: AF_INET6 selects sockaddr_in6, whose ABI-compatible
            // prefix is stored in this kernel-filled sockaddr_storage.
            let sin6 = unsafe { &*(std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>()) };
            Ok(IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP-AO key address family",
        )),
    }
}

/// Enable GTSM (Generalized TTL Security Mechanism, RFC 5082) on a socket.
///
/// Sends with TTL/Hop-Limit 255 and accepts packets that arrived within the
/// configured maximum IP-hop distance.
///
/// # Errors
///
/// Returns an error if the platform does not support GTSM or a required
/// socket option cannot be installed.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "GTSM requires raw Linux socket options and socklen_t casts"
)]
pub fn set_gtsm(socket: &Socket, remote: SocketAddr, hops: NonZeroU8) -> io::Result<()> {
    if remote.is_ipv6() {
        return set_gtsm_v6(socket, hops);
    }
    set_gtsm_v4(socket, hops)
}

/// Lowest acceptable inbound TTL/Hop Limit for a maximum peer distance.
/// A directly connected peer is one IP hop away and therefore resolves to
/// 255; a peer up to nine hops away resolves to 247.
const fn gtsm_min_ttl(hops: NonZeroU8) -> u8 {
    u8::MAX - (hops.get() - 1)
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "IPv4 GTSM requires raw Linux socket options and socklen_t casts"
)]
fn set_gtsm_v4(socket: &Socket, hops: NonZeroU8) -> io::Result<()> {
    const IP_MINTTL: libc::c_int = 21;
    let min_ttl = libc::c_int::from(gtsm_min_ttl(hops));

    let fd = {
        use std::os::unix::io::AsRawFd;
        socket.as_raw_fd()
    };

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            IP_MINTTL,
            (&raw const min_ttl).cast(),
            // Safe: size_of c_int is well under u32::MAX
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    if ret < 0 {
        return Err(io::Error::last_os_error());
    }

    set_gtsm_outbound(socket, true)?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn set_gtsm_v6(socket: &Socket, hops: NonZeroU8) -> io::Result<()> {
    set_min_hop_count_v6(socket, libc::c_int::from(gtsm_min_ttl(hops)))?;
    set_gtsm_outbound(socket, false)?;
    Ok(())
}

/// Clear an IPv6 socket's GTSM receive minimum (`IPV6_MINHOPCOUNT` 0), as
/// for a connection accepted under a selector its neighbor no longer has.
///
/// # Errors
///
/// Returns the `setsockopt` error.
#[cfg(target_os = "linux")]
pub fn clear_gtsm_v6(socket: &Socket) -> io::Result<()> {
    set_min_hop_count_v6(socket, 0)
}

/// Nothing to clear where GTSM cannot be installed.
///
/// # Errors
///
/// Never.
#[cfg(not(target_os = "linux"))]
pub fn clear_gtsm_v6(_socket: &Socket) -> io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "IPv6 GTSM requires raw Linux socket options and socklen_t casts"
)]
fn set_min_hop_count_v6(socket: &Socket, min_hops: libc::c_int) -> io::Result<()> {
    let fd = socket.as_raw_fd();

    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MINHOPCOUNT,
            (&raw const min_hops).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Set the outbound TTL/Hop Limit required by GTSM for one socket family.
///
/// Listening sockets need this before `listen(2)` so the kernel's passive-open
/// SYN-ACK is emitted with 255; accepted children get the inbound minimum from
/// [`set_gtsm`] once the peer-specific policy has been resolved.
pub(crate) fn set_gtsm_outbound(socket: &Socket, is_v4: bool) -> io::Result<()> {
    if is_v4 {
        // socket2 0.6 renamed `set_ttl` → `set_ttl_v4` for IPv4.
        socket.set_ttl_v4(255)
    } else {
        socket.set_unicast_hops_v6(255)
    }
}

/// Report that GTSM receive enforcement is unavailable on non-Linux systems.
///
/// # Errors
///
/// Always returns [`io::ErrorKind::Unsupported`].
#[cfg(not(target_os = "linux"))]
pub fn set_gtsm(_socket: &Socket, _remote: SocketAddr, _hops: NonZeroU8) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "ttl_security (GTSM / TTL security, RFC 5082) requires Linux: this platform has no \
         IP_MINTTL / IPV6_MINHOPCOUNT equivalent, so inbound TTL enforcement cannot be \
         installed. This is a platform limitation, not a config error. Remove ttl_security \
         from the neighbor config, or run rustbgpd on Linux",
    ))
}

/// Snapshot of Linux `TCP_INFO` acknowledgement progress for an active TCP
/// socket, used to confirm that an inbound GTSM peer's ACK for our outbound
/// `OPEN` passed `IP_MINTTL` / `IPV6_MINHOPCOUNT` before any pipelined first
/// flight is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcpAckSnapshot {
    /// Cumulative outbound application bytes acknowledged by the peer
    /// (`tcpi_bytes_acked`, Linux >= 4.2, RFC 4898).
    pub bytes_acked: u64,
    /// Whether the kernel TCP state can still deliver a peer ACK while waiting
    /// (`TCP_ESTABLISHED`, or `TCP_SYN_RECV` under server-side TCP Fast Open).
    pub awaiting_ack: bool,
}

/// Prefix of Linux `<linux/tcp.h>` `struct tcp_info` through `tcpi_bytes_acked`
/// (added in Linux 4.2). Checking the returned `optlen` against this prefix
/// size guarantees the kernel populated `tcpi_bytes_acked`.
#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxTcpInfoPrefix {
    tcpi_state: u8,
    _prefix_bytes: [u8; 7],
    _u32_metrics: [u32; 24],
    tcpi_pacing_rate: u64,
    tcpi_max_pacing_rate: u64,
    tcpi_bytes_acked: u64,
}

/// Linux `TCP_ESTABLISHED` socket state (`<netinet/tcp.h>`).
#[cfg(target_os = "linux")]
const LINUX_TCP_ESTABLISHED: u8 = 1;
/// Linux `TCP_SYN_RECV` socket state (`<netinet/tcp.h>`). An accepted child
/// can enter `PeerSession` in `TCP_SYN_RECV` when host-wide server-side TCP
/// Fast Open (`net.ipv4.tcp_fastopen` bit `0x400`) is enabled.
#[cfg(target_os = "linux")]
const LINUX_TCP_SYN_RECV: u8 = 3;

/// Whether a Linux `tcpi_state` value represents an accepted connection that
/// is still open and awaiting an ACK for our outbound `OPEN`.
#[cfg(target_os = "linux")]
pub(crate) const fn tcp_state_awaiting_ack(tcpi_state: u8) -> bool {
    matches!(tcpi_state, LINUX_TCP_ESTABLISHED | LINUX_TCP_SYN_RECV)
}

/// Query `TCP_INFO` on a Linux TCP socket for its `tcpi_bytes_acked` counter
/// and whether the kernel state is still awaiting an ACK.
///
/// # Errors
///
/// Returns an error if `getsockopt(TCP_INFO)` fails or if the running kernel
/// returns a `tcp_info` shorter than the Linux 4.2 `tcpi_bytes_acked` prefix.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    reason = "TCP_INFO inspection uses the raw Linux getsockopt ABI"
)]
pub(crate) fn tcp_ack_snapshot(socket: &impl AsRawFd) -> io::Result<TcpAckSnapshot> {
    let mut info: LinuxTcpInfoPrefix = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<LinuxTcpInfoPrefix>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    if (len as usize) < std::mem::size_of::<LinuxTcpInfoPrefix>() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kernel TCP_INFO did not populate tcpi_bytes_acked (requires Linux >= 4.2)",
        ));
    }
    Ok(TcpAckSnapshot {
        bytes_acked: info.tcpi_bytes_acked,
        awaiting_ack: tcp_state_awaiting_ack(info.tcpi_state),
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn tcp_ack_snapshot(_socket: &impl std::any::Any) -> io::Result<TcpAckSnapshot> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP_INFO tcpi_bytes_acked inspection requires Linux >= 4.2",
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use socket2::{Domain, Protocol, Type};
    use std::mem;

    // Stable, dependency-free negative trait assertion. If `$ty` implements
    // `$trait`, both marker implementations apply and inference fails E0283.
    macro_rules! assert_not_impl {
        ($ty:ty: $trait:path) => {
            const _: fn() = || {
                struct IfImpl;
                trait Ambiguous<A> {
                    fn check() {}
                }
                impl<T: ?Sized> Ambiguous<()> for T {}
                impl<T: ?Sized + $trait> Ambiguous<IfImpl> for T {}
                let _ = <$ty as Ambiguous<_>>::check;
            };
        };
    }

    assert_not_impl!(TcpAoAdd: std::fmt::Debug);
    assert_not_impl!(TcpAoAdd: Clone);
    assert_not_impl!(TcpAoDel: std::fmt::Debug);
    assert_not_impl!(TcpAoDel: Clone);
    assert_not_impl!(TcpAoGetSockOpt: std::fmt::Debug);
    assert_not_impl!(TcpAoGetSockOpt: Clone);
    assert_not_impl!(TcpAoMktCore: std::fmt::Debug);
    assert_not_impl!(TcpAoMktCore: Clone);
    assert_not_impl!(TcpAoDeletePreflight: std::fmt::Debug);
    assert_not_impl!(TcpAoDeletePreflight: Clone);

    #[test]
    fn gtsm_hop_distance_maps_to_inbound_minimum() {
        assert_eq!(gtsm_min_ttl(NonZeroU8::new(1).unwrap()), 255);
        assert_eq!(gtsm_min_ttl(NonZeroU8::new(2).unwrap()), 254);
        assert_eq!(gtsm_min_ttl(NonZeroU8::new(9).unwrap()), 247);
        assert_eq!(gtsm_min_ttl(NonZeroU8::new(255).unwrap()), 1);
    }

    #[test]
    fn linux_tcp_info_prefix_layout_matches_uapi() {
        assert_eq!(mem::size_of::<LinuxTcpInfoPrefix>(), 128);
        assert_eq!(mem::align_of::<LinuxTcpInfoPrefix>(), 8);
        assert_eq!(mem::offset_of!(LinuxTcpInfoPrefix, tcpi_state), 0);
        assert_eq!(mem::offset_of!(LinuxTcpInfoPrefix, tcpi_pacing_rate), 104);
        assert_eq!(
            mem::offset_of!(LinuxTcpInfoPrefix, tcpi_max_pacing_rate),
            112
        );
        assert_eq!(mem::offset_of!(LinuxTcpInfoPrefix, tcpi_bytes_acked), 120);
    }

    #[test]
    fn tcp_state_awaiting_ack_allows_established_and_tfo_syn_recv() {
        assert!(tcp_state_awaiting_ack(LINUX_TCP_ESTABLISHED));
        assert!(tcp_state_awaiting_ack(LINUX_TCP_SYN_RECV));
        for closed_or_other in [2_u8, 4, 5, 6, 7, 8, 9, 10, 11] {
            assert!(
                !tcp_state_awaiting_ack(closed_or_other),
                "tcpi_state {closed_or_other} must not stay pending"
            );
        }
    }

    #[test]
    fn tcp_ack_snapshot_tracks_gtsm_filtered_acks() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Low-TTL peer (TTL 254 against 1-hop min-TTL 255): its ACK for our
        // outbound payload is dropped by IP_MINTTL, so bytes_acked stays 0.
        let low_client = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        low_client.set_ttl_v4(254).unwrap();
        low_client.connect(&addr.into()).unwrap();
        let (mut low_server, peer_addr) = listener.accept().unwrap();
        set_gtsm(
            &socket2::SockRef::from(&low_server),
            peer_addr,
            NonZeroU8::MIN,
        )
        .unwrap();
        let before = tcp_ack_snapshot(&low_server).unwrap();
        assert!(before.awaiting_ack);
        assert_eq!(before.bytes_acked, 0);
        low_server.write_all(b"0123456789abcdef").unwrap();
        std::thread::sleep(Duration::from_millis(80));
        let after = tcp_ack_snapshot(&low_server).unwrap();
        assert_eq!(
            after.bytes_acked, 0,
            "dropped TTL-254 ACK must not advance tcpi_bytes_acked"
        );
        drop(low_client);

        // Compliant TTL-255 peer: its ACK passes IP_MINTTL and advances
        // bytes_acked across our payload.
        let ok_client = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        ok_client.set_ttl_v4(255).unwrap();
        ok_client.connect(&addr.into()).unwrap();
        let (mut ok_server, peer_addr) = listener.accept().unwrap();
        set_gtsm(
            &socket2::SockRef::from(&ok_server),
            peer_addr,
            NonZeroU8::MIN,
        )
        .unwrap();
        let payload = b"0123456789abcdef";
        ok_server.write_all(payload).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut acked = 0;
        while Instant::now() < deadline {
            acked = tcp_ack_snapshot(&ok_server).unwrap().bytes_acked;
            if acked >= payload.len() as u64 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            acked >= payload.len() as u64,
            "compliant TTL-255 ACK must advance tcpi_bytes_acked (got {acked})"
        );
        drop(ok_client);
    }

    fn base_key() -> TcpAoKey<'static> {
        TcpAoKey {
            peer: IpAddr::from([192, 0, 2, 1]),
            scope_id: 0,
            prefix_len: 32,
            send_id: 7,
            recv_id: 9,
            algorithm: TcpAoAlgorithm::HmacSha256,
            mac_len: 12,
            key: b"0123456789abcdef",
            set_current: true,
            set_rnext: true,
        }
    }

    #[test]
    fn tcp_md5sig_uapi_layout_and_secret_scrub_match_linux_header() {
        assert_eq!(mem::size_of::<TcpMd5Sig>(), 216);
        assert_eq!(mem::align_of::<TcpMd5Sig>(), 8);
        assert_eq!(mem::offset_of!(TcpMd5Sig, tcpm_addr), 0);
        assert_eq!(mem::offset_of!(TcpMd5Sig, tcpm_flags), 128);
        assert_eq!(mem::offset_of!(TcpMd5Sig, tcpm_prefixlen), 129);
        assert_eq!(mem::offset_of!(TcpMd5Sig, tcpm_keylen), 130);
        assert_eq!(mem::offset_of!(TcpMd5Sig, tcpm_ifindex), 132);
        assert_eq!(mem::offset_of!(TcpMd5Sig, tcpm_key), 136);

        let mut sig = TcpMd5Sig::zeroed();
        sig.tcpm_keylen = 15;
        sig.tcpm_key[..15].copy_from_slice(b"secret-sentinel");
        sig.scrub();

        assert_eq!(sig.tcpm_keylen, 0);
        assert!(sig.tcpm_key.iter().all(|byte| *byte == 0));
        assert!(mem::needs_drop::<TcpMd5Sig>());
    }

    #[test]
    fn public_tcp_md5_setters_reject_empty_keys() {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let peer: SocketAddr = "127.0.0.1:179".parse().unwrap();

        for result in [
            set_tcp_md5sig(&socket, peer, ""),
            set_tcp_md5sig_prefix(&socket, peer.ip(), 32, ""),
        ] {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn tcp_ao_uapi_layout_matches_linux_header() {
        assert_eq!(mem::size_of::<TcpAoAdd>(), 288);
        assert_eq!(mem::align_of::<TcpAoAdd>(), 8);
        assert_eq!(mem::offset_of!(TcpAoAdd, addr), 0);
        assert_eq!(mem::offset_of!(TcpAoAdd, alg_name), 128);
        assert_eq!(mem::offset_of!(TcpAoAdd, ifindex), 192);
        assert_eq!(mem::offset_of!(TcpAoAdd, flags), 196);
        assert_eq!(mem::offset_of!(TcpAoAdd, prefix), 202);
        assert_eq!(mem::offset_of!(TcpAoAdd, sndid), 203);
        assert_eq!(mem::offset_of!(TcpAoAdd, rcvid), 204);
        assert_eq!(mem::offset_of!(TcpAoAdd, maclen), 205);
        assert_eq!(mem::offset_of!(TcpAoAdd, keyflags), 206);
        assert_eq!(mem::offset_of!(TcpAoAdd, keylen), 207);
        assert_eq!(mem::offset_of!(TcpAoAdd, key), 208);

        assert_eq!(mem::size_of::<TcpAoDel>(), 144);
        assert_eq!(mem::align_of::<TcpAoDel>(), 8);
        assert_eq!(mem::offset_of!(TcpAoDel, addr), 0);
        assert_eq!(mem::offset_of!(TcpAoDel, ifindex), 128);
        assert_eq!(mem::offset_of!(TcpAoDel, flags), 132);
        assert_eq!(mem::offset_of!(TcpAoDel, reserved2), 136);
        assert_eq!(mem::offset_of!(TcpAoDel, prefix), 138);
        assert_eq!(mem::offset_of!(TcpAoDel, sndid), 139);
        assert_eq!(mem::offset_of!(TcpAoDel, rcvid), 140);
        assert_eq!(mem::offset_of!(TcpAoDel, current_key), 141);
        assert_eq!(mem::offset_of!(TcpAoDel, rnext), 142);
        assert_eq!(mem::offset_of!(TcpAoDel, keyflags), 143);

        assert_eq!(mem::size_of::<TcpAoInfoOpt>(), 48);
        assert_eq!(mem::align_of::<TcpAoInfoOpt>(), 8);
        assert_eq!(mem::offset_of!(TcpAoInfoOpt, current_key), 6);
        assert_eq!(mem::offset_of!(TcpAoInfoOpt, rnext), 7);
        assert_eq!(mem::offset_of!(TcpAoInfoOpt, pkt_good), 8);

        assert_eq!(mem::size_of::<TcpAoGetSockOpt>(), 304);
        assert_eq!(mem::align_of::<TcpAoGetSockOpt>(), 8);
        assert_eq!(mem::offset_of!(TcpAoGetSockOpt, addr), 0);
        assert_eq!(mem::offset_of!(TcpAoGetSockOpt, alg_name), 128);
        assert_eq!(mem::offset_of!(TcpAoGetSockOpt, key), 192);
        assert_eq!(mem::offset_of!(TcpAoGetSockOpt, nkeys), 272);
        assert_eq!(mem::offset_of!(TcpAoGetSockOpt, flags), 276);
        assert_eq!(mem::offset_of!(TcpAoGetSockOpt, sndid), 278);
        assert_eq!(mem::offset_of!(TcpAoGetSockOpt, ifindex), 284);
        assert_eq!(mem::offset_of!(TcpAoGetSockOpt, pkt_good), 288);
    }

    #[test]
    fn tcp_ao_constants_match_linux_header() {
        assert_eq!(TCP_AO_ADD_KEY, 38);
        assert_eq!(TCP_AO_DEL_KEY, 39);
        assert_eq!(TCP_AO_INFO, 40);
        assert_eq!(TCP_AO_GET_KEYS, 41);
        assert_eq!(TCP_AO_MAXKEYLEN, 80);
        assert_eq!(
            TCP_AO_ADD_SET_CURRENT,
            tcp_ao_u32_bitfield_mask(0, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_ADD_SET_RNEXT,
            tcp_ao_u32_bitfield_mask(1, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_DEL_ASYNC,
            tcp_ao_u32_bitfield_mask(2, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_INFO_SET_CURRENT,
            tcp_ao_u32_bitfield_mask(0, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_INFO_SET_RNEXT,
            tcp_ao_u32_bitfield_mask(1, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_INFO_AO_REQUIRED,
            tcp_ao_u32_bitfield_mask(2, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_INFO_ACCEPT_ICMPS,
            tcp_ao_u32_bitfield_mask(4, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_GET_IS_CURRENT,
            tcp_ao_u16_bitfield_mask(0, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_GET_IS_RNEXT,
            tcp_ao_u16_bitfield_mask(1, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(
            TCP_AO_GET_ALL,
            tcp_ao_u16_bitfield_mask(2, TCP_AO_TARGET_BIG_ENDIAN)
        );
        assert_eq!(TCP_AO_KEYF_IFINDEX, 1);
        assert_eq!(TCP_AO_KEYF_EXCLUDE_OPT, 2);
    }

    #[test]
    fn tcp_ao_c_bitfield_masks_cover_little_and_big_endian_abis() {
        assert_eq!(tcp_ao_u32_bitfield_mask(0, false), 1);
        assert_eq!(tcp_ao_u32_bitfield_mask(1, false), 2);
        assert_eq!(tcp_ao_u32_bitfield_mask(4, false), 16);
        assert_eq!(tcp_ao_u32_bitfield_mask(0, true), 1 << 31);
        assert_eq!(tcp_ao_u32_bitfield_mask(1, true), 1 << 30);
        assert_eq!(tcp_ao_u32_bitfield_mask(4, true), 1 << 27);

        assert_eq!(tcp_ao_u16_bitfield_mask(0, false), 1);
        assert_eq!(tcp_ao_u16_bitfield_mask(1, false), 2);
        assert_eq!(tcp_ao_u16_bitfield_mask(2, false), 4);
        assert_eq!(tcp_ao_u16_bitfield_mask(0, true), 1 << 15);
        assert_eq!(tcp_ao_u16_bitfield_mask(1, true), 1 << 14);
        assert_eq!(tcp_ao_u16_bitfield_mask(2, true), 1 << 13);
    }

    #[test]
    fn tcp_ao_get_keys_accepts_extended_kernel_record_size() {
        let known = mem::size_of::<TcpAoGetSockOpt>();
        assert!(validate_tcp_ao_key_record_len(known).is_ok());
        assert!(validate_tcp_ao_key_record_len(known + 16).is_ok());
        assert_eq!(
            validate_tcp_ao_key_record_len(known - 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    fn raw_dump_key(peer: IpAddr, algorithm: &str, secret: &[u8]) -> TcpAoGetSockOpt {
        let mut raw = TcpAoGetSockOpt::zeroed();
        write_sockaddr(&mut raw.addr, peer, 0);
        write_alg_name(&mut raw.alg_name, algorithm).unwrap();
        raw.key[..secret.len()].copy_from_slice(secret);
        raw.keylen = u8::try_from(secret.len()).unwrap();
        raw.prefix = if peer.is_ipv4() { 32 } else { 128 };
        raw.sndid = 7;
        raw.rcvid = 9;
        raw.flags = TCP_AO_GET_IS_CURRENT | TCP_AO_GET_IS_RNEXT;
        raw.pkt_good = 11;
        raw
    }

    #[test]
    fn tcp_ao_get_keys_retries_count_growth_and_orders_projection() {
        let mut calls = 0;
        let keys = get_tcp_ao_keys_with(|entries| {
            calls += 1;
            if calls == 1 {
                return Ok(2);
            }
            entries[0] = raw_dump_key("2001:db8::2".parse().unwrap(), "hmac(sha256)", b"two");
            entries[1] = raw_dump_key("192.0.2.1".parse().unwrap(), "hmac(sha1)", b"one");
            Ok(2)
        })
        .unwrap();
        assert_eq!(calls, 2);
        let states = redacted_tcp_ao_keys(&keys).unwrap();
        assert_eq!(states[0].peer, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(states[1].peer, "2001:db8::2".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn tcp_ao_get_keys_bounds_growth_and_retries() {
        let err = get_tcp_ao_keys_with(|_| Ok(TCP_AO_MAX_INSPECT_KEYS + 1))
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let err = get_tcp_ao_keys_with(|entries| Ok(entries.len() + 1))
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn tcp_ao_get_keys_canonicalizes_cmac_and_rejects_bad_records() {
        let raw = raw_dump_key(IpAddr::from([192, 0, 2, 1]), "cmac(aes)", b"secret");
        assert_eq!(
            decode_tcp_ao_key_state(&raw).unwrap().algorithm,
            TcpAoAlgorithm::CmacAes128
        );

        let mut bad = raw_dump_key(IpAddr::from([192, 0, 2, 1]), "hmac(sha1)", b"secret");
        bad.keylen = 0;
        assert_eq!(
            decode_tcp_ao_key_state(&bad).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );

        let mut vrf = raw_dump_key(IpAddr::from([192, 0, 2, 1]), "hmac(sha1)", b"secret");
        vrf.keyflags = TCP_AO_KEYF_IFINDEX;
        vrf.ifindex = 9;
        assert_eq!(decode_tcp_ao_key_state(&vrf).unwrap().vrf_ifindex, Some(9));
        vrf.keyflags = 0;
        assert_eq!(
            decode_tcp_ao_key_state(&vrf).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        vrf.keyflags = 1 << 7;
        assert_eq!(
            decode_tcp_ao_key_state(&vrf).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        bad.keylen = 6;
        bad.alg_name.fill(b'x');
        assert_eq!(
            decode_tcp_ao_key_state(&bad).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        bad.alg_name.fill(0);
        write_alg_name(&mut bad.alg_name, "unknown").unwrap();
        assert_eq!(
            decode_tcp_ao_key_state(&bad).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn tcp_ao_secret_buffers_scrub_without_formatting() {
        let mut add = build_tcp_ao_add(&base_key()).unwrap();
        add.scrub();
        assert!(add.alg_name.iter().all(|byte| *byte == 0));
        assert!(add.key.iter().all(|byte| *byte == 0));
        assert_eq!(add.keylen, 0);

        let mut raw = raw_dump_key(IpAddr::from([192, 0, 2, 1]), "hmac(sha256)", b"secret");
        raw.scrub();
        assert!(raw.alg_name.iter().all(|byte| *byte == 0));
        assert!(raw.key.iter().all(|byte| *byte == 0));
        assert_eq!(raw.keylen, 0);

        assert!(std::mem::needs_drop::<TcpAoAdd>());
        assert!(std::mem::needs_drop::<TcpAoGetSockOpt>());
        assert!(std::mem::needs_drop::<TcpAoMktCore>());
        let raw = raw_dump_key(IpAddr::from([192, 0, 2, 1]), "hmac(sha256)", b"secret");
        let core = mkt_core(&raw).unwrap();
        let heap_address = core.key.as_ptr();
        let moved = core;
        let _: &Zeroizing<Vec<u8>> = &moved.key;
        assert_eq!(
            moved.key.as_ptr(),
            heap_address,
            "moving a core must not copy secret bytes"
        );
    }

    #[test]
    fn tcp_ao_secret_comparison_covers_content_and_length() {
        assert!(tcp_ao_secret_eq(b"shared secret", b"shared secret"));
        assert!(!tcp_ao_secret_eq(b"shared secret", b"shared secreu"));
        assert!(!tcp_ao_secret_eq(b"shared secret", b"shared secret!"));
        assert!(!tcp_ao_secret_eq(b"shared secret!", b"shared secret"));
    }

    #[test]
    fn tcp_ao_kernel_receipt_reconciles_normalized_core_and_rejects_inventory_drift() {
        let owner = IpAddr::from([192, 0, 2, 0]);
        let connected = IpAddr::from([192, 0, 2, 9]);
        let config = TcpAoConfig {
            key: "secret".into(),
            send_id: 7,
            recv_id: 9,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: true,
            deprecated: false,
        };
        let info_raw = TcpAoInfoOpt {
            flags: TCP_AO_INFO_SET_CURRENT | TCP_AO_INFO_SET_RNEXT,
            reserved2: 0,
            current_key: 7,
            rnext: 9,
            pkt_good: 1,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
        };
        let mut listener_raw = raw_dump_key(owner, "hmac(sha256)", b"secret");
        listener_raw.prefix = 24;
        listener_raw.flags = 0;
        listener_raw.pkt_good = 0;
        let receipt = keyring_receipt_from_raw_inventory(
            &[listener_raw],
            owner,
            24,
            &TcpAoKeyring(vec![config]),
            false,
        )
        .unwrap();

        let mut child_raw = raw_dump_key(connected, "hmac(sha256)", b"secret");
        child_raw.pkt_good = 101;
        let keys = vec![child_raw];
        let mut info = TcpAoInfoSnapshot::from_raw(&info_raw);
        annotate_tcp_ao_receipt(&mut info, &keys, &receipt, connected).unwrap();
        assert!(info.keys[0].preferred);
        assert_eq!(info.keys[0].peer, owner);
        assert_eq!(info.keys[0].prefix_len, 24);

        assert_eq!(
            annotate_tcp_ao_receipt(&mut info, &[], &receipt, connected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let wrong_secret = vec![raw_dump_key(connected, "hmac(sha256)", b"wrong")];
        assert_eq!(
            annotate_tcp_ao_receipt(&mut info, &wrong_secret, &receipt, connected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        let extra = vec![
            raw_dump_key(connected, "hmac(sha256)", b"secret"),
            raw_dump_key(IpAddr::from([192, 0, 2, 2]), "hmac(sha256)", b"other"),
        ];
        assert_eq!(
            annotate_tcp_ao_receipt(&mut info, &extra, &receipt, connected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        for mut wrong in [
            raw_dump_key(IpAddr::from([192, 0, 2, 2]), "hmac(sha256)", b"secret"),
            raw_dump_key(connected, "hmac(sha1)", b"secret"),
            raw_dump_key(connected, "hmac(sha256)", b"secret"),
        ] {
            if wrong.alg_name.starts_with(b"hmac(sha256)")
                && read_sockaddr(&wrong.addr).unwrap() == connected
            {
                wrong.sndid = 8;
            }
            let wrong = vec![wrong];
            assert_eq!(
                annotate_tcp_ao_receipt(&mut info, &wrong, &receipt, connected)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn tcp_ao_raw_config_receipt_accepts_kernel_normalized_aes_cmac_material() {
        let peer = IpAddr::from([192, 0, 2, 1]);
        let config = TcpAoConfig {
            key: "cmac-master13".into(),
            send_id: 7,
            recv_id: 9,
            algorithm: TcpAoAlgorithm::CmacAes128,
            preferred: false,
            deprecated: false,
        };
        assert_eq!(config.key.as_ref().len(), 13);
        let normalized = [0xa5; 16];
        let raw = raw_dump_key(peer, "cmac(aes)", &normalized);
        let ring = TcpAoKeyring(vec![config]);
        let receipt = keyring_receipt_from_raw_inventory(&[raw], peer, 32, &ring, true).unwrap();
        assert_eq!(receipt.cores[0].key.as_slice(), normalized);
        assert_ne!(
            receipt.cores[0].key.as_slice(),
            ring.0[0].key.as_ref().as_bytes()
        );
    }

    #[test]
    fn tcp_ao_keyring_receipt_requires_and_annotates_complete_owned_inventory() {
        let owner = IpAddr::from([192, 0, 2, 0]);
        let connected = IpAddr::from([192, 0, 2, 9]);
        let first = TcpAoConfig {
            key: "old".into(),
            send_id: 7,
            recv_id: 9,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: true,
        };
        let second = TcpAoConfig {
            key: "next".into(),
            send_id: 8,
            recv_id: 10,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: true,
            deprecated: false,
        };
        let ring = TcpAoKeyring(vec![first, second]);
        let mut listener_first = raw_dump_key(owner, "hmac(sha256)", b"old");
        listener_first.prefix = 24;
        let mut listener_second = raw_dump_key(owner, "hmac(sha256)", b"next");
        listener_second.prefix = 24;
        listener_second.sndid = 8;
        listener_second.rcvid = 10;
        let receipt = keyring_receipt_from_raw_inventory(
            &[listener_first, listener_second],
            owner,
            24,
            &ring,
            true,
        )
        .unwrap();

        let mut child_first = raw_dump_key(connected, "hmac(sha256)", b"old");
        child_first.flags = TCP_AO_GET_IS_CURRENT;
        let mut child_second = raw_dump_key(connected, "hmac(sha256)", b"next");
        child_second.sndid = 8;
        child_second.rcvid = 10;
        child_second.flags = TCP_AO_GET_IS_RNEXT;
        let info_raw = TcpAoInfoOpt {
            flags: TCP_AO_INFO_SET_CURRENT | TCP_AO_INFO_SET_RNEXT,
            reserved2: 0,
            current_key: 7,
            rnext: 10,
            pkt_good: 1,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
        };
        let mut info = TcpAoInfoSnapshot::from_raw(&info_raw);
        annotate_tcp_ao_receipt(&mut info, &[child_first, child_second], &receipt, connected)
            .unwrap();
        assert_eq!(info.keys.len(), 2);
        assert!(
            info.keys
                .iter()
                .find(|key| key.send_id == 7)
                .unwrap()
                .deprecated
        );
        assert!(
            info.keys
                .iter()
                .find(|key| key.send_id == 8)
                .unwrap()
                .preferred
        );

        let missing = vec![raw_dump_key(connected, "hmac(sha256)", b"old")];
        assert_eq!(
            annotate_tcp_ao_receipt(&mut info, &missing, &receipt, connected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn accepted_generation_receipt_allows_only_exact_current_or_adjacent_previous() {
        let owner = IpAddr::from([192, 0, 2, 0]);
        let connected = IpAddr::from([192, 0, 2, 9]);
        let configs = [("old", 7, 9), ("selected", 8, 10), ("successor", 11, 13)];
        let ring = TcpAoKeyring(
            configs
                .iter()
                .map(|(secret, send_id, recv_id)| TcpAoConfig {
                    key: (*secret).into(),
                    send_id: *send_id,
                    recv_id: *recv_id,
                    algorithm: TcpAoAlgorithm::HmacSha256,
                    preferred: *send_id == 8,
                    deprecated: *send_id == 7,
                })
                .collect(),
        );
        let listener = configs
            .iter()
            .map(|(secret, send_id, recv_id)| {
                let mut raw = raw_dump_key(owner, "hmac(sha256)", secret.as_bytes());
                raw.prefix = 24;
                raw.sndid = *send_id;
                raw.rcvid = *recv_id;
                raw.flags = 0;
                raw
            })
            .collect::<Vec<_>>();
        let receipt =
            keyring_receipt_from_raw_inventory(&listener, owner, 24, &ring, true).unwrap();
        let info_raw = TcpAoInfoOpt {
            flags: TCP_AO_INFO_SET_CURRENT | TCP_AO_INFO_SET_RNEXT,
            reserved2: 0,
            current_key: 8,
            rnext: 10,
            pkt_good: 1,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
        };
        let child = |entries: &[usize]| {
            entries
                .iter()
                .map(|index| {
                    let (secret, send_id, recv_id) = configs[*index];
                    let mut raw = raw_dump_key(connected, "hmac(sha256)", secret.as_bytes());
                    raw.sndid = send_id;
                    raw.rcvid = recv_id;
                    raw.flags = 0;
                    raw
                })
                .collect::<Vec<_>>()
        };
        let previous = [true, true, false];

        let mut current_info = TcpAoInfoSnapshot::from_raw(&info_raw);
        annotate_tcp_ao_receipt(&mut current_info, &child(&[0, 1, 2]), &receipt, connected)
            .unwrap();
        assert_eq!(current_info.keys.len(), 3);

        let mut previous_info = TcpAoInfoSnapshot::from_raw(&info_raw);
        annotate_tcp_ao_receipt_subset(
            &mut previous_info,
            &child(&[0, 1]),
            &receipt,
            connected,
            Some(&previous),
        )
        .unwrap();
        assert_eq!(previous_info.keys.len(), 2);

        for invalid in [child(&[0]), child(&[0, 2]), child(&[0, 1, 2])] {
            let mut info = TcpAoInfoSnapshot::from_raw(&info_raw);
            assert_eq!(
                annotate_tcp_ao_receipt_subset(
                    &mut info,
                    &invalid,
                    &receipt,
                    connected,
                    Some(&previous),
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn tcp_ao_owned_union_receipt_requires_exact_child_inventory_and_keeps_owners() {
        let connected = IpAddr::from([192, 0, 2, 9]);
        let covering_peer = IpAddr::from([192, 0, 2, 0]);
        let covering = TcpAoKeyring(vec![TcpAoConfig {
            key: "covering".into(),
            send_id: 7,
            recv_id: 9,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        }]);
        let exact = TcpAoKeyring(vec![TcpAoConfig {
            key: "exact".into(),
            send_id: 8,
            recv_id: 10,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: true,
            deprecated: false,
        }]);
        let owners = [
            TcpAoMktOwner {
                owner: crate::listener::TcpAoListenerOwnerKind::Dynamic,
                peer: covering_peer,
                prefix_len: 24,
                keyring: &covering,
            },
            TcpAoMktOwner {
                owner: crate::listener::TcpAoListenerOwnerKind::Static,
                peer: connected,
                prefix_len: 32,
                keyring: &exact,
            },
        ];
        let mut listener_covering = raw_dump_key(covering_peer, "hmac(sha256)", b"covering");
        listener_covering.prefix = 24;
        let mut listener_exact = raw_dump_key(connected, "hmac(sha256)", b"exact");
        listener_exact.sndid = 8;
        listener_exact.rcvid = 10;
        let receipt =
            owned_receipt_from_raw_inventory(&[listener_covering, listener_exact], &owners)
                .unwrap();

        let child_covering = raw_dump_key(connected, "hmac(sha256)", b"covering");
        let mut child_exact = raw_dump_key(connected, "hmac(sha256)", b"exact");
        child_exact.sndid = 8;
        child_exact.rcvid = 10;
        let mut info = TcpAoInfoSnapshot::from_raw(&TcpAoInfoOpt {
            flags: 0,
            reserved2: 0,
            current_key: 0,
            rnext: 0,
            pkt_good: 0,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
        });
        annotate_tcp_ao_receipt(
            &mut info,
            &[child_covering, child_exact],
            &receipt,
            connected,
        )
        .unwrap();
        assert_eq!(info.keys.len(), 2);
        assert!(
            info.keys.iter().any(|key| {
                key.peer == covering_peer && key.prefix_len == 24 && key.send_id == 7
            })
        );
        assert!(info.keys.iter().any(|key| {
            key.peer == connected && key.prefix_len == 32 && key.send_id == 8 && key.preferred
        }));

        let missing = [raw_dump_key(connected, "hmac(sha256)", b"covering")];
        assert_eq!(
            annotate_tcp_ao_receipt(&mut info, &missing, &receipt, connected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let mut foreign = raw_dump_key(connected, "hmac(sha256)", b"foreign");
        foreign.sndid = 99;
        foreign.rcvid = 100;
        let extra = [
            raw_dump_key(connected, "hmac(sha256)", b"covering"),
            {
                let mut exact = raw_dump_key(connected, "hmac(sha256)", b"exact");
                exact.sndid = 8;
                exact.rcvid = 10;
                exact
            },
            foreign,
        ];
        assert_eq!(
            annotate_tcp_ao_receipt(&mut info, &extra, &receipt, connected)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn tcp_ao_passive_rnext_update_preserves_policy_without_forcing_current_or_counters() {
        let current = TcpAoInfoSnapshot::from_raw(&TcpAoInfoOpt {
            flags: TCP_AO_INFO_SET_CURRENT
                | TCP_AO_INFO_SET_RNEXT
                | TCP_AO_INFO_AO_REQUIRED
                | TCP_AO_INFO_ACCEPT_ICMPS,
            reserved2: 0,
            current_key: 7,
            rnext: 9,
            pkt_good: 11,
            pkt_bad: 13,
            pkt_key_not_found: 17,
            pkt_ao_required: 19,
            pkt_dropped_icmp: 23,
        });
        let update = tcp_ao_rnext_update(29, &current);
        assert_eq!(
            update.flags,
            TCP_AO_INFO_SET_RNEXT | TCP_AO_INFO_AO_REQUIRED | TCP_AO_INFO_ACCEPT_ICMPS
        );
        assert_eq!(update.flags & TCP_AO_INFO_SET_CURRENT, 0);
        assert_eq!(update.flags & TCP_AO_INFO_SET_COUNTERS, 0);
        assert_eq!(update.current_key, 0);
        assert_eq!(update.rnext, 29);
        assert_eq!(update.pkt_good, 0);
        assert_eq!(update.pkt_bad, 0);
        assert_eq!(update.pkt_key_not_found, 0);
        assert_eq!(update.pkt_ao_required, 0);
        assert_eq!(update.pkt_dropped_icmp, 0);
    }

    #[test]
    fn tcp_ao_successor_observation_requires_generation_relative_key_progress() {
        let target = TcpAoConfig {
            key: "successor".into(),
            send_id: 7,
            recv_id: 9,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: true,
            deprecated: false,
        };
        let state = TcpAoKeyState {
            peer: IpAddr::from([192, 0, 2, 1]),
            prefix_len: 32,
            send_id: 7,
            recv_id: 9,
            algorithm: TcpAoAlgorithm::HmacSha256,
            is_current: true,
            is_rnext: true,
            preferred: true,
            deprecated: false,
            vrf_ifindex: None,
            pkt_good: 41,
            pkt_bad: 0,
        };
        let info = TcpAoInfoSnapshot {
            has_current_key: true,
            has_rnext_key: true,
            ao_required: true,
            accept_icmps: false,
            current_key: 7,
            rnext_key: 9,
            pkt_good: 41,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
            keys: vec![state],
        };
        let baseline = TcpAoSuccessorBaseline {
            pkt_good: 40,
            pkt_bad: 0,
        };
        let check = |info: &TcpAoInfoSnapshot, baseline| {
            check_successor_observation(info, &info.keys[0], &target, baseline)
        };
        assert!(matches!(
            check(
                &info,
                TcpAoSuccessorBaseline {
                    pkt_good: 41,
                    ..baseline
                }
            ),
            Err(TcpAoSuccessorObservationError::AwaitingPeer(_))
        ));
        assert!(check(&info, baseline).is_ok());

        let mut wrong_current = info.clone();
        wrong_current.current_key = 1;
        assert!(matches!(
            check(&wrong_current, baseline),
            Err(TcpAoSuccessorObservationError::AwaitingPeer(_))
        ));

        // Wrong successor material increments that MKT's pkt_bad. Even
        // successful traffic on it must not mask a new verification failure.
        let mut bad = info;
        bad.pkt_bad = 1;
        bad.keys[0].pkt_bad = 1;
        assert!(matches!(
            check(&bad, baseline),
            Err(TcpAoSuccessorObservationError::Failed(_))
        ));
        let prior = TcpAoSuccessorBaseline {
            pkt_bad: 1,
            ..baseline
        };
        assert!(check(&bad, prior).is_ok());
        bad.pkt_ao_required += 1;
        bad.pkt_key_not_found += 1;
        assert!(check(&bad, prior).is_ok());

        // The socket total can also change because of another MKT.
        let mut retiring = bad.keys[0].clone();
        retiring.send_id = 1;
        retiring.recv_id = 2;
        retiring.is_current = false;
        retiring.is_rnext = false;
        retiring.preferred = false;
        bad.keys.push(retiring);
        bad.pkt_bad += 1;
        assert!(check(&bad, prior).is_ok());
    }

    #[test]
    fn tcp_ao_composite_snapshot_uses_trailing_info_counters() {
        let key_queried = std::cell::Cell::new(false);
        let (info, _) = get_tcp_ao_snapshot_with(
            || {
                Ok(TcpAoInfoSnapshot::from_raw(&TcpAoInfoOpt {
                    flags: TCP_AO_INFO_SET_CURRENT | TCP_AO_INFO_SET_RNEXT,
                    reserved2: 0,
                    current_key: 7,
                    rnext: 9,
                    pkt_good: 1,
                    pkt_bad: u64::from(key_queried.get()),
                    pkt_key_not_found: 0,
                    pkt_ao_required: 0,
                    pkt_dropped_icmp: 0,
                }))
            },
            || {
                key_queried.set(true);
                Ok(vec![raw_dump_key(
                    IpAddr::from([192, 0, 2, 1]),
                    "hmac(sha256)",
                    b"secret",
                )])
            },
        )
        .unwrap();
        assert!(key_queried.get());
        assert_eq!(info.pkt_bad, 1);
    }

    #[test]
    fn tcp_ao_composite_snapshot_retries_inconsistent_key_selection() {
        let info = TcpAoInfoSnapshot::from_raw(&TcpAoInfoOpt {
            flags: TCP_AO_INFO_SET_CURRENT | TCP_AO_INFO_SET_RNEXT,
            reserved2: 0,
            current_key: 7,
            rnext: 9,
            pkt_good: 1,
            pkt_bad: 0,
            pkt_key_not_found: 0,
            pkt_ao_required: 0,
            pkt_dropped_icmp: 0,
        });
        let mut calls = 0;
        let (_, keys) = get_tcp_ao_snapshot_with(
            || Ok(info.clone()),
            || {
                calls += 1;
                let mut raw = raw_dump_key(IpAddr::from([192, 0, 2, 1]), "hmac(sha256)", b"secret");
                if calls == 1 {
                    raw.sndid = 8;
                }
                Ok(vec![raw])
            },
        )
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(decode_tcp_ao_key_state(&keys[0]).unwrap().send_id, 7);

        let err = get_tcp_ao_snapshot_with(
            || Ok(info.clone()),
            || {
                let mut raw = raw_dump_key(IpAddr::from([192, 0, 2, 1]), "hmac(sha256)", b"secret");
                raw.sndid = 8;
                Ok(vec![raw])
            },
        )
        .err()
        .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn tcp_ao_info_snapshot_maps_raw_flags_and_counters() {
        let raw = TcpAoInfoOpt {
            flags: TCP_AO_INFO_SET_CURRENT | TCP_AO_INFO_SET_RNEXT | TCP_AO_INFO_ACCEPT_ICMPS,
            reserved2: 0,
            current_key: 7,
            rnext: 9,
            pkt_good: 11,
            pkt_bad: 13,
            pkt_key_not_found: 17,
            pkt_ao_required: 19,
            pkt_dropped_icmp: 23,
        };

        let snapshot = TcpAoInfoSnapshot::from_raw(&raw);

        assert!(snapshot.has_current_key);
        assert!(snapshot.has_rnext_key);
        assert!(!snapshot.ao_required);
        assert!(snapshot.accept_icmps);
        assert_eq!(snapshot.current_key, 7);
        assert_eq!(snapshot.rnext_key, 9);
        assert_eq!(snapshot.pkt_good, 11);
        assert_eq!(snapshot.pkt_bad, 13);
        assert_eq!(snapshot.pkt_key_not_found, 17);
        assert_eq!(snapshot.pkt_ao_required, 19);
        assert_eq!(snapshot.pkt_dropped_icmp, 23);
    }

    #[test]
    fn tcp_ao_add_encodes_peer_key_and_algorithm() {
        let add = build_tcp_ao_add(&base_key()).unwrap();

        assert_eq!(add.prefix, 32);
        assert_eq!(add.sndid, 7);
        assert_eq!(add.rcvid, 9);
        assert_eq!(add.maclen, 12);
        assert_eq!(add.keyflags, 0);
        assert_eq!(add.keylen, 16);
        assert_eq!(add.flags, TCP_AO_ADD_SET_CURRENT | TCP_AO_ADD_SET_RNEXT);
        assert_eq!(&add.key[..16], b"0123456789abcdef");

        let alg = add
            .alg_name
            .iter()
            .take_while(|&&c| c != 0)
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(alg, b"hmac(sha256)");

        let sin = unsafe { &*(std::ptr::from_ref(&add.addr).cast::<libc::sockaddr_in>()) };
        assert_eq!(
            sin.sin_family,
            libc::sa_family_t::try_from(libc::AF_INET).unwrap()
        );
        assert_eq!(sin.sin_port, 0);
        assert_eq!(
            sin.sin_addr.s_addr,
            u32::from(std::net::Ipv4Addr::new(192, 0, 2, 1)).to_be()
        );
    }

    #[test]
    fn tcp_ao_add_encodes_ipv6_peer() {
        let key = TcpAoKey {
            peer: "2001:db8::1".parse().unwrap(),
            scope_id: 42,
            prefix_len: 128,
            algorithm: TcpAoAlgorithm::CmacAes128,
            ..base_key()
        };
        let add = build_tcp_ao_add(&key).unwrap();
        let sin6 = unsafe { &*(std::ptr::from_ref(&add.addr).cast::<libc::sockaddr_in6>()) };
        assert_eq!(
            sin6.sin6_family,
            libc::sa_family_t::try_from(libc::AF_INET6).unwrap()
        );
        assert_eq!(sin6.sin6_port, 0);
        assert_eq!(sin6.sin6_scope_id, 42);
        assert_eq!(
            sin6.sin6_addr.s6_addr,
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
    }

    #[test]
    fn tcp_ao_delete_encodes_kernel_selector_without_forcing_selection() {
        let connected = IpAddr::from([192, 0, 2, 9]);
        let mut child = raw_dump_key(connected, "hmac(sha256)", b"retired");
        child.sndid = 17;
        child.rcvid = 23;
        child.flags = 0;
        let command = build_tcp_ao_del(&child, false).unwrap();
        assert_eq!(read_sockaddr(&command.addr).unwrap(), connected);
        assert_eq!(command.prefix, 32);
        assert_eq!(command.sndid, 17);
        assert_eq!(command.rcvid, 23);
        assert_eq!(command.flags, 0);
        assert_eq!(command.current_key, 0);
        assert_eq!(command.rnext, 0);

        child.prefix = 24;
        let listener_command = build_tcp_ao_del(&child, true).unwrap();
        assert_eq!(listener_command.flags, TCP_AO_DEL_ASYNC);
        assert_eq!(listener_command.current_key, 0);
        assert_eq!(listener_command.rnext, 0);
    }

    #[test]
    fn tcp_ao_delete_survivors_are_a_strict_ordered_metadata_preserving_subset() {
        fn receipt(entries: &[(u8, bool, bool)]) -> TcpAoMktReceipt {
            let peer = IpAddr::from([192, 0, 2, 1]);
            let mut cores = Vec::new();
            let mut metadata = Vec::new();
            for (id, preferred, deprecated) in entries {
                let mut raw = raw_dump_key(peer, "hmac(sha256)", &[*id; 8]);
                raw.sndid = *id;
                raw.rcvid = *id;
                cores.push(mkt_core(&raw).unwrap());
                metadata.push(TcpAoMktMetadata {
                    owner: crate::listener::TcpAoListenerOwnerKind::Static,
                    peer,
                    prefix_len: 32,
                    preferred: *preferred,
                    deprecated: *deprecated,
                });
            }
            TcpAoMktReceipt { cores, metadata }
        }

        let current = receipt(&[(1, false, true), (2, true, false), (3, false, true)]);
        let survivors = receipt(&[(1, false, true), (2, true, false)]);
        assert_eq!(
            deletion_survivor_indices(&current, &survivors).unwrap(),
            vec![0, 1]
        );

        let reordered = receipt(&[(2, true, false), (1, false, true)]);
        assert!(deletion_survivor_indices(&current, &reordered).is_err());
        let metadata_edit = receipt(&[(1, false, false), (2, true, false)]);
        assert!(deletion_survivor_indices(&current, &metadata_edit).is_err());
        let unchanged = receipt(&[(1, false, true), (2, true, false), (3, false, true)]);
        assert!(deletion_survivor_indices(&current, &unchanged).is_err());
    }

    #[test]
    fn tcp_ao_rejects_invalid_prefix_and_key_lengths() {
        let mut key = base_key();
        key.prefix_len = 33;
        assert!(build_tcp_ao_add(&key).is_err());

        let mut key = base_key();
        key.key = b"";
        assert!(build_tcp_ao_add(&key).is_err());

        let too_long = [0u8; TCP_AO_MAXKEYLEN + 1];
        let mut key = base_key();
        key.key = &too_long;
        assert!(build_tcp_ao_add(&key).is_err());
    }

    #[test]
    fn tcp_ao_rejects_algorithm_names_without_nul_room() {
        let mut alg_name = [0u8; 64];
        assert!(write_alg_name(&mut alg_name, &"x".repeat(64)).is_err());
    }

    #[tokio::test]
    async fn rfc_rule_rtr_ao_full_key_and_rfc5926_profiles() {
        let peer = IpAddr::from([127, 0, 0, 1]);
        let secret = "0123456789abcdef".repeat(5);
        let live = match probe_tcp_ao_support() {
            TcpAoSupport::Supported => true,
            TcpAoSupport::Unsupported => false,
            TcpAoSupport::ProbeFailed(reason) => panic!("TCP-AO probe failed: {reason}"),
        };
        for (algorithm, name) in [
            (TcpAoAlgorithm::HmacSha1, "hmac(sha1)"),
            (TcpAoAlgorithm::CmacAes128, "cmac(aes128)"),
        ] {
            let config = TcpAoConfig {
                key: secret.as_str().into(),
                send_id: 1,
                recv_id: 2,
                algorithm,
                preferred: false,
                deprecated: false,
            };
            let active = tcp_ao_key_from_config(peer, 32, &config, TcpAoSocketRole::ActiveOpen);
            let request = build_tcp_ao_add(&active).unwrap();
            assert_eq!(request.keylen, 80);
            assert_eq!(&request.key[..80], secret.as_bytes());
            assert_eq!(&request.alg_name[..name.len()], name.as_bytes());
            assert_eq!(request.alg_name[name.len()], 0);
            if !live {
                eprintln!("skipping live {name} dial: kernel does not support TCP-AO");
                continue;
            }

            // Explicit peer parameters, not the configured dialer's kernel defaults.
            let listener = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
            set_tcp_ao_key(
                &listener,
                &TcpAoKey {
                    peer,
                    prefix_len: 32,
                    send_id: 2,
                    recv_id: 1,
                    algorithm,
                    mac_len: 12,
                    key: secret.as_bytes(),
                    set_current: false,
                    set_rnext: false,
                    scope_id: 0,
                },
            )
            .unwrap();
            listener.bind(&SocketAddr::new(peer, 0).into()).unwrap();
            listener.listen(1).unwrap();
            let addr = listener.local_addr().unwrap().as_socket().unwrap();
            let ring = crate::TcpAoKeyring(vec![config]);
            let stream = crate::connect_authenticated(
                addr,
                None,
                Some(&ring),
                "rtr-test",
                std::time::Duration::from_secs(2),
            )
            .await
            .unwrap();
            let keys = get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(&stream, entries)).unwrap();
            assert_eq!(keys.len(), 1);
            assert_eq!(keys[0].maclen, 12, "{name}");
            assert_eq!(
                decode_tcp_ao_key_state(&keys[0]).unwrap().algorithm,
                algorithm
            );
        }
    }

    #[test]
    fn tcp_ao_config_for_active_open_sets_current_and_rnext() {
        let config = TcpAoConfig {
            key: "secret".into(),
            send_id: 10,
            recv_id: 11,
            algorithm: TcpAoAlgorithm::HmacSha1,
            preferred: false,
            deprecated: false,
        };

        let key = tcp_ao_key_from_config(
            IpAddr::from([198, 51, 100, 1]),
            24,
            &config,
            TcpAoSocketRole::ActiveOpen,
        );

        assert_eq!(key.prefix_len, 24);
        assert_eq!(key.send_id, 10);
        assert_eq!(key.recv_id, 11);
        assert_eq!(key.algorithm, TcpAoAlgorithm::HmacSha1);
        assert_eq!(key.key, b"secret");
        assert!(key.set_current);
        assert!(key.set_rnext);
    }

    #[test]
    fn tcp_ao_config_for_listener_does_not_set_current_or_rnext() {
        let config = TcpAoConfig {
            key: "secret".into(),
            send_id: 10,
            recv_id: 11,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: true,
            deprecated: false,
        };

        let key = tcp_ao_key_from_config(
            "2001:db8::1".parse().unwrap(),
            48,
            &config,
            TcpAoSocketRole::Listener,
        );

        assert_eq!(key.prefix_len, 48);
        assert_eq!(key.algorithm, TcpAoAlgorithm::HmacSha256);
        assert!(!key.set_current);
        assert!(!key.set_rnext);
    }

    #[test]
    fn add_only_sequence_marks_nth_add_failure_as_mutating() {
        let actual = std::cell::RefCell::new(vec![true, false, false]);
        let adds = std::cell::Cell::new(0_usize);
        let mut present = vec![true, false, false];
        let error = run_add_only_sequence(
            &mut present,
            || Ok(actual.borrow().clone()),
            |index| {
                adds.set(adds.get() + 1);
                if adds.get() == 2 {
                    return Err(io::Error::other("injected second add failure"));
                }
                actual.borrow_mut()[index] = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.mutation_started());
        assert_eq!(adds.get(), 2);
    }

    #[test]
    fn add_only_sequence_marks_post_inventory_failure_as_mutating() {
        let actual = std::cell::RefCell::new(vec![true, false]);
        let mut present = actual.borrow().clone();
        let error = run_add_only_sequence(
            &mut present,
            || Ok(actual.borrow().clone()),
            |_index| Ok(()),
        )
        .unwrap_err();
        assert!(error.mutation_started());
        assert!(error.to_string().contains("post-add inventory"));
    }

    #[test]
    fn add_only_sequence_marks_post_add_selection_failure_as_mutating() {
        let actual = std::cell::RefCell::new(vec![true, false]);
        let verifies = std::cell::Cell::new(0_usize);
        let mut present = actual.borrow().clone();
        let error = run_add_only_sequence(
            &mut present,
            || {
                verifies.set(verifies.get() + 1);
                if verifies.get() == 3 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "injected Current/RNext drift",
                    ));
                }
                Ok(actual.borrow().clone())
            },
            |index| {
                actual.borrow_mut()[index] = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.mutation_started());
        assert!(error.to_string().contains("Current/RNext"));
    }

    #[test]
    fn delete_sequence_refuses_selected_targets_before_syscall_and_checks_post_state() {
        let delete_calls = std::cell::Cell::new(0_usize);
        let mut present = vec![true, true];
        let error = run_delete_sequence(
            &mut present,
            &[true, false],
            &[1],
            || Ok((vec![true, true], vec![false, true])),
            |_| {
                delete_calls.set(delete_calls.get() + 1);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!error.mutation_started());
        assert_eq!(delete_calls.get(), 0, "selected MKT reached DEL_KEY");

        let verify_calls = std::cell::Cell::new(0_usize);
        let delete_calls = std::cell::Cell::new(0_usize);
        let mut present = vec![true, true];
        let error = run_delete_sequence(
            &mut present,
            &[true, false],
            &[1],
            || {
                let call = verify_calls.get();
                verify_calls.set(call + 1);
                let selected = if call == 0 {
                    vec![false, false]
                } else {
                    vec![false, true]
                };
                Ok((vec![true, true], selected))
            },
            |_| {
                delete_calls.set(delete_calls.get() + 1);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!error.mutation_started());
        assert_eq!(verify_calls.get(), 2, "selection was not rechecked");
        assert_eq!(delete_calls.get(), 0, "newly selected MKT reached DEL_KEY");

        let actual = std::cell::RefCell::new(vec![true, true]);
        let mut present = actual.borrow().clone();
        let error = run_delete_sequence(
            &mut present,
            &[true, false],
            &[1],
            || Ok((actual.borrow().clone(), vec![false, false])),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(error.mutation_started());
        assert!(error.to_string().contains("post-delete inventory"));
    }

    /// Linux receipt for the LAN-545 deletion foundation. It proves both
    /// sides of the listener race: a child queued before `DEL_KEY` retains the
    /// old inventory, while a later child inherits only the survivors.
    #[test]
    #[ignore = "requires a Linux kernel with CONFIG_TCP_AO=y"]
    #[expect(
        clippy::too_many_lines,
        reason = "one real socket lifecycle proves the listener queue boundary and exact child deletion"
    )]
    fn tcp_ao_delete_kernel_receipt_preserves_covering_owners_and_queue_boundary() {
        use socket2::{Domain, Protocol, SockAddr, Type};

        fn key(secret: &str, id: u8, preferred: bool, deprecated: bool) -> TcpAoConfig {
            TcpAoConfig {
                key: secret.into(),
                send_id: id,
                recv_id: id,
                algorithm: TcpAoAlgorithm::HmacSha256,
                preferred,
                deprecated,
            }
        }

        fn connect_from(source: IpAddr, destination: SocketAddr, keyring: &TcpAoKeyring) -> Socket {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
            socket
                .bind(&SockAddr::from(SocketAddr::new(source, 0)))
                .unwrap();
            for (index, config) in keyring.startup_order().into_iter().enumerate() {
                set_tcp_ao_config(
                    &socket,
                    destination.ip(),
                    32,
                    config,
                    if index == 0 {
                        TcpAoSocketRole::ActiveOpen
                    } else {
                        TcpAoSocketRole::Listener
                    },
                )
                .unwrap();
            }
            socket
                .connect_timeout(
                    &SockAddr::from(destination),
                    std::time::Duration::from_secs(2),
                )
                .unwrap();
            socket
        }

        let source = IpAddr::from([127, 0, 0, 2]);
        let covering_peer = IpAddr::from([127, 0, 0, 0]);
        let current_covering = TcpAoKeyring(vec![
            key("lan545-retired-covering", 1, false, true),
            key("lan545-covering-survivor", 4, false, false),
        ]);
        let desired_covering = TcpAoKeyring(vec![key("lan545-covering-survivor", 4, false, false)]);
        let exact = TcpAoKeyring(vec![key("lan545-successor", 3, true, false)]);
        let client_current = TcpAoKeyring(vec![
            key("lan545-retired-covering", 1, false, true),
            key("lan545-covering-survivor", 4, false, false),
            key("lan545-successor", 3, true, false),
        ]);
        let client_desired = TcpAoKeyring(vec![
            key("lan545-covering-survivor", 4, false, false),
            key("lan545-successor", 3, true, false),
        ]);
        let current = [
            TcpAoMktOwner {
                owner: crate::listener::TcpAoListenerOwnerKind::Dynamic,
                peer: covering_peer,
                prefix_len: 24,
                keyring: &current_covering,
            },
            TcpAoMktOwner {
                owner: crate::listener::TcpAoListenerOwnerKind::Static,
                peer: source,
                prefix_len: 32,
                keyring: &exact,
            },
        ];
        let desired = [
            TcpAoMktOwner {
                owner: crate::listener::TcpAoListenerOwnerKind::Dynamic,
                peer: covering_peer,
                prefix_len: 24,
                keyring: &desired_covering,
            },
            TcpAoMktOwner {
                owner: crate::listener::TcpAoListenerOwnerKind::Static,
                peer: source,
                prefix_len: 32,
                keyring: &exact,
            },
        ];

        let listener = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        listener
            .bind(&SockAddr::from(
                "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            ))
            .unwrap();
        for owner in &current {
            for config in owner.keyring {
                set_tcp_ao_config(
                    &listener,
                    owner.peer,
                    owner.prefix_len,
                    config,
                    TcpAoSocketRole::Listener,
                )
                .unwrap();
            }
        }
        listener.listen(8).unwrap();
        let destination = listener.local_addr().unwrap().as_socket().unwrap();

        // Complete the handshake but leave the accepted child queued while
        // the listener inventory shrinks.
        let queued_client = connect_from(source, destination, &client_current);
        let listener_preflight = preflight_tcp_ao_delete(&listener, &current, &desired, None)
            .expect("inactive listener MKT is deletable");
        assert!(
            apply_tcp_ao_delete(&listener, listener_preflight, &desired)
                .unwrap()
                .is_none()
        );
        let listener_keys =
            get_tcp_ao_keys_with(|entries| query_tcp_ao_keys(&listener, entries)).unwrap();
        let mut listener_ids = listener_keys
            .iter()
            .map(|raw| raw.sndid)
            .collect::<Vec<_>>();
        listener_ids.sort_unstable();
        assert_eq!(listener_ids, vec![3, 4]);

        let (queued_child, _) = listener.accept().unwrap();
        set_tcp_ao_rnext(&queued_child, 3).unwrap();
        let queued_before = get_tcp_ao_info(&queued_child).unwrap();
        assert_eq!(queued_before.keys.len(), 3);
        let child_preflight =
            preflight_tcp_ao_delete(&queued_child, &current, &desired, Some(source))
                .expect("queued child retains an exact deletable previous inventory");
        let queued_after = apply_tcp_ao_delete(&queued_child, child_preflight, &desired)
            .unwrap()
            .expect("connected deletion returns an exact snapshot");
        assert_eq!(queued_after.current_key, 3);
        assert_eq!(queued_after.rnext_key, 3);
        assert_eq!(queued_after.keys.len(), 2);
        assert!(queued_after.keys.iter().any(|state| {
            state.peer == covering_peer && state.prefix_len == 24 && state.send_id == 4
        }));
        assert!(
            queued_after.keys.iter().any(|state| {
                state.peer == source && state.prefix_len == 32 && state.send_id == 3
            })
        );

        // A connection completed after listener deletion inherits only the
        // covering owner plus the exact-owner successor.
        let post_client = connect_from(source, destination, &client_desired);
        let (post_child, _) = listener.accept().unwrap();
        set_tcp_ao_rnext(&post_child, 3).unwrap();
        let post_info = get_tcp_ao_info(&post_child).unwrap();
        let mut post_ids = post_info
            .keys
            .iter()
            .map(|state| state.send_id)
            .collect::<Vec<_>>();
        post_ids.sort_unstable();
        assert_eq!(post_ids, vec![3, 4]);

        // The foundation refuses a selected target before DEL_KEY. Exact
        // inspection afterward proves that refusal did not mutate the child.
        let covering_only = [TcpAoMktOwner {
            owner: crate::listener::TcpAoListenerOwnerKind::Dynamic,
            peer: covering_peer,
            prefix_len: 24,
            keyring: &desired_covering,
        }];
        let error = preflight_tcp_ao_delete(&post_child, &desired, &covering_only, Some(source))
            .err()
            .expect("Current/RNext successor deletion must be refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let after_refusal = get_tcp_ao_info(&post_child).unwrap();
        let mut after_refusal_ids = after_refusal
            .keys
            .iter()
            .map(|state| state.send_id)
            .collect::<Vec<_>>();
        after_refusal_ids.sort_unstable();
        assert_eq!(after_refusal_ids, vec![3, 4]);

        drop((queued_client, queued_child, post_client, post_child));
    }

    #[test]
    fn tcp_ao_probe_classifies_kernel_response() {
        let support = probe_tcp_ao_support();
        if let TcpAoSupport::ProbeFailed(err) = support {
            assert_ne!(err.len(), 0);
        }
    }

    /// Two keys with the same `KeyID` on overlapping peers would let the
    /// kernel pick either secret.
    #[test]
    fn tcp_ao_key_id_collisions_are_refused_on_overlapping_peers() {
        for (left, left_len, right, right_len, overlap) in [
            ("192.0.2.1", 24, "192.0.2.129", 24, true),
            ("192.0.2.1", 24, "192.0.3.1", 24, false),
            ("192.0.2.1", 0, "192.0.3.1", 32, true),
            ("2001:db8::1", 64, "2001:db8::ffff:1", 64, true),
            ("2001:db8::1", 64, "2001:db9::1", 64, false),
            ("2001:db8::1", 0, "2001:db9::1", 128, true),
            ("192.0.2.1", 0, "2001:db8::1", 0, false),
        ] {
            assert_eq!(
                prefixes_overlap(
                    left.parse().unwrap(),
                    left_len,
                    right.parse().unwrap(),
                    right_len
                ),
                overlap,
                "{left}/{left_len} {right}/{right_len}"
            );
        }

        let ring = |send_id, recv_id| {
            let mut config = test_ao_config(send_id);
            config.recv_id = recv_id;
            TcpAoKeyring(vec![config])
        };
        let (first, same_send, same_recv) = (ring(7, 8), ring(7, 18), ring(17, 8));
        let connected = Some(IpAddr::from([203, 0, 113, 1]));
        for (name, other_peer, other, connected) in [
            ("same send ID", [192, 0, 2, 1], &same_send, None),
            ("same receive ID", [192, 0, 2, 1], &same_recv, None),
            // One connected socket holds the keys of both owners.
            ("one socket", [198, 51, 100, 1], &same_send, connected),
        ] {
            let owners = [
                test_owner([192, 0, 2, 0].into(), 24, &first),
                test_owner(other_peer.into(), 32, other),
            ];
            let error = desired_add_only_receipt(&owners, connected)
                .map(drop)
                .expect_err(name);
            assert!(error.to_string().contains("KeyID collision"), "{name}");
        }
    }

    /// Key changes stop when the socket holds a key nobody configured, holds
    /// one twice, or misses one that should be in use.
    #[test]
    fn tcp_ao_key_changes_refuse_an_unexpected_socket_inventory() {
        let range = IpAddr::from([192, 0, 2, 0]);
        let raw = |peer, prefix, id: u8, secret: &str| {
            let mut raw = raw_dump_key(peer, "hmac(sha256)", secret.as_bytes());
            (raw.prefix, raw.sndid, raw.rcvid) = (prefix, id, id + 1);
            raw
        };
        let ring = TcpAoKeyring(vec![test_ao_config(7), test_ao_config(8)]);
        let seven = || raw(range, 24, 7, "secret-7");
        let eight = || raw(range, 24, 8, "secret-8");
        let receipt =
            keyring_receipt_from_raw_inventory(&[seven(), eight()], range, 24, &ring, true)
                .unwrap();
        assert_eq!(
            reconcile_add_only_subset(&[eight()], &receipt, None).unwrap(),
            [false, true]
        );
        let peer = IpAddr::from([192, 0, 2, 9]);
        assert_eq!(
            reconcile_add_only_subset(&[raw(peer, 32, 8, "secret-8")], &receipt, Some(peer))
                .unwrap(),
            [false, true],
            "a connected socket stores the peer address, not the range"
        );
        for (name, keys) in [
            ("other secret", vec![raw(range, 24, 7, "foreign")]),
            ("twice", vec![seven(), seven()]),
        ] {
            let error = reconcile_add_only_subset(&keys, &receipt, None).expect_err(name);
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{name}");
        }

        let one = TcpAoKeyring(vec![test_ao_config(7)]);
        let mut redefined = one.clone();
        redefined.0[0].algorithm = TcpAoAlgorithm::HmacSha1;
        let current = [test_owner(range, 24, &one)];
        let desired = [test_owner(range, 24, &ring)];
        require_current_subset(&current, &desired, &[true, false]).unwrap();
        for (name, desired, present) in [
            ("not installed", &desired, [false, true]),
            (
                "redefined",
                &[test_owner(range, 24, &redefined)],
                [true, true],
            ),
        ] {
            let error = require_current_subset(&current, desired, &present).expect_err(name);
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{name}");
        }
    }

    /// Another change to the socket's keys stops the sequence. The error says
    /// whether this sequence changed something: only then is the connection
    /// dropped.
    #[test]
    fn tcp_ao_key_sequences_stop_when_the_inventory_changes_underneath() {
        // Each row lists what successive inspections of the socket return.
        for (views, reason, mutated) in [
            (
                vec![[true, false], [true, true]],
                "changed between add-only verification steps",
                false,
            ),
            (
                vec![[true, false], [true, false], [true, true], [false, true]],
                "changed after add-only convergence",
                true,
            ),
        ] {
            let mut views = views.into_iter();
            let error = run_add_only_sequence(
                &mut Vec::new(),
                || Ok(views.next().unwrap().to_vec()),
                |_| Ok(()),
            )
            .expect_err(reason);
            assert!(error.to_string().contains(reason), "{reason}: {error}");
            assert_eq!(error.mutation_started(), mutated, "{reason}");
        }
        for (views, reason, mutated) in [
            (
                vec![[true, false]],
                "did not begin from the exact current inventory",
                false,
            ),
            (
                vec![[true, true], [false, true]],
                "changed between deletion steps",
                false,
            ),
            (
                vec![[true, true], [true, true], [true, false], [true, true]],
                "did not converge to the exact survivor inventory",
                true,
            ),
        ] {
            let mut views = views.into_iter();
            let error = run_delete_sequence(
                &mut vec![true, true],
                &[true, false],
                &[1],
                || Ok((views.next().unwrap().to_vec(), vec![false, false])),
                |_| Ok(()),
            )
            .expect_err(reason);
            assert!(error.to_string().contains(reason), "{reason}: {error}");
            assert_eq!(error.mutation_started(), mutated, "{reason}");
        }
    }

    #[test]
    fn tcp_ao_selection_needs_one_owner_with_a_preferred_key() {
        let peer = IpAddr::from([192, 0, 2, 1]);
        let ring = |preferred, deprecated| {
            let mut config = test_ao_config(7);
            (config.preferred, config.deprecated) = (preferred, deprecated);
            TcpAoKeyring(vec![config])
        };
        let (preferred, retired, plain) =
            (ring(true, false), ring(false, true), ring(false, false));
        let owner = |ring| test_owner(peer, 32, ring);
        let selected = crate::listener::TcpAoSelectedOwner {
            owner: crate::listener::TcpAoListenerOwnerKind::Static,
            peer,
            prefix_len: 32,
        };
        assert_eq!(
            selected_owner_target(&[owner(&preferred)], selected)
                .unwrap()
                .send_id,
            7
        );
        for (owners, reason) in [
            (vec![], "absent"),
            (vec![owner(&preferred), owner(&preferred)], "duplicated"),
            (vec![owner(&retired)], "no selectable successor"),
            (vec![owner(&plain)], "explicitly preferred"),
        ] {
            let error = selected_owner_target(&owners, selected)
                .map(drop)
                .expect_err(reason);
            assert!(error.to_string().contains(reason), "{reason}: {error}");
        }
    }

    /// The reload that removes an MD5 key may run again after a partial
    /// failure, so a key that is already gone is not an error.
    #[test]
    fn removing_an_absent_md5_key_succeeds() {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        remove_tcp_md5sig(&socket, IpAddr::from([192, 0, 2, 1]), 32).unwrap();
    }

    fn test_ao_config(send_id: u8) -> TcpAoConfig {
        TcpAoConfig {
            key: format!("secret-{send_id}").into(),
            send_id,
            recv_id: send_id + 1,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        }
    }

    fn test_owner(peer: IpAddr, prefix_len: u8, keyring: &TcpAoKeyring) -> TcpAoMktOwner<'_> {
        TcpAoMktOwner {
            owner: crate::listener::TcpAoListenerOwnerKind::Static,
            peer,
            prefix_len,
            keyring,
        }
    }
}
