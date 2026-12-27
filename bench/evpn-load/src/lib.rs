//! Minimal iBGP peer for EVPN scale-load generation.
//!
//! Not a full BGP implementation — no FSM transitions beyond `OpenSent` →
//! `OpenConfirm` → `Established`, hold-timer enforcement is the only
//! timer wired (it tears the session if no inbound traffic arrives
//! within the negotiated hold window so a stuck RR is detected), no
//! graceful error recovery. The scope is one-shot scale harnesses that
//! open a session, flood routes, and measure convergence.
//!
//! Built directly on top of `rustbgpd-wire` + tokio. Keeps rate control
//! and message shape fully in this crate's control so Gate 5 does not
//! depend on another daemon's behavior as the load generator.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rustbgpd_wire::capability::{Afi, Capability, Safi};
use rustbgpd_wire::constants::{EXTENDED_MAX_MESSAGE_LEN, HEADER_LEN, MAX_MESSAGE_LEN};
use rustbgpd_wire::header::peek_message_length;
use rustbgpd_wire::message::{Message, decode_message, encode_message, encode_message_with_limit};
use rustbgpd_wire::open::OpenMessage;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep};

/// Errors during peer session setup or I/O.
#[derive(Debug, Error)]
pub enum PeerError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("wire encode: {0}")]
    Encode(#[from] rustbgpd_wire::error::EncodeError),
    #[error("wire decode: {0}")]
    Decode(#[from] rustbgpd_wire::error::DecodeError),
    #[error("remote closed connection before OPEN")]
    PrematureClose,
    #[error("expected OPEN, got {0:?}")]
    UnexpectedMessageDuringOpen(String),
    #[error("peer sent NOTIFICATION code={code} subcode={subcode}")]
    Notification { code: String, subcode: u8 },
    #[error("send channel closed")]
    SendChannelClosed,
    #[error("hold time must be 0 (disabled) or at least 3 seconds, got {0}")]
    InvalidHoldTime(u16),
    #[error("synthetic peer I/O control closed before acknowledgement")]
    IoControlClosed,
    #[error("synthetic peer task failed during settlement: {0}")]
    TaskFailed(String),
}

/// Peer session configuration.
#[derive(Debug, Clone)]
pub struct PeerConfig {
    /// Local listen address — the RR will dial us here. BGP uses 179.
    pub listen: SocketAddr,
    /// Our AS number (4-octet).
    pub local_as: u32,
    /// Our BGP router-id.
    pub router_id: Ipv4Addr,
    /// Hold time to advertise; also drives our KEEPALIVE cadence (hold/3).
    pub hold_time: u16,
    /// Address families to activate via `MultiProtocol` capability.
    pub families: Vec<(Afi, Safi)>,
    /// Advertise Extended Message (RFC 8654). When the peer's OPEN carries
    /// it too, messages up to 65,535 bytes are sent and accepted.
    pub extended_message: bool,
}

impl PeerConfig {
    /// A [`PeerConfig`] preloaded for L2VPN/EVPN only (single family).
    #[must_use]
    pub fn evpn_only(listen: SocketAddr, local_as: u32, router_id: Ipv4Addr) -> Self {
        Self {
            listen,
            local_as,
            router_id,
            hold_time: 90,
            families: vec![(Afi::L2Vpn, Safi::Evpn)],
            extended_message: false,
        }
    }
}

/// Handle to a live BGP session. Provides a send channel for outbound
/// messages and a receive stream for inbound ones.
///
/// **Important:** the inbound channel `rx` is bounded (currently
/// 65 536 messages). The reader task drives `rx_tx.send(m).await`,
/// which means it **back-pressures the TCP read loop** if the consumer
/// stops draining. A non-draining consumer (e.g. a write-only synthetic
/// peer) under sustained inbound traffic will eventually fill the
/// channel, the reader task will park on send, the kernel TCP receive
/// buffer will fill, and the remote peer's writer will block on
/// `write_all` — surfacing as "saturated" from rustbgpd's perspective.
///
/// This is fine for an honest BGP daemon because real BGP daemons
/// always drain their inbound traffic. For load-test scaffolding that
/// only sends, **either drain `rx` in a discard task or use a real
/// consumer**:
///
/// ```ignore
/// // Drain-and-discard pattern for a write-only synthetic peer.
/// let mut rx = handle.rx;
/// tokio::spawn(async move { while rx.recv().await.is_some() {} });
/// ```
///
/// The +49-min "wedge" the M33 soak harness reproduced before
/// `f7c1033` was exactly this: the testers leaked their `rx` and
/// stalled the RR's writer.
pub struct PeerHandle {
    /// Send messages to be written to the wire.
    pub tx: mpsc::Sender<Message>,
    /// Inbound messages decoded off the wire. **Must be drained** —
    /// see the type-level docs for the consumer-stalls-the-reader
    /// gotcha.
    pub rx: mpsc::Receiver<Message>,
    /// Time the session reached Established.
    pub established_at: Instant,
    /// Reader and writer tasks. Abort and join both before dropping their runtime.
    pub tasks: [tokio::task::JoinHandle<()>; 2],
    /// Acknowledged socket-read pauses and completed outbound writes for
    /// controlled recovery fixtures. Dropping it while paused closes the reader;
    /// dropping it during ordinary receiving leaves reads enabled.
    pub io_control: PeerIoControl,
}

impl PeerHandle {
    /// Drop all session channels and settle the reader and writer tasks.
    ///
    /// Deliberate cancellation is ignored; unexpected task failures (such as a
    /// panic) are reported only after both handles have been joined.
    ///
    /// # Errors
    ///
    /// Returns [`PeerError::TaskFailed`] if either background task failed
    /// unexpectedly.
    pub async fn settle(self) -> Result<(), PeerError> {
        let Self {
            tx,
            rx,
            tasks,
            io_control,
            ..
        } = self;
        drop(tx);
        drop(rx);
        drop(io_control);
        settle_tasks(tasks).await
    }
}

/// Abort any still-running background tasks and join every handle in `tasks`.
///
/// Deliberate cancellation ([`tokio::task::JoinError::is_cancelled`]) is
/// ignored; unexpected task failures (such as panics) are collected and
/// reported only after every remaining task handle has been joined.
///
/// # Errors
///
/// Returns [`PeerError::TaskFailed`] if any task terminated with a
/// non-cancellation [`tokio::task::JoinError`].
pub async fn settle_tasks(
    tasks: impl IntoIterator<Item = tokio::task::JoinHandle<()>>,
) -> Result<(), PeerError> {
    let tasks: Vec<_> = tasks.into_iter().collect();
    for task in &tasks {
        task.abort();
    }
    let mut errors = Vec::new();
    for task in tasks {
        if let Err(error) = task.await
            && !error.is_cancelled()
        {
            errors.push(error.to_string());
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(PeerError::TaskFailed(errors.join("; ")))
    }
}

#[derive(Clone, Copy)]
struct ReadRequest {
    generation: u64,
    paused: bool,
}

/// Control the actual TCP reader, independently of the decoded-message queue.
/// A write count includes messages sent through `PeerHandle::tx`, excluding
/// the OPEN/initial KEEPALIVE and automatically scheduled KEEPALIVEs.
pub struct PeerIoControl {
    read_request: watch::Sender<ReadRequest>,
    read_ack: watch::Receiver<u64>,
    write_completed: watch::Receiver<u64>,
}

impl PeerIoControl {
    /// Wait until the socket reader has applied this pause/resume generation.
    ///
    /// # Errors
    /// Returns an error when the reader exits before acknowledging the request.
    pub async fn set_reads_paused(&mut self, paused: bool) -> Result<(), PeerError> {
        let generation = self.read_request.borrow().generation + 1;
        self.read_request
            .send_replace(ReadRequest { generation, paused });
        self.read_ack
            .wait_for(|ack| *ack == generation)
            .await
            .map_err(|_| PeerError::IoControlClosed)?;
        Ok(())
    }

    /// Wait for the writer to finish exactly the submitted message count.
    /// The caller counts its successful sends, never queue depth or elapsed time.
    ///
    /// # Errors
    /// Returns an error when the writer exits before completing that count.
    pub async fn drain_writes(&mut self, submitted: u64) -> Result<(), PeerError> {
        self.write_completed
            .wait_for(|completed| *completed >= submitted)
            .await
            .map_err(|_| PeerError::IoControlClosed)?;
        Ok(())
    }
}

/// Listen on `cfg.listen`, accept the first inbound TCP, exchange OPEN,
/// send KEEPALIVE, and return a handle. The session continues in
/// background tasks (reader, writer, keepalive sender) until tx is
/// dropped or rx drains.
///
/// Listen-rather-than-dial is deliberate: rustbgpd's neighbor model
/// always actively dials its configured peers. If both sides dial,
/// the collision-resolution window holds the inbound TCP pending
/// while the outbound retries indefinitely (when the other side
/// isn't listening). Accepting inbound avoids the deadlock.
///
/// # Errors
///
/// Returns a [`PeerError`] if bind/accept, OPEN exchange, or initial
/// KEEPALIVE fails.
pub async fn establish(cfg: PeerConfig) -> Result<PeerHandle, PeerError> {
    validate_hold_time(cfg.hold_time)?;
    let listener = TcpListener::bind(cfg.listen).await?;
    establish_on(listener, cfg).await
}

/// Establish a synthetic peer on an already-bound listener.
///
/// The supplied listener is authoritative; `cfg.listen` remains descriptive
/// input and is never rebound. This lets callers reserve an ephemeral address,
/// publish its actual port, and transfer the exact socket into the handshake.
///
/// # Errors
///
/// Returns a [`PeerError`] if local-address inspection, accept, OPEN exchange,
/// or initial KEEPALIVE fails.
pub async fn establish_on(listener: TcpListener, cfg: PeerConfig) -> Result<PeerHandle, PeerError> {
    let hold = cfg.hold_time;
    establish_on_with_read_hold(listener, cfg, hold).await
}

/// [`establish_on`] with the reader's own hold timer set to `read_hold`
/// seconds instead of the advertised `cfg.hold_time` (0 disables it). The
/// reader's deadline runs from its last read and keeps running across a
/// read pause, so a fixture that pauses reads close to the negotiated hold
/// time sets a longer local one; the advertised value and the KEEPALIVE
/// cadence stay those of `cfg.hold_time`.
///
/// # Errors
///
/// As [`establish_on`], or when `read_hold` is 1 or 2 seconds.
pub async fn establish_on_with_read_hold(
    listener: TcpListener,
    cfg: PeerConfig,
    read_hold: u16,
) -> Result<PeerHandle, PeerError> {
    validate_hold_time(cfg.hold_time)?;
    validate_hold_time(read_hold)?;
    let listen = listener.local_addr()?;
    tracing::info!(%listen, "evpn-load peer listening for BGP session");
    let (stream, remote) = listener.accept().await?;
    tracing::info!(%remote, "evpn-load peer accepted inbound BGP connection");
    drop(listener);
    handshake(stream, cfg, read_hold, vec![])
        .await
        .map(|(handle, _)| handle)
}

/// Establish a synthetic peer over an already-connected TCP stream.
///
/// Used by drivers that dial the daemon's passive listener instead of
/// waiting for its active connect; `cfg.listen` is not used.
///
/// # Errors
///
/// Returns a [`PeerError`] if the OPEN exchange or initial KEEPALIVE fails.
pub async fn establish_stream(stream: TcpStream, cfg: PeerConfig) -> Result<PeerHandle, PeerError> {
    establish_stream_with_capabilities(stream, cfg, vec![])
        .await
        .map(|(handle, _)| handle)
}

/// Add capabilities to the normal OPEN and return the remote OPEN for negotiation checks.
///
/// # Errors
/// Returns a [`PeerError`] if the OPEN exchange or initial KEEPALIVE fails.
pub async fn establish_stream_with_capabilities(
    stream: TcpStream,
    cfg: PeerConfig,
    extra: Vec<Capability>,
) -> Result<(PeerHandle, OpenMessage), PeerError> {
    let hold = cfg.hold_time;
    handshake(stream, cfg, hold, extra).await
}

#[expect(clippy::too_many_lines, reason = "reader task body is the bulk")]
async fn handshake(
    mut stream: TcpStream,
    cfg: PeerConfig,
    // The reader's hold timer, in seconds; `cfg.hold_time` is advertised.
    hold: u16,
    extra: Vec<Capability>,
) -> Result<(PeerHandle, OpenMessage), PeerError> {
    validate_hold_time(cfg.hold_time)?;

    // Send our OPEN first — simplifies the handshake; the peer will
    // respond in kind.
    let mut our_open = build_open(&cfg);
    our_open.capabilities.extend(extra);
    let bytes = encode_message(&Message::Open(our_open))?;
    stream.write_all(&bytes).await?;

    // Read the peer's OPEN.
    let mut buf = BytesMut::with_capacity(4096);
    let peer_open = read_expected_open(&mut stream, &mut buf).await?;
    let max_len = if cfg.extended_message
        && peer_open
            .capabilities
            .iter()
            .any(|c| matches!(c, Capability::ExtendedMessage))
    {
        EXTENDED_MAX_MESSAGE_LEN
    } else {
        MAX_MESSAGE_LEN
    };

    // Send KEEPALIVE to confirm. At this point we treat the session as
    // Established. Hold-timer enforcement is wired in the reader task
    // (RFC 4271 §4.4 / §6.5): if no inbound traffic arrives within the
    // negotiated hold window the session is torn down so a stuck RR
    // gets detected rather than masked as "in progress".
    let ka = encode_message(&Message::Keepalive)?;
    stream.write_all(&ka).await?;

    let established_at = Instant::now();

    let (tx_out, mut tx_rx) = mpsc::channel::<Message>(1024);
    let (rx_tx, rx_out) = mpsc::channel::<Message>(65536);
    let (read_request, mut read_control) = watch::channel(ReadRequest {
        generation: 0,
        paused: false,
    });
    let (read_ack, read_acknowledged) = watch::channel(0);
    let (write_completed, write_progress) = watch::channel(0_u64);

    let (mut reader, mut writer) = stream.into_split();

    let ka_interval = keepalive_interval(cfg.hold_time);

    // Writer task: pulls from tx, writes to socket, injects periodic KEEPALIVE.
    let writer_task = tokio::spawn(async move {
        if let Some(interval) = ka_interval {
            let mut ka_tick = tokio::time::interval(interval);
            ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ka_tick.tick().await; // fire immediately, then cadence
            loop {
                tokio::select! {
                    msg = tx_rx.recv() => {
                        // `None` means every sender dropped (run finished). Bind
                        // the whole Option and exit on close: with the always-armed
                        // keepalive tick, a `Some(msg) =` pattern arm would just be
                        // disabled on close and `else` never reached, so the task
                        // would send KEEPALIVEs forever after the run ends.
                        let Some(msg) = msg else { return };
                        match encode_message_with_limit(&msg, max_len) {
                            Ok(bytes) => {
                                if writer.write_all(&bytes).await.is_err() {
                                    return;
                                }
                                write_completed.send_modify(|count| *count += 1);
                            }
                            Err(e) => {
                                tracing::error!(?e, "encode failed in writer task");
                                return;
                            }
                        }
                    }
                    _ = ka_tick.tick() => {
                        if let Ok(bytes) = encode_message(&Message::Keepalive)
                            && writer.write_all(&bytes).await.is_err() {
                                return;
                        }
                    }
                }
            }
        }
        while let Some(msg) = tx_rx.recv().await {
            let bytes = match encode_message_with_limit(&msg, max_len) {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::error!(?e, "encode failed in writer task");
                    return;
                }
            };
            if writer.write_all(&bytes).await.is_err() {
                return;
            }
            write_completed.send_modify(|count| *count += 1);
        }
    });

    // Reader task: framed decode, push to rx_tx, enforce hold timer.
    //
    // Hold-timer enforcement (RFC 4271 §4.4 / §6.5): if no inbound
    // message arrives within `hold` seconds the session is torn down.
    // For a synthetic peer this is the only way to detect a stuck RR
    // (TCP open, no traffic) — without the timer the tester would
    // sit forever and the harness would mistake silence for "in
    // progress." We implement it by selecting between socket read
    // and a deadline timer that gets reset on every byte received.
    let hold_secs = u64::from(hold);
    let reader_task = tokio::spawn(async move {
        let mut frame_buf = BytesMut::with_capacity(65536);
        let mut tmp = [0u8; 8192];
        let hold_dur = Duration::from_secs(hold_secs);
        // hold=0 means "no hold timer" per RFC 4271 §4.2 — disable enforcement.
        let timer_enabled = hold_secs > 0;
        let mut deadline = if timer_enabled {
            tokio::time::Instant::now() + hold_dur
        } else {
            // Far-future placeholder — never fires.
            tokio::time::Instant::now() + Duration::from_hours(24 * 365)
        };
        let mut control_live = true;
        loop {
            let request = *read_control.borrow_and_update();
            read_ack.send_replace(request.generation);
            if request.paused {
                if read_control.changed().await.is_err() {
                    return;
                }
                continue;
            }
            let n = tokio::select! {
                changed = read_control.changed(), if control_live => {
                    control_live = changed.is_ok();
                    continue;
                }
                read_res = reader.read(&mut tmp) => match read_res {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                },
                () = tokio::time::sleep_until(deadline), if timer_enabled => {
                    tracing::warn!(
                        hold_secs,
                        "hold timer expired — no inbound traffic from RR; closing session"
                    );
                    return;
                }
            };
            // Any received bytes reset the hold deadline (RFC 4271 §6.5).
            if timer_enabled {
                deadline = tokio::time::Instant::now() + hold_dur;
            }
            frame_buf.extend_from_slice(&tmp[..n]);
            loop {
                let have = frame_buf.len();
                if have < HEADER_LEN {
                    break;
                }
                let peek = peek_message_length(&frame_buf[..have], max_len);
                let total = match peek {
                    Ok(Some(len)) => usize::from(len),
                    Ok(None) => break,
                    Err(e) => {
                        tracing::error!(?e, "frame peek error — dropping session");
                        return;
                    }
                };
                if have < total {
                    break;
                }
                let msg_bytes = frame_buf.split_to(total).freeze();
                let mut mb = msg_bytes;
                match decode_message(&mut mb, max_len) {
                    Ok(m) => {
                        if rx_tx.send(m).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(?e, "decode error — dropping session");
                        return;
                    }
                }
            }
        }
    });

    Ok((
        PeerHandle {
            tx: tx_out,
            rx: rx_out,
            established_at,
            tasks: [writer_task, reader_task],
            io_control: PeerIoControl {
                read_request,
                read_ack: read_acknowledged,
                write_completed: write_progress,
            },
        },
        peer_open,
    ))
}

fn keepalive_interval(hold_time: u16) -> Option<Duration> {
    if hold_time == 0 {
        None
    } else {
        Some(Duration::from_secs(u64::from(hold_time) / 3))
    }
}

fn validate_hold_time(hold_time: u16) -> Result<(), PeerError> {
    if hold_time == 0 || hold_time >= 3 {
        Ok(())
    } else {
        Err(PeerError::InvalidHoldTime(hold_time))
    }
}

fn build_open(cfg: &PeerConfig) -> OpenMessage {
    let mut caps: Vec<Capability> = cfg
        .families
        .iter()
        .map(|(afi, safi)| Capability::MultiProtocol {
            afi: *afi,
            safi: *safi,
        })
        .collect();
    caps.push(Capability::FourOctetAs { asn: cfg.local_as });
    caps.push(Capability::RouteRefresh);
    if cfg.extended_message {
        caps.push(Capability::ExtendedMessage);
    }

    OpenMessage {
        version: 4,
        my_as: u16::try_from(cfg.local_as).unwrap_or(23456),
        hold_time: cfg.hold_time,
        bgp_identifier: cfg.router_id,
        capabilities: caps,
    }
}

async fn read_expected_open(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
) -> Result<OpenMessage, PeerError> {
    loop {
        let peek = peek_message_length(buf, MAX_MESSAGE_LEN)?;
        if let Some(total) = peek
            && buf.len() >= usize::from(total)
        {
            let slice = buf.split_to(usize::from(total)).freeze();
            let mut b: Bytes = slice;
            let msg = decode_message(&mut b, MAX_MESSAGE_LEN)?;
            return match msg {
                Message::Open(o) => Ok(o),
                Message::Notification(n) => Err(PeerError::Notification {
                    code: format!("{}", n.code),
                    subcode: n.subcode,
                }),
                other => Err(PeerError::UnexpectedMessageDuringOpen(format!(
                    "{:?}",
                    other.message_type()
                ))),
            };
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(PeerError::PrematureClose);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Convenience: sleep a small amount, useful in tests.
pub async fn yield_for(ms: u64) {
    sleep(Duration::from_millis(ms)).await;
}

/// Ethernet-style MAC generator keyed by index. Produces deterministic
/// MACs of the shape `02:00:00:AA:BB:CC` where the last 3 bytes are the
/// 24-bit index, useful for synthetic load.
#[must_use]
pub fn synth_mac(index: u32) -> [u8; 6] {
    let i = index & 0x00FF_FFFF;
    [
        0x02,
        0x00,
        0x00,
        ((i >> 16) & 0xFF) as u8,
        ((i >> 8) & 0xFF) as u8,
        (i & 0xFF) as u8,
    ]
}

/// 10-byte EVPN Ethernet Segment Identifier generator keyed by index.
/// Produces a deterministic, **non-zero** ESI (RFC 7432 §7.1 / §7.4
/// require ESI != 0 for Type 1/4): leading byte `0x03` (ESI Type 3 —
/// "MAC-based" per RFC 7432 §5), then a fixed 5-byte synthetic
/// es-sys-mac, then a 4-byte big-endian es-id derived from `index + 1`
/// so index=0 still yields a valid non-zero ESI.
#[must_use]
pub fn synth_esi(index: u32) -> [u8; 10] {
    let id = index.saturating_add(1).to_be_bytes();
    [
        0x03, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, id[0], id[1], id[2], id[3],
    ]
}

/// Convenience: build an IPv4 next-hop from a router-id.
#[must_use]
pub const fn v4_next_hop(id: Ipv4Addr) -> IpAddr {
    IpAddr::V4(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_control_waits_for_current_reader_generation_and_completed_writes() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let (read_request, requests) = watch::channel(ReadRequest {
            generation: 0,
            paused: false,
        });
        let (acknowledge, read_ack) = watch::channel(0);
        let (completed, write_completed) = watch::channel(0);
        let mut control = PeerIoControl {
            read_request,
            read_ack,
            write_completed,
        };
        let mut context = Context::from_waker(Waker::noop());
        {
            let mut pause = std::pin::pin!(control.set_reads_paused(true));
            assert!(pause.as_mut().poll(&mut context).is_pending());
            assert!(requests.borrow().paused);
            assert_eq!(requests.borrow().generation, 1);
            acknowledge.send_replace(1);
            assert!(matches!(
                pause.as_mut().poll(&mut context),
                Poll::Ready(Ok(()))
            ));
        }
        {
            let mut resume = std::pin::pin!(control.set_reads_paused(false));
            assert!(
                resume.as_mut().poll(&mut context).is_pending(),
                "old pause acknowledgement cannot resume reads"
            );
            assert!(!requests.borrow().paused);
            acknowledge.send_replace(2);
            assert!(matches!(
                resume.as_mut().poll(&mut context),
                Poll::Ready(Ok(()))
            ));
        }
        let mut drain = std::pin::pin!(control.drain_writes(3));
        assert!(drain.as_mut().poll(&mut context).is_pending());
        completed.send_replace(2);
        assert!(
            drain.as_mut().poll(&mut context).is_pending(),
            "partial writer progress cannot acknowledge full drain"
        );
        completed.send_replace(3);
        assert!(matches!(
            drain.as_mut().poll(&mut context),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn synth_mac_is_deterministic_and_locally_administered() {
        // 02: locally administered bit set, unicast.
        assert_eq!(synth_mac(0)[0], 0x02);
        assert_ne!(synth_mac(1), synth_mac(2));
        let m = synth_mac(0x0010_2030);
        assert_eq!(m[3..6], [0x10, 0x20, 0x30]);
    }

    #[test]
    fn peer_config_evpn_only_defaults() {
        let addr: SocketAddr = "0.0.0.0:179".parse().unwrap();
        let cfg = PeerConfig::evpn_only(addr, 65000, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(cfg.hold_time, 90);
        assert_eq!(cfg.families, vec![(Afi::L2Vpn, Safi::Evpn)]);
    }

    #[test]
    fn hold_zero_disables_periodic_keepalives() {
        assert_eq!(keepalive_interval(0), None);
        assert_eq!(keepalive_interval(3), Some(Duration::from_secs(1)));
        assert_eq!(keepalive_interval(180), Some(Duration::from_mins(1)));
    }

    #[test]
    fn rejects_hold_times_without_a_safe_keepalive_interval() {
        assert!(validate_hold_time(0).is_ok());
        assert!(matches!(
            validate_hold_time(1),
            Err(PeerError::InvalidHoldTime(1))
        ));
        assert!(matches!(
            validate_hold_time(2),
            Err(PeerError::InvalidHoldTime(2))
        ));
        assert!(validate_hold_time(3).is_ok());
    }

    #[tokio::test]
    async fn read_hold_replaces_the_advertised_hold_on_the_reader() {
        // Advertised 30 s, local 3 s: a silent peer ends the reader after 3 s.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let cfg = |hold_time| PeerConfig {
            listen: address,
            local_as: 64512,
            router_id: Ipv4Addr::LOCALHOST,
            hold_time,
            families: vec![(Afi::Ipv4, Safi::Unicast)],
            extended_message: false,
        };
        let (held, silent) =
            tokio::join!(establish_on_with_read_hold(listener, cfg(30), 3), async {
                establish_stream(TcpStream::connect(address).await.unwrap(), cfg(0)).await
            });
        // Keep the decoded-message queue open: a closed one ends the reader too.
        let PeerHandle {
            rx: _rx,
            tasks: [_, reader],
            ..
        } = held.unwrap();
        let started = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(20), reader)
            .await
            .expect("the 3 s read hold ends the reader")
            .unwrap();
        assert!(started.elapsed() >= Duration::from_secs(2));
        drop(silent);
    }

    /// A pair that both advertise Extended Message carries an UPDATE past
    /// 4,096 bytes; a pair where one side does not refuses to encode it.
    #[tokio::test]
    async fn extended_message_raises_the_limit_only_when_both_advertise_it() {
        use rustbgpd_wire::{Ipv4NlriEntry, Ipv4Prefix, Ipv4UnicastMode, UpdateMessage};
        let nlri: Vec<Ipv4NlriEntry> = (0..1_100_u32)
            .map(|index| Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::from((10 << 24) | (index << 8)), 24),
            })
            .collect();
        let attributes = [
            rustbgpd_wire::PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
            rustbgpd_wire::PathAttribute::AsPath(rustbgpd_wire::AsPath { segments: vec![] }),
            rustbgpd_wire::PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
        ];
        let update =
            UpdateMessage::build(&nlri, &[], &attributes, true, false, Ipv4UnicastMode::Body);
        assert!(update.encoded_len() > usize::from(MAX_MESSAGE_LEN));
        for (sender, receiver, carried) in [(true, true, true), (true, false, false)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let cfg = |extended_message| PeerConfig {
                listen: address,
                local_as: 64512,
                router_id: Ipv4Addr::LOCALHOST,
                hold_time: 30,
                families: vec![(Afi::Ipv4, Safi::Unicast)],
                extended_message,
            };
            let (from, to) = tokio::join!(establish_on(listener, cfg(sender)), async {
                establish_stream(TcpStream::connect(address).await.unwrap(), cfg(receiver)).await
            });
            let (from, mut to) = (from.unwrap(), to.unwrap());
            from.tx.send(Message::Update(update.clone())).await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match to.rx.recv().await {
                        Some(Message::Update(got)) => return Some(got),
                        Some(_) => {}
                        None => return None,
                    }
                }
            })
            .await
            .ok()
            .flatten();
            assert_eq!(
                got.is_some(),
                carried,
                "sender {sender}, receiver {receiver}"
            );
        }
    }

    #[tokio::test]
    async fn establish_on_accepts_the_supplied_ephemeral_listener() {
        let configured: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = TcpListener::bind(configured).await.unwrap();
        let actual = listener.local_addr().unwrap();
        assert_ne!(actual, configured);
        let cfg = PeerConfig {
            listen: configured,
            local_as: 64512,
            router_id: Ipv4Addr::LOCALHOST,
            hold_time: 30,
            families: vec![(Afi::Ipv4, Safi::Unicast)],
            extended_message: false,
        };

        let peer = tokio::spawn(establish_on(listener, cfg));
        let mut stream = TcpStream::connect(actual).await.unwrap();
        stream.shutdown().await.unwrap();

        assert!(matches!(
            peer.await.unwrap(),
            Err(PeerError::PrematureClose)
        ));
    }

    #[tokio::test]
    async fn settle_peer_handle_completes_tcp_tasks_and_ignores_deliberate_abort() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let cfg = PeerConfig {
            listen: address,
            local_as: 64512,
            router_id: Ipv4Addr::LOCALHOST,
            hold_time: 30,
            families: vec![(Afi::L2Vpn, Safi::Evpn)],
            extended_message: false,
        };
        let (server, client) = tokio::join!(establish_on(listener, cfg.clone()), async {
            establish_stream(TcpStream::connect(address).await.unwrap(), cfg).await
        });
        let (mut server, client) = (server.unwrap(), client.unwrap());
        // Settling the client tears down its active reader/writer over real TCP.
        client.settle().await.unwrap();
        // Server observes TCP EOF cleanly once the client closes its socket.
        tokio::time::timeout(Duration::from_secs(5), async {
            while server.rx.recv().await.is_some() {}
        })
        .await
        .expect("server must observe TCP EOF after client settles");
        server.settle().await.unwrap();
    }

    #[tokio::test]
    async fn settle_tasks_surfaces_panics_after_settling_all_remaining_owners() {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (dropped_tx, mut dropped_rx) = tokio::sync::oneshot::channel::<()>();
        let panicked = tokio::spawn(async {
            panic!("synthetic task failure");
        });
        // Wait until the panicked task has actually finished before settling so
        // its panic is deterministically recorded prior to deliberate abort.
        while !panicked.is_finished() {
            tokio::task::yield_now().await;
        }
        let live = tokio::spawn(async move {
            let _guard = DropSignal(Some(dropped_tx));
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();
        let err = settle_tasks([panicked, live])
            .await
            .expect_err("panicked task must surface an error");
        assert!(matches!(err, PeerError::TaskFailed(_)), "{err}");
        assert!(
            dropped_rx.try_recv().is_ok(),
            "remaining live owner must be settled before returning the panic error"
        );
    }
}
