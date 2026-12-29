//! evpn-rr-soak — long-running EVPN route-reflector soak driver.
//!
//! The reflector soak (`--rbgp`) adds policy, mobility, refresh, mixed
//! families and restart checkpoints to the scale driver's sliding windows.
//! Dials N iBGP route-reflector-client sessions into a running
//! rustbgpd and holds them for a fixed number of epochs. Each client
//! originates a sliding window of Type 2 (MAC/IP) and Type 5 (IP prefix)
//! routes. Every epoch:
//!
//! - optionally rewrites the live config to the next generation and sends
//!   SIGHUP to the daemon (by exact PID), then verifies one `complete`
//!   reload outcome and no other outcome on `/metrics`;
//! - optionally flaps one client (Cease/Administrative Reset, reconnect,
//!   re-announce) — client 0 never flaps;
//! - shifts every other client's windows (announce new, withdraw old),
//!   paced across the churn phase;
//! - waits until every client's reflected view equals the exact expected
//!   set: every other client's current windows, nothing else.
//!
//! Machine-read stdout lines (the soak runner copies them to cycles.log):
//! `converged (initial) ...`, `reload N issued`, `reload N complete`,
//! `evpn_flap n=K client=I down|up ...`, `evpn_epoch n=E ...`,
//! `evpn_receipt ...`, `evpn_session_lost ...` and `FAIL: ...`.
//!
//! Addressing matches `bench/scale/reloadstall/gen-scenario.py`: client
//! `i` binds `127.1.(i/200).(i%200+1)` and uses BGP identifier
//! `240.1.(i/200).(i%200+1)`, above the daemon's router-id so the inbound
//! connection wins collision resolution against the daemon's active dial.

#![deny(clippy::all)]
#![warn(clippy::pedantic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;
use rustbgpd_evpn_load::{PeerConfig, establish_stream, settle_tasks, synth_mac};
use rustbgpd_wire::attribute::{
    AsPath, ExtendedCommunity, MpReachNlri, MpUnreachNlri, Origin, PathAttribute,
};
use rustbgpd_wire::capability::{Afi, Safi};
use rustbgpd_wire::notification::cease_subcode;
use rustbgpd_wire::{
    EthernetSegmentIdentifier, EthernetTagId, EvpnIpPrefixRoute, EvpnIpPrefixValue, EvpnMacIp,
    EvpnRoute, Ipv4Prefix, MacAddress, Message, MplsLabel, NotificationCode, NotificationMessage,
    RouteDistinguisher, UpdateMessage,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;

#[path = "../fixtures.rs"]
mod fixtures;
#[path = "../inventory.rs"]
mod inventory;
#[path = "../qualification.rs"]
mod qualification;
#[path = "../reflector.rs"]
mod reflector;
#[path = "../refresh.rs"]
mod refresh;
#[path = "../secondary.rs"]
mod secondary;
#[path = "../transaction.rs"]
mod transaction;

/// Routes per UPDATE; a Type 2 MAC/IP NLRI is 37 bytes, so 40 fit 4096.
const BATCH: usize = 40;
/// Route Target 64512:100 and the RFC 9012 VXLAN encapsulation community.
const ROUTE_TARGET: u64 = 0x0002_FC00_0000_0064;
const ENCAP_VXLAN: u64 = 0x030C_0000_0000_0008;
const L2_VNI: u32 = 10_100;
const L3_VNI: u32 = 50_000;
const RELOAD_OUTCOMES: [&str; 4] = [
    "complete",
    "known_partial",
    "rejected_no_effect",
    "task_failed",
];
const COALESCED_SIGNALS: &str = "bgp_sighup_signals_coalesced_total";

#[derive(Parser, Debug)]
#[command(name = "evpn-rr-soak")]
#[command(about = "EVPN route-reflector soak driver: Type 2/5 churn, client flaps, reloads")]
struct Args {
    /// Daemon passive listener.
    #[arg(long, default_value = "127.0.0.1:1790")]
    daemon: SocketAddr,
    /// Number of route-reflector clients.
    #[arg(long)]
    clients: u32,
    /// Shared iBGP AS (u16, carried in the OPEN `my_as` field).
    #[arg(long, default_value_t = 64512)]
    asn: u16,
    /// Type 2 routes each client advertises at any time.
    #[arg(long)]
    type2: u32,
    /// Type 5 routes each client advertises at any time.
    #[arg(long)]
    type5: u32,
    /// Type 2 routes each client replaces per epoch.
    #[arg(long)]
    shift2: u32,
    /// Type 5 routes each client replaces per epoch.
    #[arg(long)]
    shift5: u32,
    /// Epochs to run after the initial convergence.
    #[arg(long)]
    epochs: u32,
    /// Nominal epoch length.
    #[arg(long)]
    epoch_secs: u64,
    /// Window over which the per-client churn of one epoch is spread.
    #[arg(long)]
    churn_secs: u64,
    /// Bound on post-churn convergence per epoch.
    #[arg(long, default_value_t = 60)]
    converge_cap_secs: u64,
    /// Bound on the initial table convergence.
    #[arg(long, default_value_t = 900)]
    initial_cap_secs: u64,
    /// Flap one client every N epochs (0 disables).
    #[arg(long, default_value_t = 0)]
    flap_every: u32,
    /// Reload every N epochs (0 disables).
    #[arg(long, default_value_t = 0)]
    reload_every: u32,
    /// Daemon PID to SIGHUP (required when reloading).
    #[arg(long)]
    daemon_pid: Option<u32>,
    /// Live config path the daemon reloads.
    #[arg(long)]
    config_live: Option<PathBuf>,
    /// Config generations copied over the live file in turn.
    #[arg(long, num_args = 2)]
    config_gens: Vec<PathBuf>,
    /// Daemon metrics endpoint (reload outcome evidence).
    #[arg(long)]
    metrics: Option<SocketAddr>,
    /// Finish handshake directory: write `ready`, wait for `ack`, then Cease.
    #[arg(long)]
    evidence_dir: Option<PathBuf>,
    /// Wait for this file (the runner's first sample) before epoch 1.
    #[arg(long)]
    start_file: Option<PathBuf>,
    /// Bound on waiting for the runner's `ack`.
    #[arg(long, default_value_t = 600)]
    finish_ack_secs: u64,
    /// Bound on a flapped client's reconnect.
    #[arg(long, default_value_t = 120)]
    reestablish_cap_secs: u64,
    /// Hold time advertised in OPEN.
    #[arg(long, default_value_t = 90)]
    hold_time: u16,
    /// Run the full reflector scenario with this operator CLI.
    #[arg(long, conflicts_with = "qualification_control_dir")]
    rbgp: Option<PathBuf>,
    /// Corrupt a received table or end the run early, to prove the gates.
    #[arg(long, requires = "rbgp", value_enum)]
    plant: Option<reflector::Fault>,
    /// Controlled recovery protocol on stdin; retain raw receiver UPDATEs here.
    #[arg(long)]
    qualification_control_dir: Option<PathBuf>,
    /// After the finish acknowledgement, print a final receiver receipt and
    /// fail unless the inventory is still exact (memory qualification).
    #[arg(long, requires = "evidence_dir")]
    final_inventory: bool,
}

#[derive(Clone, Copy)]
struct Shape {
    clients: u32,
    type2: u32,
    type5: u32,
    shift2: u32,
    shift5: u32,
}

impl Shape {
    /// Type 2 pool per client; the window slides through it.
    fn pool2(self) -> u32 {
        2 * self.type2
    }
    fn pool5(self) -> u32 {
        2 * self.type5
    }
    fn block(self) -> usize {
        (self.pool2() + self.pool5()) as usize
    }
    fn expected(self) -> u64 {
        u64::from(self.clients - 1) * u64::from(self.type2 + self.type5)
    }
    /// Pool indexes of client windows after `shifts` churn steps.
    fn window2(self, shifts: u64) -> impl Iterator<Item = u32> {
        window(shifts, self.shift2, self.type2, self.pool2())
    }
    fn window5(self, shifts: u64) -> impl Iterator<Item = u32> {
        window(shifts, self.shift5, self.type5, self.pool5())
    }
}

fn window(shifts: u64, shift: u32, width: u32, pool: u32) -> impl Iterator<Item = u32> {
    let start = u32::try_from(shifts * u64::from(shift) % u64::from(pool)).unwrap_or(0);
    (0..width).map(move |j| (start + j) % pool)
}

fn validate(args: &Args) -> anyhow::Result<()> {
    anyhow::ensure!(
        (3..=10_000).contains(&args.clients),
        "--clients must be in 3..=10000"
    );
    anyhow::ensure!(
        args.type2 > 0 && args.type5 > 0,
        "--type2 and --type5 must be positive"
    );
    anyhow::ensure!(
        args.type2 <= 0x0080_0000 && args.type5 <= 0x0020_0000,
        "--type2 must be <= 8388608 and --type5 <= 2097152 (pool encoding)"
    );
    anyhow::ensure!(
        (1..=args.type2).contains(&args.shift2) && (1..=args.type5).contains(&args.shift5),
        "--shift2/--shift5 must be in 1..=window"
    );
    anyhow::ensure!(args.epoch_secs > 0, "--epoch-secs must be positive");
    anyhow::ensure!(
        args.churn_secs < args.epoch_secs,
        "--churn-secs must be shorter than --epoch-secs"
    );
    if args.reload_every > 0 {
        anyhow::ensure!(
            args.daemon_pid.is_some()
                && args.config_live.is_some()
                && args.config_gens.len() == 2
                && args.metrics.is_some(),
            "--reload-every needs --daemon-pid, --config-live, --config-gens A B and --metrics"
        );
    }
    anyhow::ensure!(
        args.hold_time == 0 || args.hold_time >= 3,
        "--hold-time must be 0 or at least 3"
    );
    if args.rbgp.is_some() {
        anyhow::ensure!(
            args.clients >= 12
                && args.churn_secs >= 2
                && args.epochs >= 3
                && (args.shift2 < args.type2 || args.shift5 < args.type5)
                && args.reload_every == 1
                && args.flap_every == 1,
            "reflector rounds need 12 clients, 3 epochs, 2s churn, stable routes and both events each epoch"
        );
    }
    if args.qualification_control_dir.is_some() {
        anyhow::ensure!(
            args.epochs == 0 && args.reload_every == 0 && args.flap_every == 0,
            "controlled qualification owns churn/reload and forbids scheduled epochs/flaps"
        );
        anyhow::ensure!(
            args.evidence_dir.is_none() && args.start_file.is_none(),
            "controlled qualification uses its stdin handshakes"
        );
    }
    Ok(())
}

fn octets(i: u32) -> (u8, u8) {
    (
        u8::try_from(i / 200).unwrap_or(u8::MAX),
        u8::try_from(i % 200 + 1).unwrap_or(u8::MAX),
    )
}

fn source_addr(i: u32) -> Ipv4Addr {
    let (x, y) = octets(i);
    Ipv4Addr::new(127, 1, x, y)
}

fn router_id(i: u32) -> Ipv4Addr {
    let (x, y) = octets(i);
    Ipv4Addr::new(240, 1, x, y)
}

fn next_hop(i: u32) -> IpAddr {
    let (x, y) = octets(i);
    IpAddr::V4(Ipv4Addr::new(10, 1, x, y))
}

fn rd(i: u32) -> RouteDistinguisher {
    let (x, y) = octets(i);
    RouteDistinguisher::new([0, 1, 240, 1, x, y, 0, 1])
}

fn rd_origin(rd: RouteDistinguisher, clients: u32) -> Option<u32> {
    let [t0, t1, a, b, x, y, v0, v1] = rd.octets();
    if [t0, t1, a, b, v0, v1] != [0, 1, 240, 1, 0, 1] || !(1..=200).contains(&y) {
        return None;
    }
    let origin = u32::from(x) * 200 + u32::from(y) - 1;
    (origin < clients).then_some(origin)
}

fn type2_ip(idx: u32) -> Ipv4Addr {
    let [_, a, b, c] = idx.to_be_bytes();
    Ipv4Addr::new(10, a, b, c)
}

fn type5_prefix(idx: u32) -> Ipv4Prefix {
    let [_, a, b, c] = idx.to_be_bytes();
    Ipv4Prefix::new(Ipv4Addr::new(100, 64 + a, b, c), 32)
}

fn type2_route(origin: u32, idx: u32) -> EvpnRoute {
    EvpnRoute::MacIp(EvpnMacIp {
        rd: rd(origin),
        esi: EthernetSegmentIdentifier([0; 10]),
        ethernet_tag: EthernetTagId(0),
        mac: MacAddress(synth_mac(idx)),
        ip: Some(IpAddr::V4(type2_ip(idx))),
        label1: MplsLabel::new(L2_VNI),
        label2: None,
    })
}

fn type5_route(origin: u32, idx: u32) -> EvpnRoute {
    EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
        rd: rd(origin),
        esi: EthernetSegmentIdentifier([0; 10]),
        ethernet_tag: EthernetTagId(0),
        prefix: EvpnIpPrefixValue::V4(type5_prefix(idx)),
        gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        label: MplsLabel::new(L3_VNI),
    })
}

/// Map a received route to its (origin client, bit within the origin's
/// block); `None` for anything this driver never originates.
fn classify(route: &EvpnRoute, shape: Shape) -> Option<(u32, usize)> {
    match route {
        EvpnRoute::MacIp(r) => {
            let origin = rd_origin(r.rd, shape.clients)?;
            let [m0, m1, m2, a, b, c] = r.mac.0;
            let idx = u32::from_be_bytes([0, a, b, c]);
            let exact = [m0, m1, m2] == [2, 0, 0]
                && idx < shape.pool2()
                && r.ethernet_tag == EthernetTagId(0)
                && r.ip == Some(IpAddr::V4(type2_ip(idx)));
            exact.then_some((origin, idx as usize))
        }
        EvpnRoute::IpPrefix(r) => {
            let origin = rd_origin(r.rd, shape.clients)?;
            let EvpnIpPrefixValue::V4(prefix) = r.prefix else {
                return None;
            };
            let [p0, p1, b, c] = prefix.addr.octets();
            if p0 != 100 || !(64..128).contains(&p1) || prefix.len != 32 {
                return None;
            }
            let idx = u32::from_be_bytes([0, p1 - 64, b, c]);
            (idx < shape.pool5()).then_some((origin, (shape.pool2() + idx) as usize))
        }
        _ => None,
    }
}

/// The exact route `origin` advertises for a slot `classify` returned.
fn originated(origin: u32, offset: usize, shape: Shape) -> EvpnRoute {
    let offset = u32::try_from(offset).unwrap_or(u32::MAX);
    if offset < shape.pool2() {
        type2_route(origin, offset)
    } else {
        type5_route(origin, offset - shape.pool2())
    }
}

fn build_update(origin: u32, announce: Vec<EvpnRoute>, withdraw: Vec<EvpnRoute>) -> Message {
    let mut attrs = Vec::new();
    if !announce.is_empty() {
        attrs.push(PathAttribute::Origin(Origin::Igp));
        attrs.push(PathAttribute::AsPath(AsPath { segments: vec![] }));
        attrs.push(PathAttribute::LocalPref(100));
        attrs.push(PathAttribute::ExtendedCommunities(vec![
            ExtendedCommunity::new(ROUTE_TARGET),
            ExtendedCommunity::new(ENCAP_VXLAN),
        ]));
        attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            next_hop: next_hop(origin),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: announce,
            bgpls_announced: vec![],
            vpn_announced: vec![],
            labeled_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
    }
    if !withdraw.is_empty() {
        attrs.push(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: withdraw,
            bgpls_withdrawn: vec![],
            vpn_withdrawn: vec![],
            labeled_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        })));
    }
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &attrs,
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    ))
}

fn updates(origin: u32, routes: &[EvpnRoute], withdraw: bool) -> Vec<Message> {
    routes
        .chunks(BATCH)
        .map(|chunk| {
            if withdraw {
                build_update(origin, vec![], chunk.to_vec())
            } else {
                build_update(origin, chunk.to_vec(), vec![])
            }
        })
        .collect()
}

/// One client's reflected view: a bit per (origin, pool index).
struct View {
    bits: Vec<u64>,
    live: u64,
    invalid: u64,
    parse_errors: u64,
    self_reflected: u64,
    capture: Option<qualification::WireCapture>,
    qualification_communities: Option<Vec<u16>>,
    eors: u64,
    tracking: Option<inventory::Tracking>,
    /// The primary-lane probe's bits, and how many of their announcements
    /// and withdrawals this receiver has applied. While the probe runs these
    /// bits are outside the inventory the convergence checks compare.
    watched: Vec<usize>,
    watched_events: u64,
}

impl View {
    fn new(shape: Shape) -> Self {
        let total = shape.clients as usize * shape.block();
        Self {
            bits: vec![0; total.div_ceil(64)],
            live: 0,
            invalid: 0,
            parse_errors: 0,
            self_reflected: 0,
            capture: None,
            qualification_communities: None,
            eors: 0,
            tracking: None,
            watched: Vec::new(),
            watched_events: 0,
        }
    }

    fn has(&self, bit: usize) -> bool {
        self.bits[bit / 64] & (1 << (bit % 64)) != 0
    }

    fn apply(&mut self, me: u32, shape: Shape, route: &EvpnRoute, present: bool) {
        let Some((origin, offset)) = classify(route, shape) else {
            self.invalid += 1;
            return;
        };
        if origin == me {
            self.self_reflected += 1;
            return;
        }
        let bit = origin as usize * shape.block() + offset;
        if self.watched.contains(&bit) {
            self.watched_events += 1;
        }
        // `classify` matched the route key. An announcement must also carry
        // every non-key field the origin sent (ESI, labels, gateway): a
        // same-key route with other content replaces the originated route,
        // so the slot is cleared and the route counts as unexpected.
        // Withdrawals name only the key and are not content-checked.
        if present && *route != originated(origin, offset, shape) {
            self.invalid += 1;
            self.clear(bit);
            return;
        }
        if present {
            let mask = 1u64 << (bit % 64);
            let word = &mut self.bits[bit / 64];
            if *word & mask == 0 {
                *word |= mask;
                self.live += 1;
            }
        } else {
            // Under the controlled qualification protocol a withdrawal of a
            // route this receiver does not hold is a wire defect. The soak's
            // flap and reload legs keep set semantics.
            if self.qualification_communities.is_some() && !self.has(bit) {
                self.invalid += 1;
            }
            self.clear(bit);
        }
    }

    fn clear(&mut self, bit: usize) {
        let mask = 1u64 << (bit % 64);
        let word = &mut self.bits[bit / 64];
        if *word & mask != 0 {
            *word &= !mask;
            self.live -= 1;
        }
    }
}

struct Client {
    index: u32,
    tx: Option<mpsc::Sender<Message>>,
    view: Arc<Mutex<View>>,
    up: Arc<AtomicBool>,
    expect_down: Arc<AtomicBool>,
    shifts: u64,
    io_control: Option<rustbgpd_evpn_load::PeerIoControl>,
    submitted_messages: u64,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Client {
    fn new(index: u32, shape: Shape) -> Self {
        Self {
            index,
            tx: None,
            view: Arc::new(Mutex::new(View::new(shape))),
            up: Arc::new(AtomicBool::new(false)),
            expect_down: Arc::new(AtomicBool::new(false)),
            shifts: 0,
            io_control: None,
            submitted_messages: 0,
            tasks: Vec::new(),
        }
    }

    async fn settle(&mut self) -> anyhow::Result<()> {
        drop(self.tx.take());
        drop(self.io_control.take());
        settle_tasks(self.tasks.drain(..)).await?;
        Ok(())
    }
}

async fn settle_all_clients(clients: &mut [Client]) -> anyhow::Result<()> {
    let mut all_tasks = Vec::new();
    for client in clients.iter_mut() {
        drop(client.tx.take());
        drop(client.io_control.take());
        all_tasks.append(&mut client.tasks);
    }
    settle_tasks(all_tasks).await?;
    Ok(())
}

async fn settle_reload_task(
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    task.abort();
    match task.await {
        Ok(result) => result,
        Err(error) if error.is_cancelled() => Ok(()),
        Err(error) => Err(anyhow::anyhow!("reload settlement task failed: {error}")),
    }
}

fn wall_us() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_micros())
}

fn fail(message: &str) -> ! {
    println!("FAIL: {message}");
    std::process::exit(1)
}

async fn dial(
    args: &Args,
    i: u32,
    returning: bool,
) -> anyhow::Result<rustbgpd_evpn_load::PeerHandle> {
    let socket = TcpSocket::new_v4()?;
    if args.rbgp.is_some() && matches!(i, 9 | 10) {
        socket.set_recv_buffer_size(16384)?;
        // Loopback's 64 KB segments let the daemon's socket take over 1 MB
        // for a client that reads nothing, so its writer would never wait.
        // They also exceed this window: when the client reads again, the
        // kernel can hold the data back for many seconds, until its next
        // zero-window probe, which looks like a stall of the daemon.
        socket2::SockRef::from(&socket).set_tcp_mss(536)?;
    }
    if args.qualification_control_dir.is_some() {
        socket.set_recv_buffer_size(4096)?;
        anyhow::ensure!(
            socket.recv_buffer_size()? == 8192,
            "qualification requires the fixed Linux receive buffer"
        );
    }
    socket.bind(SocketAddr::new(IpAddr::V4(source_addr(i)), 0))?;
    let stream: TcpStream = socket.connect(args.daemon).await?;
    stream.set_nodelay(true)?;
    let cfg = PeerConfig {
        listen: args.daemon,
        local_as: u32::from(args.asn),
        router_id: router_id(i),
        hold_time: args.hold_time,
        families: vec![(Afi::L2Vpn, Safi::Evpn)],
        extended_message: false,
    };
    if args.rbgp.is_some() {
        return reflector::open(stream, cfg, i, returning).await;
    }
    Ok(establish_stream(stream, cfg).await?)
}

async fn connect(
    args: &Args,
    shape: Shape,
    client: &mut Client,
    lost: &Arc<AtomicBool>,
    cap: Duration,
) -> anyhow::Result<()> {
    connect_with_table(args, shape, client, lost, cap, None).await
}

async fn connect_with_table(
    args: &Args,
    shape: Shape,
    client: &mut Client,
    lost: &Arc<AtomicBool>,
    cap: Duration,
    initial: Option<Vec<u64>>,
) -> anyhow::Result<()> {
    client.settle().await?;
    // One deadline bounds the whole loop, including a single dial whose
    // TCP connect or OPEN wait never completes.
    let mut last_error = String::from("no attempt completed");
    let attempts = async {
        loop {
            match dial(args, client.index, initial.is_some()).await {
                Ok(handle) => break handle,
                Err(error) => {
                    tracing::debug!(client = client.index, %error, "dial retry");
                    last_error = error.to_string();
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    };
    let Ok(handle) = tokio::time::timeout(cap, attempts).await else {
        anyhow::bail!(
            "client {} did not establish within {} ms (last error: {last_error})",
            client.index,
            cap.as_millis()
        );
    };
    let mut view = View::new(shape);
    if args.rbgp.is_some() {
        let mut tracking = inventory::Tracking::new(initial);
        tracking.drop_table = client.index == 11 && args.plant == Some(reflector::Fault::Missing);
        view.tracking = Some(tracking);
    }
    if let Some(directory) = &args.qualification_control_dir {
        match qualification::WireCapture::new(directory, client.index) {
            Ok(capture) => {
                view.capture = Some(capture);
                view.qualification_communities =
                    Some(vec![0; shape.clients as usize * shape.block()]);
            }
            Err(error) => {
                if let Err(settle_err) = handle.settle().await {
                    anyhow::bail!("{error}; task settlement also failed: {settle_err}");
                }
                return Err(error.into());
            }
        }
    }
    let view = Arc::new(Mutex::new(view));
    let up = Arc::new(AtomicBool::new(true));
    let expect_down = Arc::new(AtomicBool::new(false));
    let rustbgpd_evpn_load::PeerHandle {
        tx,
        rx,
        tasks: [writer_task, reader_task],
        io_control,
        ..
    } = handle;
    let consumer_task = spawn_client_consumer(
        client.index,
        shape,
        rx,
        view.clone(),
        up.clone(),
        expect_down.clone(),
        lost.clone(),
    );
    client.tx = Some(tx);
    client.view = view;
    client.up = up;
    client.expect_down = expect_down;
    client.io_control = Some(io_control);
    client.submitted_messages = 0;
    client.tasks = vec![writer_task, reader_task, consumer_task];
    Ok(())
}

fn spawn_client_consumer(
    me: u32,
    shape: Shape,
    mut rx: mpsc::Receiver<Message>,
    task_view: Arc<Mutex<View>>,
    task_up: Arc<AtomicBool>,
    task_expect: Arc<AtomicBool>,
    task_lost: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(message) = rx.recv().await {
            let Message::Update(update) = message else {
                if matches!(message, Message::RouteRefresh(_)) {
                    let mut view = task_view.lock().unwrap();
                    if let Some(t) = &mut view.tracking
                        && let Err(e) = t.refresh.marker(&message)
                    {
                        t.error.get_or_insert_with(|| e.to_string());
                    }
                }
                continue;
            };
            let parsed = update.parse(true, false, &[]);
            let mut view = task_view
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(capture) = &mut view.capture
                && let Err(error) = capture.update(&update)
            {
                task_up.store(false, Ordering::SeqCst);
                task_lost.store(true, Ordering::SeqCst);
                panic!("receiver {me} wire capture: {error}");
            }
            let Ok(parsed) = parsed else {
                view.parse_errors += 1;
                continue;
            };
            if let Some(mut tracking) = view.tracking.take() {
                if let Err(e) = tracking.receive(&mut view, me, shape, &parsed.attributes) {
                    tracking.error.get_or_insert_with(|| e.to_string());
                }
                if !parsed.withdrawn.is_empty() || !parsed.announced.is_empty() {
                    view.invalid += 1;
                }
                view.tracking = Some(tracking);
                continue;
            }
            let community = qualification_community(&parsed.attributes);
            for attr in &parsed.attributes {
                match attr {
                    PathAttribute::MpReachNlri(mp) if mp.safi == Safi::Evpn => {
                        for route in &mp.evpn_announced {
                            view.apply(me, shape, route, true);
                            if let Some((origin, offset)) = classify(route, shape)
                                && let Some(communities) = &mut view.qualification_communities
                            {
                                communities[origin as usize * shape.block() + offset] = community;
                            }
                        }
                    }
                    PathAttribute::MpUnreachNlri(mp) if mp.safi == Safi::Evpn => {
                        if mp.evpn_withdrawn.is_empty() {
                            view.eors += 1;
                        }
                        for route in &mp.evpn_withdrawn {
                            view.apply(me, shape, route, false);
                        }
                    }
                    _ => {}
                }
            }
        }
        task_up.store(false, Ordering::SeqCst);
        if !task_expect.load(Ordering::SeqCst) {
            println!("evpn_session_lost client={me} wall_us={}", wall_us());
            task_lost.store(true, Ordering::SeqCst);
        }
    })
}

fn qualification_community(attributes: &[PathAttribute]) -> u16 {
    attributes
        .iter()
        .find_map(|attribute| {
            if let PathAttribute::Communities(values) = attribute {
                (values.len() == 1 && values[0] >> 16 == 65400)
                    .then(|| u16::try_from(values[0] & 0xffff).unwrap_or(0))
            } else {
                None
            }
        })
        .unwrap_or(0)
}

async fn send_all(client: &mut Client, messages: Vec<Message>) -> anyhow::Result<()> {
    let Some(tx) = &client.tx else {
        anyhow::bail!("client {} has no session", client.index);
    };
    for message in messages {
        if tx.send(message).await.is_err() {
            anyhow::bail!("client {} writer closed", client.index);
        }
        client.submitted_messages += 1;
    }
    Ok(())
}

async fn announce_window(shape: Shape, client: &mut Client) -> anyhow::Result<()> {
    let i = client.index;
    let routes: Vec<EvpnRoute> = shape
        .window2(client.shifts)
        .map(|idx| type2_route(i, idx))
        .chain(shape.window5(client.shifts).map(|idx| type5_route(i, idx)))
        .collect();
    send_all(client, updates(i, &routes, false)).await
}

/// Replace the oldest `shift` routes of each type with the next ones.
async fn churn(shape: Shape, client: &mut Client) -> anyhow::Result<u64> {
    let i = client.index;
    let pool2 = shape.pool2();
    let pool5 = shape.pool5();
    let start2 = shape.window2(client.shifts).next().unwrap_or(0);
    let start5 = shape.window5(client.shifts).next().unwrap_or(0);
    let new: Vec<EvpnRoute> = (0..shape.shift2)
        .map(|j| type2_route(i, (start2 + shape.type2 + j) % pool2))
        .chain((0..shape.shift5).map(|j| type5_route(i, (start5 + shape.type5 + j) % pool5)))
        .collect();
    let old: Vec<EvpnRoute> = (0..shape.shift2)
        .map(|j| type2_route(i, (start2 + j) % pool2))
        .chain((0..shape.shift5).map(|j| type5_route(i, (start5 + j) % pool5)))
        .collect();
    let mut messages = updates(i, &new, false);
    messages.extend(updates(i, &old, true));
    send_all(client, messages).await?;
    client.shifts += 1;
    Ok(u64::from(shape.shift2 + shape.shift5) * 2)
}

struct Check {
    /// Wall-clock time the check started (every view read is after it).
    wall_us: u128,
    receivers: u32,
    min_live: u64,
    max_live: u64,
    exact: bool,
    invalid: u64,
    parse_errors: u64,
    self_reflected: u64,
}

fn check(shape: Shape, clients: &[Client]) -> Check {
    check_state(shape, clients, &inventory::State::default())
}

fn check_state(shape: Shape, clients: &[Client], state: &inventory::State) -> Check {
    let mut out = Check {
        wall_us: wall_us(),
        receivers: 0,
        min_live: u64::MAX,
        max_live: 0,
        exact: true,
        invalid: 0,
        parse_errors: 0,
        self_reflected: 0,
    };
    let windows: Vec<(Vec<u32>, Vec<u32>)> =
        clients.iter().map(|c| state.window(shape, c)).collect();
    for client in clients {
        let view = client
            .view
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if client.up.load(Ordering::SeqCst) {
            out.receivers += 1;
        } else {
            out.exact = false;
        }
        // A running probe's routes are outside the compared inventory.
        let live = view.live - view.watched.iter().filter(|&&bit| view.has(bit)).count() as u64;
        out.min_live = out.min_live.min(live);
        out.max_live = out.max_live.max(live);
        out.invalid += view.invalid;
        out.parse_errors += view.parse_errors;
        out.self_reflected += view.self_reflected;
        let expected = state.expected(shape, client.index);
        if live != expected
            || view
                .tracking
                .as_ref()
                .is_some_and(|t| !t.exact(client.index, state))
        {
            out.exact = false;
        }
        // Equal count plus every expected bit set is set equality.
        if out.exact {
            for (origin, (w2, w5)) in windows.iter().enumerate() {
                if u32::try_from(origin).ok() == Some(client.index) {
                    continue;
                }
                let base = origin * shape.block();
                let all = w2.iter().all(|&idx| view.has(base + idx as usize))
                    && w5
                        .iter()
                        .all(|&idx| view.has(base + (shape.pool2() + idx) as usize));
                if !all {
                    out.exact = false;
                    break;
                }
            }
        }
    }
    out
}

/// Every client up and holding exactly the expected set, with no
/// unexpected or unparseable route seen.
fn converged(result: &Check, shape: Shape) -> bool {
    result.exact
        && result.invalid == 0
        && result.parse_errors == 0
        && result.self_reflected == 0
        && result.receivers == shape.clients
}

/// Poll until every client's reflected view is exact, or the cap expires.
async fn converge(
    shape: Shape,
    clients: &[Client],
    lost: &AtomicBool,
    cap: Duration,
) -> anyhow::Result<(bool, Check, u128)> {
    let started = Instant::now();
    loop {
        if lost.load(Ordering::SeqCst) {
            anyhow::bail!("a client session was lost unexpectedly");
        }
        if clients
            .first()
            .is_some_and(|c| c.view.lock().unwrap().tracking.is_some())
        {
            reflector::healthy(clients, lost)?;
        }
        let result = check(shape, clients);
        let ok = converged(&result, shape);
        if ok || started.elapsed() >= cap {
            return Ok((ok, result, started.elapsed().as_millis()));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn fetch_metrics(addr: SocketAddr) -> anyhow::Result<String> {
    let mut stream =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await??;
    stream
        .write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut body = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut body)).await??;
    let text = String::from_utf8(body)?;
    anyhow::ensure!(text.starts_with("HTTP/1."), "not an HTTP response");
    anyhow::ensure!(
        text.split(' ').nth(1) == Some("200"),
        "metrics status is not 200"
    );
    Ok(text)
}

fn reload_outcomes(body: &str) -> anyhow::Result<([u64; 4], u64)> {
    let mut out = [0; 4];
    for (slot, outcome) in out.iter_mut().zip(RELOAD_OUTCOMES) {
        let series = format!("bgp_sighup_reload_outcomes_total{{outcome=\"{outcome}\"}} ");
        let line = body
            .lines()
            .find(|line| line.starts_with(&series))
            .ok_or_else(|| anyhow::anyhow!("missing {series}"))?;
        *slot = line[series.len()..].trim().parse::<u64>()?;
    }
    let series = format!("{COALESCED_SIGNALS} ");
    let line = body
        .lines()
        .find(|line| line.starts_with(&series))
        .ok_or_else(|| anyhow::anyhow!("missing {series}"))?;
    let coalesced = line[series.len()..].trim().parse::<u64>()?;
    Ok((out, coalesced))
}

async fn issue_reload(args: &Args, n: u32) -> anyhow::Result<([u64; 4], u64)> {
    let metrics = args
        .metrics
        .ok_or_else(|| anyhow::anyhow!("reload without --metrics"))?;
    let before = fetch_metrics(metrics)
        .await
        .and_then(|body| reload_outcomes(&body))
        .map_err(|error| anyhow::anyhow!("reload {n} baseline evidence: {error}"))?;
    let gen_path = &args.config_gens[(n as usize - 1) % 2];
    let live = args.config_live.as_deref().unwrap_or_else(|| Path::new(""));
    if let Err(error) = std::fs::copy(gen_path, live) {
        anyhow::bail!("reload {n} config copy: {error}");
    }
    let pid = args
        .daemon_pid
        .ok_or_else(|| anyhow::anyhow!("reload without --daemon-pid"))?;
    let status = std::process::Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status();
    if !status.is_ok_and(|s| s.success()) {
        anyhow::bail!("reload {n} could not deliver SIGHUP to {pid}");
    }
    println!("reload {n} issued");
    Ok(before)
}

async fn settle_reload(metrics: SocketAddr, n: u32, before: ([u64; 4], u64)) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let after = fetch_metrics(metrics)
            .await
            .and_then(|body| reload_outcomes(&body))
            .map_err(|error| anyhow::anyhow!("reload {n} settlement evidence: {error}"))?;
        for (index, outcome) in RELOAD_OUTCOMES.iter().enumerate() {
            let Some(delta) = after.0[index].checked_sub(before.0[index]) else {
                anyhow::bail!("reload {n}: outcome counter {outcome} decreased");
            };
            if index > 0 && delta > 0 {
                anyhow::bail!("reload {n}: daemon outcome {outcome} (+{delta})");
            }
            if index == 0 && delta > 1 {
                anyhow::bail!("reload {n}: multiple completions for one SIGHUP");
            }
        }
        let Some(coalesced_delta) = after.1.checked_sub(before.1) else {
            anyhow::bail!("reload {n}: coalesced signal counter decreased");
        };
        if coalesced_delta > 0 {
            anyhow::bail!("reload {n}: daemon coalesced {coalesced_delta} SIGHUP signal(s)");
        }
        if after.0[0] > before.0[0] {
            println!("reload {n} complete");
            return Ok(());
        }
        if Instant::now() >= deadline {
            anyhow::bail!("reload {n} did not complete within 120 s");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn cease(subcode: u8) -> Message {
    Message::Notification(NotificationMessage::new(
        NotificationCode::Cease,
        subcode,
        bytes::Bytes::new(),
    ))
}

async fn wait_down(client: &Client, cap: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + cap;
    while client.up.load(Ordering::SeqCst) {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    true
}

async fn flap(
    args: &Args,
    shape: Shape,
    client: &mut Client,
    n: u32,
    lost: &Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let i = client.index;
    client.expect_down.store(true, Ordering::SeqCst);
    let started = Instant::now();
    if let Some(tx) = client.tx.take() {
        let _ = tx.send(cease(cease_subcode::ADMINISTRATIVE_RESET)).await;
    }
    println!("evpn_flap n={n} client={i} down wall_us={}", wall_us());
    let closed = wait_down(client, Duration::from_secs(30)).await;
    let settled = client.settle().await;
    if !closed {
        if let Err(settle_err) = settled {
            anyhow::bail!(
                "flap {n}: client {i} session did not close; task settlement failed: {settle_err}"
            );
        }
        anyhow::bail!("flap {n}: client {i} session did not close");
    }
    settled.map_err(|error| anyhow::anyhow!("flap {n}: client {i} old tasks failed: {error}"))?;
    let cap = Duration::from_secs(args.reestablish_cap_secs);
    connect(args, shape, client, lost, cap)
        .await
        .map_err(|error| anyhow::anyhow!("flap {n}: {error}"))?;
    announce_window(shape, client).await?;
    println!(
        "evpn_flap n={n} client={i} up wall_us={} reestablish_ms={}",
        wall_us(),
        started.elapsed().as_millis()
    );
    Ok(())
}

async fn finish(args: &Args, shape: Shape, clients: &mut [Client]) -> anyhow::Result<()> {
    if let Some(dir) = &args.evidence_dir {
        if let Err(error) = std::fs::create_dir_all(dir)
            .and_then(|()| std::fs::write(dir.join("ready"), b"ready\n"))
        {
            anyhow::bail!("finish handshake: {error}");
        }
        let deadline = Instant::now() + Duration::from_secs(args.finish_ack_secs);
        while !dir.join("ack").is_file() {
            if Instant::now() >= deadline {
                anyhow::bail!("finish handshake: no ack");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    // The caller settles between the receipt and this acknowledgement; an
    // update in that interval must not leave the earlier receipt standing.
    if args.final_inventory {
        let result = check(shape, clients);
        println!(
            "evpn_final_receipt receivers={} min_live={} max_live={} invalid={} parse_errors={} \
             self_reflected={}",
            result.receivers,
            result.min_live,
            result.max_live,
            result.invalid,
            result.parse_errors,
            result.self_reflected,
        );
        if !converged(&result, shape) {
            anyhow::bail!("receiver state changed before finish acknowledgement");
        }
    }
    for client in clients.iter_mut() {
        client.expect_down.store(true, Ordering::SeqCst);
        if let Some(tx) = client.tx.take() {
            let _ = tx.send(cease(cease_subcode::ADMINISTRATIVE_SHUTDOWN)).await;
        }
    }
    let mut close_error = None;
    for client in clients.iter() {
        if !wait_down(client, Duration::from_secs(30)).await {
            close_error = Some(anyhow::anyhow!(
                "client {} did not close after Cease",
                client.index
            ));
            break;
        }
    }
    let settled = settle_all_clients(clients).await;
    match (close_error, settled) {
        (None, Ok(())) => Ok(()),
        (Some(err), Ok(())) | (None, Err(err)) => Err(err),
        (Some(close_err), Err(settle_err)) => Err(anyhow::anyhow!(
            "{close_err}; task settlement also failed: {settle_err}"
        )),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let args = Args::parse();
    validate(&args)?;
    if let Some(directory) = &args.qualification_control_dir {
        std::fs::create_dir(directory)?;
    }
    let shape = Shape {
        clients: args.clients,
        type2: args.type2,
        type5: args.type5,
        shift2: args.shift2,
        shift5: args.shift5,
    };
    let lost = Arc::new(AtomicBool::new(false));
    let mut clients: Vec<Client> = (0..args.clients)
        .map(|index| Client::new(index, shape))
        .collect();

    let run_result = run_driver(&args, shape, &mut clients, &lost).await;
    let cleanup_result = settle_all_clients(&mut clients).await;
    match (run_result, cleanup_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => fail(&error.to_string()),
        (Err(run_err), Err(cleanup_err)) => fail(&format!(
            "{run_err}; task settlement also failed: {cleanup_err}"
        )),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the soak schedule reads top to bottom in one driver function"
)]
async fn run_driver(
    args: &Args,
    shape: Shape,
    clients: &mut [Client],
    lost: &Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let started = Instant::now();
    let initial_cap = Duration::from_secs(args.initial_cap_secs);
    for client in clients.iter_mut() {
        connect(args, shape, client, lost, initial_cap).await?;
    }
    if args.qualification_control_dir.is_some() {
        return qualification::run(args, shape, clients, lost).await;
    }
    if args.rbgp.is_some() {
        reflector::initialize(args, shape, clients, lost).await?;
    } else {
        for client in clients.iter_mut() {
            announce_window(shape, client).await?;
        }
    }
    let (ok, result, _) = converge(shape, clients, lost, initial_cap).await?;
    if !ok {
        anyhow::bail!(
            "initial convergence: receivers={} min_live={} max_live={} expected={} invalid={} parse_errors={}",
            result.receivers,
            result.min_live,
            result.max_live,
            shape.expected(),
            result.invalid,
            result.parse_errors
        );
    }
    println!(
        "converged (initial) clients={} expected={} ms={}",
        args.clients,
        shape.expected(),
        started.elapsed().as_millis()
    );

    let epoch = Duration::from_secs(args.epoch_secs);
    let churn_window = Duration::from_secs(args.churn_secs);
    let converge_cap = Duration::from_secs(args.converge_cap_secs);
    let (mut flaps, mut reloads, mut converged_epochs) = (0u32, 0u32, 0u32);
    if let Some(start) = &args.start_file {
        // The runner records its first sample before any epoch can flap a
        // client, so the sampled flap counter has a pre-fault baseline.
        let deadline = Instant::now() + Duration::from_secs(300);
        while !start.is_file() {
            if Instant::now() >= deadline {
                anyhow::bail!("start handshake: the runner never started sampling");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let schedule = Instant::now();
    for n in 1..=args.epochs {
        let t0 = (schedule + epoch * (n - 1)).max(Instant::now());
        tokio::time::sleep_until(t0.into()).await;
        if args.rbgp.is_some() {
            reflector::round(args, shape, clients, lost, n).await?;
            flaps += 4;
            reloads += 2;
            converged_epochs += 1;
            continue;
        }
        let reload = (args.reload_every > 0 && n % args.reload_every == 0).then(|| {
            reloads += 1;
            reloads
        });
        // Settlement is polled concurrently with the churn below, so the
        // recorded reload window is the reload's own duration.
        let mut settling = match reload {
            Some(r) => {
                let before = issue_reload(args, r).await?;
                let metrics = args
                    .metrics
                    .ok_or_else(|| anyhow::anyhow!("reload without --metrics"))?;
                Some(tokio::spawn(settle_reload(metrics, r, before)))
            }
            None => None,
        };
        let flapped = if args.flap_every > 0 && n % args.flap_every == 0 {
            flaps += 1;
            // Client 0 is the management-plane query subject and never flaps.
            let target = 1 + (flaps - 1) % (args.clients - 1);
            if let Err(err) = flap(args, shape, &mut clients[target as usize], flaps, lost).await {
                if let Some(task) = settling.take()
                    && let Err(reload_err) = settle_reload_task(task).await
                {
                    anyhow::bail!("{err}; reload settlement also failed: {reload_err}");
                }
                return Err(err);
            }
            Some(target)
        } else {
            None
        };
        let mut churned = 0;
        for (k, client) in clients.iter_mut().enumerate() {
            if Some(client.index) == flapped {
                continue;
            }
            let offset = churn_window * u32::try_from(k)? / args.clients;
            tokio::time::sleep_until((t0 + offset).into()).await;
            match churn(shape, client).await {
                Ok(count) => churned += count,
                Err(err) => {
                    if let Some(task) = settling.take()
                        && let Err(reload_err) = settle_reload_task(task).await
                    {
                        anyhow::bail!("{err}; reload settlement also failed: {reload_err}");
                    }
                    return Err(err);
                }
            }
        }
        if let Some(task) = settling.take() {
            match task.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err),
                Err(err) => anyhow::bail!("reload settlement task failed: {err}"),
            }
        }
        let (ok, result, converge_ms) = converge(shape, clients, lost, converge_cap).await?;
        converged_epochs += u32::from(ok);
        println!(
            "evpn_epoch n={n} check_wall_us={} receivers={} expected={} min_live={} \
             max_live={} converged={} \
             converge_ms={converge_ms} churn_events={churned} flap_client={} reload={} \
             invalid={} parse_errors={} self_reflected={}",
            result.wall_us,
            result.receivers,
            shape.expected(),
            result.min_live,
            result.max_live,
            u8::from(ok),
            flapped.map_or(-1, i64::from),
            reload.unwrap_or(0),
            result.invalid,
            result.parse_errors,
            result.self_reflected,
        );
    }
    // Hold the sessions to the end of the nominal window so the sampled
    // window covers the whole planned duration.
    tokio::time::sleep_until((schedule + epoch * args.epochs).into()).await;
    if lost.load(Ordering::SeqCst) {
        anyhow::bail!("a client session was lost unexpectedly");
    }
    let terminal = check(shape, clients);
    anyhow::ensure!(converged(&terminal, shape), "inexact terminal inventory");
    println!(
        "evpn_receipt clients={} expected={} epochs={} converged_epochs={converged_epochs} \
         flaps={flaps} reloads={reloads} receivers={} min_live={} max_live={} invalid={} \
         parse_errors={} self_reflected={}",
        args.clients,
        shape.expected(),
        args.epochs,
        terminal.receivers,
        terminal.min_live,
        terminal.max_live,
        terminal.invalid,
        terminal.parse_errors,
        terminal.self_reflected,
    );
    finish(args, shape, clients).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape() -> Shape {
        Shape {
            clients: 450,
            type2: 300,
            type5: 200,
            shift2: 30,
            shift5: 7,
        }
    }

    #[test]
    fn originated_routes_classify_back_to_their_origin_and_slot() {
        let s = shape();
        for origin in [0, 199, 200, 449] {
            for idx in [0, 1, s.pool2() - 1] {
                assert_eq!(
                    classify(&type2_route(origin, idx), s),
                    Some((origin, idx as usize))
                );
            }
            for idx in [0, 255, s.pool5() - 1] {
                assert_eq!(
                    classify(&type5_route(origin, idx), s),
                    Some((origin, (s.pool2() + idx) as usize))
                );
            }
        }
    }

    #[test]
    fn foreign_and_out_of_pool_routes_are_invalid() {
        let s = shape();
        assert_eq!(classify(&type2_route(450, 0), s), None);
        assert_eq!(classify(&type2_route(0, s.pool2()), s), None);
        assert_eq!(classify(&type5_route(0, s.pool5()), s), None);
        let EvpnRoute::MacIp(mut wrong_ip) = type2_route(1, 5) else {
            unreachable!()
        };
        wrong_ip.ip = Some(IpAddr::V4(type2_ip(6)));
        assert_eq!(classify(&EvpnRoute::MacIp(wrong_ip), s), None);
    }

    #[test]
    fn windows_slide_through_the_pool_and_wrap() {
        let s = Shape {
            clients: 3,
            type2: 4,
            type5: 2,
            shift2: 3,
            shift5: 1,
        };
        assert_eq!(s.window2(0).collect::<Vec<_>>(), [0, 1, 2, 3]);
        assert_eq!(s.window2(1).collect::<Vec<_>>(), [3, 4, 5, 6]);
        assert_eq!(s.window2(2).collect::<Vec<_>>(), [6, 7, 0, 1]);
        assert_eq!(s.window5(3).collect::<Vec<_>>(), [3, 0]);
    }

    #[test]
    fn view_tracks_set_semantics_and_rejects_self_and_foreign() {
        let s = shape();
        let mut view = View::new(s);
        view.apply(1, s, &type2_route(2, 7), true);
        view.apply(1, s, &type2_route(2, 7), true);
        assert_eq!(view.live, 1);
        view.apply(1, s, &type2_route(1, 7), true);
        assert_eq!((view.live, view.self_reflected), (1, 1));
        view.apply(1, s, &type5_route(450, 0), true);
        assert_eq!(view.invalid, 1);
        view.apply(1, s, &type2_route(2, 7), false);
        view.apply(1, s, &type2_route(2, 7), false);
        assert_eq!(view.live, 0);
        assert_eq!(view.invalid, 1, "the soak keeps set semantics");
        view.qualification_communities = Some(Vec::new());
        view.apply(1, s, &type2_route(2, 7), false);
        assert_eq!(
            view.invalid, 2,
            "a controlled run counts a withdrawal of a route it does not hold"
        );
    }

    #[test]
    fn an_unknown_withdrawal_cannot_be_hidden_by_a_later_announcement() {
        let s = Shape {
            clients: 3,
            type2: 2,
            type5: 1,
            shift2: 1,
            shift5: 1,
        };
        let clients = exact_fleet(s);
        {
            let mut view = clients[0].view.lock().unwrap();
            view.qualification_communities = Some(Vec::new());
            view.apply(0, s, &type2_route(1, 3), false);
            view.apply(0, s, &type2_route(1, 3), true);
            view.apply(0, s, &type2_route(1, 3), false);
        }
        let result = check(s, &clients);
        assert_eq!(result.min_live, s.expected());
        assert_eq!(result.max_live, s.expected());
        assert_eq!(result.invalid, 1);
        assert!(!converged(&result, s));
    }

    /// Routes that come back before the next table check were still lost.
    #[test]
    fn only_routes_that_the_step_removes_may_be_withdrawn() {
        let s = shape();
        let withdrawal = |idx| {
            let message = updates(1, &[type2_route(1, idx)], true).remove(0);
            let Message::Update(update) = message else {
                unreachable!("updates builds UPDATE messages")
            };
            update.parse(true, false, &[]).unwrap().attributes
        };
        let mut view = View::new(s);
        let mut tracking = inventory::Tracking::new(None);
        for idx in [3, 4] {
            view.apply(0, s, &type2_route(1, idx), true);
        }
        tracking.leaving = Arc::new([s.block() + 3].into());
        tracking
            .receive(&mut view, 0, s, &withdrawal(3))
            .expect("the step removes this route");
        let error = tracking
            .receive(&mut view, 0, s, &withdrawal(4))
            .unwrap_err()
            .to_string();
        assert!(error.contains("must stay"), "{error}");
        assert_eq!(view.live, 1);
    }

    /// The same for the routes outside the windows, at each receiver.
    #[test]
    fn only_fixture_routes_that_the_step_removes_may_be_withdrawn() {
        use fixtures::Stage;
        let withdrawal = |message| {
            let Message::Update(update) = message else {
                unreachable!("both build UPDATE messages")
            };
            update.parse(true, false, &[]).unwrap().attributes
        };
        let moving = |me, stage| {
            let mut rows = fixtures::expected(me, stage);
            rows.retain(|r| r.mobility.is_some());
            rows.pop().map(|r| r.route)
        };
        let route = moving(4, Stage::Home).unwrap();
        let fixed = fixtures::expected(4, Stage::Home).swap_remove(0).route;
        let vpn = || withdrawal(secondary::vpn(false));
        let receive = |me, state: &inventory::State, attrs: Vec<PathAttribute>| {
            let mut tracking = inventory::Tracking::new(None);
            tracking.keep(me, state);
            tracking.receive(&mut View::new(shape()), me, shape(), &attrs)
        };
        let row = |route: &EvpnRoute| withdrawal(build_update(1, vec![], vec![route.clone()]));
        let away = inventory::State {
            stage: Stage::Away,
            vpn: true,
            ..Default::default()
        };
        // The route moved to client 3, which alone loses it.
        receive(3, &away, row(&route)).unwrap();
        for (me, attrs) in [(4, row(&route)), (4, row(&fixed)), (6, vpn())] {
            let error = receive(me, &away, attrs).unwrap_err().to_string();
            assert!(error.contains("must stay"), "{error}");
        }
        let limited = inventory::State {
            denied: true,
            uninterested: true,
            ..away
        };
        receive(5, &limited, row(&fixed)).unwrap();
        receive(6, &limited, row(&fixed)).unwrap();
        receive(6, &limited, vpn()).unwrap();
        receive(4, &limited, row(&fixed)).unwrap_err();
    }

    #[test]
    fn reflected_routes_must_match_every_originated_field() {
        let s = shape();
        let EvpnRoute::MacIp(base2) = type2_route(2, 7) else {
            unreachable!()
        };
        let EvpnRoute::IpPrefix(base5) = type5_route(2, 9) else {
            unreachable!()
        };
        let mut esi = base2.clone();
        esi.esi = EthernetSegmentIdentifier([1; 10]);
        let mut vni = base2.clone();
        vni.label1 = MplsLabel::new(L2_VNI + 1);
        let mut label2 = base2.clone();
        label2.label2 = Some(MplsLabel::new(1));
        let mut gateway = base5;
        gateway.gateway = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut l3vni = base5;
        l3vni.label = MplsLabel::new(L3_VNI + 1);
        let mut esi5 = base5;
        esi5.esi = EthernetSegmentIdentifier([1; 10]);
        for (good, bad) in [
            (type2_route(2, 7), EvpnRoute::MacIp(esi)),
            (type2_route(2, 7), EvpnRoute::MacIp(vni)),
            (type2_route(2, 7), EvpnRoute::MacIp(label2)),
            (type5_route(2, 9), EvpnRoute::IpPrefix(gateway)),
            (type5_route(2, 9), EvpnRoute::IpPrefix(l3vni)),
            (type5_route(2, 9), EvpnRoute::IpPrefix(esi5)),
        ] {
            let mut view = View::new(s);
            view.apply(1, s, &good, true);
            assert_eq!((view.live, view.invalid), (1, 0));
            // Same key, different content: it replaces the originated route,
            // so the slot is no longer held and the route is unexpected.
            view.apply(1, s, &bad, true);
            assert_eq!((view.live, view.invalid), (0, 1), "{bad:?}");
            // A withdrawal names only the key; it is never content-checked.
            view.apply(1, s, &good, true);
            view.apply(1, s, &bad, false);
            assert_eq!((view.live, view.invalid), (0, 1), "{bad:?}");
        }
    }

    fn exact_fleet(s: Shape) -> Vec<Client> {
        (0..s.clients)
            .map(|index| {
                let mut view = View::new(s);
                for origin in (0..s.clients).filter(|&o| o != index) {
                    for idx in s.window2(0) {
                        view.apply(index, s, &type2_route(origin, idx), true);
                    }
                    for idx in s.window5(0) {
                        view.apply(index, s, &type5_route(origin, idx), true);
                    }
                }
                Client {
                    index,
                    tx: None,
                    view: Arc::new(Mutex::new(view)),
                    up: Arc::new(AtomicBool::new(true)),
                    expect_down: Arc::new(AtomicBool::new(false)),
                    shifts: 0,
                    io_control: None,
                    submitted_messages: 0,
                    tasks: Vec::new(),
                }
            })
            .collect()
    }

    #[test]
    fn epoch_check_requires_every_withdrawn_route_to_be_absent() {
        let s = Shape {
            clients: 4,
            type2: 6,
            type5: 3,
            shift2: 2,
            shift5: 1,
        };
        let clients = exact_fleet(s);
        assert!(converged(&check(s, &clients), s));

        // Origin 2 churns once: its window moves on. Client 0 receives the
        // new routes but never the withdrawal of the old ones.
        let mut clients = exact_fleet(s);
        clients[2].shifts = 1;
        let start2 = s.window2(0).next().unwrap();
        let start5 = s.window5(0).next().unwrap();
        for client in clients.iter().filter(|c| c.index != 2) {
            let mut view = client.view.lock().unwrap();
            for j in 0..s.shift2 {
                view.apply(client.index, s, &type2_route(2, start2 + s.type2 + j), true);
            }
            for j in 0..s.shift5 {
                view.apply(client.index, s, &type5_route(2, start5 + s.type5 + j), true);
            }
            if client.index != 0 {
                for j in 0..s.shift2 {
                    view.apply(client.index, s, &type2_route(2, start2 + j), false);
                }
                for j in 0..s.shift5 {
                    view.apply(client.index, s, &type5_route(2, start5 + j), false);
                }
            }
        }
        let stale = check(s, &clients);
        assert!(!converged(&stale, s), "a stale withdrawn route must fail");
        assert!(stale.max_live > s.expected());

        // Same count, wrong set: one new route missing, one withdrawn
        // route still present.
        {
            let mut view = clients[0].view.lock().unwrap();
            for j in 1..s.shift2 {
                view.apply(0, s, &type2_route(2, start2 + j), false);
            }
            for j in 0..s.shift5 {
                view.apply(0, s, &type5_route(2, start5 + j), false);
            }
            view.apply(0, s, &type2_route(2, start2 + s.type2), false);
        }
        let swapped = check(s, &clients);
        assert_eq!(swapped.min_live, s.expected());
        assert_eq!(swapped.max_live, s.expected());
        assert!(
            !converged(&swapped, s),
            "equal counts with a stale route must fail"
        );

        // Delivering the last withdrawal and the missing route recovers.
        {
            let mut view = clients[0].view.lock().unwrap();
            view.apply(0, s, &type2_route(2, start2), false);
            view.apply(0, s, &type2_route(2, start2 + s.type2), true);
        }
        assert!(converged(&check(s, &clients), s));
    }

    #[test]
    fn check_records_its_own_start_time() {
        let s = Shape {
            clients: 3,
            type2: 2,
            type5: 1,
            shift2: 1,
            shift5: 1,
        };
        let clients = exact_fleet(s);
        let before = wall_us();
        let result = check(s, &clients);
        assert!(before <= result.wall_us && result.wall_us <= wall_us());
    }

    #[test]
    fn a_self_reflected_route_blocks_convergence() {
        let s = shape();
        let mut result = Check {
            wall_us: 1,
            receivers: s.clients,
            min_live: s.expected(),
            max_live: s.expected(),
            exact: true,
            invalid: 0,
            parse_errors: 0,
            self_reflected: 0,
        };
        assert!(converged(&result, s));
        result.self_reflected = 1;
        assert!(!converged(&result, s));
    }

    #[tokio::test]
    async fn establishment_is_bounded_when_the_peer_never_sends_open() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let daemon = listener.local_addr().unwrap().to_string();
        // Accept and hold every connection without ever answering OPEN.
        let held = tokio::spawn(async move {
            let mut sockets = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                sockets.push(socket);
            }
        });
        let args = Args::try_parse_from([
            "evpn-rr-soak",
            "--daemon",
            &daemon,
            "--clients",
            "3",
            "--type2",
            "2",
            "--type5",
            "2",
            "--shift2",
            "1",
            "--shift5",
            "1",
            "--epochs",
            "1",
            "--epoch-secs",
            "2",
            "--churn-secs",
            "1",
        ])
        .unwrap();
        let s = Shape {
            clients: 3,
            type2: 2,
            type5: 2,
            shift2: 1,
            shift5: 1,
        };
        let mut client = Client::new(1, s);
        let lost = Arc::new(AtomicBool::new(false));
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            connect(&args, s, &mut client, &lost, Duration::from_millis(500)),
        )
        .await
        .expect("connect must give up at its own cap, not hang");
        let error = outcome.expect_err("a peer that never sends OPEN must not establish");
        assert!(error.to_string().contains("within"), "{error}");
        held.abort();
    }

    #[test]
    fn full_batches_fit_the_standard_message_limit() {
        let routes: Vec<EvpnRoute> = (0..40u32).map(|i| type2_route(449, i)).collect();
        let encoded =
            rustbgpd_wire::encode_message(&build_update(449, routes.clone(), vec![])).unwrap();
        assert!(encoded.len() <= 4096);
        let encoded = rustbgpd_wire::encode_message(&build_update(449, vec![], routes)).unwrap();
        assert!(encoded.len() <= 4096);
    }

    #[test]
    fn reload_outcomes_require_every_series() {
        use std::fmt::Write as _;
        let mut body = String::new();
        for outcome in RELOAD_OUTCOMES {
            writeln!(
                body,
                "bgp_sighup_reload_outcomes_total{{outcome=\"{outcome}\"}} 3"
            )
            .unwrap();
        }
        writeln!(body, "{COALESCED_SIGNALS} 2").unwrap();
        assert_eq!(reload_outcomes(&body).unwrap(), ([3; 4], 2));
        let missing = body.replace("task_failed", "other");
        assert!(reload_outcomes(&missing).is_err());
        let missing_coalesced = body.replace(COALESCED_SIGNALS, "other");
        assert!(reload_outcomes(&missing_coalesced).is_err());
        let old_outcome = body.replace(
            COALESCED_SIGNALS,
            "bgp_sighup_reload_outcomes_total{outcome=\"coalesced\"}",
        );
        assert!(reload_outcomes(&old_outcome).is_err());
    }

    fn soak_args(daemon: SocketAddr) -> Args {
        Args::try_parse_from([
            "evpn-rr-soak",
            "--daemon",
            &daemon.to_string(),
            "--clients",
            "3",
            "--type2",
            "2",
            "--type5",
            "1",
            "--shift2",
            "1",
            "--shift5",
            "1",
            "--epochs",
            "1",
            "--epoch-secs",
            "2",
            "--churn-secs",
            "1",
            "--reestablish-cap-secs",
            "5",
        ])
        .unwrap()
    }

    fn small_shape() -> Shape {
        Shape {
            clients: 3,
            type2: 2,
            type5: 1,
            shift2: 1,
            shift5: 1,
        }
    }

    async fn accept_bgp_peer(listener: &tokio::net::TcpListener) -> rustbgpd_evpn_load::PeerHandle {
        accept_bgp_peer_with_hold(listener, 30).await
    }

    async fn accept_bgp_peer_with_hold(
        listener: &tokio::net::TcpListener,
        hold_time: u16,
    ) -> rustbgpd_evpn_load::PeerHandle {
        let (stream, _) = listener.accept().await.unwrap();
        let cfg = PeerConfig {
            listen: listener.local_addr().unwrap(),
            local_as: 64512,
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            hold_time,
            families: vec![(Afi::L2Vpn, Safi::Evpn)],
            extended_message: false,
        };
        establish_stream(stream, cfg).await.unwrap()
    }

    #[tokio::test]
    async fn connect_flap_and_finish_settle_reader_writer_and_consumer_over_tcp() {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let daemon = listener.local_addr().unwrap();
        let args = soak_args(daemon);
        let s = small_shape();
        let lost = Arc::new(AtomicBool::new(false));
        let mut clients = vec![Client::new(1, s)];

        // 1. Real TCP connect: retains [writer, reader, consumer].
        let server_accept = tokio::spawn(async move {
            let mut first = accept_bgp_peer(&listener).await;
            let got_reset = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(msg) = first.rx.recv().await {
                    if matches!(msg, Message::Notification(_)) {
                        return true;
                    }
                }
                false
            })
            .await
            .unwrap();
            assert!(got_reset, "flap must send Cease before closing session 1");
            first.settle().await.unwrap();

            // Accept reconnected session 2 after flap.
            let mut second = accept_bgp_peer(&listener).await;
            let mut saw_update = false;
            let mut saw_shutdown = false;
            tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(msg) = second.rx.recv().await {
                    match msg {
                        Message::Update(_) => saw_update = true,
                        Message::Notification(_) => {
                            saw_shutdown = true;
                            break;
                        }
                        _ => {}
                    }
                }
            })
            .await
            .unwrap();
            assert!(saw_update, "reconnected client must re-announce its window");
            assert!(saw_shutdown, "finish must send Cease on session 2");
            second.settle().await.unwrap();
        });

        connect(&args, s, &mut clients[0], &lost, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(
            clients[0].tasks.len(),
            3,
            "connect must retain writer, reader, and consumer handles"
        );

        // Attach a controlled drop-signal task to the old client's owned tasks
        // to prove flap() settles old tasks before replacing them on reconnect.
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (old_settled_tx, mut old_settled_rx) = tokio::sync::oneshot::channel();
        clients[0].tasks.push(tokio::spawn(async move {
            let _guard = DropSignal(Some(old_settled_tx));
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        }));
        started_rx.await.unwrap();

        flap(&args, s, &mut clients[0], 1, &lost).await.unwrap();
        assert!(
            old_settled_rx.try_recv().is_ok(),
            "flap must settle all old client tasks before reconnecting"
        );
        assert_eq!(
            clients[0].tasks.len(),
            3,
            "reconnected client must retain the new writer, reader, and consumer handles"
        );

        finish(&args, s, &mut clients).await.unwrap();
        assert!(
            clients[0].tasks.is_empty(),
            "finish must drain and settle all client tasks"
        );
        server_accept.await.unwrap();
    }

    #[tokio::test]
    async fn flap_and_early_error_surface_panics_after_settling_all_remaining_owners() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let daemon = listener.local_addr().unwrap();
        let args = soak_args(daemon);
        let s = small_shape();
        let lost = Arc::new(AtomicBool::new(false));
        let mut clients = vec![Client::new(0, s), Client::new(1, s)];

        let (c0_server, c1_server) = tokio::join!(
            async {
                let s0 = accept_bgp_peer(&listener).await;
                let s1 = accept_bgp_peer(&listener).await;
                (s0, s1)
            },
            async {
                connect(&args, s, &mut clients[0], &lost, Duration::from_secs(5))
                    .await
                    .unwrap();
                connect(&args, s, &mut clients[1], &lost, Duration::from_secs(5))
                    .await
                    .unwrap();
            }
        );
        let (mut s0, mut s1) = c0_server;
        let () = c1_server;

        // Inject a panicked task into client 1 while client 0 has live real TCP tasks.
        let panicked = tokio::spawn(async {
            panic!("client 1 consumer panic");
        });
        while !panicked.is_finished() {
            tokio::task::yield_now().await;
        }
        clients[1].tasks.push(panicked);

        // Close server side of client 1 when it receives Cease so wait_down succeeds
        // and flap reaches settlement of client 1's old tasks.
        let s1_close = tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(msg) = s1.rx.recv().await {
                    if matches!(msg, Message::Notification(_)) {
                        break;
                    }
                }
            })
            .await;
            s1.settle().await.unwrap();
        });

        let flap_err = flap(&args, s, &mut clients[1], 1, &lost)
            .await
            .expect_err("flap must surface unexpected panic from old client tasks");
        assert!(flap_err.to_string().contains("panic"), "{flap_err}");
        assert!(
            clients[1].tasks.is_empty(),
            "flap must settle all of client 1's tasks even when one panicked"
        );
        s1_close.await.unwrap();

        // Now attach a panicked task to client 1 and verify settle_all_clients settles
        // client 0's live real TCP tasks BEFORE returning the panic error.
        let panicked2 = tokio::spawn(async {
            panic!("client 1 exit panic");
        });
        while !panicked2.is_finished() {
            tokio::task::yield_now().await;
        }
        clients[1].tasks.push(panicked2);
        let settle_err = settle_all_clients(&mut clients)
            .await
            .expect_err("settle_all_clients must surface unexpected task panic");
        assert!(settle_err.to_string().contains("panic"), "{settle_err}");
        assert!(clients.iter().all(|c| c.tasks.is_empty()));

        // Client 0's server peer must observe TCP EOF proving client 0's live tasks settled.
        tokio::time::timeout(Duration::from_secs(5), async {
            while s0.rx.recv().await.is_some() {}
        })
        .await
        .expect("client 0's live tasks must be settled before surfacing client 1's panic");
        s0.settle().await.unwrap();
    }

    #[tokio::test]
    async fn finish_breaks_on_first_close_timeout_and_settles_all_clients_and_panics() {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let daemon = listener.local_addr().unwrap();
        let args = soak_args(daemon);
        let s = small_shape();
        let lost = Arc::new(AtomicBool::new(false));
        let mut clients = vec![Client::new(0, s), Client::new(1, s)];

        // Hold time 0 disables hold/keepalive timers on the negotiated TCP
        // sessions so paused time exercises only the finish close-wait cap.
        let ((mut s0, mut s1), ()) = tokio::join!(
            async {
                let s0 = accept_bgp_peer_with_hold(&listener, 0).await;
                let s1 = accept_bgp_peer_with_hold(&listener, 0).await;
                (s0, s1)
            },
            async {
                connect(&args, s, &mut clients[0], &lost, Duration::from_secs(5))
                    .await
                    .unwrap();
                connect(&args, s, &mut clients[1], &lost, Duration::from_secs(5))
                    .await
                    .unwrap();
            }
        );

        let (c0_started_tx, c0_started_rx) = tokio::sync::oneshot::channel();
        let (c0_dropped_tx, mut c0_dropped_rx) = tokio::sync::oneshot::channel();
        clients[0].tasks.push(tokio::spawn(async move {
            let _guard = DropSignal(Some(c0_dropped_tx));
            let _ = c0_started_tx.send(());
            std::future::pending::<()>().await;
        }));
        c0_started_rx.await.unwrap();

        let (c1_started_tx, c1_started_rx) = tokio::sync::oneshot::channel();
        let (c1_dropped_tx, mut c1_dropped_rx) = tokio::sync::oneshot::channel();
        clients[1].tasks.push(tokio::spawn(async move {
            let _guard = DropSignal(Some(c1_dropped_tx));
            let _ = c1_started_tx.send(());
            std::future::pending::<()>().await;
        }));
        c1_started_rx.await.unwrap();

        let panicked = tokio::spawn(async {
            panic!("client 1 task panicked before finish close timeout");
        });
        while !panicked.is_finished() {
            tokio::task::yield_now().await;
        }
        clients[1].tasks.push(panicked);

        // Neither server closes its write half, so both clients remain up past
        // the 30 s wait_down cap. finish() must break after the first cap,
        // settle every task on both clients, and report both errors.
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let err = finish(&args, s, &mut clients)
            .await
            .expect_err("stuck clients must fail finish after first close timeout");
        let elapsed = start.elapsed();
        tokio::time::resume();

        assert!(
            elapsed >= Duration::from_secs(30) && elapsed < Duration::from_secs(35),
            "finish must break after the first 30 s close cap, took {elapsed:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("client 0 did not close after Cease"),
            "{text}"
        );
        assert!(text.contains("task settlement also failed"), "{text}");
        assert!(text.contains("panic"), "{text}");
        assert!(
            clients.iter().all(|c| c.tasks.is_empty()),
            "finish must drain and settle all task handles on both clients"
        );
        assert!(
            c0_dropped_rx.try_recv().is_ok(),
            "client 0 tasks must be settled after first timeout"
        );
        assert!(
            c1_dropped_rx.try_recv().is_ok(),
            "client 1 tasks must be settled after first timeout"
        );

        for server in [&mut s0, &mut s1] {
            tokio::time::timeout(Duration::from_secs(5), async {
                while server.rx.recv().await.is_some() {}
            })
            .await
            .expect("server peer must observe TCP EOF after finish settlement");
        }
        s0.settle().await.unwrap();
        s1.settle().await.unwrap();
    }
}
