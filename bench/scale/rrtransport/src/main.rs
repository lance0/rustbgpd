use rustbgpd_rib::PeerId;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use rustbgpd_evpn_load::{establish_on, PeerConfig as StubConfig};
use rustbgpd_fsm::{PeerConfig, SessionState};
use rustbgpd_rib::route::{Route, RouteOrigin};
use rustbgpd_rib::update::RibUpdate;
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::RibManager;
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_transport::{
    MaxPrefixAction, PeerHandle, RemovePrivateAs, TransportConfig, DEFAULT_SLOW_PEER_DURATION_SECS,
    DEFAULT_SLOW_PEER_THRESHOLD_PCT,
};
use rustbgpd_wire::{
    Afi, AsPath, AspaValidation, Ipv4Prefix, Message, Origin, PathAttribute, Prefix,
    RpkiValidation, Safi,
};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

mod credit;
mod credit_probe;
mod credit_wire;
mod grouped_old;
mod grouped_old_sessions;
mod grouped_old_wire;
mod rr1000;
mod rr1000_support;

use rr1000_support::{next_task, HarnessTasks};

const PEERS: usize = 2;
const PREFIXES: usize = 100;
const SOURCES: usize = 4;
const DEADLINE: Duration = Duration::from_secs(20);
const STARTUP_GATE_TIMEOUT: Duration = Duration::from_secs(10);
const STARTUP_READY_ENV: &str = "RRTRANSPORT_STARTUP_READY";
const STARTUP_GO_ENV: &str = "RRTRANSPORT_STARTUP_GO";

fn startup_gate_from_env() -> Result<()> {
    let ready = std::env::var_os(STARTUP_READY_ENV);
    let go = std::env::var_os(STARTUP_GO_ENV);
    match (ready, go) {
        (None, None) => Ok(()),
        (Some(ready), Some(go)) => {
            startup_gate(Path::new(&ready), Path::new(&go), STARTUP_GATE_TIMEOUT)
        }
        _ => bail!("{STARTUP_READY_ENV} and {STARTUP_GO_ENV} must be set together"),
    }
}

fn startup_gate(ready: &Path, go: &Path, timeout: Duration) -> Result<()> {
    let executable = std::env::current_exe()
        .context("resolve rrtransport current executable")?
        .canonicalize()
        .context("canonicalize rrtransport current executable")?;
    let pid = std::process::id();
    let ready_tmp = ready.with_extension(format!("tmp.{pid}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&ready_tmp)
        .with_context(|| format!("create startup-ready temp file {}", ready_tmp.display()))?;
    writeln!(file, "{pid}")?;
    writeln!(file, "{}", executable.display())?;
    file.sync_all()?;
    drop(file);
    if let Err(error) = fs::rename(&ready_tmp, ready) {
        let _ = fs::remove_file(&ready_tmp);
        return Err(error).context("publish startup-ready identity");
    }

    wait_for_startup_release(go, timeout)
}

fn wait_for_startup_release(go: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if go.try_exists().context("inspect startup release signal")? {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for rrtransport startup release"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Default)]
struct WireStats {
    update_messages: usize,
    payload_updates: usize,
    announced_nlri: usize,
    withdrawals: usize,
    duplicates: usize,
    decode_failures: usize,
    eor_seen: bool,
    prefixes: BTreeSet<Ipv4Prefix>,
}

fn prefix(index: usize) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 18, u8::try_from(index).unwrap(), 0), 24)
}

fn source(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(127, 1, 0, u8::try_from(index + 1).unwrap())
}

fn route(prefix: Ipv4Prefix, source: Ipv4Addr) -> Route {
    Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(source),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(source)),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: Vec::new(),
            }),
            PathAttribute::NextHop(source),
            PathAttribute::LocalPref(100),
        ]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: source,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

fn transport_config(remote: SocketAddr) -> TransportConfig {
    let mut peer = PeerConfig::new(64512, 64512, Ipv4Addr::new(127, 255, 0, 1));
    peer.connect_retry_secs = 1;
    peer.hold_time = 30;
    peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
    TransportConfig {
        supersedes_session: None,
        quiet_connection: false,
        session_options: rustbgpd_transport::SessionOptions::default(),
        peer,
        remote_addr: remote,
        local_address: None,
        peer_interface: None,
        vrf: None,
        vrf_device: None,
        interface_only: false,
        accepted_dynamic_range: None,
        dampening_admission: None,
        peer_scope_id: None,
        connect_timeout: Duration::from_secs(2),
        max_prefixes: None,
        max_prefixes_ipv4: None,
        max_prefixes_ipv6: None,
        max_prefixes_received_ipv4: None,
        max_prefixes_received_ipv6: None,
        max_prefixes_family: rustbgpd_transport::FamilyPrefixLimits::default(),
        max_prefix_action: MaxPrefixAction::Shutdown,
        max_prefix_warning_percent: None,
        peer_group: None,
        md5_password: None,
        tcp_ao: None,
        tcp_mss: None,
        ttl_security_hops: None,
        local_ipv6_nexthop: None,
        gr_stale_routes_time: 360,
        gr_peer_restart_time_max: 4095,
        gr_eor_grace_time: 0,
        llgr_stale_time: 0,
        gr_restart_until: None,
        local_forwarding_state: None,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        route_server_client: false,
        send_non_transitive_extended_communities: false,
        per_client_best: false,
        next_hop_ownership_strict_peer: false,
        interpret_rfc1997: true,
        accept_origin_validation_state: false,
        rs_control_communities: false,
        remove_private_as: RemovePrivateAs::Disabled,
        discard_path_attributes: Arc::from([]),
        max_as_path_length: rustbgpd_transport::DEFAULT_MAX_AS_PATH_LENGTH,
        cluster_id: Some(Ipv4Addr::new(127, 255, 0, 1)),
        diagnostic_updates: rustbgpd_transport::config::DiagnosticUpdates::default(),
        explain_enabled: false,
        explain_cache_size: 0,
        reject_retention_enabled: false,
        reject_retention_capacity: 0,
        local_revalidation: false,
        retain_pre_policy: false,
        bmp_rib_out: false,
        bmp_rib_in_pre: true,
        bmp_rib_in_post: false,
        slow_peer_threshold_pct: DEFAULT_SLOW_PEER_THRESHOLD_PCT,
        slow_peer_duration: DEFAULT_SLOW_PEER_DURATION_SECS,
        slow_peer_isolation: false,
        fast_external_failover: true,
        link_state: rustbgpd_transport::LinkStateFeed::default(),
        neighbor_counters: rustbgpd_transport::NeighborCounters::default(),
        rib_peer: rustbgpd_transport::RibPeerSlot::default(),
    }
}

async fn collect_wire(
    mut rx: mpsc::Receiver<Message>,
    expected: Arc<BTreeSet<Ipv4Prefix>>,
) -> Result<WireStats> {
    let mut stats = WireStats::default();
    loop {
        let message = tokio::time::timeout(DEADLINE, rx.recv())
            .await
            .context("wire initial dump timed out before End-of-RIB")?
            .context("session closed before initial-dump End-of-RIB")?;
        if let Message::Update(update) = message {
            stats.update_messages += 1;
            let is_ipv4_eor = update.withdrawn_routes.is_empty()
                && update.path_attributes.is_empty()
                && update.nlri.is_empty();
            match update.parse(true, false, &[]) {
                Ok(parsed) => {
                    stats.withdrawals += parsed.withdrawn.len();
                    stats.announced_nlri += parsed.announced.len();
                    if !parsed.announced.is_empty() || !parsed.withdrawn.is_empty() {
                        stats.payload_updates += 1;
                    }
                    for entry in parsed.announced {
                        if !stats.prefixes.insert(entry.prefix) {
                            stats.duplicates += 1;
                        }
                    }
                }
                Err(error) => {
                    stats.decode_failures += 1;
                    bail!("wire UPDATE decode failed: {error}");
                }
            }
            if is_ipv4_eor {
                stats.eor_seen = true;
                ensure!(
                    stats.payload_updates >= 1,
                    "End-of-RIB preceded all payload"
                );
                ensure!(stats.announced_nlri == PREFIXES, "initial-dump NLRI count");
                ensure!(stats.withdrawals == 0, "initial-dump withdrawals");
                ensure!(stats.duplicates == 0, "initial-dump duplicate NLRI");
                ensure!(stats.decode_failures == 0, "initial-dump decode failures");
                ensure!(
                    stats.prefixes == *expected,
                    "initial-dump source-set equality failed"
                );
                ensure!(
                    checksum(&stats.prefixes) == checksum(&expected),
                    "initial-dump source-set checksum failed"
                );
                return Ok(stats);
            }
        }
        ensure!(
            stats.prefixes.len() <= PREFIXES && stats.announced_nlri <= PREFIXES,
            "wire announcements overshot target: unique={} decoded={} target={PREFIXES}",
            stats.prefixes.len(),
            stats.announced_nlri,
        );
    }
}

async fn wait_established(session: &PeerHandle) -> Result<()> {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let state = session
            .query_state_timeout(Duration::from_secs(2))
            .await
            .context("session state query failed")?;
        if state.fsm_state == SessionState::Established {
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "session did not establish: {:?}",
            state.fsm_state
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn peer_group(rib_query: &mpsc::Sender<RibUpdate>, peer: IpAddr) -> Result<String> {
    let (reply, receive) = oneshot::channel();
    rib_query
        .send(RibUpdate::QueryPeerUpdateGroup {
            peer: PeerId::from_addr(peer),
            reply,
        })
        .await?;
    Ok(tokio::time::timeout(DEADLINE, receive).await??)
}

async fn wait_shared_group(
    rib_query: &mpsc::Sender<RibUpdate>,
    peers: &[IpAddr; PEERS],
) -> Result<String> {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let groups = [
            peer_group(rib_query, peers[0]).await?,
            peer_group(rib_query, peers[1]).await?,
        ];
        if groups[0].starts_with("group:") && groups[0] == groups[1] {
            return Ok(groups[0].clone());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "expected exactly one shared update group: {groups:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn staged_counts(rib_query: &mpsc::Sender<RibUpdate>) -> Result<HashMap<IpAddr, u64>> {
    let (reply, receive) = oneshot::channel();
    rib_query
        .send(RibUpdate::QueryBmpPeerStats { reply })
        .await?;
    Ok(tokio::time::timeout(DEADLINE, receive)
        .await??
        .adj_rib_out_post
        .into_iter()
        .map(|(peer, families)| {
            let count = families
                .into_iter()
                .find(|((afi, safi), _)| *afi == Afi::Ipv4 && *safi == Safi::Unicast)
                .map_or(0, |(_, count)| count);
            (peer.addr(), count)
        })
        .collect())
}

async fn wait_staged(
    rib_query: &mpsc::Sender<RibUpdate>,
    peers: &[IpAddr],
) -> Result<HashMap<IpAddr, u64>> {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let counts = staged_counts(rib_query).await?;
        for peer in peers {
            let actual = counts.get(peer).copied().unwrap_or(0);
            ensure!(
                actual <= PREFIXES as u64,
                "staged Adj-RIB-Out overshot for {peer}: {actual} > {PREFIXES}"
            );
        }
        if peers
            .iter()
            .all(|peer| counts.get(peer) == Some(&(PREFIXES as u64)))
        {
            return Ok(counts);
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "timed out before exact staged convergence: {counts:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn checksum(prefixes: &BTreeSet<Ipv4Prefix>) -> u64 {
    prefixes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, prefix| {
        prefix.to_string().bytes().fold(hash, |value, byte| {
            (value ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
        })
    })
}

/// Register a synthetic ingress source without making it an export target.
fn source_peer_up(source: Ipv4Addr) -> RibUpdate {
    let (outbound_tx, _outbound_rx) = mpsc::channel(1);
    RibUpdate::PeerUp {
        supersedes: None,
        peer: PeerId::from_ipv4(source),
        session_id: 0,
        peer_asn: 64512,
        peer_router_id: source,
        outbound_tx,
        export_policy: None,
        sendable_families: Vec::new(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    }
}

async fn smoke() -> Result<()> {
    let metrics = BgpMetrics::new();
    let (rib_tx, rib_rx) = mpsc::channel(1024);
    let (query_tx, query_rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rib_rx,
        query_rx,
        None,
        Some(Ipv4Addr::new(127, 255, 0, 1)),
        metrics.clone(),
    );
    let manager_task = tokio::spawn(manager.run());

    let mut tasks = HarnessTasks::new(manager_task);
    let result = smoke_run(&metrics, &rib_tx, &query_tx, &mut tasks).await;
    drop(rib_tx);
    drop(query_tx);
    let cleanup = tasks.settle(tokio::time::Instant::now() + DEADLINE).await;
    if let Err(error) = &cleanup {
        eprintln!("{error:#}");
    }
    let output = result?;
    cleanup?;
    println!("{output}");
    Ok(())
}

async fn smoke_run(
    metrics: &BgpMetrics,
    rib_tx: &mpsc::Sender<RibUpdate>,
    query_tx: &mpsc::Sender<RibUpdate>,
    tasks: &mut HarnessTasks<WireStats>,
) -> Result<String> {
    let expected = Arc::new((0..PREFIXES).map(prefix).collect::<BTreeSet<_>>());
    for source_index in 0..SOURCES {
        let source = source(source_index);
        rib_tx.send(source_peer_up(source)).await?;
        let announced = (source_index * (PREFIXES / SOURCES)
            ..(source_index + 1) * (PREFIXES / SOURCES))
            .map(|index| route(prefix(index), source))
            .collect();
        rib_tx
            .send(RibUpdate::RoutesReceived {
                peer: PeerId::from_addr(IpAddr::V4(source)),
                session_id: 0,
                announced,
                withdrawn: Vec::new(),
                flowspec_announced: Vec::new(),
                flowspec_withdrawn: Vec::new(),
                evpn_announced: Vec::new(),
                evpn_withdrawn: Vec::new(),
                validated_with: None,
            })
            .await?;
    }

    let listeners = [
        TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).await?,
        TcpListener::bind((Ipv4Addr::new(127, 0, 0, 3), 0)).await?,
    ];
    let addresses = [listeners[0].local_addr()?, listeners[1].local_addr()?];
    for (index, (listener, address)) in listeners.into_iter().zip(addresses).enumerate() {
        let stub_config = StubConfig {
            listen: SocketAddr::new(address.ip(), 0),
            local_as: 64512,
            router_id: Ipv4Addr::new(127, 0, 1, u8::try_from(index + 1).unwrap()),
            hold_time: 30,
            families: vec![(Afi::Ipv4, Safi::Unicast)],
            extended_message: false,
        };
        tasks
            .handshakes
            .push_back(tokio::spawn(establish_on(listener, stub_config)));
        tasks.sessions.push(PeerHandle::spawn(
            transport_config(address),
            metrics.clone(),
            rib_tx.clone(),
            None,
            None,
            None,
            None,
            None,
            false,
        ));
        tasks.sessions.last().unwrap().start().await?;
    }

    let mut stubs = Vec::new();
    while !tasks.handshakes.is_empty() {
        let stub = next_task(
            &mut tasks.handshakes,
            tokio::time::Instant::now() + DEADLINE,
        )
        .await??;
        tasks.background.extend(stub.tasks);
        stubs.push((stub.tx, stub.rx));
    }
    for session in &tasks.sessions {
        wait_established(session).await?;
    }

    let peers = addresses.map(|address| address.ip());
    tasks.collectors = stubs
        .into_iter()
        .map(|(sender, receiver)| {
            tasks.stub_senders.push(sender);
            tokio::spawn(collect_wire(receiver, expected.clone()))
        })
        .collect();
    let staged = wait_staged(query_tx, &peers).await?;
    let _group = wait_shared_group(query_tx, &peers).await?;
    let mut wire = Vec::new();
    while !tasks.collectors.is_empty() {
        wire.push(
            next_task(
                &mut tasks.collectors,
                tokio::time::Instant::now() + DEADLINE,
            )
            .await??,
        );
    }

    let expected_checksum = checksum(&expected);
    for (index, stats) in wire.iter().enumerate() {
        let peer = peers[index];
        ensure!(stats.update_messages >= 1, "peer {peer}: no decoded UPDATE");
        ensure!(stats.payload_updates >= 1, "peer {peer}: no payload UPDATE");
        ensure!(stats.eor_seen, "peer {peer}: End-of-RIB not seen");
        ensure!(stats.announced_nlri == PREFIXES, "peer {peer}: NLRI count");
        ensure!(stats.withdrawals == 0, "peer {peer}: withdrawals");
        ensure!(stats.duplicates == 0, "peer {peer}: duplicate NLRI");
        ensure!(stats.decode_failures == 0, "peer {peer}: decode failures");
        ensure!(
            stats.prefixes == *expected,
            "peer {peer}: source-set equality failed"
        );
        ensure!(
            checksum(&stats.prefixes) == expected_checksum,
            "peer {peer}: source-set checksum failed"
        );
    }

    let receipt = format!(
        "{{\"kind\":\"rrtransport_smoke\",\"sessions\":{PEERS},\"groups\":1,\
         \"injected\":{PREFIXES},\"staged\":[{},{}],\"decoded_update_messages\":[{},{}],\
         \"decoded_nlri\":[{},{}],\"withdrawals\":[{},{}],\"duplicates\":[{},{}],\
         \"decode_failures\":[{},{}],\"eor_seen\":[{},{}],\"set_equality\":[true,true],\
         \"checksum\":[\"{expected_checksum:016x}\",\"{expected_checksum:016x}\"]}}",
        staged[&peers[0]],
        staged[&peers[1]],
        wire[0].update_messages,
        wire[1].update_messages,
        wire[0].announced_nlri,
        wire[1].announced_nlri,
        wire[0].withdrawals,
        wire[1].withdrawals,
        wire[0].duplicates,
        wire[1].duplicates,
        wire[0].decode_failures,
        wire[1].decode_failures,
        wire[0].eor_seen,
        wire[1].eor_seen,
    );
    let summary = format!(
        "rrtransport smoke: sessions={PEERS} groups=1 injected={PREFIXES} \
         staged={PREFIXES}/{PREFIXES} decoded_updates={}/{} decoded_nlri={PREFIXES}/{PREFIXES} \
         withdrawals=0/0 duplicates=0/0 eor_seen={}/{} set_equality=true/true",
        wire[0].update_messages, wire[1].update_messages, wire[0].eor_seen, wire[1].eor_seen
    );

    Ok(format!("{receipt}\n{summary}"))
}

fn main() -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "rrtransport requires Linux");
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [mode] if mode == "smoke" => rr1000_support::runtime(4)?.block_on(smoke()),
        [mode, output] if mode == "rr1000" => {
            rr1000_support::runtime(12)?.block_on(rr1000::run(output, false))
        }
        [mode, output] if mode == "rrtiny" => {
            startup_gate_from_env()?;
            rr1000_support::runtime(12)?.block_on(rr1000::run(output, true))
        }
        [mode, output, peers_flag, peers, rows_flag, rows]
            if mode == "grouped-old-capture"
                && peers_flag == "--peers"
                && rows_flag == "--rows" =>
        {
            let peers = peers.parse().context("parse grouped client count")?;
            let rows = rows.parse().context("parse grouped table rows")?;
            ensure!(
                (1..=700).contains(&peers),
                "grouped clients must be in 1..=700"
            );
            ensure!(
                (3..=400_000).contains(&rows),
                "grouped rows must be in 3..=400000"
            );
            // Sessions, peers and harness; the cell gives the RIB actor its own thread.
            rr1000_support::runtime(12)?.block_on(grouped_old::run(Path::new(output), peers, rows))
        }
        [mode, rest @ ..] if mode.starts_with("credit-") => credit_main(mode, rest),
        _ => bail!(
            "usage: rrtransport smoke | rrtransport rr1000 <output-dir> | rrtransport rrtiny <output-dir>\n\
             \x20      rrtransport grouped-old-capture <output-dir> --peers N --rows N\n\
             \x20      rrtransport credit-exhaust|credit-restart|credit-restart-churn <unicast|evpn> <output-dir> [--reduced] [--correctness-only] [--pause-ms N]\n\
             \x20      rrtransport credit-restart <labeled4|labeled6|vpn4|vpn6> <output-dir> [--reduced] [--correctness-only] [--pause-ms N]\n\
             \x20      rrtransport credit-release-<mixed|timer|vpn4|vpn6|labeled4|labeled6> <output-dir> [--reduced] [--correctness-only]\n\
             \x20      rrtransport credit-paused <output-dir> [--reduced] [--correctness-only] [--seconds N]\n\
             \x20      rrtransport credit-fill <unicast|evpn|vpn|flowspec> <output-dir> [--reduced] [--correctness-only]\n\
             \x20      rrtransport credit-source-burst <output-dir> [--reduced] [--two-sources] [--control] [--stall-ms N] [--burst-interval-ms N] [--rows N] [--routes-per-update N]\n\
             \x20      rrtransport credit-probe <output-dir> [--reduced]"
        ),
    }
}

/// The outbound-credit cells; `Ok` only when the run's own checks passed.
fn credit_main(mode: &str, args: &[String]) -> Result<()> {
    // The daemon side (RIB, sessions) and the observing harness run on
    // separate runtimes; see `credit::Options::daemon`.
    let daemon = rr1000_support::runtime(12)?;
    let harness = rr1000_support::runtime(4)?;
    let options = |rest: &[String]| -> Result<credit::Options> {
        let mut options = credit::Options::parse(rest)?;
        options.daemon = Some(daemon.handle().clone());
        Ok(options)
    };
    let passed = match (mode, args) {
        ("credit-restart", [family, output, rest @ ..])
            if matches!(family.as_str(), "labeled4" | "labeled6" | "vpn4" | "vpn6") =>
        {
            let family = match family.as_str() {
                "labeled4" => credit::Family::Labeled4,
                "labeled6" => credit::Family::Labeled6,
                "vpn4" => credit::Family::Vpn,
                "vpn6" => credit::Family::Vpn6,
                _ => unreachable!(),
            };
            harness.block_on(credit::family_restart::run(
                family,
                Path::new(output),
                &options(rest)?,
            ))?
        }
        (
            "credit-exhaust" | "credit-restart" | "credit-restart-churn",
            [family, output, rest @ ..],
        ) => {
            let trigger = if mode == "credit-exhaust" {
                credit::Trigger::Ordinary
            } else {
                credit::Trigger::Restart
            };
            harness.block_on(credit::exhaust(
                credit::Family::parse(family)?,
                trigger,
                mode == "credit-restart-churn",
                Path::new(output),
                &options(rest)?,
            ))?
        }
        (mode, [output, rest @ ..]) if mode.starts_with("credit-release-") => {
            harness.block_on(credit::release::run(
                mode.strip_prefix("credit-").expect("credit command"),
                Path::new(output),
                &options(rest)?,
            ))?
        }
        ("credit-source-burst", [output, rest @ ..]) => {
            let mut rest = rest.to_vec();
            let variant = credit::source_burst::Variant::take(&mut rest)?;
            harness.block_on(credit::source_burst::run(
                Path::new(output),
                &options(&rest)?,
                variant,
            ))?
        }
        ("credit-paused", [output, rest @ ..]) => {
            harness.block_on(credit::paused(Path::new(output), &options(rest)?))?
        }
        ("credit-fill", [family, output, rest @ ..]) => harness.block_on(credit::fill(
            credit::Family::parse(family)?,
            Path::new(output),
            &options(rest)?,
        ))?,
        ("credit-probe", [output, rest @ ..]) => {
            let options = credit::Options::parse(rest)?;
            credit_probe::run(
                &harness,
                Path::new(output),
                options.reduced,
                options.correctness_only,
            )?
        }
        _ => bail!("bad {mode} arguments; run without arguments for usage"),
    };
    ensure!(
        passed,
        "{mode}: the run's own checks failed; see its result file"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_gate_blocks_until_parent_release() {
        let directory = std::env::temp_dir().join(format!(
            "rrtransport-startup-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let ready = directory.join("ready");
        let go = directory.join("go");
        let ready_for_target = ready.clone();
        let go_for_target = go.clone();
        let target = thread::spawn(move || {
            startup_gate(&ready_for_target, &go_for_target, STARTUP_GATE_TIMEOUT)
        });

        // Keep the parent's observation bound comfortably inside the target's
        // release bound so a loaded runner cannot make both expire together.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.exists() {
            assert!(
                Instant::now() < deadline,
                "target did not publish readiness"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !target.is_finished(),
            "target advanced before the parent release"
        );
        let fields = fs::read_to_string(&ready).unwrap();
        assert_eq!(fields.lines().count(), 2);
        assert_eq!(
            fields.lines().next().unwrap(),
            std::process::id().to_string()
        );

        fs::write(&go, b"go\n").unwrap();
        target.join().unwrap().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }
}
