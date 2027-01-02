//! Shared fixtures for the daemon binary's unit tests.
//!
//! Canonical test-only constructors that used to be copied across the
//! EVPN, FIB, and runtime test modules. Keep new cross-module test
//! builders here so a field addition touches one place instead of one
//! copy per test module.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

/// Counts the events a filter lets through.
pub(crate) struct EventCount(pub(crate) Arc<std::sync::atomic::AtomicUsize>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventCount {
    fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// How many seeded histories a test runs. `RELOAD_HISTORIES` runs more of them.
pub(crate) fn reload_histories(default: u64) -> u64 {
    std::env::var("RELOAD_HISTORIES").map_or(default, |count| count.parse().unwrap())
}

pub(crate) struct ReloadRandom(pub(crate) u64);

impl ReloadRandom {
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 11) % bound as u64).unwrap()
    }

    pub(crate) fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

#[cfg(unix)]
pub(crate) fn wait_for_pipe_refusal<T: Send + 'static>(
    fifo: &Path,
    label: &str,
    run: impl FnOnce() -> T + Send + 'static,
) -> T {
    use std::os::unix::fs::OpenOptionsExt as _;

    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let _ = tx.send(run());
    });
    let Ok(value) = rx.recv_timeout(std::time::Duration::from_secs(10)) else {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
            .open(fifo);
        let _ = worker.join();
        panic!("{label} blocked on a named pipe");
    };
    value
}

use prometheus::Encoder;
use rustbgpd_evpn::{EvpnInstance, EvpnInstanceId, RouteTarget};
use rustbgpd_rib::route::{EvpnRibRoute, NextHopScope, Route, RouteOrigin};
use rustbgpd_rib::{AttrSet, PeerId};
use rustbgpd_rib::{RouteEvent, RouteEventType};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::{
    AsPath, ExtendedCommunity, MacAddress, Origin, PathAttribute, Prefix, RouteDistinguisher,
    RpkiValidation,
};

use crate::config::{Config, FibTableConfig, GrpcEnforcementConfig, GrpcRoleConfig};
use crate::fib::FibRouteKey;

const TEST_GRPC_OPERATOR_PRINCIPAL: &str = "rustbgpd://operator/test-only";

/// Install `subscriber` on this thread for a test that reads its log.
///
/// While only one subscriber is registered, a log line first reached on
/// another thread is turned off for every thread if that thread has none.
/// Registering a second one makes tracing ask all of them.
pub(crate) fn capture_logs(
    subscriber: impl tracing::Subscriber + Send + Sync + 'static,
) -> tracing::subscriber::DefaultGuard {
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    tracing::subscriber::set_default(subscriber)
}

pub(crate) fn capture_json_log() -> (tempfile::NamedTempFile, tracing::subscriber::DefaultGuard) {
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    let guard = capture_logs(subscriber);
    (log, guard)
}

pub(crate) fn json_log_rows(log: &tempfile::NamedTempFile) -> Vec<serde_json::Value> {
    std::fs::read_to_string(log.path())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// With time paused, deliver a burst and then keep the stream busy past
/// the first event's 200 ms window. Let each send reach the subscriber
/// before advancing the clock; a trailing-edge timer would fire at 350 ms.
pub(crate) async fn check_route_event_window<T: Clone>(
    events: &tokio::sync::broadcast::Sender<T>,
    event: T,
    queries: &std::sync::atomic::AtomicUsize,
) {
    use std::sync::atomic::Ordering::SeqCst;
    use std::time::Duration;

    for _ in 0..100 {
        if events.receiver_count() > 0 && queries.load(SeqCst) == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    for before in 1..=3 {
        for burst in [25, 1, 1, 1] {
            for _ in 0..burst {
                assert!(events.send(event.clone()).is_ok());
            }
            for _ in 0..100 {
                if events.is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(events.is_empty());
            assert_eq!(queries.load(SeqCst), before, "queried before deadline");
            tokio::time::advance(Duration::from_millis(50)).await;
        }
        tokio::time::advance(Duration::from_millis(5)).await;
        for _ in 0..100 {
            if queries.load(SeqCst) > before {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            queries.load(SeqCst),
            before + 1,
            "steady changes postponed the pass"
        );
    }
}

/// Keep a loopback port out of the ephemeral pool across listener restarts.
/// On Linux, a listener with `SO_REUSEADDR` can bind this exact address while
/// the reservation stays bound. Between listeners, connects are refused.
pub(crate) fn reserve_loopback_port() -> tokio::net::TcpSocket {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    socket
}

/// A hidden writable hop that neither the lexical nor canonical ancestors
/// include: `safe/alias -> shared/hop -> safe/original`.
pub(crate) struct RuntimeStateRedirect {
    _root: tempfile::TempDir,
    pub(crate) path: std::path::PathBuf,
    pub(crate) original: std::path::PathBuf,
    pub(crate) replacement: std::path::PathBuf,
    hop: std::path::PathBuf,
}

impl RuntimeStateRedirect {
    pub(crate) fn new() -> Self {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let root = tempfile::tempdir().unwrap();
        let safe = root.path().join("safe");
        let shared = root.path().join("shared");
        let original = safe.join("original/state");
        let replacement = safe.join("replacement/state");
        for dir in [
            &safe,
            &shared,
            original.parent().unwrap(),
            &original,
            replacement.parent().unwrap(),
            &replacement,
        ] {
            std::fs::create_dir(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let hop = shared.join("hop");
        symlink(original.parent().unwrap(), &hop).unwrap();
        symlink(&hop, safe.join("alias")).unwrap();
        Self {
            path: safe.join("alias/state"),
            _root: root,
            original,
            replacement,
            hop,
        }
    }

    pub(crate) fn redirect(&self) {
        std::fs::remove_file(&self.hop).unwrap();
        std::os::unix::fs::symlink(self.replacement.parent().unwrap(), &self.hop).unwrap();
    }
}

/// Add production-valid Tier authorization to a test config that does not exercise gRPC itself.
///
/// Callers opt in so production config loaders always see exactly the text they were given.
/// UDS permissions authenticate; the stable principal supplies the Tier authorization identity.
pub(crate) fn tier_authorized_uds_test_config(source: &str) -> String {
    assert!(
        !source.contains("[security.grpc"),
        "tier-authorized UDS test helper requires a config without security.grpc"
    );
    assert!(
        !source.contains("[global.telemetry.grpc_uds]")
            && !source.contains("[global.telemetry.grpc_tcp]"),
        "tier-authorized UDS test helper requires a config without a gRPC listener"
    );

    format!(
        r#"{source}

[global.telemetry.grpc_uds]
path = "/tmp/rustbgpd-test.sock"
principal = "{TEST_GRPC_OPERATOR_PRINCIPAL}"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"{TEST_GRPC_OPERATOR_PRINCIPAL}" = "operator"
"#
    )
}

pub(crate) fn assert_tier_authorized_test_config(config: &Config) {
    assert_eq!(
        config.security.grpc.enforcement,
        GrpcEnforcementConfig::Tier
    );
    assert_eq!(
        config.security.grpc.roles.get(TEST_GRPC_OPERATOR_PRINCIPAL),
        Some(&GrpcRoleConfig::Operator)
    );
    let telemetry = &config.global.telemetry;
    let principal = if let Some(uds) = telemetry.grpc_uds.as_ref() {
        assert_eq!(uds.path.as_deref(), Some("/tmp/rustbgpd-test.sock"));
        uds.principal.as_deref()
    } else {
        let tcp = telemetry
            .grpc_tcp
            .as_ref()
            .expect("missing test gRPC listener");
        assert!(tcp.token_file.is_some());
        tcp.principal.as_deref()
    };
    assert_eq!(principal, Some(TEST_GRPC_OPERATOR_PRINCIPAL));
}

pub(crate) fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

pub(crate) fn vni(n: u32) -> EvpnInstanceId {
    EvpnInstanceId::new(n).unwrap()
}

pub(crate) fn mac(b: u8) -> MacAddress {
    MacAddress::new([b; 6])
}

pub(crate) fn rd(asn: u16, val: u32) -> RouteDistinguisher {
    let mut bytes = [0u8; 8];
    bytes[2..4].copy_from_slice(&asn.to_be_bytes());
    bytes[4..8].copy_from_slice(&val.to_be_bytes());
    RouteDistinguisher::new(bytes)
}

pub(crate) fn gather_metrics_text(metrics: &BgpMetrics) -> String {
    let encoder = prometheus::TextEncoder::new();
    let families = metrics.registry().gather();
    let mut buf = Vec::new();
    encoder.encode(&families, &mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

/// Canonical local EVPN instance: VTEP `10.0.0.1`, type-0 RD/RT
/// `asn:rd_value`. The per-module wrappers pin their historical ASN
/// (65000 vs 65001), bridge name, and SVI flag.
pub(crate) fn evpn_instance(
    asn: u16,
    v: u32,
    rd_value: u32,
    bridge: Option<String>,
    advertise_svi: bool,
) -> EvpnInstance {
    EvpnInstance::new(
        vni(v),
        rd(asn, rd_value),
        vec![RouteTarget::TwoOctetAs {
            asn,
            value: rd_value,
        }],
        ip("10.0.0.1"),
        bridge,
        advertise_svi,
    )
    .unwrap()
}

/// BGP Encapsulation extended community for VXLAN as encoded on the wire:
/// type `0x03`, subtype `0x0c`, four reserved zero octets, tunnel type 8.
pub(crate) const VXLAN_ENCAPSULATION_EXTCOMM: u64 = 0x030c_0000_0000_0008;

/// Encode `route`'s path attributes as they go on the wire, decode them
/// back, and return the extended communities carried in attribute 16.
pub(crate) fn wire_extcomms(route: &EvpnRibRoute) -> Vec<u64> {
    let attrs: Vec<PathAttribute> = route.attributes.iter().cloned().collect();
    let mut wire = Vec::new();
    rustbgpd_wire::attribute::encode_path_attributes(&attrs, &mut wire, true, false)
        .expect("originated attributes encode");
    rustbgpd_wire::attribute::decode_path_attributes(&wire, true, &[])
        .expect("originated attributes decode")
        .into_iter()
        .filter_map(|attr| match attr {
            PathAttribute::ExtendedCommunities(values) => Some(values),
            _ => None,
        })
        .flatten()
        .map(ExtendedCommunity::as_u64)
        .collect()
}

/// Assert `route` reaches the wire with exactly one BGP Encapsulation
/// community, and that it names VXLAN (RFC 8365 §5.1.3).
pub(crate) fn assert_wire_vxlan_encapsulation(route: &EvpnRibRoute) {
    let encapsulations: Vec<u64> = wire_extcomms(route)
        .into_iter()
        .filter(|raw| raw >> 48 == 0x030c)
        .collect();
    assert_eq!(
        encapsulations,
        [VXLAN_ENCAPSULATION_EXTCOMM],
        "{:?} must carry exactly the VXLAN Encapsulation extended community",
        route.route
    );
}

pub(crate) fn fib_table(
    name: &str,
    table_id: u32,
    metric: u32,
    families: &[&str],
) -> FibTableConfig {
    FibTableConfig {
        name: name.to_string(),
        table_id,
        vrf: None,
        metric,
        protocol: crate::config::DEFAULT_FIB_PROTOCOL,
        resolve_via_table: None,
        families: families
            .iter()
            .map(|family| (*family).to_string())
            .collect(),
        allowed_peer_groups: Vec::new(),
        allowed_neighbors: Vec::new(),
        max_routes: None,
        maximum_paths: None,
        maximum_paths_ebgp: None,
        maximum_paths_ibgp: None,
        policy: None,
        allow_default_route: false,
        preferred_sources: Vec::new(),
    }
}

/// Single-family `ipv4_unicast` table at metric 200 — the common
/// control-plane test shape.
pub(crate) fn basic_fib_table(name: &str, table_id: u32) -> FibTableConfig {
    fib_table(name, table_id, 200, &["ipv4_unicast"])
}

pub(crate) fn fib_route_key(prefix: Prefix) -> FibRouteKey {
    FibRouteKey {
        table_id: 1000,
        metric: 200,
        prefix,
    }
}

pub(crate) fn route_from_peer(
    prefix: Prefix,
    next_hop: IpAddr,
    origin_type: RouteOrigin,
    path_id: u32,
    peer: IpAddr,
) -> Route {
    Route {
        prefix,
        next_hop,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
        ]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

pub(crate) fn scoped_route(prefix: Prefix, next_hop: IpAddr, ifindex: u32) -> Route {
    let mut route = route_from_peer(prefix, next_hop, RouteOrigin::Ebgp, 0, ip("198.51.100.1"));
    route.next_hop_scope = Some(Box::new(NextHopScope {
        interface: Arc::from("fib0"),
        ifindex,
    }));
    route
}

pub(crate) fn route_event(prefix: Prefix, peer: IpAddr) -> RouteEvent {
    RouteEvent {
        event_id: 0,
        event_type: RouteEventType::BestChanged,
        prefix,
        peer: Some(peer),
        previous_peer: None,
        target_peer: None,
        peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
        previous_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
        target_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
        timestamp_unix_ms: 0,
        path_id: 0,
        reason: String::new(),
    }
}

/// Reply behavior for [`ScriptedRib`], switchable mid-test so one
/// phase can lose acknowledgements and the next can grant them
/// (ADR-0102 acknowledgement-awareness tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RibReplyMode {
    /// Acknowledge with `Ok(())`.
    Ok,
    /// Drop the reply sender (originator sees a dropped reply).
    DropReply,
    /// Reject with `RibCommandError::NotFound`.
    NotFound,
    /// Keep the reply sender alive without answering (originator sees
    /// an ack timeout; requires a paused tokio clock).
    HoldReply,
}

type HeldRibReplies = Arc<
    std::sync::Mutex<Vec<tokio::sync::oneshot::Sender<Result<(), rustbgpd_rib::RibCommandError>>>>,
>;

/// Minimal scripted RIB actor for EVPN inject/withdraw tests: records
/// the keys it saw and answers per the current [`RibReplyMode`].
/// `QueryEvpnRemoteMacs` always gets an empty snapshot; the event
/// subscription is ignored (poll-only mode).
pub(crate) struct ScriptedRib {
    pub(crate) rib_tx: tokio::sync::mpsc::Sender<rustbgpd_rib::RibUpdate>,
    mode: Arc<std::sync::Mutex<RibReplyMode>>,
    injects: Arc<std::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>>,
    withdraws: Arc<std::sync::Mutex<Vec<rustbgpd_wire::EvpnRouteKey>>>,
    // Keeps HoldReply senders alive so the originator sees a timeout
    // (a dropped sender would resolve the reply immediately).
    _held: HeldRibReplies,
}

impl ScriptedRib {
    pub(crate) fn spawn(initial_mode: RibReplyMode) -> Self {
        use rustbgpd_rib::{RibCommandError, RibUpdate};
        use tokio::sync::oneshot;

        let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel::<RibUpdate>(64);
        let mode = Arc::new(std::sync::Mutex::new(initial_mode));
        let injects = Arc::new(std::sync::Mutex::new(Vec::new()));
        let withdraws = Arc::new(std::sync::Mutex::new(Vec::new()));
        let held = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let mode = Arc::clone(&mode);
            let injects = Arc::clone(&injects);
            let withdraws = Arc::clone(&withdraws);
            let held = Arc::clone(&held);
            tokio::spawn(async move {
                fn respond(
                    mode: RibReplyMode,
                    reply: oneshot::Sender<Result<(), RibCommandError>>,
                    held: &std::sync::Mutex<Vec<oneshot::Sender<Result<(), RibCommandError>>>>,
                ) {
                    match mode {
                        RibReplyMode::Ok => {
                            let _ = reply.send(Ok(()));
                        }
                        RibReplyMode::DropReply => drop(reply),
                        RibReplyMode::NotFound => {
                            let _ = reply.send(Err(RibCommandError::not_found("scripted")));
                        }
                        RibReplyMode::HoldReply => held.lock().unwrap().push(reply),
                    }
                }
                while let Some(update) = rib_rx.recv().await {
                    match update {
                        RibUpdate::QueryEvpnRoutes { reply, .. }
                        | RibUpdate::QueryEvpnRemoteMacs { reply } => {
                            let _ = reply.send(vec![]);
                        }
                        RibUpdate::InjectEvpn {
                            route,
                            origin,
                            reply,
                        } => {
                            assert_eq!(
                                origin,
                                rustbgpd_rib::LocalEvpnOrigin::Native,
                                "daemon EVPN originator must inject with Native origin"
                            );
                            injects.lock().unwrap().push(route.key());
                            respond(*mode.lock().unwrap(), reply, &held);
                        }
                        RibUpdate::WithdrawEvpn { key, origin, reply } => {
                            assert_eq!(
                                origin,
                                rustbgpd_rib::LocalEvpnOrigin::Native,
                                "daemon EVPN originator must withdraw with Native origin"
                            );
                            withdraws.lock().unwrap().push(key);
                            respond(*mode.lock().unwrap(), reply, &held);
                        }
                        _ => {}
                    }
                }
            });
        }
        Self {
            rib_tx,
            mode,
            injects,
            withdraws,
            _held: held,
        }
    }

    pub(crate) fn set_mode(&self, mode: RibReplyMode) {
        *self.mode.lock().unwrap() = mode;
    }

    pub(crate) fn inject_count(&self) -> usize {
        self.injects.lock().unwrap().len()
    }

    pub(crate) fn withdraw_count(&self) -> usize {
        self.withdraws.lock().unwrap().len()
    }
}

/// Exit status and output of a child test that fail-stops through the real
/// settlement watchdog.
#[cfg(debug_assertions)]
pub(crate) struct FailStopChild {
    pub(crate) status: std::process::ExitStatus,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Run one exact test of this binary in a child process with `child_env` set,
/// holding its real settlement fail-stop until it prints `marker`.
///
/// The debug-build `RUSTBGPD_TEST_FAIL_STOP_HOLD` seam makes the watchdog ask
/// this parent before starting the fence grace and again before its exit.
/// The first is released at once; the second only after the child's proof
/// line, so the child's checks never race the grace clock. The seam is
/// compiled only with `debug_assertions`, so callers must be gated the same way.
#[cfg(debug_assertions)]
pub(crate) async fn run_fail_stop_child(
    test: &str,
    child_env: &str,
    marker: &str,
) -> FailStopChild {
    use std::sync::atomic::{AtomicU8, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let hold = dir.path().join("fail-stop.sock");
    let listener = tokio::net::UnixListener::bind(&hold).unwrap();
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(child_env, "1")
        .env("RUSTBGPD_TEST_FAIL_STOP_HOLD", &hold)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (proved, proof) = tokio::sync::oneshot::channel::<()>();
    let holds_seen = Arc::new(AtomicU8::new(0));
    let seen = holds_seen.clone();
    let holds = tokio::spawn(async move {
        let mut proof = Some(proof);
        for expected in [0, 1] {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Marker byte, then the u128 grace-elapsed nanoseconds.
            let mut frame = [0u8; 17];
            stream.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame[0], expected, "fail-stop hold order");
            if expected == 1
                && let Some(proof) = proof.take()
            {
                let _ = proof.await;
            }
            seen.fetch_add(1, Ordering::SeqCst);
            stream.write_all(&[1]).await.unwrap();
        }
    });
    let mut stderr = child.stderr.take().unwrap();
    let stderr = tokio::spawn(async move {
        let mut output = String::new();
        let _ = stderr.read_to_string(&mut output).await;
        output
    });
    let run = async {
        let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let mut stdout = String::new();
        let mut proved = Some(proved);
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains(marker)
                && let Some(proved) = proved.take()
            {
                let _ = proved.send(());
            }
            stdout.push_str(&line);
            stdout.push('\n');
        }
        (child.wait().await.unwrap(), stdout)
    };
    // Bounds only a hung child; the proof itself has no deadline.
    let (status, stdout) = tokio::time::timeout(std::time::Duration::from_secs(300), run)
        .await
        .expect("fail-stop child timed out");
    holds.abort();
    let child = FailStopChild {
        status,
        stdout,
        stderr: stderr.await.unwrap(),
    };
    if child.stdout.contains(marker) {
        assert_eq!(
            holds_seen.load(Ordering::SeqCst),
            2,
            "the fence grace and fail-stop exit must both pass through the hold"
        );
    }
    child
}

/// Accepts every route, standing in for a session's wire encoder.
pub(crate) struct AnyExport;
impl rustbgpd_rib::ExactExportSnapshot for AnyExport {
    fn owner_id(&self) -> u64 {
        0
    }
    fn generation(&self) -> u64 {
        0
    }
    fn probe_announcement(
        &self,
        _candidate: rustbgpd_rib::ExactExportCandidate<'_>,
    ) -> Result<rustbgpd_rib::ExactExportResult, rustbgpd_rib::ExactExportError> {
        Ok(rustbgpd_rib::ExactExportResult {
            encoded_len: 0,
            max_len: usize::MAX,
            generation: 0,
        })
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
impl rustbgpd_rib::ExactExportEncoder for AnyExport {
    fn owner_id(&self) -> u64 {
        0
    }
    fn snapshot(&self) -> Arc<dyn rustbgpd_rib::ExactExportSnapshot> {
        Arc::new(Self)
    }
}

#[cfg(test)]
mod tier_auth_tests {
    use super::*;

    #[test]
    fn tier_auth_helper_preserves_array_table_and_validates() {
        let source = concat!(
            "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n\n",
            "[[neighbors]]\naddress = \"192.0.2.1\"\nremote_asn = 65001\n",
        );
        let augmented = tier_authorized_uds_test_config(source);
        let config = Config::load_toml_with_diagnostics(&augmented, "tier auth helper").unwrap();

        assert_eq!(config.neighbors[0].address, "192.0.2.1");
        assert_eq!(
            config.neighbors[0].remote_asn,
            crate::config::RemoteAsn::Asn(65001)
        );
        assert_tier_authorized_test_config(&config);
    }

    #[test]
    fn tier_auth_helper_rejects_preexisting_auth_or_listener() {
        for source in [
            "[security.grpc]\nenforcement = \"tier\"\n",
            "[global.telemetry.grpc_uds]\npath = \"/tmp/x\"\n",
            "[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n",
        ] {
            assert!(std::panic::catch_unwind(|| tier_authorized_uds_test_config(source)).is_err());
        }
    }
}
