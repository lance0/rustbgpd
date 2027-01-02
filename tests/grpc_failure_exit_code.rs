//! Exit-code contract for daemon shutdown causes.
//!
//! Operator-initiated shutdown (SIGTERM) exits 0; a component failure
//! exits non-zero, so supervisors like systemd with `Restart=on-failure`
//! restart the daemon instead of treating it as a clean stop. Live proofs cover
//! startup binds, the RIB manager, RPKI subsystem, both inbound-admission tasks,
//! and the peer manager; the Shutdown RPC proof pins the intentional exit-0 path
//! beside them. A SIGTERM also publishes the Graceful Restart marker window
//! from the committed runtime configuration, runtime changes included.

#[path = "support/cargo.rs"]
mod cargo;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustbgpd_api::proto;
use rustbgpd_wire::constants::{HEADER_LEN, MAX_MESSAGE_LEN};
use rustbgpd_wire::message::{Message, decode_message, encode_message};
use rustbgpd_wire::notification::{NotificationCode, cease_subcode};
use rustbgpd_wire::open::OpenMessage;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tonic::{Code, Request, transport::Endpoint};

fn private_tempdir() -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("create temp dir");
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
        .expect("make temp dir private");
    temp
}

/// On tmpfs where there is one: a sync on a busy disk can take longer than
/// the daemon waits for the restart marker.
fn restart_marker_tempdir() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    builder.permissions(std::fs::Permissions::from_mode(0o700));
    builder
        .tempdir_in("/dev/shm")
        .or_else(|_| builder.tempdir())
        .expect("create temp dir")
}

struct Daemon {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl Daemon {
    /// Wait for a daemon log line written after a readiness or metrics answer.
    fn wait_for_log_line(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let logs = self.logs();
            if logs.contains(needle) {
                return;
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!("rustbgpd exited before logging {needle:?}: {status}\n{logs}");
            }
            assert!(
                Instant::now() < deadline,
                "rustbgpd never logged {needle:?}\n{logs}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn logs(&self) -> String {
        let read = |path: &Path| {
            std::fs::read_to_string(path)
                .unwrap_or_else(|e| format!("<failed to read {}: {e}>", path.display()))
        };
        format!(
            "stdout:\n{}\nstderr:\n{}",
            read(&self.stdout_path),
            read(&self.stderr_path)
        )
    }

    /// Wait for the daemon to exit within `timeout`.
    fn wait_within(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(status)) => return status,
                Ok(None) => thread::sleep(Duration::from_millis(100)),
                Err(e) => panic!("failed to poll rustbgpd: {e}"),
            }
        }
        panic!("rustbgpd did not exit within timeout\n{}", self.logs());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn write_config_with_metrics(
    dir: &Path,
    grpc_port: u16,
    bgp_port: u16,
    metrics_port: Option<u16>,
) -> PathBuf {
    let runtime_dir = dir.join("runtime");
    std::fs::create_dir_all(&runtime_dir).expect("create runtime dir");
    std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700))
        .expect("make runtime dir private");
    let token_path = dir.join("grpc-token");
    std::fs::write(&token_path, "exit-code-test-token\n").expect("write test token");
    let config_path = dir.join("rustbgpd.toml");
    let prometheus_addr = metrics_port
        .map(|port| format!("prometheus_addr = \"127.0.0.1:{port}\""))
        .unwrap_or_default();
    let config = format!(
        r#"
[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"rustbgpd://observer/exit-code-test" = "observer"

[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = {bgp_port}
runtime_state_dir = "{runtime_dir}"

[global.telemetry]
log_format = "json"
{prometheus_addr}

[global.telemetry.grpc_tcp]
address = "127.0.0.1:{grpc_port}"
token_file = "{token_path}"
principal = "rustbgpd://observer/exit-code-test"
"#,
        runtime_dir = runtime_dir.display(),
        token_path = token_path.display()
    );
    std::fs::write(&config_path, config).expect("write test config");
    config_path
}

fn write_config(dir: &Path, grpc_port: u16, bgp_port: u16) -> PathBuf {
    write_config_with_metrics(dir, grpc_port, bgp_port, None)
}

fn spawn_daemon(dir: &Path, config_path: &Path) -> Daemon {
    spawn_daemon_with_env(dir, config_path, None)
}

fn spawn_daemon_with_env(dir: &Path, config_path: &Path, env: Option<(&str, &str)>) -> Daemon {
    let stdout_path = dir.join("rustbgpd.stdout.log");
    let stderr_path = dir.join("rustbgpd.stderr.log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustbgpd"));
    command.arg(config_path);
    if let Some((key, value)) = env {
        command.env(key, value);
    }
    Daemon {
        child: command
            .stdout(Stdio::from(
                std::fs::File::create(&stdout_path).expect("daemon stdout log"),
            ))
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_path).expect("daemon stderr log"),
            ))
            .spawn()
            .expect("spawn rustbgpd"),
        stdout_path,
        stderr_path,
    }
}

fn assert_one_rpki_failure_receipt(logs: &str, expected_task: &str) {
    let receipts = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["fields"]["message"] == "RPKI subsystem task exited unexpectedly")
        .collect::<Vec<_>>();
    assert_eq!(receipts.len(), 1, "expected one RPKI receipt\n{logs}");
    let fields = &receipts[0]["fields"];
    assert_eq!(fields["task"], expected_task);
    assert_eq!(fields["outcome"], "panic");
    assert_eq!(fields["resolution_complete"], serde_json::Value::Bool(true));
    assert_eq!(fields["panic_count"], serde_json::Value::from(1));
    assert_eq!(fields["panic_classes"], expected_task);
}

fn write_rib_fault_config(dir: &Path) -> PathBuf {
    let config_path = write_config(dir, DAEMON_CHOOSES, DAEMON_CHOOSES);
    add_loopback_neighbor(&config_path);
    config_path
}

/// Listen on 127.0.0.1 only and configure the loopback test peer (AS 65020).
fn add_loopback_neighbor(config_path: &Path) {
    let config = std::fs::read_to_string(config_path)
        .expect("read test config")
        .replace(
            "listen_port = 0",
            "listen_port = 0\nlisten_addresses = [\"127.0.0.1\"]",
        );
    std::fs::write(
        config_path,
        format!(
            "{config}\n[[neighbors]]\naddress = \"127.0.0.1\"\nremote_asn = 65020\ngraceful_restart = false\n"
        ),
    )
    .expect("write loopback neighbor config");
}

fn write_rpki_fault_config(dir: &Path) -> PathBuf {
    let config_path = write_config(dir, DAEMON_CHOOSES, DAEMON_CHOOSES);
    let config = std::fs::read_to_string(&config_path).expect("read test config");
    std::fs::write(
        &config_path,
        format!("{config}\n[rpki]\n[[rpki.cache_servers]]\naddress = \"127.0.0.1:3323\"\n"),
    )
    .expect("write RPKI fault config");
    config_path
}

fn write_initial_peer_failure_config(dir: &Path) -> PathBuf {
    let config_path = write_config_with_metrics(dir, DAEMON_CHOOSES, DAEMON_CHOOSES, Some(0));
    let marker = "[global]\nasn = 65001";
    let replacement = "[global]\nasn = 65001\nwarm_cache_checkpoint_on_shutdown = true";
    let config = std::fs::read_to_string(&config_path).expect("read test config");
    assert!(config.contains(marker), "missing global config marker");
    let config = config.replacen(marker, replacement, 1);
    std::fs::write(
        &config_path,
        format!(
            r#"{config}
[[neighbors]]
address = "127.0.0.1"
remote_asn = 65020
description = "peer-one"
graceful_restart = true
[[neighbors]]
address = "127.0.0.2"
remote_asn = 65021
description = "peer-two"
"#
        ),
    )
    .expect("write initial-peer failure config");
    config_path
}

/// Port the config asks for when the test does not care about the value.
///
/// Picking one by binding `127.0.0.1:0` and dropping the listener reserves
/// nothing: the kernel can hand that exact port to a parallel test before
/// the daemon binds it, and this suite would read the resulting `AddrInUse`
/// as the bind failure it is asserting on (LAN-941). Port 0 lets the
/// process that serves the port be the one that binds it.
const DAEMON_CHOOSES: u16 = 0;

/// The gRPC TCP port the daemon reports it actually bound, for tests that
/// have to talk to it. Only the gRPC TCP listener logs `bound_addr`.
fn wait_for_bound_grpc_port(daemon: &mut Daemon) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let logs = daemon.logs();
        if let Some(port) = logs
            .split("\"bound_addr\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .and_then(|addr| addr.rsplit(':').next()?.parse().ok())
        {
            return port;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!("rustbgpd exited before binding its gRPC listener: {status}\n{logs}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "rustbgpd never logged a bound gRPC listener\n{}",
        daemon.logs()
    );
}

fn wait_for_bound_bgp_port(daemon: &mut Daemon) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let logs = daemon.logs();
        if let Some(port) = logs
            .split(r#""addr":"127.0.0.1:"#)
            .skip(1)
            .filter_map(|rest| rest.split('"').next()?.parse().ok())
            .find(|port| *port != 0)
        {
            return port;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!("rustbgpd exited before binding BGP: {status}\n{logs}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "rustbgpd never logged a bound BGP listener\n{}",
        daemon.logs()
    );
}

fn read_bgp_message(stream: &mut TcpStream) -> Message {
    let mut frame = vec![0; HEADER_LEN];
    stream.read_exact(&mut frame).expect("read BGP header");
    let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    assert!((HEADER_LEN..=usize::from(MAX_MESSAGE_LEN)).contains(&total));
    frame.resize(total, 0);
    stream
        .read_exact(&mut frame[HEADER_LEN..])
        .expect("read BGP body");
    decode_message(&mut Bytes::from(frame), MAX_MESSAGE_LEN).expect("decode daemon BGP frame")
}

fn establish_bgp_and_observe_shutdown(port: u16) {
    observe_administrative_shutdown(&mut establish_bgp(port));
}

/// Complete the OPEN/KEEPALIVE exchange as AS 65020 and return the session's
/// connection once the daemon's KEEPALIVE arrived.
fn establish_bgp(port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect BGP peer");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let open = Message::Open(OpenMessage {
        version: 4,
        my_as: 65020,
        hold_time: 90,
        bgp_identifier: "10.0.0.2".parse().unwrap(),
        capabilities: vec![],
    });
    stream
        .write_all(&encode_message(&open).expect("encode OPEN"))
        .expect("write OPEN");
    assert!(matches!(read_bgp_message(&mut stream), Message::Open(_)));
    stream
        .write_all(&encode_message(&Message::Keepalive).unwrap())
        .expect("write KEEPALIVE");
    loop {
        match read_bgp_message(&mut stream) {
            Message::Keepalive => return stream,
            Message::Notification(notification) => {
                panic!("session refused before it was established: {notification:?}")
            }
            _ => {}
        }
    }
}

/// Read the established session until the daemon's shutdown NOTIFICATION. A
/// connection the daemon closed or reset earlier fails the read.
fn observe_administrative_shutdown(stream: &mut TcpStream) {
    loop {
        if let Message::Notification(notification) = read_bgp_message(stream) {
            assert_eq!(notification.code, NotificationCode::Cease);
            assert_eq!(notification.subcode, cease_subcode::ADMINISTRATIVE_SHUTDOWN);
            return;
        }
    }
}

/// The port in the `addr` field of the first log line carrying `message`.
fn wait_for_logged_port_with_message(daemon: &mut Daemon, message: &str) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let logs = daemon.logs();
        if let Some(port) = logs
            .lines()
            .filter(|line| line.contains(message))
            .filter_map(|line| line.split(r#""addr":"127.0.0.1:"#).nth(1))
            .find_map(|rest| rest.split('"').next()?.parse().ok())
        {
            return port;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!("rustbgpd exited before logging {message:?}: {status}\n{logs}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("rustbgpd never logged {message:?}\n{}", daemon.logs());
}

/// One HTTP GET against the daemon's metrics/readiness listener.
fn http_get(port: u16, path: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

/// Poll `/metrics` until it carries `row`; the listener may refuse or stall
/// a request while its server restarts.
fn wait_for_metric_row(daemon: &mut Daemon, port: u16, row: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let scrape = http_get(port, "/metrics");
        if let Ok(scrape) = &scrape
            && scrape.contains(row)
        {
            return scrape.clone();
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited while waiting for {row:?}: {status}\n{}",
                daemon.logs()
            );
        }
        assert!(
            Instant::now() < deadline,
            "/metrics never carried {row:?}; last scrape: {scrape:?}\n{}",
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn rbgp_command(grpc_addr: &str) -> Command {
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_rbgp") {
        let mut cmd = Command::new(path);
        cmd.arg("--addr").arg(grpc_addr);
        cmd
    } else {
        let mut cmd = cargo::command();
        cmd.args(["run", "--quiet", "-p", "rustbgpctl", "--bin", "rbgp", "--"])
            .arg("--addr")
            .arg(grpc_addr);
        cmd
    }
}

fn rbgp(grpc_addr: &str, args: &[&str]) -> std::process::Output {
    rbgp_command(grpc_addr)
        .args(args)
        .output()
        .expect("failed to spawn rbgp subprocess")
}

fn spawn_rbgp_watch(dir: &Path, grpc_addr: &str) -> Daemon {
    let stdout_path = dir.join("rbgp-watch.stdout.log");
    let stderr_path = dir.join("rbgp-watch.stderr.log");
    Daemon {
        child: rbgp_command(grpc_addr)
            .arg("watch")
            .stdout(Stdio::from(
                std::fs::File::create(&stdout_path).expect("watcher stdout log"),
            ))
            .stderr(Stdio::from(
                std::fs::File::create(&stderr_path).expect("watcher stderr log"),
            ))
            .spawn()
            .expect("spawn rbgp watch"),
        stdout_path,
        stderr_path,
    }
}

fn wait_for_route_watcher_subscriber(daemon: &mut Daemon, watcher: &mut Daemon, grpc_addr: &str) {
    let expected = "bgp_event_stream_subscribers{service=\"watch_events\",source=\"route\"} 1";
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_metrics = String::new();
    while Instant::now() < deadline {
        let output = rbgp(grpc_addr, &["metrics"]);
        last_metrics = format!(
            "status: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() && String::from_utf8_lossy(&output.stdout).contains(expected) {
            return;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited before the route watcher subscribed: {status}\n{}",
                daemon.logs()
            );
        }
        if let Ok(Some(status)) = watcher.child.try_wait() {
            panic!(
                "rbgp watch exited before its route subscription became visible: {status}\n{}",
                watcher.logs()
            );
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "route watcher subscription never became visible\nlast metrics:\n{last_metrics}\n{}\n{}",
        daemon.logs(),
        watcher.logs()
    );
}

fn run_bgp_ingress_fault(mode: &str, connect: bool) -> (ExitStatus, String, Vec<String>) {
    let temp = private_tempdir();
    let config_path = write_rib_fault_config(temp.path());
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_BGP_INGRESS_EXIT", mode)),
    );
    let port = wait_for_bound_bgp_port(&mut daemon);
    let _connection = connect.then(|| {
        TcpStream::connect(("127.0.0.1", port)).expect("connect to real bound BGP listener")
    });
    let status = daemon.wait_within(Duration::from_secs(30));
    let logs = daemon.logs();
    let reports = match std::fs::read_dir(temp.path().join("runtime/crash")) {
        Ok(entries) => entries
            .map(|entry| entry.expect("read panic report directory entry"))
            .map(|entry| std::fs::read_to_string(entry.path()).expect("read panic report"))
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read panic report directory: {error}"),
    };
    (status, logs, reports)
}

#[test]
fn initial_peer_rejection_uses_shortened_coordinated_teardown() {
    let temp = private_tempdir();
    let config_path = write_initial_peer_failure_config(temp.path());
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_INITIAL_PEER_REJECTION_AT", "2")),
    );
    let status = daemon.wait_within(Duration::from_secs(30));
    let logs = daemon.logs();

    assert_eq!(
        status.code(),
        Some(1),
        "peer-add failure must exit 1\n{logs}"
    );
    for message in [
        "failed to add configured peer during startup",
        "peer-two: peer 127.0.0.2%rustbgpd-test-invalid-interface has an interface but is not IPv6 link-local",
        "initiating shortened coordinated shutdown after configured-peer startup failure",
        "peer manager shutting down 1 peers",
        "shutdown requested",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    for absent in [
        "metrics server listening",
        "finished GR restart marker publication for coordinated shutdown",
        "failed to clear GR restart marker",
    ] {
        assert!(!logs.contains(absent), "unexpected {absent:?}\n{logs}");
    }
    assert!(!temp.path().join("runtime/gr-restart.toml").exists());
    let warm_bundle = temp.path().join("runtime/warm-bundle-v1");
    assert!(
        !warm_bundle.exists() || std::fs::read_dir(warm_bundle).unwrap().next().is_none(),
        "incomplete boot must not publish a warm checkpoint"
    );
}

fn observer_request<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    request.metadata_mut().insert(
        "authorization",
        "Bearer exit-code-test-token".parse().unwrap(),
    );
    request
}

/// The Unix handshake holds main after gRPC bind and releases it only after
/// every pre-install RPC has answered. Byte 2 acknowledges the completed
/// registration, including the zero-peer path.
#[tokio::test]
async fn initial_roster_unknown_peer_reads_are_retryable_until_registration() {
    for configured in [true, false] {
        let temp = private_tempdir();
        let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
        if configured {
            let mut config = std::fs::OpenOptions::new()
                .append(true)
                .open(&config_path)
                .unwrap();
            writeln!(
                config,
                "\n[[neighbors]]\naddress = \"127.0.0.2\"\nremote_asn = 65020"
            )
            .unwrap();
        }
        let hold_path = temp.path().join("roster-hold.sock");
        let hold = tokio::net::UnixListener::bind(&hold_path).unwrap();
        let mut daemon = spawn_daemon_with_env(
            temp.path(),
            &config_path,
            Some((
                "RUSTBGPD_TEST_INITIAL_ROSTER_HOLD",
                hold_path.to_str().unwrap(),
            )),
        );
        let (mut handshake, _) = tokio::time::timeout(Duration::from_secs(30), hold.accept())
            .await
            .expect("daemon must reach post-bind hold")
            .unwrap();
        let mut marker = [0];
        tokio::time::timeout(Duration::from_secs(10), handshake.read_exact(&mut marker))
            .await
            .expect("post-bind hold marker")
            .unwrap();
        assert_eq!(marker, [1]);

        let port = wait_for_bound_grpc_port(&mut daemon);
        let channel = Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
            .unwrap()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(10))
            .connect()
            .await
            .unwrap();
        let mut neighbor =
            proto::neighbor_service_client::NeighborServiceClient::new(channel.clone());
        let mut policy = proto::policy_service_client::PolicyServiceClient::new(channel.clone());
        let mut rib = proto::rib_service_client::RibServiceClient::new(channel.clone());
        let mut bfd = proto::bfd_service_client::BfdServiceClient::new(channel);
        let peer = "127.0.0.2";
        let unknown = "127.0.0.99";
        let neighbor_read = || {
            observer_request(proto::GetNeighborStateRequest {
                address: peer.into(),
                ..Default::default()
            })
        };
        let policy_read = || {
            observer_request(proto::GetPolicyStatsRequest {
                allow_partial: false,
                peer_address: peer.into(),
                direction: "import".into(),
            })
        };
        let policy_chain_read = || {
            observer_request(proto::GetNeighborPolicyChainsRequest {
                address: peer.into(),
            })
        };
        let rib_read = || {
            observer_request(proto::ListRoutesRequest {
                neighbor_address: peer.into(),
                ..Default::default()
            })
        };
        let bfd_read = || {
            observer_request(proto::GetBfdSessionsRequest {
                peer_address: peer.into(),
            })
        };
        assert_eq!(
            neighbor
                .get_neighbor_state(neighbor_read())
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable
        );
        assert_eq!(
            policy
                .get_policy_stats(policy_read())
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable
        );
        assert_eq!(
            policy
                .get_neighbor_policy_chains(observer_request(
                    proto::GetNeighborPolicyChainsRequest {
                        address: unknown.into(),
                    },
                ))
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable
        );
        if configured {
            // Configured chain data can be published before the peer roster.
            policy
                .get_neighbor_policy_chains(policy_chain_read())
                .await
                .unwrap();
        }
        assert_eq!(
            rib.list_received_routes(rib_read())
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable
        );
        assert_eq!(
            bfd.get_bfd_sessions(bfd_read()).await.unwrap_err().code(),
            Code::Unavailable
        );

        handshake.write_all(&[1]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), handshake.read_exact(&mut marker))
            .await
            .expect("initial roster completion marker")
            .unwrap();
        assert_eq!(marker, [2]);
        if configured {
            neighbor.get_neighbor_state(neighbor_read()).await.unwrap();
            policy.get_policy_stats(policy_read()).await.unwrap();
            policy
                .get_neighbor_policy_chains(policy_chain_read())
                .await
                .unwrap();
            rib.list_received_routes(rib_read()).await.unwrap();
            bfd.get_bfd_sessions(bfd_read()).await.unwrap();
        }
        assert_eq!(
            neighbor
                .get_neighbor_state(observer_request(proto::GetNeighborStateRequest {
                    address: unknown.into(),
                    ..Default::default()
                }))
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            policy
                .get_policy_stats(observer_request(proto::GetPolicyStatsRequest {
                    allow_partial: false,
                    peer_address: unknown.into(),
                    direction: "import".into(),
                }))
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            policy
                .get_neighbor_policy_chains(observer_request(
                    proto::GetNeighborPolicyChainsRequest {
                        address: unknown.into(),
                    }
                ))
                .await
                .unwrap_err()
                .code(),
            Code::NotFound
        );
        assert_eq!(
            rib.list_received_routes(observer_request(proto::ListRoutesRequest {
                neighbor_address: unknown.into(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
            Code::NotFound
        );
        assert_eq!(
            bfd.get_bfd_sessions(observer_request(proto::GetBfdSessionsRequest {
                peer_address: unknown.into(),
            }))
            .await
            .unwrap_err()
            .code(),
            Code::NotFound
        );
    }
}

/// Hold the daemon after gRPC binds and before it registers its one
/// configured neighbor, a member of peer group `edge` with a limit of 100.
async fn hold_before_registration(
    dir: &Path,
) -> (
    Daemon,
    tokio::net::UnixStream,
    tonic::transport::Channel,
    PathBuf,
) {
    let config_path = write_config(dir, DAEMON_CHOOSES, DAEMON_CHOOSES);
    add_loopback_neighbor(&config_path);
    let text = std::fs::read_to_string(&config_path)
        .unwrap()
        .replace("observer/exit-code-test", "operator/exit-code-test")
        .replace("= \"observer\"", "= \"operator\"");
    std::fs::write(
        &config_path,
        format!(
            "{text}peer_group = \"edge\"\n\
             import_policy = [{{ action = \"permit\", prefix = \"0.0.0.0/0\", le = 32 }}]\n\
             [peer_groups.edge]\nmax_prefixes = 100\nadmin_down = false\n"
        ),
    )
    .unwrap();
    let hold_path = dir.join("roster-hold.sock");
    let hold = tokio::net::UnixListener::bind(&hold_path).unwrap();
    let mut daemon = spawn_daemon_with_env(
        dir,
        &config_path,
        Some((
            "RUSTBGPD_TEST_INITIAL_ROSTER_HOLD",
            hold_path.to_str().unwrap(),
        )),
    );
    let (mut handshake, _) = tokio::time::timeout(Duration::from_secs(30), hold.accept())
        .await
        .unwrap_or_else(|_| panic!("no post-bind hold\n{}", daemon.logs()))
        .unwrap();
    assert_eq!(handshake.read_u8().await.unwrap(), 1);
    let port = wait_for_bound_grpc_port(&mut daemon);
    let channel = Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(10))
        .connect()
        .await
        .unwrap();
    (daemon, handshake, channel, config_path)
}

async fn register_neighbors(daemon: &mut Daemon, mut handshake: tokio::net::UnixStream) {
    handshake.write_u8(1).await.unwrap();
    let marker = tokio::time::timeout(Duration::from_secs(20), handshake.read_u8()).await;
    assert!(
        matches!(marker, Ok(Ok(2))),
        "registration: {marker:?}\n{}",
        daemon.logs()
    );
    daemon.wait_for_log_line("rustbgpd ready:");
}

async fn loopback_neighbor(channel: tonic::transport::Channel) -> proto::NeighborState {
    proto::neighbor_service_client::NeighborServiceClient::new(channel)
        .get_neighbor_state(observer_request(proto::GetNeighborStateRequest {
            address: "127.0.0.1".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner()
}

async fn loopback_neighbor_limit(channel: tonic::transport::Channel) -> u32 {
    let state = loopback_neighbor(channel).await;
    state.config.unwrap().max_prefixes.unwrap()
}

fn edge_limit_request() -> Request<proto::SetPeerGroupRequest> {
    observer_request(proto::SetPeerGroupRequest {
        name: "edge".into(),
        definition: Some(proto::PeerGroupDefinition {
            max_prefixes: Some(1),
            ..Default::default()
        }),
    })
}

#[tokio::test]
async fn persisted_dynamic_add_reports_missing_group_before_publication() {
    let temp = private_tempdir();
    let (mut daemon, handshake, channel, path) = hold_before_registration(temp.path()).await;
    register_neighbors(&mut daemon, handshake).await;
    let before = std::fs::read(&path).unwrap();
    let mut client = proto::neighbor_service_client::NeighborServiceClient::new(channel);
    let error = client
        .add_dynamic_neighbor(observer_request(proto::AddDynamicNeighborRequest {
            range: Some(proto::DynamicNeighborRange {
                prefix: "192.0.2.0/24".into(),
                peer_group: "missing".into(),
                remote_asn: 65002,
                ..Default::default()
            }),
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::NotFound, "{error}");
    assert_eq!(std::fs::read(path).unwrap(), before);
}

/// Registration installs settings resolved at start, so a limit accepted
/// before it would be saved without stopping the neighbor that exceeds it.
#[tokio::test]
async fn a_group_limit_before_registration_never_leaves_the_neighbor_behind() {
    use rustbgpd_wire::update::{Ipv4UnicastMode, UpdateMessage};
    use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4NlriEntry, Ipv4Prefix, Origin, PathAttribute};

    let temp = private_tempdir();
    let (mut daemon, handshake, channel, config_path) = hold_before_registration(temp.path()).await;
    let mut groups = proto::peer_group_service_client::PeerGroupServiceClient::new(channel.clone());

    let early = groups.set_peer_group(edge_limit_request()).await;
    register_neighbors(&mut daemon, handshake).await;
    if let Err(status) = early {
        assert_eq!(status.code(), Code::Unavailable, "{status}");
        assert_eq!(loopback_neighbor_limit(channel.clone()).await, 100);
        groups.set_peer_group(edge_limit_request()).await.unwrap();
    }

    let saved: toml::Value =
        toml::from_str(&std::fs::read_to_string(config_path).unwrap()).unwrap();
    assert_eq!(
        saved["peer_groups"]["edge"]["max_prefixes"].as_integer(),
        Some(1)
    );
    let limit = loopback_neighbor_limit(channel.clone()).await;

    let mut peer = establish_bgp(wait_for_bound_bgp_port(&mut daemon));
    let two_routes = Message::Update(UpdateMessage::build(
        &[1, 2].map(|third| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new([198, 51, third, 0].into(), 24),
        }),
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65020])],
            }),
            PathAttribute::NextHop([10, 0, 0, 2].into()),
        ],
        false,
        false,
        Ipv4UnicastMode::Body,
    ));
    peer.write_all(&encode_message(&two_routes).unwrap())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let state = loop {
        let state = loopback_neighbor(channel.clone()).await;
        if state.prefixes_received == 2
            || state.admin_state() == proto::NeighborAdminState::MaxPrefixLatched
        {
            break state;
        }
        assert!(Instant::now() < deadline, "{state:?}\n{}", daemon.logs());
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(
        (limit, state.admin_state()),
        (1, proto::NeighborAdminState::MaxPrefixLatched),
        "a limit of 1 was accepted and saved; {:?} with {} routes",
        state.state(),
        state.prefixes_received
    );
}

/// One change through each path: a transaction that disables the group, a
/// direct edit, two neighbor actions and a FIB table. None may reach the file
/// or the neighbor. Planning and route injection do not need the neighbors and
/// stay open.
#[tokio::test]
async fn changes_before_registration_are_refused_and_save_nothing() {
    let temp = private_tempdir();
    let (mut daemon, handshake, channel, config_path) = hold_before_registration(temp.path()).await;
    let before = std::fs::read_to_string(&config_path).unwrap();
    let candidate_toml = before.replace("admin_down = false", "admin_down = true");
    let mut config = proto::config_service_client::ConfigServiceClient::new(channel.clone());
    let mut neighbors = proto::neighbor_service_client::NeighborServiceClient::new(channel.clone());

    let plan = config
        .plan_config_transaction(observer_request(proto::PlanConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let apply = || {
        observer_request(proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: plan.runtime_snapshot_token.clone(),
            confirm_id: "early".into(),
            confirm_timeout_seconds: 60,
            ..Default::default()
        })
    };
    let answers = [
        config.apply_config_transaction(apply()).await.map(drop),
        proto::peer_group_service_client::PeerGroupServiceClient::new(channel.clone())
            .set_peer_group(edge_limit_request())
            .await
            .map(drop),
        neighbors
            .disable_neighbor(observer_request(proto::DisableNeighborRequest {
                address: "127.0.0.1".into(),
                ..Default::default()
            }))
            .await
            .map(drop),
        neighbors
            .set_graceful_shutdown(observer_request(proto::SetGracefulShutdownRequest {
                enabled: true,
                ..Default::default()
            }))
            .await
            .map(drop),
        proto::rib_service_client::RibServiceClient::new(channel.clone())
            .delete_fib_table(observer_request(proto::DeleteFibTableRequest {
                name: "absent".into(),
            }))
            .await
            .map(drop),
    ];
    let refused = (
        Code::Unavailable,
        "the configured neighbors are not registered yet; nothing was changed, retry",
    );
    assert_eq!(
        answers
            .each_ref()
            .map(|answer| answer.as_ref().map_err(|s| (s.code(), s.message()))),
        [Err(refused); 5]
    );
    proto::injection_service_client::InjectionServiceClient::new(channel.clone())
        .add_path(observer_request(proto::AddPathRequest {
            prefix: "192.0.2.0".into(),
            prefix_length: 24,
            next_hop: "192.0.2.254".into(),
            ..Default::default()
        }))
        .await
        .unwrap();

    register_neighbors(&mut daemon, handshake).await;
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), before);
    let state = loopback_neighbor(channel.clone()).await;
    assert_eq!(state.admin_state(), proto::NeighborAdminState::Enabled);
    assert_eq!(state.config.unwrap().max_prefixes, Some(100));
    // The refused transaction left no pending confirmation behind, and the
    // plan is still valid.
    let applied = config
        .apply_config_transaction(apply())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        applied.status,
        proto::ConfigTransactionPlanStatus::Committable as i32,
        "{applied:?}"
    );
    assert_eq!(
        loopback_neighbor(channel).await.admin_state(),
        proto::NeighborAdminState::ConfigAdminDown
    );
}

/// A SIGHUP in the same window stays queued: the reload runs after
/// registration and so reaches the neighbor.
#[tokio::test]
async fn a_reload_before_registration_waits_and_reaches_the_neighbor() {
    let temp = private_tempdir();
    let (mut daemon, handshake, channel, config_path) = hold_before_registration(temp.path()).await;
    let text = std::fs::read_to_string(&config_path).unwrap();
    std::fs::write(
        &config_path,
        text.replace("max_prefixes = 100", "max_prefixes = 1"),
    )
    .unwrap();
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(daemon.child.id().cast_signed()),
        nix::sys::signal::Signal::SIGHUP,
    )
    .unwrap();

    register_neighbors(&mut daemon, handshake).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while loopback_neighbor_limit(channel.clone()).await != 1 {
        assert!(Instant::now() < deadline, "{}", daemon.logs());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let logs = daemon.logs();
    let position = |needle: &str| {
        logs.find(needle)
            .unwrap_or_else(|| panic!("{needle}\n{logs}"))
    };
    assert!(position("rustbgpd ready:") < position("SIGHUP received"));
}

/// Hold registration while a loopback connection or a signal queues.
async fn start_held(dir: &Path, restart: Option<u16>) -> (Daemon, tokio::net::UnixStream) {
    let path = write_config(dir, DAEMON_CHOOSES, DAEMON_CHOOSES);
    add_loopback_neighbor(&path);
    if let Some(window) = restart {
        // Clamp a valid future marker to this neighbor's restart window.
        let marker = dir.join("runtime/gr-restart.toml");
        std::fs::write(&marker, "version = 1\nexpires_at_unix = 4102444800\n").unwrap();
        std::fs::set_permissions(marker, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = std::fs::read_to_string(&path).unwrap().replace(
            "graceful_restart = false",
            &format!("graceful_restart = true\ngr_restart_time = {window}"),
        );
        std::fs::write(&path, config).unwrap();
    }
    let socket = dir.join("before.sock");
    let hold = tokio::net::UnixListener::bind(&socket).unwrap();
    let daemon = spawn_daemon_with_env(
        dir,
        &path,
        Some((
            "RUSTBGPD_TEST_INITIAL_ROSTER_HOLD",
            socket.to_str().unwrap(),
        )),
    );
    let mut stream = tokio::time::timeout(Duration::from_secs(20), hold.accept())
        .await
        .unwrap_or_else(|_| panic!("{}", daemon.logs()))
        .unwrap()
        .0;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), stream.read_u8())
            .await
            .unwrap()
            .unwrap(),
        1
    );
    (daemon, stream)
}

#[tokio::test]
async fn restart_expiry_during_registration_controls_the_first_open() {
    for window in [120, 1] {
        let temp = private_tempdir();
        let (mut daemon, hold) = start_held(temp.path(), Some(window)).await;
        daemon.wait_for_log_line("detected GR restart marker");
        let marker = temp.path().join("runtime/gr-restart.toml");
        if window == 1 {
            let until = Instant::now() + Duration::from_secs(10);
            while marker.exists() {
                assert!(Instant::now() < until, "{}", daemon.logs());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        } else {
            assert!(marker.exists());
        }
        let port = wait_for_bound_bgp_port(&mut daemon);
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        register_neighbors(&mut daemon, hold).await;
        let Message::Open(open) = read_bgp_message(&mut stream) else {
            panic!("expected OPEN")
        };
        let restart = open.capabilities.iter().find_map(|cap| match cap {
            rustbgpd_wire::Capability::GracefulRestart { restart_state, .. } => {
                Some(*restart_state)
            }
            _ => None,
        });
        assert_eq!(restart, Some(window == 120), "{open:?}");
    }
}

#[tokio::test]
async fn a_stop_queued_during_registration_beats_a_pending_reload() {
    let temp = private_tempdir();
    let (mut daemon, hold) = start_held(temp.path(), None).await;
    let pid = nix::unistd::Pid::from_raw(daemon.child.id().cast_signed());
    for signal in [
        nix::sys::signal::Signal::SIGHUP,
        nix::sys::signal::Signal::SIGTERM,
    ] {
        nix::sys::signal::kill(pid, signal).unwrap();
    }
    register_neighbors(&mut daemon, hold).await;
    let status = daemon.wait_within(Duration::from_secs(15));
    let log = daemon.logs();
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(log.contains("received SIGTERM"), "{log}");
    assert!(!log.contains("SIGHUP received"), "{log}");
}

#[test]
fn a_refused_marker_write_does_not_strand_an_orderly_stop() {
    let temp = private_tempdir();
    let path = write_config(temp.path(), 0, 0);
    let mut cfg = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    writeln!(
        cfg,
        "\n[[neighbors]]\naddress = \"127.0.0.2\"\nremote_asn = 65002\ngraceful_restart = true"
    )
    .unwrap();
    let mut daemon = spawn_daemon(temp.path(), &path);
    daemon.wait_for_log_line("rustbgpd ready:");
    let marker = temp.path().join("runtime/gr-restart.toml");
    std::fs::create_dir(&marker).unwrap();
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(daemon.child.id().cast_signed()),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    let status = daemon.wait_within(Duration::from_secs(15));
    let log = daemon.logs();
    assert_eq!(status.code(), Some(0), "{log}");
    assert!(
        log.contains("neither publication attempt made a new GR restart marker visible"),
        "{log}"
    );
    assert!(!log.contains("finished GR restart marker publication"));
    assert!(marker.is_dir());
}

/// Load-bearing: a group-writable `runtime_state_dir` lets another local
/// user plant symlinks under daemon-owned state, so boot must refuse it
/// rather than continue with a warning.
#[test]
fn unsafe_runtime_state_dir_refuses_boot() {
    let temp = private_tempdir();
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    let runtime_dir = temp.path().join("runtime");
    std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o775))
        .expect("make runtime dir group-writable");

    let mut daemon = spawn_daemon(temp.path(), &config_path);
    let status = daemon.wait_within(Duration::from_secs(60));
    let logs = daemon.logs();
    assert_eq!(
        status.code(),
        Some(1),
        "unsafe state dir must exit 1\n{logs}"
    );
    assert!(
        logs.contains("refusing to start: runtime_state_dir must be"),
        "{logs}"
    );
    // The reason reaches stderr, not only the structured log.
    let stderr = std::fs::read_to_string(&daemon.stderr_path).unwrap();
    assert!(
        stderr.contains("error: refusing to start: runtime_state_dir")
            && stderr.contains(&runtime_dir.display().to_string())
            && stderr.contains("775"),
        "stderr must name the refused directory and why:\n{stderr}"
    );
    assert!(
        std::fs::read_dir(&runtime_dir).unwrap().next().is_none(),
        "nothing may be written under a refused state dir"
    );
}

#[test]
fn grpc_bind_failure_exits_nonzero() {
    let temp = private_tempdir();
    // Hold the gRPC port so the daemon's listener bind fails with
    // AddrInUse — the gRPC server task exits, which must shut the
    // daemon down with a non-zero exit code.
    let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied port");
    let grpc_port = occupied.local_addr().unwrap().port();
    let config_path = write_config(temp.path(), grpc_port, DAEMON_CHOOSES);

    let mut daemon = spawn_daemon(temp.path(), &config_path);
    let status = daemon.wait_within(Duration::from_secs(120));
    assert_eq!(
        status.code(),
        Some(1),
        "gRPC server failure must exit 1, got {status}\n{}",
        daemon.logs()
    );
}

/// The failed start stops like any other and withdraws the kernel routes that
/// a crash left behind. The next start has to know that, whatever its config.
#[test]
fn a_failed_start_records_the_forwarding_that_it_ends() {
    let temp = private_tempdir();
    let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied port");
    let grpc_port = occupied.local_addr().unwrap().port();
    let config_path = write_config(temp.path(), grpc_port, DAEMON_CHOOSES);
    add_loopback_neighbor(&config_path);
    let mut config = std::fs::read_to_string(&config_path)
        .unwrap()
        .replace("graceful_restart = false", "graceful_restart = true");
    config.push_str(
        "\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n\
         families = [\"ipv6_unicast\"]\n",
    );
    std::fs::write(&config_path, config).unwrap();

    let mut daemon = spawn_daemon(temp.path(), &config_path);
    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert_eq!(status.code(), Some(1), "{logs}");
    assert!(
        logs.contains("shutdown after gRPC service startup failure"),
        "{logs}"
    );
    let runtime = temp.path().join("runtime");
    assert!(runtime.join("gr-loss-ipv6.toml").exists(), "{logs}");
    assert!(!runtime.join("gr-loss-ipv4.toml").exists(), "{logs}");
    // A failed start is not a planned restart.
    assert!(!runtime.join("gr-restart.toml").exists(), "{logs}");
}

#[test]
fn rib_manager_panic_drains_established_peer_and_exits_nonzero() {
    let temp = private_tempdir();
    let config_path = write_rib_fault_config(temp.path());
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_RIB_PANIC_ON_PEER_UP", "1")),
    );
    establish_bgp_and_observe_shutdown(wait_for_bound_bgp_port(&mut daemon));

    let status = daemon.wait_within(Duration::from_secs(30));
    let logs = daemon.logs();
    assert_eq!(status.code(), Some(1), "RIB failure must exit 1\n{logs}");
    assert!(logs.contains("RIB manager exited unexpectedly"), "{logs}");
    assert!(
        logs.contains("initiating shutdown due to RIB manager failure"),
        "{logs}"
    );
    assert!(logs.contains("shutdown requested"), "{logs}");

    let reports = std::fs::read_dir(temp.path().join("runtime/crash"))
        .expect("panic report directory")
        .flatten()
        .map(|entry| std::fs::read_to_string(entry.path()).expect("read panic report"))
        .collect::<Vec<_>>();
    assert_eq!(reports.len(), 1, "one durable panic report: {reports:?}");
    assert!(reports[0].contains("triggered before route-page generation advance"));
}

#[test]
fn rib_supervision_is_fail_stop_and_uses_common_peer_teardown() {
    let source = include_str!("../src/main.rs");
    let retained = source
        .find("let mut rib_handle = match start_rib(rib_manager, &rib_tx, &config).await {")
        .expect("RIB JoinHandle must be retained");
    let arm = source
        .find("result = &mut rib_handle => {")
        .expect("shutdown select must supervise the RIB task");
    let exact_arm = &source[arm..source[arm..].find("            }").unwrap() + arm];
    assert!(exact_arm.contains("RIB manager exited unexpectedly"));
    assert!(exact_arm.contains("component_failed = true;"));
    assert!(exact_arm.contains("break;"));
    assert!(
        !exact_arm.contains("Ok(") && !exact_arm.contains("is_ok") && !exact_arm.contains("is_err")
    );
    let teardown = source
        .find("peer_mgr_tx.send(stop)")
        .expect("component failure must retain coordinated peer shutdown");
    assert!(retained < arm && arm < teardown);
}

#[test]
fn operations_key_log_table_covers_supervised_failures() {
    let production = include_str!("../src/main.rs")
        .split_once("\n#[cfg(test)]\nmod tests")
        .unwrap()
        .0;
    let key_log_table = include_str!("../docs/reference/operations.md")
        .split_once("## Key log messages")
        .expect("operations guide must retain the Key log messages section")
        .1
        .split_once("\n---")
        .expect("Key log messages table must retain its section boundary")
        .0;

    for (handle, diagnostic) in [
        ("rib_handle", "RIB manager exited unexpectedly"),
        (
            "bgp_listener_handle",
            "BGP listener task exited unexpectedly",
        ),
        (
            "bgp_forwarder_handle",
            "BGP accept-forwarding task exited unexpectedly",
        ),
        ("peer_mgr_handle", "peer manager task exited unexpectedly"),
        (
            "lease_expiry_handle",
            "injection lease expiry task exited unexpectedly",
        ),
    ] {
        let arm_header = format!("            result = &mut {handle} => {{");
        assert_eq!(
            production.matches(&arm_header).count(),
            1,
            "expected exactly one supervision arm for {handle}"
        );
        let arm = production
            .split_once(&arm_header)
            .unwrap_or_else(|| panic!("missing supervision arm for {handle}"))
            .1
            .split_once("\n            }")
            .unwrap_or_else(|| panic!("unterminated supervision arm for {handle}"))
            .0;
        let exact_error = format!("                error!(?result, \"{diagnostic}\");");
        assert!(
            arm.lines().any(|line| line == exact_error),
            "{handle} arm must emit exact diagnostic {diagnostic:?}:\n{arm}"
        );
        assert!(
            arm.lines()
                .any(|line| line == "                component_failed = true;"),
            "{handle} arm must mark the component failure:\n{arm}"
        );
        assert!(
            arm.lines().any(|line| line == "                break;"),
            "{handle} arm must enter coordinated shutdown:\n{arm}"
        );
        let expected_row =
            format!("| `{diagnostic}` | ERROR | Fatal — coordinated shutdown follows |");
        assert!(
            key_log_table.lines().any(|line| line == expected_row),
            "missing exact operations row {expected_row:?}"
        );
    }

    // The gRPC server is restarted in place: its supervisor ending may not
    // enter coordinated shutdown, and holds readiness red.
    let grpc_arm = production
        .split_once("            result = &mut grpc_handle, if !grpc_exited => {")
        .expect("the gRPC supervisor arm must stay guarded against a second poll")
        .1
        .split_once("\n            }")
        .unwrap()
        .0;
    assert!(!grpc_arm.contains("component_failed"), "{grpc_arm}");
    assert!(!grpc_arm.contains("break"), "{grpc_arm}");
    assert!(grpc_arm.contains("daemon_gate.set_grpc_server_down(true);"));
    for row in [
        "| `gRPC server exited unexpectedly; restarting it in place` | ERROR | ",
        "| `gRPC supervisor exited unexpectedly; the gRPC API stays down until the daemon restarts` | ERROR | ",
    ] {
        assert!(
            key_log_table.lines().any(|line| line.starts_with(row)),
            "missing operations row {row:?}"
        );
    }
    assert!(!key_log_table.contains("| `gRPC server exited unexpectedly` |"));

    // The metrics/readiness server is restarted in place: neither it nor its
    // supervisor ending may enter coordinated shutdown.
    let metrics_arm = production
        .split_once("            result = &mut metrics_handle, if !metrics_supervisor_exited => {")
        .expect("the metrics/readiness supervisor arm must stay guarded against a second poll")
        .1
        .split_once("\n            }")
        .unwrap()
        .0;
    assert!(!metrics_arm.contains("component_failed"), "{metrics_arm}");
    assert!(!metrics_arm.contains("break"), "{metrics_arm}");
    for row in [
        "| `metrics/readiness server exited unexpectedly; restarting it in place` | ERROR | ",
        "| `metrics/readiness supervisor exited unexpectedly; /metrics, /readyz and /livez stay down until the daemon restarts` | ERROR | ",
    ] {
        assert!(
            key_log_table.lines().any(|line| line.starts_with(row)),
            "missing operations row {row:?}"
        );
    }
    assert!(!key_log_table.contains("| `metrics/readiness server exited unexpectedly` |"));

    let rpki_diagnostic = "RPKI subsystem task exited unexpectedly";
    assert_eq!(production.matches(rpki_diagnostic).count(), 1);
    assert!(production.contains("match rpki_failure_rx.as_mut()"));
    assert!(production.contains("None => std::future::pending().await"));
    assert!(production.contains("timeout_at(notice.deadline, &mut handle)"));
    assert!(production.contains("component_failed = true;"));
    let expected_row =
        format!("| `{rpki_diagnostic}` | ERROR | Fatal — coordinated shutdown follows |");
    assert!(key_log_table.lines().any(|line| line == expected_row));
}

/// Port of the first `127.0.0.1` listener the daemon logged on a line that
/// `wanted` accepts.
fn wait_for_logged_port(daemon: &mut Daemon, wanted: impl Fn(&str) -> bool) -> u16 {
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let logs = daemon.logs();
        if let Some(port) = logs
            .lines()
            .filter(|line| wanted(line))
            .filter_map(|line| {
                let rest = line.split(r#""addr":"127.0.0.1:"#).nth(1)?;
                rest.split('"').next()?.parse().ok()
            })
            .find(|port| *port != 0)
        {
            return port;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!("rustbgpd exited before binding: {status}\n{logs}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("rustbgpd never logged the listener\n{}", daemon.logs());
}

/// Accept the daemon's next RTR connection, failing if the daemon exits.
fn accept_rtr(listener: &TcpListener, daemon: &mut Daemon) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(30)))
                    .unwrap();
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("accept RTR connection: {error}"),
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited instead of connecting to the cache: {status}\n{}",
                daemon.logs()
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("no RTR connection from rustbgpd\n{}", daemon.logs());
}

fn read_rtr_pdu(stream: &mut TcpStream) -> rustbgpd_rpki::rtr_codec::RtrPdu {
    let mut frame = vec![0; 8];
    stream.read_exact(&mut frame).expect("read RTR header");
    let total = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
    frame.resize(total, 0);
    stream.read_exact(&mut frame[8..]).expect("read RTR body");
    rustbgpd_rpki::rtr_codec::RtrPdu::decode(&frame)
        .expect("decode RTR PDU")
        .0
}

/// Answer a query with a one-VRP full table at `serial`.
fn write_rtr_full_table(stream: &mut TcpStream, serial: u32) {
    use rustbgpd_rpki::rtr_codec::{RTR_VERSION_2, RtrPdu};
    let mut frame = Vec::new();
    for pdu in [
        RtrPdu::CacheResponse { session_id: 7 },
        RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: "203.0.113.0".parse().unwrap(),
            asn: 65001,
        },
        RtrPdu::EndOfData {
            session_id: 7,
            serial,
            refresh: 3600,
            retry: 1,
            expire: 7200,
        },
    ] {
        pdu.encode_with_version(&mut frame, RTR_VERSION_2).unwrap();
    }
    stream.write_all(&frame).expect("write RTR full table");
}

/// The peer has neither closed the connection nor sent anything for a
/// moment. For BGP, anything pending must not be a NOTIFICATION.
fn assert_connection_stays_open(stream: &mut TcpStream, bgp: bool, logs: &str) {
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    loop {
        match stream.peek(&mut [0; 1]) {
            Ok(0) => panic!("rustbgpd closed the connection\n{logs}"),
            Ok(_) if bgp => {
                let message = read_bgp_message(stream);
                assert!(
                    !matches!(message, Message::Notification(_)),
                    "unexpected {message:?}\n{logs}"
                );
            }
            Ok(_) => panic!("unexpected data on an idle RTR session\n{logs}"),
            Err(error) => {
                assert!(
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ),
                    "connection failed: {error}\n{logs}"
                );
                return;
            }
        }
    }
}

fn scrape_metrics(port: u16) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect metrics");
    stream
        .write_all(b"GET /metrics HTTP/1.0\r\nHost: metrics\r\nConnection: close\r\n\r\n")
        .expect("write metrics request");
    let mut body = String::new();
    stream.read_to_string(&mut body).expect("read metrics");
    body
}

/// A panic in one cache's RTR client restarts that client's session and
/// nothing else: the daemon, an Established BGP session and the other
/// cache's RTR session carry on, the restart is counted for that cache only,
/// and the client comes back with a Reset Query. An ordinary reconnect would
/// have resumed with a Serial Query.
#[test]
fn rpki_client_panic_restarts_that_client_and_leaves_bgp_and_other_caches_up() {
    use rustbgpd_rpki::rtr_codec::RtrPdu;

    let temp = private_tempdir();
    let panicking_cache = TcpListener::bind("127.0.0.1:0").expect("bind first RTR cache");
    let other_cache = TcpListener::bind("127.0.0.1:0").expect("bind second RTR cache");
    let panicking_addr = panicking_cache.local_addr().unwrap();
    let other_addr = other_cache.local_addr().unwrap();
    let config_path =
        write_config_with_metrics(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES, Some(0));
    let config = std::fs::read_to_string(&config_path)
        .expect("read test config")
        .replace(
            "listen_port = 0",
            "listen_port = 0\nlisten_addresses = [\"127.0.0.1\"]",
        );
    std::fs::write(
        &config_path,
        format!(
            "{config}\n[[neighbors]]\naddress = \"127.0.0.1\"\nremote_asn = 65020\n\
             graceful_restart = false\n[rpki]\n[[rpki.cache_servers]]\n\
             address = \"{panicking_addr}\"\nretry_interval = 1\n[[rpki.cache_servers]]\n\
             address = \"{other_addr}\"\n"
        ),
    )
    .expect("write RTR restart config");
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_RPKI_TASK_EXIT", "rtr_client_panic")),
    );

    // Both clients synchronize.
    let mut first_session = accept_rtr(&panicking_cache, &mut daemon);
    assert_eq!(read_rtr_pdu(&mut first_session), RtrPdu::ResetQuery);
    write_rtr_full_table(&mut first_session, 100);
    let mut other_session = accept_rtr(&other_cache, &mut daemon);
    assert_eq!(read_rtr_pdu(&mut other_session), RtrPdu::ResetQuery);
    write_rtr_full_table(&mut other_session, 100);

    // A BGP session reaches Established.
    let is_metrics = |line: &str| line.contains("metrics server listening");
    let metrics_port = wait_for_logged_port(&mut daemon, is_metrics);
    let bgp_port = wait_for_logged_port(&mut daemon, |line| !is_metrics(line));
    let mut bgp = TcpStream::connect(("127.0.0.1", bgp_port)).expect("connect BGP peer");
    bgp.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let open = Message::Open(OpenMessage {
        version: 4,
        my_as: 65020,
        hold_time: 90,
        bgp_identifier: "10.0.0.2".parse().unwrap(),
        capabilities: vec![],
    });
    bgp.write_all(&encode_message(&open).expect("encode OPEN"))
        .expect("write OPEN");
    assert!(matches!(read_bgp_message(&mut bgp), Message::Open(_)));
    bgp.write_all(&encode_message(&Message::Keepalive).unwrap())
        .expect("write KEEPALIVE");
    while !matches!(read_bgp_message(&mut bgp), Message::Keepalive) {}

    let cache_label = |addr: std::net::SocketAddr| format!("{{cache=\"{addr}\"}}");
    let before = scrape_metrics(metrics_port);
    for addr in [panicking_addr, other_addr] {
        let seeded = format!("bgp_rpki_rtr_client_restarts_total{} 0", cache_label(addr));
        assert!(before.contains(&seeded), "missing {seeded}\n{before}");
    }

    // The first cache drops its session; the client's next connection
    // attempt panics, and the attempt after that reaches the cache.
    drop(first_session);
    let mut second_session = accept_rtr(&panicking_cache, &mut daemon);
    assert_eq!(read_rtr_pdu(&mut second_session), RtrPdu::ResetQuery);
    write_rtr_full_table(&mut second_session, 101);

    for message in [
        "injected RTR client task panic",
        "RTR client panicked; restarting its session with the held data retained",
    ] {
        daemon.wait_for_log_line(message);
    }
    let logs = daemon.logs();
    for message in [
        "injected RTR client task panic",
        "RTR client panicked; restarting its session with the held data retained",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    for absent in [
        "RPKI subsystem task exited unexpectedly",
        "initiating coordinated shutdown",
    ] {
        assert!(!logs.contains(absent), "unexpected {absent:?}\n{logs}");
    }
    assert_connection_stays_open(&mut bgp, true, &logs);
    assert_connection_stays_open(&mut other_session, false, &logs);
    assert!(
        matches!(daemon.child.try_wait(), Ok(None)),
        "rustbgpd must keep running\n{logs}"
    );

    let after = scrape_metrics(metrics_port);
    for expected in [
        format!(
            "bgp_rpki_rtr_client_restarts_total{} 1",
            cache_label(panicking_addr)
        ),
        format!(
            "bgp_rpki_rtr_client_restarts_total{} 0",
            cache_label(other_addr)
        ),
        format!("bgp_rpki_cache_connected{} 1", cache_label(other_addr)),
    ] {
        assert!(after.contains(&expected), "missing {expected}\n{after}");
    }

    let reports = std::fs::read_dir(temp.path().join("runtime/crash"))
        .expect("panic report directory")
        .flatten()
        .map(|entry| std::fs::read_to_string(entry.path()).expect("read panic report"))
        .collect::<Vec<_>>();
    assert_eq!(reports.len(), 1, "one durable panic report: {reports:?}");
    assert!(reports[0].contains("injected RTR client task panic"));
}

/// A daemon with `fault` injected into its RPKI subsystem, one synchronized
/// RTR session per cache and an Established BGP session.
struct RpkiFaultDaemon {
    _temp: tempfile::TempDir,
    daemon: Daemon,
    caches: Vec<std::net::SocketAddr>,
    rtr: Vec<TcpStream>,
    bgp: TcpStream,
    metrics_port: u16,
}

impl RpkiFaultDaemon {
    /// The caches synchronize in order, each with the one-VRP table at
    /// serial 100 whose End of Data sets a 1 s retry interval.
    fn start(fault: Option<&str>, caches: usize) -> Self {
        use rustbgpd_rpki::rtr_codec::RtrPdu;

        let temp = private_tempdir();
        let listeners: Vec<_> = (0..caches)
            .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind RTR cache"))
            .collect();
        let caches: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap())
            .collect();
        let config_path =
            write_config_with_metrics(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES, Some(0));
        let mut config = std::fs::read_to_string(&config_path)
            .expect("read test config")
            .replace(
                "listen_port = 0",
                "listen_port = 0\nlisten_addresses = [\"127.0.0.1\"]",
            );
        config.push_str(
            "\n[[neighbors]]\naddress = \"127.0.0.1\"\nremote_asn = 65020\n\
             graceful_restart = false\n[rpki]\n",
        );
        for cache in &caches {
            config.push_str(&format!("[[rpki.cache_servers]]\naddress = \"{cache}\"\n"));
        }
        std::fs::write(&config_path, config).expect("write RPKI fault config");
        let mut daemon = spawn_daemon_with_env(
            temp.path(),
            &config_path,
            fault.map(|name| ("RUSTBGPD_TEST_RPKI_TASK_EXIT", name)),
        );
        let is_metrics = |line: &str| line.contains("metrics server listening");
        let metrics_port = wait_for_logged_port(&mut daemon, is_metrics);
        // One cache at a time, each applied before the next answers, so the
        // manager accepts their End of Data in this order whatever the load.
        let rtr = listeners
            .iter()
            .zip(&caches)
            .map(|(listener, cache)| {
                let mut session = accept_rtr(listener, &mut daemon);
                assert_eq!(read_rtr_pdu(&mut session), RtrPdu::ResetQuery);
                write_rtr_full_table(&mut session, 100);
                let ready = format!("bgp_rpki_cache_end_of_data_ready{{cache=\"{cache}\"}} 1");
                wait_for_metric_row(&mut daemon, metrics_port, &ready);
                session
            })
            .collect();
        let bgp_port = wait_for_logged_port(&mut daemon, |line| !is_metrics(line));
        Self {
            _temp: temp,
            daemon,
            caches,
            rtr,
            bgp: establish_bgp(bgp_port),
            metrics_port,
        }
    }

    fn wait_for_metric(&mut self, row: &str) -> String {
        wait_for_metric_row(&mut self.daemon, self.metrics_port, row)
    }

    fn cache_row(&self, metric: &str, cache: usize, value: u8) -> String {
        format!("{metric}{{cache=\"{}\"}} {value}", self.caches[cache])
    }

    /// The daemon runs, the BGP session is up and nothing fatal was logged.
    fn assert_routing_untouched(&mut self) {
        let logs = self.daemon.logs();
        for absent in [
            "RPKI subsystem task exited unexpectedly",
            "initiating coordinated shutdown",
        ] {
            assert!(!logs.contains(absent), "unexpected {absent:?}\n{logs}");
        }
        assert_connection_stays_open(&mut self.bgp, true, &logs);
        assert!(
            matches!(self.daemon.child.try_wait(), Ok(None)),
            "rustbgpd must keep running\n{logs}"
        );
    }

    /// SIGTERM ends the daemon with exit code 0.
    fn assert_clean_stop(mut self) {
        let sigterm = Command::new("kill")
            .args(["-TERM", &self.daemon.child.id().to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(sigterm.success(), "kill -TERM failed: {sigterm}");
        let status = self.daemon.wait_within(Duration::from_secs(120));
        let logs = self.daemon.logs();
        assert_eq!(status.code(), Some(0), "SIGTERM must exit 0\n{logs}");
    }
}

/// Lose one of three records in a serial delta (one cache) or a replacement
/// after Cache Reset (two caches, the other masking the loss in the union).
#[test]
fn rpki_cache_record_drop_tracks_only_accepted_sets() {
    use rustbgpd_rpki::rtr_codec::{RTR_VERSION_2, RtrPdu};
    fn send(stream: &mut TcpStream, pdus: &[RtrPdu]) {
        let mut bytes = Vec::new();
        for pdu in pdus {
            pdu.encode_with_version(&mut bytes, RTR_VERSION_2).unwrap();
        }
        stream.write_all(&bytes).unwrap();
    }
    let v4 = RtrPdu::Ipv4Prefix {
        flags: 1,
        prefix_len: 24,
        max_len: 24,
        prefix: "203.0.113.0".parse().unwrap(),
        asn: 65001,
    };
    let v6 = |flags| RtrPdu::Ipv6Prefix {
        flags,
        prefix_len: 48,
        max_len: 48,
        prefix: "2001:db8::".parse().unwrap(),
        asn: 65001,
    };
    let aspa = RtrPdu::Aspa {
        flags: 1,
        customer_asn: 65001,
        provider_asns: vec![65002],
    };
    let end = |session_id, serial| RtrPdu::EndOfData {
        session_id,
        serial,
        refresh: 3600,
        retry: 1,
        expire: 7200,
    };
    for caches in [1, 2] {
        let mut f = RpkiFaultDaemon::start(None, caches);
        let cache = f.caches[0];
        let drop_row = |value| format!("bgp_rpki_cache_record_drop{{cache=\"{cache}\"}} {value}");
        let count = |cache, kind, n| {
            format!("bgp_rpki_cache_records{{cache=\"{cache}\",kind=\"{kind}\"}} {n}")
        };
        let first = f.wait_for_metric("bgp_rpki_vrps{afi=\"ipv4\"} 1");
        assert!(first.contains(&drop_row(0)));
        for i in 0..caches {
            let stream = &mut f.rtr[i];
            send(stream, &[RtrPdu::CacheReset]);
            assert_eq!(read_rtr_pdu(stream), RtrPdu::ResetQuery);
            send(
                stream,
                &[
                    RtrPdu::CacheResponse { session_id: 8 },
                    v4.clone(),
                    v6(1),
                    aspa.clone(),
                    end(8, 1),
                ],
            );
            let scrape = f.wait_for_metric(&count(f.caches[i], "aspa", 1));
            assert!(scrape.contains(&count(f.caches[i], "ipv4", 1)));
            assert!(scrape.contains(&count(f.caches[i], "ipv6", 1)));
            assert!(scrape.contains(&f.cache_row("bgp_rpki_cache_record_drop", i, 0)));
        }
        f.wait_for_metric("bgp_rpki_vrps{afi=\"ipv6\"} 1");
        let stream = &mut f.rtr[0];
        let session_id = if caches == 1 {
            send(
                stream,
                &[RtrPdu::SerialNotify {
                    session_id: 8,
                    serial: 2,
                }],
            );
            assert_eq!(
                read_rtr_pdu(stream),
                RtrPdu::SerialQuery {
                    session_id: 8,
                    serial: 1
                }
            );
            send(
                stream,
                &[RtrPdu::CacheResponse { session_id: 8 }, v6(0), end(8, 2)],
            );
            8
        } else {
            send(stream, &[RtrPdu::CacheReset]);
            assert_eq!(read_rtr_pdu(stream), RtrPdu::ResetQuery);
            send(
                stream,
                &[
                    RtrPdu::CacheResponse { session_id: 9 },
                    v4.clone(),
                    aspa.clone(),
                ],
            );
            let scrape = scrape_metrics(f.metrics_port);
            assert!(scrape.contains(&count(cache, "ipv6", 1)));
            assert!(scrape.contains(&drop_row(0)));
            send(stream, &[end(9, 2)]);
            9
        };
        f.wait_for_metric(&drop_row(1));
        let scrape = scrape_metrics(f.metrics_port);
        assert!(scrape.contains(&count(cache, "ipv6", 0)));
        if caches == 2 {
            assert!(scrape.contains("bgp_rpki_vrps{afi=\"ipv6\"} 1"));
            assert!(scrape.contains(&f.cache_row("bgp_rpki_cache_record_drop", 1, 0)));
        } else {
            f.wait_for_metric("bgp_rpki_vrps{afi=\"ipv6\"} 0");
        }
        // Another low table must neither clear the alarm nor repeat the warning.
        for serial in [3, 4] {
            let stream = &mut f.rtr[0];
            send(stream, &[RtrPdu::SerialNotify { session_id, serial }]);
            assert_eq!(
                read_rtr_pdu(stream),
                RtrPdu::SerialQuery {
                    session_id,
                    serial: serial - 1
                }
            );
            send(stream, &[RtrPdu::CacheResponse { session_id }]);
            if serial == 3 {
                send(
                    stream,
                    &[
                        RtrPdu::Aspa {
                            flags: 0,
                            customer_asn: 65001,
                            provider_asns: vec![],
                        },
                        end(session_id, serial),
                    ],
                );
                let low = f.wait_for_metric(&count(cache, "aspa", 0));
                assert!(low.contains(&drop_row(1)));
            } else {
                send(stream, &[v6(1), aspa.clone(), end(session_id, serial)]);
            }
        }
        f.wait_for_metric(&drop_row(0));
        let scrape = scrape_metrics(f.metrics_port);
        assert!(scrape.contains(&count(cache, "ipv6", 1)));
        f.daemon
            .wait_for_log_line("RPKI cache record count dropped");
        let logs = f.daemon.logs();
        let warnings: Vec<_> = logs
            .lines()
            .filter(|l| l.contains("RPKI cache record count dropped"))
            .collect();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains(&cache.to_string()));
        assert!(warnings[0].contains("\"previous\":3"));
        assert!(warnings[0].contains("\"current\":2"));
        send(
            &mut f.rtr[0],
            &[RtrPdu::ErrorReport {
                code: 13,
                pdu: vec![],
                text: "shutdown".into(),
            }],
        );
        f.wait_for_metric(&f.cache_row("bgp_rpki_cache_end_of_data_ready", 0, 0));
        let scrape = scrape_metrics(f.metrics_port);
        assert!(!scrape.contains(&format!("bgp_rpki_cache_records{{cache=\"{cache}\"")));
        assert!(!scrape.contains(&format!("bgp_rpki_cache_record_drop{{cache=\"{cache}\"")));
        f.assert_clean_stop();
    }
}

/// A panic raised while the VRP manager handles one cache's update, here
/// in its End of Data observer, ends neither the daemon nor BGP nor either
/// RTR session. The update was already applied, so the tables stay, no cache
/// becomes resync pending and no Reset Query is sent; the panic is counted.
/// The crate's tests cover a panic before the update is applied, which
/// leaves the previous data in use and asks that cache for a full table.
#[test]
fn rpki_manager_update_panic_keeps_bgp_up_and_the_tables_in_use() {
    // The second accepted End of Data, the second cache's, panics.
    let mut f = RpkiFaultDaemon::start(Some("vrp_manager_update_panic"), 2);
    let after = f.wait_for_metric("bgp_rpki_task_restarts_total{task=\"vrp_manager\"} 1");
    for expected in [
        f.cache_row("bgp_rpki_cache_resync_pending", 0, 0),
        f.cache_row("bgp_rpki_cache_resync_pending", 1, 0),
        f.cache_row("bgp_rpki_cache_end_of_data_ready", 1, 1),
        "bgp_rpki_vrps{afi=\"ipv4\"} 1".to_string(),
        "bgp_rpki_task_restarts_total{task=\"vrp_forwarder\"} 0".to_string(),
    ] {
        assert!(after.contains(&expected), "missing {expected}\n{after}");
    }

    for message in [
        "injected VRP manager update panic",
        "VRP manager observer panicked; keeping the applied state",
    ] {
        f.daemon.wait_for_log_line(message);
    }
    let logs = f.daemon.logs();
    for message in [
        "injected VRP manager update panic",
        "VRP manager observer panicked; keeping the applied state",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    f.assert_routing_untouched();
    for session in &mut f.rtr {
        assert_connection_stays_open(session, false, &logs);
    }
    f.assert_clean_stop();
}

/// A panic in the VRP table forwarder ends neither the daemon nor BGP nor
/// the RTR session: the forwarder forwards the table it was handling again,
/// so the RIB ends up with both VRPs.
#[test]
fn rpki_forwarder_panic_keeps_bgp_up_and_forwards_the_table_again() {
    use rustbgpd_rpki::rtr_codec::{RTR_VERSION_2, RtrPdu};

    // The second table the forwarder handles panics it.
    let mut f = RpkiFaultDaemon::start(Some("vrp_forwarder_panic"), 1);
    f.wait_for_metric("bgp_rpki_vrps{afi=\"ipv4\"} 1");
    let mut frame = Vec::new();
    RtrPdu::SerialNotify {
        session_id: 7,
        serial: 101,
    }
    .encode_with_version(&mut frame, RTR_VERSION_2)
    .unwrap();
    f.rtr[0].write_all(&frame).expect("write Serial Notify");
    assert_eq!(
        read_rtr_pdu(&mut f.rtr[0]),
        RtrPdu::SerialQuery {
            session_id: 7,
            serial: 100
        }
    );
    frame.clear();
    for pdu in [
        RtrPdu::CacheResponse { session_id: 7 },
        RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: "198.51.100.0".parse().unwrap(),
            asn: 65001,
        },
        RtrPdu::EndOfData {
            session_id: 7,
            serial: 101,
            refresh: 3600,
            retry: 1,
            expire: 7200,
        },
    ] {
        pdu.encode_with_version(&mut frame, RTR_VERSION_2).unwrap();
    }
    f.rtr[0].write_all(&frame).expect("write RTR delta");

    f.wait_for_metric("bgp_rpki_vrps{afi=\"ipv4\"} 2");
    let after = f.wait_for_metric("bgp_rpki_task_restarts_total{task=\"vrp_forwarder\"} 1");
    for expected in [
        f.cache_row("bgp_rpki_cache_resync_pending", 0, 0),
        "bgp_rpki_task_restarts_total{task=\"vrp_manager\"} 0".to_string(),
    ] {
        assert!(after.contains(&expected), "missing {expected}\n{after}");
    }
    for message in [
        "injected VRP forwarder panic",
        "validation-table forwarder panicked; forwarding the latest table again in full",
    ] {
        f.daemon.wait_for_log_line(message);
    }
    let logs = f.daemon.logs();
    for message in [
        "injected VRP forwarder panic",
        "validation-table forwarder panicked; forwarding the latest table again in full",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    f.assert_routing_untouched();
    assert_connection_stays_open(&mut f.rtr[0], false, &logs);
    f.assert_clean_stop();
}

#[test]
fn sigterm_while_a_cache_is_resync_pending_exits_zero() {
    use rustbgpd_rpki::rtr_codec::{RTR_VERSION_2, RtrPdu};

    let mut f = RpkiFaultDaemon::start(Some("vrp_manager_precommit_panic"), 2);
    let mut frame = Vec::new();
    RtrPdu::SerialNotify {
        session_id: 7,
        serial: 101,
    }
    .encode_with_version(&mut frame, RTR_VERSION_2)
    .unwrap();
    f.rtr[0].write_all(&frame).expect("write Serial Notify");
    assert_eq!(
        read_rtr_pdu(&mut f.rtr[0]),
        RtrPdu::SerialQuery {
            session_id: 7,
            serial: 100,
        }
    );
    // Both initial tables have committed. This third update is lost before
    // commit, and the real client must ask for the full table it now owes.
    write_rtr_full_table(&mut f.rtr[0], 101);
    f.wait_for_metric(&f.cache_row("bgp_rpki_cache_resync_pending", 0, 1));
    assert_eq!(read_rtr_pdu(&mut f.rtr[0]), RtrPdu::ResetQuery);
    let after = f.wait_for_metric("bgp_rpki_task_restarts_total{task=\"vrp_manager\"} 1");
    for expected in [
        f.cache_row("bgp_rpki_cache_resync_pending", 0, 1),
        f.cache_row("bgp_rpki_cache_resync_pending", 1, 0),
        f.cache_row("bgp_rpki_cache_end_of_data_ready", 0, 1),
        "bgp_rpki_vrps{afi=\"ipv4\"} 1".to_string(),
    ] {
        assert!(after.contains(&expected), "missing {expected}\n{after}");
    }
    f.assert_routing_untouched();
    // Leave the Reset Query unanswered, so shutdown settles while the cache
    // is still pending rather than after a successful resynchronization.
    f.assert_clean_stop();
}

#[test]
fn rpki_manager_panic_is_attributed_and_exits_nonzero() {
    let temp = private_tempdir();
    let config_path = write_rpki_fault_config(temp.path());
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_RPKI_TASK_EXIT", "vrp_manager_panic")),
    );
    let status = daemon.wait_within(Duration::from_secs(30));
    let logs = daemon.logs();
    assert_eq!(status.code(), Some(1), "manager panic must exit 1\n{logs}");
    assert_one_rpki_failure_receipt(&logs, "VrpManager");
    for message in [
        "initiating shutdown due to RPKI subsystem task failure",
        "initiating coordinated shutdown",
        "rustbgpd exiting",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }

    let reports = std::fs::read_dir(temp.path().join("runtime/crash"))
        .expect("panic report directory")
        .flatten()
        .map(|entry| std::fs::read_to_string(entry.path()).expect("read panic report"))
        .collect::<Vec<_>>();
    assert_eq!(reports.len(), 1, "one durable panic report: {reports:?}");
    assert!(reports[0].contains("injected VRP manager task panic"));
}

#[test]
fn rpki_supervision_covers_every_task_and_common_teardown() {
    let source = include_str!("../src/main.rs");
    let setup = source
        .split_once("let mut rpki_tasks = JoinSet::new();")
        .expect("RPKI task set must be explicit")
        .1
        .split_once("// Spawn MRT manager")
        .expect("RPKI setup boundary")
        .0;
    for kind in [
        "RpkiTaskKind::VrpManager",
        "RpkiTaskKind::VrpForwarder",
        "RpkiTaskKind::RtrClient",
    ] {
        assert!(setup.contains(kind), "missing supervised task class {kind}");
    }
    assert_eq!(setup.matches("rpki_tasks.spawn(").count(), 3);
    assert_eq!(setup.matches("register_rpki_task_kind(").count(), 3);
    assert!(source.contains("None => std::future::pending().await"));
    assert!(source.contains("tasks.join_next_with_id()"));
    assert!(source.contains("tasks.abort_all();"));
    assert!(source.contains("RPKI subsystem task exited unexpectedly"));
    let admission_close = source
        .find("daemon_gate.begin_shutdown();")
        .expect("shutdown admission must close");
    let runtime_config_close = source
        .find("runtime_config_lock.close();")
        .expect("runtime-config admission must close");
    let teardown_start = source
        .find("if let Some(handle) = rpki_supervisor.take() {")
        .expect("RPKI supervisor teardown");
    let settlement_start = source
        .find("let settlement_wait = runtime_config_settlement.clone();")
        .expect("runtime-config settlement boundary");
    assert!(
        admission_close < runtime_config_close
            && runtime_config_close < teardown_start
            && teardown_start < settlement_start
    );
    let teardown = &source[teardown_start..settlement_start];
    assert!(source.contains("timeout_at(notice.deadline, &mut handle)"));
    assert!(teardown.contains("handle.abort();"));
    assert!(teardown.contains("handle.await"));
}

#[test]
fn peer_manager_panic_uses_common_shutdown_and_exits_nonzero() {
    let temp = private_tempdir();
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_PEER_MANAGER_PANIC", "1")),
    );
    let status = daemon.wait_within(Duration::from_secs(30));
    let logs = daemon.logs();
    assert_eq!(
        status.code(),
        Some(1),
        "peer manager task panic must exit 1\n{logs}"
    );
    for message in [
        "injected peer manager task panic",
        "peer manager task exited unexpectedly",
        "initiating shutdown due to peer manager task failure",
        "initiating coordinated shutdown",
        "rustbgpd exiting",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    // The supervision arm consumed the JoinHandle; the teardown must not
    // join it a second time (that would panic the daemon mid-teardown).
    assert!(!logs.contains("peer manager task panicked"), "{logs}");
    assert!(
        !logs.contains("JoinHandle polled after completion"),
        "{logs}"
    );
    let reports = std::fs::read_dir(temp.path().join("runtime/crash"))
        .expect("panic report directory")
        .flatten()
        .map(|entry| std::fs::read_to_string(entry.path()).expect("read panic report"))
        .collect::<Vec<_>>();
    assert_eq!(reports.len(), 1, "one durable panic report: {reports:?}");
    assert!(reports[0].contains("injected peer manager task panic"));
}

/// An unexpected exit of the ADR-0141 lease expiry task is a component
/// failure: leases would otherwise stop expiring unseen.
///
/// Break-to-red: without its supervision arm the daemon keeps running.
#[test]
fn lease_expiry_panic_uses_common_shutdown_and_exits_nonzero() {
    let temp = private_tempdir();
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_LEASE_EXPIRY_PANIC", "1")),
    );
    let status = daemon.wait_within(Duration::from_secs(30));
    let logs = daemon.logs();
    assert_eq!(
        status.code(),
        Some(1),
        "lease expiry task panic must exit 1\n{logs}"
    );
    for message in [
        "injected lease expiry task panic",
        "injection lease expiry task exited unexpectedly",
        "initiating shutdown due to injection lease expiry failure",
        "initiating coordinated shutdown",
        "rustbgpd exiting",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    assert!(!logs.contains("RIB manager exited unexpectedly"), "{logs}");
    assert!(
        !logs.contains("JoinHandle polled after completion"),
        "{logs}"
    );
}

/// The lease expiry arm reports a closed RIB channel as the RIB's failure by
/// joining the RIB handle, as the dampening adapter arm does.
#[test]
fn lease_expiry_arm_attributes_a_closed_rib_channel_to_the_rib() {
    let source = include_str!("../src/main.rs");
    let arm_start = source
        .find("            result = &mut lease_expiry_handle => {")
        .expect("shutdown select must supervise the lease expiry task");
    let arm = &source[arm_start..];
    let arm = &arm[..arm.find("\n            }").unwrap()];
    let closed = arm
        .find("ExpiryExit::RibChannelClosed")
        .expect("the arm must distinguish a closed RIB channel");
    let join = arm
        .find("(&mut rib_handle).await")
        .expect("the arm must join the RIB handle");
    let rib_error = arm
        .find("error!(?result, \"RIB manager exited unexpectedly\");")
        .expect("the arm must report the RIB failure");
    let own_error = arm
        .find("error!(?result, \"injection lease expiry task exited unexpectedly\");")
        .expect("the arm must report its own failure otherwise");
    assert!(closed < join && join < rib_error && rib_error < own_error);
}

#[test]
fn shutdown_rpc_exits_zero_with_peer_manager_supervised() {
    let temp = private_tempdir();
    let config_path = write_rpki_fault_config(temp.path());
    let hidden = "unknown-value-must-not-be-echoed";
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_PEER_MANAGER_PANIC", hidden)),
    );
    // Startup is complete once the gRPC TCP listener is bound; the Shutdown
    // RPC then rides the implicit owner-only local socket.
    wait_for_bound_grpc_port(&mut daemon);
    let grpc_addr = format!("unix://{}", temp.path().join("runtime/grpc.sock").display());
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let output = rbgp(&grpc_addr, &["shutdown", "--reason", "exit-code test"]);
        if output.status.success() {
            break;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited before accepting the Shutdown RPC: {status}\n{}",
                daemon.logs()
            );
        }
        assert!(
            Instant::now() < deadline,
            "rbgp shutdown never succeeded\nstderr:\n{}\n{}",
            String::from_utf8_lossy(&output.stderr),
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(100));
    }

    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert_eq!(
        status.code(),
        Some(0),
        "Shutdown RPC must exit 0, got {status}\n{logs}"
    );
    // The peer manager exited as part of the ordered teardown, not through
    // the supervision arm.
    assert!(logs.contains("shutdown initiated via gRPC"), "{logs}");
    assert!(
        logs.contains("peer manager shutting down 0 peers"),
        "{logs}"
    );
    assert!(
        !logs.contains("peer manager task exited unexpectedly"),
        "{logs}"
    );
    assert!(
        !logs.contains("RPKI subsystem task exited unexpectedly"),
        "{logs}"
    );
    assert!(
        logs.contains("ignoring invalid RUSTBGPD_TEST_PEER_MANAGER_PANIC"),
        "{logs}"
    );
    assert!(
        !logs.contains(hidden),
        "unknown environment value leaked: {logs}"
    );
}

#[test]
fn shutdown_rpc_with_active_watch_cleans_up_uds() {
    let temp = private_tempdir();
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    let mut daemon = spawn_daemon(temp.path(), &config_path);
    wait_for_bound_grpc_port(&mut daemon);

    let socket_path = temp.path().join("runtime/grpc.sock");
    let socket_deadline = Instant::now() + Duration::from_secs(120);
    while !socket_path.exists() {
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited before binding its UDS listener: {status}\n{}",
                daemon.logs()
            );
        }
        assert!(
            Instant::now() < socket_deadline,
            "gRPC UDS listener never appeared\n{}",
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(100));
    }
    let grpc_addr = format!("unix://{}", socket_path.display());
    let mut watcher = spawn_rbgp_watch(temp.path(), &grpc_addr);
    wait_for_route_watcher_subscriber(&mut daemon, &mut watcher, &grpc_addr);

    let output = rbgp(
        &grpc_addr,
        &["shutdown", "--reason", "active watch cleanup test"],
    );
    assert!(
        output.status.success(),
        "Shutdown RPC failed\nstdout:\n{}\nstderr:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        daemon.logs()
    );

    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert_eq!(
        status.code(),
        Some(0),
        "Shutdown RPC with an active watcher must exit 0, got {status}\n{logs}"
    );
    let watcher_status = watcher.wait_within(Duration::from_secs(30));
    assert!(
        !watcher_status.success() && watcher.logs().contains("gRPC server shutting down"),
        "rbgp watch must report the interruption: {watcher_status}\n{}",
        watcher.logs()
    );
    assert!(
        !socket_path.exists(),
        "gRPC UDS socket survived coordinated shutdown with an active watcher\n{logs}\n{}",
        watcher.logs()
    );
}

/// The TCP port in the most recent `bound_addr` the daemon logged. A
/// restarted gRPC server binds its configured address again, and these tests
/// configure port 0.
fn latest_bound_grpc_port(daemon: &Daemon) -> u16 {
    daemon
        .logs()
        .rsplit("\"bound_addr\":\"")
        .next()
        .and_then(|rest| rest.split('"').next())
        .and_then(|addr| addr.rsplit(':').next()?.parse().ok())
        .expect("a logged gRPC TCP bound_addr")
}

async fn assert_watches_interrupted(old: Vec<tonic::Streaming<proto::BgpEvent>>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        for mut stream in old {
            let status = stream.message().await.unwrap_err();
            assert_eq!(status.code(), Code::Unavailable);
            assert_eq!(status.message(), "gRPC server shutting down");
        }
    })
    .await
    .expect("old watches must end even when their clients stay connected");
}

/// Keep the clients alive through a real listener failure. Restart must
/// reclaim every watch, not strand permits in tonic's connection tasks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_listener_restart_reclaims_watches_across_tcp_and_uds() {
    use proto::event_service_client::EventServiceClient;

    let temp = private_tempdir();
    let config = write_config_with_metrics(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES, Some(0));
    add_loopback_neighbor(&config);
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config,
        Some(("RUSTBGPD_TEST_GRPC_TCP_LISTENER_UNUSABLE_AFTER", "2")),
    );
    let port = wait_for_bound_grpc_port(&mut daemon);
    let metrics = wait_for_logged_port_with_message(&mut daemon, "metrics server listening");
    let connect = |addr| async move {
        let channel = Endpoint::from_shared(addr)
            .unwrap()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(10))
            .connect()
            .await
            .unwrap();
        EventServiceClient::new(channel)
    };
    let route = || proto::WatchEventsRequest {
        categories: vec![proto::EventCategory::Route as i32],
        ..Default::default()
    };
    let mut uds = connect(wait_for_owner_socket(&mut daemon, temp.path())).await;
    let mut tcp = connect(format!("http://127.0.0.1:{port}")).await;
    let mut old = Vec::new();
    for _ in 0..32 {
        old.push(uds.watch_events(route()).await.unwrap().into_inner());
        old.push(
            tcp.watch_events(observer_request(route()))
                .await
                .unwrap()
                .into_inner(),
        );
    }
    assert_eq!(
        uds.watch_events(route()).await.unwrap_err().code(),
        Code::ResourceExhausted
    );
    // Wait for the TCP cancellation to reach the daemon before replacing
    // the watch through the other listener.
    drop(old.pop());
    wait_for_metric_row(
        &mut daemon,
        metrics,
        "bgp_event_stream_subscribers{service=\"watch_events\",source=\"route\"} 63\n",
    );
    old.push(uds.watch_events(route()).await.unwrap().into_inner());
    assert_eq!(
        tcp.watch_events(observer_request(route()))
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted
    );

    let _trigger = TcpStream::connect(("127.0.0.1", port)).unwrap();
    wait_for_metric_row(
        &mut daemon,
        metrics,
        "bgp_management_server_crashes_total{server=\"grpc\"} 1\n",
    );
    let mut restarted = connect(wait_for_owner_socket(&mut daemon, temp.path())).await;
    let mut session = restarted
        .watch_events(proto::WatchEventsRequest {
            categories: vec![proto::EventCategory::Session as i32],
            event_types: vec![proto::BgpEventType::SessionEstablished as i32],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let mut fresh = Vec::new();
    for _ in 1..64 {
        fresh.push(
            restarted
                .watch_events(route())
                .await
                .expect("restart must free all slots"),
        );
    }
    assert_watches_interrupted(old).await;

    let _peer = establish_bgp(wait_for_logged_port_with_message(
        &mut daemon,
        "BGP listener bound",
    ));
    let event = tokio::time::timeout(Duration::from_secs(5), session.message())
        .await
        .expect("restarted watch must deliver the new session")
        .unwrap()
        .unwrap();
    assert_eq!(
        event.event_type,
        proto::BgpEventType::SessionEstablished as i32
    );
    assert_eq!(event.peer_address, "127.0.0.1");
}

/// gNMI is a server-streaming RPC on the same listener lifecycle as
/// WatchEvents: a listener restart must end subscriptions on the old
/// connections instead of leaving an old service rendering after restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_listener_restart_ends_gnmi_subscriptions() {
    use rustbgpd_api::gnmi::{self, g_nmi_client::GNmiClient};
    use std::collections::HashMap;

    let temp = private_tempdir();
    let config = write_config_with_metrics(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES, Some(0));
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config,
        Some(("RUSTBGPD_TEST_GRPC_TCP_LISTENER_UNUSABLE_AFTER", "1")),
    );
    let grpc_port = wait_for_bound_grpc_port(&mut daemon);
    let metrics_port = wait_for_logged_port_with_message(&mut daemon, "metrics server listening");
    let uds = wait_for_owner_socket(&mut daemon, temp.path());
    let channel = Endpoint::from_shared(uds)
        .unwrap()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(10))
        .connect()
        .await
        .unwrap();
    let mut client = GNmiClient::new(channel);

    let pe = |name: &str| gnmi::PathElem {
        name: name.to_string(),
        key: HashMap::new(),
    };
    let path = gnmi::Path {
        #[allow(deprecated)]
        element: Vec::new(),
        origin: String::new(),
        elem: vec![
            pe("network-instances"),
            gnmi::PathElem {
                name: "network-instance".to_string(),
                key: HashMap::from([("name".to_string(), "DEFAULT".to_string())]),
            },
            pe("protocols"),
            gnmi::PathElem {
                name: "protocol".to_string(),
                key: HashMap::from([
                    ("identifier".to_string(), "BGP".to_string()),
                    ("name".to_string(), "BGP".to_string()),
                ]),
            },
            pe("bgp"),
            pe("global"),
            pe("state"),
            pe("as"),
        ],
        target: String::new(),
    };
    let request = gnmi::SubscribeRequest {
        request: Some(gnmi::subscribe_request::Request::Subscribe(
            gnmi::SubscriptionList {
                prefix: None,
                subscription: vec![gnmi::Subscription {
                    path: Some(path),
                    mode: gnmi::SubscriptionMode::Sample as i32,
                    sample_interval: 1_000_000_000,
                    suppress_redundant: false,
                    heartbeat_interval: 0,
                }],
                qos: None,
                mode: gnmi::subscription_list::Mode::Stream as i32,
                allow_aggregation: false,
                use_models: Vec::new(),
                encoding: gnmi::Encoding::JsonIetf as i32,
                updates_only: false,
            },
        )),
        extension: Vec::new(),
    };
    let mut stream = client
        .subscribe(tokio_stream::iter(vec![request]))
        .await
        .unwrap()
        .into_inner();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match stream.message().await.unwrap() {
                Some(response)
                    if matches!(
                        response.response,
                        Some(gnmi::subscribe_response::Response::SyncResponse(true))
                    ) =>
                {
                    break;
                }
                Some(_) => {}
                None => panic!("gNMI subscription ended before its initial sync"),
            }
        }
    })
    .await
    .expect("initial gNMI subscription sync timed out");

    let _trigger = TcpStream::connect(("127.0.0.1", grpc_port)).expect("trigger gRPC TCP listener");
    wait_for_metric_row(
        &mut daemon,
        metrics_port,
        "bgp_management_server_crashes_total{server=\"grpc\"} 1\n",
    );

    // A 1 s sample already queued before the restart may still arrive; the
    // stream must then end with the shutdown status well before the deadline.
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.message().await {
                Err(status) => break status,
                Ok(Some(_)) => {}
                Ok(None) => panic!("old gNMI subscription closed without the shutdown status"),
            }
        }
    })
    .await
    .expect("old gNMI subscription kept streaming after the gRPC listener restart");
    assert_eq!(status.code(), Code::Unavailable);
    assert_eq!(status.message(), "gRPC server shutting down");
}

/// A gRPC listener whose socket becomes unusable ends the gRPC server, and
/// the daemon restarts that server in place instead of shutting down. An open
/// watch stream holds the failed listener for its whole 1 s drain grace. The
/// BGP session established before the fault stays up until the SIGTERM sent
/// at the end; the crash is counted, `/readyz` answers 200 again, and both
/// the UDS and the re-bound TCP listener serve.
#[test]
fn grpc_listener_exit_restarts_in_place_and_keeps_bgp_sessions_established() {
    let temp = private_tempdir();
    let config_path =
        write_config_with_metrics(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES, Some(0));
    add_loopback_neighbor(&config_path);
    // Connection 1 is the watch; connection 2 makes the listener unusable.
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_GRPC_TCP_LISTENER_UNUSABLE_AFTER", "2")),
    );
    let grpc_port = wait_for_bound_grpc_port(&mut daemon);
    let socket_path = temp.path().join("runtime/grpc.sock");
    let socket_deadline = Instant::now() + Duration::from_secs(120);
    while !socket_path.exists() {
        assert!(
            matches!(daemon.child.try_wait(), Ok(None)) && Instant::now() < socket_deadline,
            "gRPC UDS listener never appeared\n{}",
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(100));
    }
    let metrics_port = wait_for_logged_port_with_message(&mut daemon, "metrics server listening");
    let mut peer = establish_bgp(wait_for_logged_port_with_message(
        &mut daemon,
        "BGP listener bound",
    ));
    let established = "bgp_peer_session_established{interface=\"\",peer=\"127.0.0.1\"} 1\n";
    let before = wait_for_metric_row(&mut daemon, metrics_port, established);
    assert!(
        before.contains("bgp_management_server_crashes_total{server=\"grpc\"} 0\n"),
        "the gRPC crash counter must be exported at 0\n{before}"
    );

    let token_file = temp.path().join("grpc-token");
    let tcp_addr = format!("http://127.0.0.1:{grpc_port}");
    let watch_stdout = temp.path().join("rbgp-watch.stdout.log");
    let watch_stderr = temp.path().join("rbgp-watch.stderr.log");
    let mut watcher = Daemon {
        child: rbgp_command(&tcp_addr)
            .arg("--token-file")
            .arg(&token_file)
            .arg("watch")
            .stdout(Stdio::from(
                std::fs::File::create(&watch_stdout).expect("watcher stdout log"),
            ))
            .stderr(Stdio::from(
                std::fs::File::create(&watch_stderr).expect("watcher stderr log"),
            ))
            .spawn()
            .expect("spawn rbgp watch"),
        stdout_path: watch_stdout,
        stderr_path: watch_stderr,
    };
    let uds_addr = format!("unix://{}", socket_path.display());
    wait_for_route_watcher_subscriber(&mut daemon, &mut watcher, &uds_addr);
    assert!(
        matches!(watcher.child.try_wait(), Ok(None)),
        "{}",
        watcher.logs()
    );

    let trigger = TcpStream::connect(("127.0.0.1", grpc_port)).expect("second gRPC TCP connection");

    // The metrics/readiness server is a separate server and reports the crash.
    let after = wait_for_metric_row(
        &mut daemon,
        metrics_port,
        "bgp_management_server_crashes_total{server=\"grpc\"} 1\n",
    );
    drop(trigger);
    assert!(
        after.contains(established),
        "the session must stay Established\n{after}"
    );
    // Readiness is red from the exit until the restarted listeners are up.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let readyz = http_get(metrics_port, "/readyz").expect("/readyz after the gRPC crash");
        if readyz.starts_with("HTTP/1.1 200 OK") {
            break;
        }
        assert!(
            readyz.ends_with("not ready: gRPC server is restarting\n"),
            "{readyz}"
        );
        assert!(
            Instant::now() < deadline,
            "/readyz stayed red\n{}",
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(20));
    }
    daemon.wait_for_log_line("gRPC server restarted");
    let logs = daemon.logs();
    for message in [
        "injected gRPC TCP listener shutdown",
        "listener socket unusable; stopping its accept loop",
        "stopped accepting and its open connections did not close within 1000 ms",
        "gRPC listener exited unexpectedly",
        "gRPC server exited unexpectedly; restarting it in place",
        "gRPC server restarted",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    assert!(!logs.contains("initiating coordinated shutdown"), "{logs}");

    // Both listeners serve again: the UDS at its path, TCP at the address
    // the restart bound.
    rbgp_ok(&daemon, &uds_addr, &["health"]);
    let restarted_tcp = format!("http://127.0.0.1:{}", latest_bound_grpc_port(&daemon));
    rbgp_ok(
        &daemon,
        &restarted_tcp,
        &["--token-file", token_file.to_str().unwrap(), "global"],
    );

    let sigterm = Command::new("kill")
        .args(["-TERM", &daemon.child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(sigterm.success(), "kill -TERM failed: {sigterm}");
    // The first NOTIFICATION on the original connection is the requested stop.
    observe_administrative_shutdown(&mut peer);
    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert_eq!(
        status.code(),
        Some(0),
        "a restarted gRPC server must not fail the later stop\n{logs}"
    );
    assert_eq!(
        logs.matches("gRPC server exited unexpectedly").count(),
        1,
        "{logs}"
    );
    assert!(
        !socket_path.exists(),
        "the restarted gRPC UDS socket survived coordinated shutdown\n{logs}"
    );
}

#[test]
fn peer_manager_supervision_is_fail_stop_and_joins_once() {
    let source = include_str!("../src/main.rs");
    let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
    let retained = production
        .find("let mut peer_mgr_handle = tokio::spawn(async move {")
        .expect("peer manager JoinHandle must be retained");
    let arm = production
        .find("result = &mut peer_mgr_handle => {")
        .expect("shutdown select must supervise the peer manager task");
    let body = production[arm..].split_once("\n            }").unwrap().0;
    assert!(
        body.contains("peer manager task exited unexpectedly"),
        "{body}"
    );
    assert!(body.contains("peer_mgr_exited = true;"), "{body}");
    assert!(body.contains("component_failed = true;"), "{body}");
    assert!(body.contains("break;"), "{body}");
    assert!(
        !body.contains("is_ok") && !body.contains("is_err"),
        "{body}"
    );
    let teardown = production
        .find("peer_mgr_tx.send(stop)")
        .expect("component failure must retain coordinated peer shutdown");
    let join = production
        .find("if !peer_mgr_exited && let Err(e) = peer_mgr_handle.await {")
        .expect("coordinated teardown must join the peer manager exactly once");
    assert!(retained < arm && arm < teardown && teardown < join);
    assert_eq!(production.matches("peer_mgr_handle.await").count(), 1);
    let rpc = production
        .split_once("changed = rpc_shutdown_rx.changed(), if !rpc_shutdown_closed => {")
        .unwrap()
        .1;
    let rpc = rpc.split_once("\n            }").unwrap().0;
    assert!(
        !rpc.contains("peer_mgr"),
        "Shutdown RPC arm must not touch the peer manager"
    );
}

#[test]
fn bgp_ingress_tasks_are_retained_unconditionally_supervised_and_torn_down() {
    let source = include_str!("../src/main.rs");
    let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
    assert_eq!(
        production
            .matches("std::env::var(TEST_BGP_INGRESS_EXIT_ENV)")
            .count(),
        1
    );
    assert_eq!(production.matches("accept_tx.clone()").count(), 0);
    assert_eq!(
        production
            .matches("BgpForwarderOutcome::AcceptChannelClosed")
            .count(),
        2
    );
    assert!(production.contains("let result = (&mut bgp_listener_handle).await;"));
    let teardown = production.find("peer_mgr_tx.send(stop)").unwrap();
    for (handle, diagnostic) in [
        (
            "bgp_listener_handle",
            "BGP listener task exited unexpectedly",
        ),
        (
            "bgp_forwarder_handle",
            "BGP accept-forwarding task exited unexpectedly",
        ),
    ] {
        let retained = production
            .find(&format!("let mut {handle} = tokio::spawn"))
            .unwrap_or_else(|| panic!("{handle} not retained"));
        let arm = production
            .find(&format!("result = &mut {handle} => {{"))
            .unwrap_or_else(|| panic!("{handle} not selected"));
        let body = production[arm..].split_once("\n            }").unwrap().0;
        assert!(body.contains(diagnostic), "{handle}: {body}");
        assert!(
            body.contains("component_failed = true;"),
            "{handle}: {body}"
        );
        assert!(body.contains("break;"), "{handle}: {body}");
        assert!(
            !body.contains("is_ok") && !body.contains("is_err"),
            "{handle}: {body}"
        );
        assert!(retained < arm && arm < teardown, "{handle} ordering");
    }
    let rpc = production
        .split_once("changed = rpc_shutdown_rx.changed(), if !rpc_shutdown_closed => {")
        .unwrap()
        .1;
    let rpc = rpc.split_once("\n            }").unwrap().0;
    assert!(
        !rpc.contains("component_failed"),
        "Shutdown RPC must stay clean"
    );
}

#[test]
fn bound_bgp_listener_panic_uses_common_shutdown_and_exits_nonzero() {
    let (status, logs, _reports) = run_bgp_ingress_fault("listener_panic", false);
    assert_eq!(
        status.code(),
        Some(1),
        "listener task panic must exit 1\n{logs}"
    );
    assert!(
        logs.contains("injected BGP listener task panic after successful bind"),
        "{logs}"
    );
    assert!(
        logs.contains("BGP listener task exited unexpectedly"),
        "{logs}"
    );
    assert!(
        logs.contains("initiating shutdown due to BGP listener task failure"),
        "{logs}"
    );
    assert!(
        !logs.contains("BGP accept-forwarding task exited unexpectedly"),
        "{logs}"
    );
    assert!(!logs.contains("AcceptChannelClosed"), "{logs}");
}

#[test]
fn accepted_connection_forwarder_return_uses_common_shutdown_and_exits_nonzero() {
    let (status, logs, reports) = run_bgp_ingress_fault("forwarder_return", true);
    assert_eq!(
        status.code(),
        Some(1),
        "forwarder return must exit 1\n{logs}"
    );
    assert!(
        logs.contains("BGP accept-forwarding task exited unexpectedly"),
        "{logs}"
    );
    assert!(
        logs.contains("initiating shutdown due to BGP accept-forwarding task failure"),
        "{logs}"
    );
    assert!(
        !logs.contains("BGP listener task exited unexpectedly"),
        "{logs}"
    );
    assert_eq!(logs.matches("shutdown requested").count(), 1, "{logs}");
    assert!(reports.is_empty(), "unexpected panic reports: {reports:?}");
}

#[test]
fn accepted_connection_forwarder_panic_drains_half_admitted_candidate_and_exits_nonzero() {
    let (status, logs, reports) = run_bgp_ingress_fault("forwarder_panic", true);
    assert_eq!(
        status.code(),
        Some(1),
        "forwarder panic must exit 1\n{logs}"
    );
    assert_eq!(reports.len(), 1, "one durable panic report: {reports:?}");
    assert!(
        reports[0].contains("injected BGP accept-forwarding task panic after inbound dispatch"),
        "{reports:?}"
    );
    for message in [
        "BGP accept-forwarding task exited unexpectedly",
        "initiating shutdown due to BGP accept-forwarding task failure",
        "initiating coordinated shutdown",
        "peer manager shutting down 1 peers",
        "rustbgpd exiting",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    assert!(
        !logs.contains("BGP listener task exited unexpectedly"),
        "{logs}"
    );
    let peer_shutdown = logs.find("peer manager shutting down 1 peers").unwrap();
    let exit = logs.find("rustbgpd exiting").unwrap();
    let shutdowns = logs
        .match_indices("shutdown requested")
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    assert_eq!(shutdowns.len(), 2, "{logs}");
    assert!(
        shutdowns
            .iter()
            .all(|index| peer_shutdown < *index && *index < exit),
        "{logs}"
    );
    for absent in [
        "rustbgpd did not exit within timeout",
        "JoinHandle polled after completion",
        "peer shutdown timed out",
        "peer task join error during shutdown",
    ] {
        assert!(!logs.contains(absent), "unexpected {absent:?}\n{logs}");
    }
}

#[test]
fn help_and_man_distinguish_bgp_bind_modes_and_supervised_exits() {
    let output = |flag| {
        let output = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
            .arg(flag)
            .output()
            .expect("run rustbgpd display mode");
        assert!(output.status.success());
        String::from_utf8(output.stdout).expect("display output is UTF-8")
    };
    let help = output("--help");
    assert!(help.contains("legacy BGP mode bound neither family; an explicit listen_addresses"));
    assert!(help.contains("endpoint failed to bind; a configured gRPC listener failed to"));
    assert!(help.contains("start or a configured metrics/readiness listener failed to bind;"));
    assert!(help.contains("or unexpected RIB manager, peer manager,"));
    assert!(help.contains("RPKI subsystem, BGP listener task, BGP accept-forwarding task, or"));
    assert!(help.contains("injection lease expiry task exit)"));
    assert!(!help.contains("metrics/readiness server"));
    assert!(!help.contains("gRPC server"));
    let man = output("--man");
    assert!(man.contains("legacy BGP listen mode could bind\nneither family; explicit\n.B listen_addresses\nmode could not bind every configured endpoint"));
    assert!(man.contains("a configured gRPC listener\nfailed to start or a configured metrics/readiness listener failed to bind; or\nthe RIB manager, peer manager,\nRPKI subsystem, BGP listener task, BGP accept-forwarding task, or injection\nlease expiry task exited unexpectedly"));
    assert!(!man.contains("metrics/readiness\nserver"));
    assert!(!man.contains("gRPC server"));
}

#[test]
fn metrics_listener_bind_failure_exits_nonzero() {
    let temp = private_tempdir();
    let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied metrics port");
    let metrics_port = occupied.local_addr().unwrap().port();
    let config_path = write_config_with_metrics(
        temp.path(),
        DAEMON_CHOOSES,
        DAEMON_CHOOSES,
        Some(metrics_port),
    );

    let mut daemon = spawn_daemon(temp.path(), &config_path);
    let status = daemon.wait_within(Duration::from_secs(30));
    let logs = daemon.logs();
    assert!(
        logs.contains("failed to bind configured metrics/readiness listener"),
        "the diagnostic must identify the configured health surface\n{logs}"
    );
    assert!(
        logs.contains(&format!("127.0.0.1:{metrics_port}")),
        "the diagnostic must identify the configured address\n{logs}"
    );
    assert!(
        logs.contains(&format!("(os error {})", libc::EADDRINUSE)),
        "the diagnostic must preserve the bind cause\n{logs}"
    );
    assert_eq!(
        status.code(),
        Some(1),
        "metrics/readiness bind failure must exit 1, got {status}\n{logs}"
    );
}

/// A metrics/readiness server that ends on its own is restarted in place
/// and never ends the daemon. The listener is broken only after a BGP session
/// is Established; that session's connection then stays open until the
/// SIGTERM sent at the end, `/readyz` answers 200 again and the restart is
/// counted.
#[test]
fn metrics_server_exit_restarts_in_place_and_keeps_bgp_sessions_established() {
    let temp = private_tempdir();
    let config_path =
        write_config_with_metrics(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES, Some(0));
    add_loopback_neighbor(&config_path);
    let fault_path = temp.path().join("metrics-fault.sock");
    let fault_listener =
        std::os::unix::net::UnixListener::bind(&fault_path).expect("bind fault socket");
    fault_listener.set_nonblocking(true).unwrap();
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some((
            "RUSTBGPD_TEST_METRICS_LISTENER_UNUSABLE",
            fault_path.to_str().expect("UTF-8 temp path"),
        )),
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut fault = loop {
        match fault_listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("accept fault connection: {error}"),
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited before arming the fault: {status}\n{}",
                daemon.logs()
            );
        }
        assert!(
            Instant::now() < deadline,
            "fault never armed\n{}",
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(50));
    };
    fault.set_nonblocking(false).unwrap();
    let mut armed = [0];
    fault.read_exact(&mut armed).expect("read armed byte");
    assert_eq!(armed, [1]);

    let metrics_port = wait_for_logged_port_with_message(&mut daemon, "metrics server listening");
    let mut peer = establish_bgp(wait_for_logged_port_with_message(
        &mut daemon,
        "BGP listener bound",
    ));
    let established = "bgp_peer_session_established{interface=\"\",peer=\"127.0.0.1\"} 1\n";
    let before = wait_for_metric_row(&mut daemon, metrics_port, established);
    assert!(
        before.contains("bgp_management_server_crashes_total{server=\"metrics\"} 0\n"),
        "the restart counter must be exported at 0\n{before}"
    );
    let readyz = http_get(metrics_port, "/readyz").expect("/readyz before the fault");
    assert!(readyz.starts_with("HTTP/1.1 200 OK"), "{readyz}");

    fault.write_all(&[1]).expect("trigger the listener fault");

    // Only the restarted server can report its own restart.
    let after = wait_for_metric_row(
        &mut daemon,
        metrics_port,
        "bgp_management_server_crashes_total{server=\"metrics\"} 1\n",
    );
    assert!(
        after.contains(established),
        "the session must stay Established\n{after}"
    );
    let readyz = http_get(metrics_port, "/readyz").expect("/readyz after the restart");
    assert!(readyz.starts_with("HTTP/1.1 200 OK"), "{readyz}");
    for message in [
        "listener socket unusable; stopping its accept loop",
        "metrics/readiness server exited unexpectedly; restarting it in place",
    ] {
        daemon.wait_for_log_line(message);
    }
    let logs = daemon.logs();
    for message in [
        "listener socket unusable; stopping its accept loop",
        "metrics/readiness server exited unexpectedly; restarting it in place",
    ] {
        assert!(logs.contains(message), "missing {message:?}\n{logs}");
    }
    assert!(!logs.contains("initiating coordinated shutdown"), "{logs}");

    let sigterm = Command::new("kill")
        .args(["-TERM", &daemon.child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(sigterm.success(), "kill -TERM failed: {sigterm}");
    // The first NOTIFICATION on the original connection is the requested stop.
    observe_administrative_shutdown(&mut peer);
    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert_eq!(
        status.code(),
        Some(0),
        "a restarted metrics/readiness server must not fail the later stop\n{logs}"
    );
    assert_eq!(
        logs.matches("metrics/readiness server exited unexpectedly")
            .count(),
        1,
        "{logs}"
    );
}

#[test]
fn bgp_listener_bind_failure_exits_nonzero() {
    let temp = private_tempdir();
    // Hold the BGP listen port on BOTH address families with live
    // listeners. SO_REUSEADDR lets a new generation rebind over a
    // closed-but-lingering endpoint, never over an active LISTEN, so both
    // binds genuinely fail — and a daemon that cannot accept inbound
    // sessions on either family must exit rather than run deaf. (A single
    // failed family degrades to a warning instead; see the test below.)
    let (_v4_occupier, _v6_occupier, bgp_port) = {
        let mut attempt = 0;
        loop {
            let v4 = TcpListener::bind("0.0.0.0:0").expect("bind occupied v4 port");
            let port = v4.local_addr().unwrap().port();
            // A specific [::1] listener is enough to make the daemon's
            // wildcard [::] bind fail with AddrInUse.
            match TcpListener::bind(("::1", port)) {
                Ok(v6) => break (v4, v6, port),
                Err(_) => {
                    attempt += 1;
                    assert!(attempt < 10, "no port occupiable on both families found");
                }
            }
        }
    };
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, bgp_port);

    let mut daemon = spawn_daemon(temp.path(), &config_path);
    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert!(
        logs.contains("failed to bind BGP listener on either address family"),
        "the daemon must exit for the BGP listener, not some other cause\n{logs}"
    );
    assert_eq!(
        status.code(),
        Some(1),
        "BGP listener bind failure must exit 1, got {status}\n{logs}"
    );
}

#[test]
fn bgp_listener_single_family_bind_failure_degrades_and_serves() {
    let temp = private_tempdir();
    // Hold only the IPv4 side of the BGP listen port. The daemon must NOT
    // exit: it warns about the unavailable family and keeps serving the
    // other, then still shuts down cleanly on SIGTERM.
    let occupied = TcpListener::bind("0.0.0.0:0").expect("bind occupied v4 port");
    let bgp_port = occupied.local_addr().unwrap().port();
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, bgp_port);

    let mut daemon = spawn_daemon(temp.path(), &config_path);

    // Startup completed: the gRPC listener answers while the v4 BGP bind
    // failed, proving the daemon degraded instead of exiting.
    let grpc_port = wait_for_bound_grpc_port(&mut daemon);
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if TcpStream::connect(("127.0.0.1", grpc_port)).is_ok() {
            break;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited instead of degrading to one listener family: {status}\n{}",
                daemon.logs()
            );
        }
        assert!(
            Instant::now() < deadline,
            "rustbgpd did not start within timeout\n{}",
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(100));
    }

    // The IPv6 side of the port is genuinely served by the degraded daemon.
    TcpStream::connect(("::1", bgp_port))
        .expect("inbound IPv6 BGP connection must establish on the surviving family");

    // A successful IPv4 connect would reach `occupied`, not rustbgpd.
    daemon.wait_for_log_line("rustbgpd ready:");
    let output = rbgp_command(&format!("http://127.0.0.1:{grpc_port}"))
        .arg("--token-file")
        .arg(temp.path().join("grpc-token"))
        .args(["--json", "doctor", "--output"])
        .arg(temp.path().join("doctor.tar.gz"))
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "bgp.listener")
        .expect("doctor must report the listener");
    assert_eq!(check["status"], "warn", "{check}");
    let detail = check["detail"].as_str().unwrap();
    assert!(detail.contains(&format!("0.0.0.0:{bgp_port}")), "{detail}");
    assert!(detail.contains("IPv4 may be unavailable"), "{detail}");
    assert!(detail.contains("wildcard bound at startup"), "{detail}");
    assert!(detail.contains("current owner unverified"), "{detail}");
    assert!(
        detail.contains(&format!("[::1]:{bgp_port} reachable")),
        "{detail}"
    );
    assert!(!detail.contains(&format!("127.0.0.1:{bgp_port} reachable")));

    let sigterm = Command::new("kill")
        .args(["-TERM", &daemon.child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(sigterm.success(), "kill -TERM failed: {sigterm}");
    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert!(
        logs.contains("failed to bind the BGP listener for this address family"),
        "the degradation warning must name the failed family bind\n{logs}"
    );
    assert_eq!(
        status.code(),
        Some(0),
        "a single failed listener family must not fail the daemon, got {status}\n{logs}"
    );
}

#[test]
fn sigterm_exits_zero() {
    let temp = private_tempdir();

    let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    let hidden = "unknown-mode-must-not-be-echoed";
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &config_path,
        Some(("RUSTBGPD_TEST_BGP_INGRESS_EXIT", hidden)),
    );

    // Wait until the gRPC listener is up so SIGTERM lands on a fully
    // started daemon. No spawn retry: the daemon picks its own ports, so a
    // bind failure here is a real one rather than a lost port race.
    let grpc_port = wait_for_bound_grpc_port(&mut daemon);
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if TcpStream::connect(("127.0.0.1", grpc_port)).is_ok() {
            break;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited before listening on {grpc_port}: {status}\n{}",
                daemon.logs()
            );
        }
        assert!(
            Instant::now() < deadline,
            "rustbgpd did not listen on {grpc_port} within timeout\n{}",
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(100));
    }

    let sigterm = Command::new("kill")
        .args(["-TERM", &daemon.child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(sigterm.success(), "kill -TERM failed: {sigterm}");

    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert_eq!(
        status.code(),
        Some(0),
        "SIGTERM must exit 0, got {status}\n{logs}"
    );
    assert!(
        logs.contains("ignoring invalid RUSTBGPD_TEST_BGP_INGRESS_EXIT"),
        "{logs}"
    );
    assert!(
        !logs.contains(hidden),
        "unknown environment value leaked: {logs}"
    );
}

/// The owner-only gRPC socket, once the daemon answers on it.
fn wait_for_owner_socket(daemon: &mut Daemon, dir: &Path) -> String {
    let grpc_addr = format!("unix://{}", dir.join("runtime/grpc.sock").display());
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let output = rbgp(&grpc_addr, &["neighbor"]);
        if output.status.success() {
            return grpc_addr;
        }
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!(
                "rustbgpd exited before serving gRPC: {status}\n{}",
                daemon.logs()
            );
        }
        assert!(
            Instant::now() < deadline,
            "rustbgpd never served gRPC\nstderr:\n{}\n{}",
            String::from_utf8_lossy(&output.stderr),
            daemon.logs()
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn rbgp_ok(daemon: &Daemon, grpc_addr: &str, args: &[&str]) {
    let output = rbgp(grpc_addr, args);
    assert!(
        output.status.success(),
        "rbgp {args:?} failed\nstdout:\n{}\nstderr:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        daemon.logs()
    );
}

/// SIGTERM the daemon (warm checkpoint off, the default) and return the
/// restart-marker window its coordinated shutdown published, if any.
fn sigterm_restart_marker_window(daemon: &mut Daemon, dir: &Path) -> Option<u64> {
    let sigterm = Command::new("kill")
        .args(["-TERM", &daemon.child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(sigterm.success(), "kill -TERM failed: {sigterm}");
    let status = daemon.wait_within(Duration::from_secs(120));
    let logs = daemon.logs();
    assert_eq!(status.code(), Some(0), "SIGTERM must exit 0\n{logs}");
    let window = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|event| {
            event["fields"]["message"]
                == "finished GR restart marker publication for coordinated shutdown"
        })
        .map(|event| {
            event["fields"]["restart_time_secs"]
                .as_u64()
                .unwrap_or_else(|| panic!("marker publication names its window\n{logs}"))
        });
    assert_eq!(
        dir.join("runtime/gr-restart.toml").exists(),
        window.is_some(),
        "the marker file agrees with the publication log\n{logs}"
    );
    window
}

/// A Graceful Restart neighbor added through gRPC after boot is covered by
/// the restart marker: without it the next start is cold and the neighbor's
/// helper flushes the routes it kept for us.
#[test]
fn sigterm_marker_window_covers_a_gr_neighbor_added_at_runtime() {
    let temp = private_tempdir();
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    let mut daemon = spawn_daemon(temp.path(), &config_path);
    let grpc_addr = wait_for_owner_socket(&mut daemon, temp.path());
    rbgp_ok(
        &daemon,
        &grpc_addr,
        &["neighbor", "127.0.0.2", "add", "--remote-asn", "65002"],
    );
    assert_eq!(
        sigterm_restart_marker_window(&mut daemon, temp.path()),
        Some(120),
        "the default gr_restart_time of the added neighbor"
    );
}

/// Raising `gr_restart_time` at runtime widens the marker window to match.
#[test]
fn sigterm_marker_window_follows_a_gr_restart_time_raised_at_runtime() {
    let temp = private_tempdir();
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    let mut config = std::fs::read_to_string(&config_path).expect("read test config");
    config.push_str(
        r#"
[peer_groups.gr]
gr_restart_time = 30

[[neighbors]]
address = "127.0.0.2"
remote_asn = 65002
peer_group = "gr"
"#,
    );
    std::fs::write(&config_path, config).expect("write test config");
    let group = temp.path().join("peer-group-gr.json");
    std::fs::write(&group, r#"{"gr_restart_time": 300}"#).expect("write peer group");
    let mut daemon = spawn_daemon(temp.path(), &config_path);
    let grpc_addr = wait_for_owner_socket(&mut daemon, temp.path());
    rbgp_ok(
        &daemon,
        &grpc_addr,
        &[
            "peer-group",
            "set",
            "gr",
            "--from-file",
            group.to_str().expect("utf-8 temp path"),
        ],
    );
    assert_eq!(
        sigterm_restart_marker_window(&mut daemon, temp.path()),
        Some(300)
    );
}

/// Raising `llgr_stale_time` at runtime widens the marker window to match.
#[test]
fn sigterm_marker_window_follows_an_llgr_stale_time_raised_at_runtime() {
    let temp = private_tempdir();
    let config_path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    let mut config = std::fs::read_to_string(&config_path).expect("read test config");
    config.push_str(
        "\n[peer_groups.gr]\ngr_restart_time = 30\n\n\
         [[neighbors]]\naddress = \"127.0.0.2\"\nremote_asn = 65002\npeer_group = \"gr\"\n",
    );
    std::fs::write(&config_path, config).expect("write test config");
    let group = temp.path().join("peer-group-gr.json");
    std::fs::write(
        &group,
        r#"{"gr_restart_time": 30, "llgr_stale_time": 3600}"#,
    )
    .expect("write peer group");
    let mut daemon = spawn_daemon(temp.path(), &config_path);
    let grpc_addr = wait_for_owner_socket(&mut daemon, temp.path());
    rbgp_ok(
        &daemon,
        &grpc_addr,
        &[
            "peer-group",
            "set",
            "gr",
            "--from-file",
            group.to_str().expect("utf-8 temp path"),
        ],
    );
    assert_eq!(
        sigterm_restart_marker_window(&mut daemon, temp.path()),
        Some(3630)
    );
}

/// A crash inside the restart window leaves the marker for the next start: the
/// neighbors still keep our routes. The window ends it, although the marker is
/// valid for years, and a later crash is followed by a cold start.
#[test]
fn a_crash_keeps_the_restart_marker_until_the_window_ends() {
    let temp = private_tempdir();
    let path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    add_loopback_neighbor(&path);
    let config = std::fs::read_to_string(&path).unwrap();
    let start = |window: &str| {
        std::fs::write(
            &path,
            config.replace(
                "graceful_restart = false",
                &format!("gr_restart_time = {window}"),
            ),
        )
        .unwrap();
        spawn_daemon(temp.path(), &path)
    };
    let marker = temp.path().join("runtime/gr-restart.toml");
    std::fs::write(&marker, "version = 1\nexpires_at_unix = 4102444800\n").unwrap();
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut daemon = start("120");
    daemon.wait_for_log_line("detected GR restart marker");
    drop(daemon); // SIGKILL
    assert!(marker.exists(), "a start must not use up the marker");

    let mut daemon = start("1");
    daemon.wait_for_log_line("detected GR restart marker");
    let until = Instant::now() + Duration::from_secs(10);
    while marker.exists() {
        assert!(Instant::now() < until, "{}", daemon.logs());
        thread::sleep(Duration::from_millis(10));
    }
    drop(daemon);

    let mut daemon = start("120");
    daemon.wait_for_log_line("rustbgpd ready:");
    assert!(
        !daemon.logs().contains("detected GR restart marker"),
        "{}",
        daemon.logs()
    );
}

/// The IPv4 unicast End-of-RIB, an UPDATE without routes.
fn ipv4_end_of_rib() -> [u8; 23] {
    let mut message = [0xff; 23];
    message[16..].copy_from_slice(&[0, 23, 2, 0, 0, 0, 0]);
    message
}

/// Establish IPv4 unicast with Graceful Restart from `source`, send End-of-RIB,
/// and return the connection and the daemon's Restart State bit, if offered.
async fn establish_gr_bgp(port: u16, source: [u8; 4], asn: u16) -> (TcpStream, Option<bool>) {
    establish_gr_bgp_as(port, source, asn, true).await
}

/// `notification`: with RFC 8538 rather than plain graceful restart.
async fn establish_gr_bgp_as(
    port: u16,
    source: [u8; 4],
    asn: u16,
    notification: bool,
) -> (TcpStream, Option<bool>) {
    use rustbgpd_wire::{Afi, Capability, GracefulRestartFamily, Safi};

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket
        .bind(std::net::SocketAddr::from((source, 0)))
        .unwrap();
    let stream = socket
        .connect(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .expect("connect BGP peer");
    let mut stream = stream.into_std().unwrap();
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let (afi, safi) = (Afi::Ipv4, Safi::Unicast);
    let open = Message::Open(OpenMessage {
        version: 4,
        my_as: asn,
        hold_time: 90,
        bgp_identifier: source.into(),
        capabilities: vec![
            Capability::MultiProtocol { afi, safi },
            Capability::GracefulRestart {
                restart_state: false,
                notification,
                restart_time: 120,
                families: vec![GracefulRestartFamily {
                    afi,
                    safi,
                    forwarding_preserved: true,
                }],
            },
        ],
    });
    stream.write_all(&encode_message(&open).unwrap()).unwrap();
    let Message::Open(open) = read_bgp_message(&mut stream) else {
        panic!("expected OPEN")
    };
    let restart_state = open
        .capabilities
        .iter()
        .find_map(|capability| match capability {
            Capability::GracefulRestart { restart_state, .. } => Some(*restart_state),
            _ => None,
        });
    stream
        .write_all(&encode_message(&Message::Keepalive).unwrap())
        .unwrap();
    assert!(matches!(read_bgp_message(&mut stream), Message::Keepalive));
    stream.write_all(&ipv4_end_of_rib()).unwrap();
    (stream, restart_state)
}

/// A settlement fail-stop skips coordinated shutdown. The helper can lose
/// the source's route at End-of-RIB before the source reconnects.
#[cfg(debug_assertions)]
#[tokio::test]
async fn settlement_exit_70_cold_starts_without_waiting_for_the_source() {
    let temp = private_tempdir();
    let path = write_config(temp.path(), 0, 0);
    add_loopback_neighbor(&path);
    let config = std::fs::read_to_string(&path).unwrap().replace(
        "graceful_restart = false",
        "graceful_restart = true\n\n[[neighbors]]\naddress = \"127.0.0.2\"\nremote_asn = 65002",
    );
    std::fs::write(&path, &config).unwrap();
    let mut daemon = spawn_daemon_with_env(
        temp.path(),
        &path,
        Some(("RUSTBGPD_TEST_SIGHUP_ACK_LOSS", "reconcile")),
    );
    let port = wait_for_bound_bgp_port(&mut daemon);
    daemon.wait_for_log_line("rustbgpd ready:");
    let (mut helper, _) = establish_gr_bgp(port, [127, 0, 0, 1], 65020).await;
    let (mut source, _) = establish_gr_bgp(port, [127, 0, 0, 2], 65002).await;
    source.write_all(&ipv4_route([198, 18, 1], 0)).unwrap();
    read_routes(&mut helper, 1);

    std::fs::write(
        &path,
        format!("{config}\n[[neighbors]]\naddress = \"127.0.0.3\"\nremote_asn = 65003\n"),
    )
    .unwrap();
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(daemon.child.id().cast_signed()),
        nix::sys::signal::Signal::SIGHUP,
    )
    .unwrap();
    let status = daemon.wait_within(Duration::from_secs(30));
    assert_eq!(status.code(), Some(70), "{}", daemon.logs());
    assert!(!notified_before_close(&mut helper));
    let marker = temp.path().join("runtime/gr-restart.toml");
    assert!(!marker.try_exists().unwrap());

    let mut daemon = spawn_daemon(temp.path(), &path);
    let port = wait_for_bound_bgp_port(&mut daemon);
    daemon.wait_for_log_line("rustbgpd ready:");
    let (mut helper, restarting) = establish_gr_bgp(port, [127, 0, 0, 1], 65020).await;
    assert_eq!(restarting, Some(false), "{}", daemon.logs());
    helper
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut message = [0; 23];
    helper.read_exact(&mut message).unwrap();
    assert_eq!(message, ipv4_end_of_rib(), "{}", daemon.logs());
}

/// A stop longer than `gr_restart_time`, while long-lived graceful restart
/// still keeps our routes at the neighbors, is a planned restart: Restart
/// State is set and End-of-RIB waits for the neighbor that is still away.
#[tokio::test]
async fn a_stop_into_the_llgr_phase_still_waits_for_returning_neighbors() {
    let temp = private_tempdir();
    let path = write_config(temp.path(), 0, 0);
    add_loopback_neighbor(&path);
    let config = std::fs::read_to_string(&path).unwrap().replace(
        "graceful_restart = false\n",
        "gr_restart_time = 10\nllgr_stale_time = 120\n\n\
         [[neighbors]]\naddress = \"127.0.0.2\"\nremote_asn = 65002\n\
         gr_restart_time = 10\nllgr_stale_time = 120\n",
    );
    std::fs::write(&path, config).unwrap();
    let mut daemon = spawn_daemon(temp.path(), &path);
    daemon.wait_for_log_line("rustbgpd ready:");
    assert_eq!(
        sigterm_restart_marker_window(&mut daemon, temp.path()),
        Some(130)
    );
    tokio::time::sleep(Duration::from_secs(11)).await;

    let mut daemon = spawn_daemon(temp.path(), &path);
    let port = wait_for_bound_bgp_port(&mut daemon);
    daemon.wait_for_log_line("rustbgpd ready:");
    assert!(
        daemon.logs().contains(r#""restart_time_secs":30,"#),
        "the window is 30 s, not the 119 s the marker is still valid for\n{}",
        daemon.logs()
    );
    let (mut helper, restart_state) = establish_gr_bgp(port, [127, 0, 0, 1], 65020).await;
    assert_eq!(restart_state, Some(true), "{}", daemon.logs());
    helper
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let early = helper.peek(&mut [0]);
    assert!(
        early.is_err(),
        "End-of-RIB must wait: {early:?}\n{}",
        daemon.logs()
    );

    let (_source, _) = establish_gr_bgp(port, [127, 0, 0, 2], 65002).await;
    helper
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut message = [0; 23];
    helper.read_exact(&mut message).unwrap();
    assert_eq!(message, ipv4_end_of_rib(), "{}", daemon.logs());
}

/// An IPv4 UPDATE from AS 65002 for `prefix`/24 with its own MED.
fn ipv4_route(prefix: [u8; 3], med: u16) -> Vec<u8> {
    let [high, low] = med.to_be_bytes();
    let mut update = vec![0xff; 16];
    update.extend([0, 52, 2, 0, 0, 0, 25, 0x40, 1, 1, 0]);
    update.extend([0x40, 2, 4, 2, 1, 0xfd, 0xea]);
    update.extend([0x40, 3, 4, 192, 0, 2, 1]);
    update.extend([0x80, 4, 4, 0, 0, high, low, 24]);
    update.extend(prefix);
    update
}

/// Read until `routes` routes are announced.
fn read_routes(stream: &mut TcpStream, routes: usize) {
    let mut announced = 0;
    while announced < routes {
        if let Message::Update(update) = read_bgp_message(stream) {
            announced += update.parse(false, false, &[]).unwrap().announced.len();
        }
    }
}

/// Read to the Cease and count the routes withdrawn before it.
fn withdrawals_before_cease(stream: &mut TcpStream) -> usize {
    let mut withdrawn = 0;
    loop {
        match read_bgp_message(stream) {
            Message::Update(update) => {
                withdrawn += update.parse(false, false, &[]).unwrap().withdrawn.len();
            }
            Message::Notification(notification) => {
                assert_eq!(notification.code, NotificationCode::Cease);
                return withdrawn;
            }
            _ => {}
        }
    }
}

/// A daemon with sources at 127.0.1.x (no graceful restart) and neighbors at
/// 127.0.2.x that keep our routes through a stop (RFC 8538).
fn start_sources_and_keepers(dir: &Path, sources: u8, keepers: u8) -> (Daemon, u16) {
    let path = write_config(dir, 0, 0);
    let mut config = std::fs::read_to_string(&path).unwrap().replace(
        "listen_port = 0",
        "listen_port = 0\nlisten_addresses = [\"127.0.0.1\"]",
    );
    for host in 1..=sources {
        config += &format!(
            "\n[[neighbors]]\naddress = \"127.0.1.{host}\"\nremote_asn = 65002\n\
             graceful_restart = false\n"
        );
    }
    for host in 1..=keepers {
        // The keepers don't negotiate long-lived graceful restart.
        config += &format!(
            "\n[[neighbors]]\naddress = \"127.0.2.{host}\"\nremote_asn = 65003\n\
             llgr_stale_time = 600\n"
        );
    }
    std::fs::write(&path, config).unwrap();
    let mut daemon = spawn_daemon(dir, &path);
    let port = wait_for_bound_bgp_port(&mut daemon);
    daemon.wait_for_log_line("rustbgpd ready:");
    (daemon, port)
}

fn send_sigterm(daemon: &Daemon) {
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(daemon.child.id().cast_signed()),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
}

/// Sessions close in batches, so with more neighbors than one batch some are
/// still up while the first ones end. A neighbor that keeps our routes
/// through the stop must not be told to withdraw the routes of neighbors that
/// the same stop just closed.
#[tokio::test]
async fn a_stop_does_not_withdraw_the_routes_of_neighbors_it_closes() {
    const SOURCES: u8 = 100;
    const KEEPERS: u8 = 20;
    let temp = private_tempdir();
    let (mut daemon, port) = start_sources_and_keepers(temp.path(), SOURCES, KEEPERS);
    let mut sources = Vec::new();
    for host in 1..=SOURCES {
        let (mut stream, _) = establish_gr_bgp(port, [127, 0, 1, host], 65002).await;
        stream.write_all(&ipv4_route([198, 18, host], 0)).unwrap();
        sources.push(stream);
    }
    let mut keepers = Vec::new();
    for host in 1..=KEEPERS {
        let (mut stream, _) = establish_gr_bgp(port, [127, 0, 2, host], 65003).await;
        read_routes(&mut stream, usize::from(SOURCES));
        keepers.push(stream);
    }

    send_sigterm(&daemon);
    let withdrawn: Vec<_> = keepers.iter_mut().map(withdrawals_before_cease).collect();
    let status = daemon.wait_within(Duration::from_secs(30));
    assert_eq!(status.code(), Some(0), "{}", daemon.logs());
    assert_eq!(
        withdrawn.iter().sum::<usize>(),
        0,
        "withdrawals before the Cease: {withdrawn:?}"
    );
}

/// Read to the end of the connection. Returns whether a NOTIFICATION came.
fn notified_before_close(stream: &mut TcpStream) -> bool {
    while stream.peek(&mut [0]).expect("a close, not a reset") != 0 {
        if let Message::Notification(notification) = read_bgp_message(stream) {
            assert_eq!(notification.code, NotificationCode::Cease);
            return true;
        }
    }
    false
}

/// `rbgp prepare-restart` changes exactly one stop: the next signal, for a
/// neighbor with plain graceful restart, with a marker for the next start.
/// Every other stop in the table sends the Cease as before.
#[tokio::test]
async fn prepare_restart_changes_only_the_next_signal_stop() {
    use nix::sys::signal::Signal::{self, SIGINT, SIGTERM};

    #[derive(Clone, Copy, PartialEq)]
    enum MarkerFailure {
        Never,
        BeforePrepare,
        AfterPrepare,
    }
    #[derive(Clone, Copy)]
    struct Stop {
        name: &'static str,
        commands: &'static [&'static [&'static str]],
        signal: Option<Signal>,
        notification_gr: bool,
        marker_failure: MarkerFailure,
        cease: bool,
    }
    const PREPARE: &[&str] = &["prepare-restart"];
    let prepared = Stop {
        name: "prepared, SIGTERM",
        commands: &[PREPARE],
        signal: Some(SIGTERM),
        notification_gr: false,
        marker_failure: MarkerFailure::Never,
        cease: false,
    };
    let stops = [
        prepared,
        Stop {
            name: "prepared, SIGINT",
            signal: Some(SIGINT),
            ..prepared
        },
        Stop {
            name: "not prepared",
            commands: &[],
            cease: true,
            ..prepared
        },
        Stop {
            name: "canceled",
            commands: &[PREPARE, &["prepare-restart", "--cancel"]],
            cease: true,
            ..prepared
        },
        Stop {
            name: "Shutdown RPC",
            commands: &[PREPARE, &["shutdown"]],
            signal: None,
            cease: true,
            ..prepared
        },
        Stop {
            name: "marker is a directory",
            marker_failure: MarkerFailure::BeforePrepare,
            cease: true,
            ..prepared
        },
        Stop {
            name: "marker becomes a directory after preparation",
            marker_failure: MarkerFailure::AfterPrepare,
            cease: true,
            ..prepared
        },
        Stop {
            name: "notification graceful restart",
            notification_gr: true,
            cease: true,
            ..prepared
        },
    ];
    for stop in stops {
        let name = stop.name;
        let temp = restart_marker_tempdir();
        let (mut daemon, port) = start_sources_and_keepers(temp.path(), 0, 1);
        let (mut keeper, _) =
            establish_gr_bgp_as(port, [127, 0, 2, 1], 65003, stop.notification_gr).await;
        // Our End-of-RIB: the session is up in the RIB too.
        while !matches!(read_bgp_message(&mut keeper), Message::Update(_)) {}
        let block_marker =
            || std::fs::create_dir(temp.path().join("runtime/gr-restart.toml")).unwrap();
        if stop.marker_failure == MarkerFailure::BeforePrepare {
            block_marker();
        }
        let grpc = format!("unix://{}", temp.path().join("runtime/grpc.sock").display());
        for command in stop.commands {
            let output = rbgp(&grpc, command);
            if stop.marker_failure == MarkerFailure::BeforePrepare && *command == PREPARE {
                assert_eq!(output.status.code(), Some(1), "{name}: {output:?}");
                let text = String::from_utf8(output.stderr).unwrap();
                for part in [
                    temp.path()
                        .join("runtime/gr-restart.toml")
                        .to_str()
                        .unwrap(),
                    "is a directory",
                    "no restart is prepared",
                ] {
                    assert!(text.contains(part), "{name}: {part}: {text}");
                }
                continue;
            }
            assert!(output.status.success(), "{name}: {output:?}");
            if *command == PREPARE {
                let text = String::from_utf8(output.stdout).unwrap();
                let reason = if stop.notification_gr {
                    "notification graceful restart"
                } else {
                    "graceful restart"
                };
                let row = format!("{:<40} {:<13} {reason}\n", "127.0.2.1", "00:02:00");
                assert!(text.contains(&row), "{name}: {text}");
                assert!(text.contains("must be back within 00:02:00"), "{text}");
            }
        }
        if stop.marker_failure == MarkerFailure::AfterPrepare {
            block_marker();
        }
        if let Some(signal) = stop.signal {
            let pid = nix::unistd::Pid::from_raw(daemon.child.id().cast_signed());
            nix::sys::signal::kill(pid, signal).unwrap();
        }
        let notified = notified_before_close(&mut keeper);
        drop(keeper);
        let status = daemon.wait_within(Duration::from_secs(30));
        // Only now is the log complete, with any error of the marker.
        assert_eq!(notified, stop.cease, "{name}\n{}", daemon.logs());
        assert_eq!(status.code(), Some(0), "{name}\n{}", daemon.logs());
        assert!(!daemon.logs().contains("had run out"), "{name}");
        if stop.cease {
            continue;
        }
        // The time left is the neighbor's own, without the long-lived stale
        // time that is only configured.
        let seconds: Vec<_> = std::fs::read_to_string(&daemon.stdout_path)
            .unwrap()
            .lines()
            .filter(|line| line.contains("start the daemon again now"))
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .map(|event| event["fields"]["seconds"].as_u64())
            .collect();
        assert!(
            matches!(seconds[..], [Some(90..=120)]),
            "{name}: {seconds:?}\n{}",
            daemon.logs()
        );

        // The next start is a restart to the neighbor, and until it is
        // finished another one can't be prepared.
        let mut daemon = spawn_daemon(temp.path(), &temp.path().join("rustbgpd.toml"));
        let port = wait_for_bound_bgp_port(&mut daemon);
        daemon.wait_for_log_line("rustbgpd ready:");
        let refused = rbgp(&grpc, PREPARE);
        assert_eq!(refused.status.code(), Some(1), "{name}: {refused:?}");
        let text = String::from_utf8(refused.stderr).unwrap();
        assert!(text.contains("the last start is not finished"), "{text}");
        let (_keeper, restart_state) =
            establish_gr_bgp_as(port, [127, 0, 2, 1], 65003, false).await;
        assert_eq!(restart_state, Some(true), "{name}\n{}", daemon.logs());
    }
}

/// With a state directory that cannot be written, a stop sends every neighbor
/// a Cease and a start cannot make its socket. Both must say so.
#[test]
fn an_unwritable_state_directory_refuses_a_prepared_restart_and_is_named_at_the_start() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let temp = private_tempdir();
    let (mut daemon, _) = start_sources_and_keepers(temp.path(), 0, 0);
    let runtime = temp.path().join("runtime");
    let set_mode = |mode| {
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let marker = runtime.join("gr-restart.toml");
    std::fs::write(&marker, "an earlier marker").unwrap();
    let grpc = format!("unix://{}", runtime.join("grpc.sock").display());

    rbgp_ok(&daemon, &grpc, &["prepare-restart"]);
    set_mode(0o500);
    let refused = rbgp(&grpc, &["prepare-restart"]);
    let text = String::from_utf8(refused.stderr).unwrap();
    assert_eq!(refused.status.code(), Some(1), "{text}");
    for part in [
        marker.to_str().unwrap(),
        "Permission denied",
        "no restart is prepared",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    rbgp_ok(&daemon, &grpc, &["prepare-restart", "--cancel"]);
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "an earlier marker"
    );
    assert!(!runtime.join("gr-restart-check.toml").exists());

    // With the socket of the killed daemon, and without one.
    daemon.child.kill().unwrap();
    daemon.child.wait().unwrap();
    for socket in ["left behind", "none"] {
        if socket == "none" {
            set_mode(0o700);
            std::fs::remove_file(runtime.join("grpc.sock")).unwrap();
            set_mode(0o500);
        }
        let mut daemon = spawn_daemon(temp.path(), &temp.path().join("rustbgpd.toml"));
        let status = daemon.wait_within(Duration::from_secs(60));
        let logs = daemon.logs();
        assert_eq!(status.code(), Some(1), "{socket}: {logs}");
        assert!(
            logs.contains(
                "(by default `runtime_state_dir`) is not writable: Permission denied (os error 13)"
            ),
            "{socket}: {logs}"
        );
        assert!(!logs.contains("/proc/self/fd"), "{socket}: {logs}");
    }
    set_mode(0o700);
}

#[test]
fn unknown_gr_marker_version_cold_starts_with_restart_state_clear() {
    let temp = private_tempdir();
    let path = write_config(temp.path(), DAEMON_CHOOSES, DAEMON_CHOOSES);
    add_loopback_neighbor(&path);
    let config = std::fs::read_to_string(&path)
        .unwrap()
        .replace("graceful_restart = false", "graceful_restart = true");
    std::fs::write(&path, config).unwrap();
    let marker = temp.path().join("runtime/gr-restart.toml");
    std::fs::write(&marker, "version = 4\nexpires_at_unix = 4102444800\n").unwrap();
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut daemon = spawn_daemon(temp.path(), &path);
    daemon.wait_for_log_line("rustbgpd ready:");
    assert!(daemon.logs().contains("unsupported marker version 4"));
    let port = wait_for_bound_bgp_port(&mut daemon);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let Message::Open(open) = read_bgp_message(&mut stream) else {
        panic!("expected OPEN");
    };
    let restart = open.capabilities.iter().find_map(|cap| match cap {
        rustbgpd_wire::Capability::GracefulRestart { restart_state, .. } => Some(*restart_state),
        _ => None,
    });
    assert_eq!(restart, Some(false), "{open:?}");
}

#[test]
fn non_loopback_grpc_listener_warns_with_its_address() {
    let dir = private_tempdir();
    let config_path = write_config(dir.path(), 0, 0);
    let config = std::fs::read_to_string(&config_path)
        .unwrap()
        .replace("127.0.0.1:0", "0.0.0.0:0");
    std::fs::write(&config_path, config).unwrap();
    let mut daemon = spawn_daemon(dir.path(), &config_path);
    daemon.wait_for_log_line("gRPC TCP listener bound to a non-loopback address");
    let logs = daemon.logs();
    let warning = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|event| {
            event["fields"]["message"]
                == "gRPC TCP listener bound to a non-loopback address with bearer authentication but no transport encryption; prefer native mTLS or a proxy with mTLS for remote access"
        })
        .unwrap_or_else(|| panic!("missing non-loopback gRPC warning\n{logs}"));
    assert_eq!(warning["level"], "WARN");
    assert!(
        warning["fields"]["addr"]
            .as_str()
            .is_some_and(|addr| addr.starts_with("0.0.0.0:")),
        "{warning}"
    );
}
