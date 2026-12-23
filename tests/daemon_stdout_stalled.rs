//! A log reader that stops reading or goes away must cost log lines, never
//! routing: the daemon keeps its BGP session, its RPCs and its probes, counts
//! the lines it loses, and still exits.

mod support;

use std::io::{BufRead as _, BufReader, PipeReader, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use nix::fcntl::{FcntlArg, fcntl};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use rustbgpd_api::proto;
use rustbgpd_wire::capability::{Afi, Capability, Safi};
use rustbgpd_wire::constants::MAX_MESSAGE_LEN;
use rustbgpd_wire::header::peek_message_length;
use rustbgpd_wire::message::{Message, decode_message, encode_message};
use rustbgpd_wire::open::OpenMessage;
use socket2::{Domain, Socket, Type};
use tonic::Request;
use tonic::transport::{Channel, Endpoint};

const TOKEN: &str = "stalled-log-reader-token";
const PEER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const PEER_ASN: u16 = 64602;
const HOLD_TIME: u16 = 9;
/// Keepalives, at a third of the hold time, that span more than one hold time.
const KEEPALIVES_PAST_HOLD: usize = 4;
/// Bound on any one step. A daemon whose threads wait for the reader never
/// finishes the step at all.
const STEP: Duration = Duration::from_secs(30);

/// Killed when dropped, also while the startup log is still being read.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Process {
    fn signal(&self, signal: Signal) {
        let pid = Pid::from_raw(self.0.id().try_into().expect("pid"));
        kill(pid, signal).expect("signal daemon");
    }

    /// The daemon must stop cleanly although nobody reads its output.
    fn stop_unread(&mut self) {
        self.signal(Signal::SIGTERM);
        let deadline = Instant::now() + STEP;
        let status = loop {
            if let Some(status) = self.0.try_wait().expect("daemon status") {
                break status;
            }
            assert!(Instant::now() < deadline, "the daemon waits for the reader");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "{status}");
    }
}

struct Daemon {
    process: Process,
    /// Read only when a test reads it: between reads the reader is stalled.
    stdout: BufReader<PipeReader>,
    grpc: SocketAddr,
    bgp: SocketAddr,
    metrics: SocketAddr,
    dir: support::RetainOnPanic,
    /// The output that `spawn` has read.
    startup: String,
}

/// Start a daemon and read its log only until every listener is known.
/// Every `RUST_LOG` here is verbose, so that a load of RPCs fills the queue
/// quickly. `merged_stderr` sends stderr to the same pipe, as `2>&1` does,
/// and that pipe is full at first: the log lines of the startup are still
/// queued when the daemon wants to print its banner.
fn spawn(rust_log: &str, merged_stderr: bool, extra_config: &str) -> Daemon {
    let dir = support::RetainOnPanic::new(support::private_tempdir());
    let path = dir.path();
    std::fs::write(path.join("token"), TOKEN).expect("write token");
    let config = format!(
        r#"[global]
asn = 64601
router_id = "10.0.0.1"
listen_port = 0
listen_addresses = ["127.0.0.1"]
runtime_state_dir = "{dir}/state"

[global.telemetry]
prometheus_addr = "127.0.0.1:0"
log_format = "json"

[global.telemetry.grpc_tcp]
address = "127.0.0.1:0"
token_file = "{dir}/token"
principal = "operator"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
operator = "operator"

[[neighbors]]
address = "{PEER}"
remote_asn = {PEER_ASN}
hold_time = {HOLD_TIME}
{extra_config}"#,
        dir = path.display()
    );
    std::fs::write(path.join("config.toml"), config).expect("write config");
    let (reader, mut writer) = std::io::pipe().expect("log pipe");
    let stderr = if merged_stderr {
        let size = fcntl(&writer, FcntlArg::F_GETPIPE_SZ).expect("pipe size");
        let mut filler = vec![b' '; size.try_into().expect("pipe size")];
        *filler.last_mut().expect("pipe size") = b'\n';
        writer.write_all(&filler).expect("fill the log pipe");
        Stdio::from(writer.try_clone().expect("clone log pipe"))
    } else {
        Stdio::from(std::fs::File::create(path.join("stderr.log")).expect("create stderr log"))
    };
    let process = Process(
        Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
            .arg(path.join("config.toml"))
            // Few enough that every one soon logs something.
            .env("RUSTBGPD_WORKER_THREADS", "2")
            .env("RUST_LOG", rust_log)
            .env("RUSTBGPD_TEST_RPKI_TASK_EXIT", "rtr_client_panic")
            .stdout(writer)
            .stderr(stderr)
            .spawn()
            .expect("spawn rustbgpd"),
    );
    if merged_stderr {
        // Time to get to the banner, but well below the second that it waits
        // for the queue. A slower daemon only makes the test easier to pass.
        std::thread::sleep(Duration::from_millis(200));
    }
    let mut stdout = BufReader::new(reader);
    let mut log = String::new();
    loop {
        let read = stdout.read_line(&mut log).expect("read daemon log");
        assert_ne!(read, 0, "daemon exited during startup\n{log}");
        if let (Some(grpc), Some(bgp), Some(metrics)) = (
            support::bound_grpc_addr(&log),
            support::bound_bgp_addr(&log),
            support::bound_metrics_addr(&log),
        ) {
            return Daemon {
                process,
                stdout,
                grpc,
                bgp,
                metrics,
                dir,
                startup: log,
            };
        }
    }
}

/// Status code and body of one probe or scrape.
fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&addr, STEP).expect("connect to metrics server");
    stream.set_read_timeout(Some(STEP)).expect("read timeout");
    write!(stream, "GET {path} HTTP/1.0\r\n\r\n").expect("send request");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .unwrap_or_else(|e| panic!("no answer from {path}: {e}"));
    let status = response
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("no status from {path}: {response:?}"));
    (status, response)
}

/// Sum of all samples of a counter.
fn counter(metrics: SocketAddr, name: &str) -> u64 {
    http_get(metrics, "/metrics")
        .1
        .lines()
        .filter(|line| line.starts_with(name))
        .filter_map(|line| line.rsplit(' ').next())
        .map(|value| value.parse::<u64>().expect("counter value"))
        .sum()
}

fn dropped_lines(metrics: SocketAddr) -> u64 {
    counter(metrics, "bgp_log_lines_dropped_total")
}

fn wait_for_count(metrics: SocketAddr, name: &str) {
    let deadline = Instant::now() + STEP;
    while counter(metrics, name) == 0 {
        assert!(Instant::now() < deadline, "{name} stays 0");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One end of a BGP session. Sends one message on the channel for each
/// KEEPALIVE received and closes it when the session ends.
fn establish(daemon: SocketAddr) -> mpsc::Receiver<()> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).expect("peer socket");
    socket
        .bind(&SocketAddr::from((PEER, 0)).into())
        .expect("bind peer address");
    socket.connect(&daemon.into()).expect("connect to daemon");
    let mut stream = TcpStream::from(socket);
    stream
        .set_read_timeout(Some(Duration::from_secs(HOLD_TIME.into())))
        .expect("hold timer");
    let open = Message::Open(OpenMessage {
        version: 4,
        my_as: PEER_ASN,
        hold_time: HOLD_TIME,
        // Above the daemon's, so this connection wins a collision.
        bgp_identifier: Ipv4Addr::new(240, 0, 0, 1),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs {
                asn: PEER_ASN.into(),
            },
        ],
    });
    stream
        .write_all(&encode_message(&open).expect("encode OPEN"))
        .expect("send OPEN");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let keepalive = encode_message(&Message::Keepalive).expect("encode KEEPALIVE");
        let mut buf = BytesMut::new();
        let mut chunk = [0; 4096];
        loop {
            while let Ok(Some(length)) = peek_message_length(&buf, MAX_MESSAGE_LEN) {
                if buf.len() < length.into() {
                    break;
                }
                let mut message = buf.split_to(length.into()).freeze();
                match decode_message(&mut message, MAX_MESSAGE_LEN) {
                    Ok(Message::Notification(_)) | Err(_) => return,
                    Ok(Message::Keepalive) if tx.send(()).is_err() => return,
                    // Answering each message keeps the daemon's hold timer up.
                    Ok(_) if stream.write_all(&keepalive).is_err() => return,
                    Ok(_) => {}
                }
            }
            match stream.read(&mut chunk) {
                Ok(read) if read > 0 => buf.extend_from_slice(&chunk[..read]),
                // Closed, or nothing within the hold time.
                _ => return,
            }
        }
    });
    rx
}

/// Read the log until the session is up.
fn read_until_established(stdout: &mut BufReader<PipeReader>) {
    let mut line = String::new();
    while !line.contains("\"message\":\"session established\"") {
        line.clear();
        assert_ne!(stdout.read_line(&mut line).expect("read log"), 0);
    }
}

/// The session lives on for more than a hold time from now.
fn assert_outlives_hold_time(session: &mpsc::Receiver<()>) {
    // Whatever arrived before now does not count.
    while session.try_recv().is_ok() {}
    for _ in 0..KEEPALIVES_PAST_HOLD {
        session
            .recv_timeout(STEP)
            .expect("the session outlives its hold time");
    }
}

async fn add_path(channel: Channel, call: u32) {
    let mut request = Request::new(proto::AddPathRequest {
        prefix: Ipv4Addr::from(0x1400_0000 + (call << 8)).to_string(),
        prefix_length: 24,
        next_hop: "10.0.0.9".to_owned(),
        ..Default::default()
    });
    request.metadata_mut().insert(
        "authorization",
        format!("Bearer {TOKEN}").parse().expect("bearer metadata"),
    );
    proto::injection_service_client::InjectionServiceClient::new(channel)
        .add_path(request)
        .await
        .expect("AddPath completes while the log reader is stalled");
}

/// Inject routes, 8 calls at a time, until the daemon has dropped log lines.
async fn load_until_lines_drop(grpc: SocketAddr, metrics: SocketAddr) {
    let channel = Endpoint::from_shared(format!("http://{grpc}"))
        .expect("loopback endpoint")
        .timeout(STEP)
        .connect()
        .await
        .expect("connect to gRPC");
    let deadline = Instant::now() + 4 * STEP;
    let mut call = 0;
    while dropped_lines(metrics) == 0 {
        assert!(Instant::now() < deadline, "no lost line was counted");
        for _ in 0..25 {
            let mut calls = tokio::task::JoinSet::new();
            for _ in 0..8 {
                calls.spawn(add_path(channel.clone(), call));
                call += 1;
            }
            calls.join_all().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_log_reader_costs_lines_and_not_routing() {
    let mut daemon = spawn("trace", false, "");
    let session = establish(daemon.bgp);
    read_until_established(&mut daemon.stdout);

    // From here on nobody reads the log.
    load_until_lines_drop(daemon.grpc, daemon.metrics).await;
    assert_eq!(http_get(daemon.metrics, "/livez").0, 200);
    assert_eq!(http_get(daemon.metrics, "/readyz").0, 200);
    assert_outlives_hold_time(&session);

    // The reader is back: whole lines, and one report with the count.
    let mut line = String::new();
    let mut lines = 0;
    let reported = loop {
        line.clear();
        assert_ne!(daemon.stdout.read_line(&mut line).expect("read log"), 0);
        let entry: serde_json::Value =
            serde_json::from_str(&line).unwrap_or_else(|e| panic!("torn line: {e}\n{line}"));
        lines += 1;
        if entry["target"] == "rustbgpd_telemetry::log_writer" {
            assert_eq!(entry["level"], "WARN");
            break entry["fields"]["dropped"].as_u64().expect("count");
        }
    };
    assert!(lines > 1, "the queued lines come first");
    assert_eq!(reported, dropped_lines(daemon.metrics));

    // With the reader healthy, a clean exit loses no line.
    daemon.process.signal(Signal::SIGTERM);
    let mut rest = String::new();
    daemon.stdout.read_to_string(&mut rest).expect("drain log");
    assert!(daemon.process.0.wait().expect("daemon exit").success());
    assert!(rest.contains("\"message\":\"rustbgpd exiting\""), "{rest}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_log_reader_does_not_hold_up_an_exit() {
    let mut daemon = spawn("trace", false, "");
    load_until_lines_drop(daemon.grpc, daemon.metrics).await;
    daemon.process.stop_unread();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lines_lost_to_a_closed_log_reader_are_counted() {
    let mut daemon = spawn("trace", false, "");
    drop(daemon.stdout);
    load_until_lines_drop(daemon.grpc, daemon.metrics).await;
    assert_eq!(http_get(daemon.metrics, "/livez").0, 200);
    daemon.process.stop_unread();
    let stderr =
        std::fs::read_to_string(daemon.dir.path().join("stderr.log")).expect("read stderr");
    assert_eq!(stderr.matches("Unable to write").count(), 1, "{stderr}");
}

/// With stdout and stderr on one pipe, the banner is one block after every
/// line logged before it: tools that read such a file rely on it.
#[test]
fn no_log_line_lands_in_the_startup_banner() {
    let mut daemon = spawn("info", true, "");
    let mut lines = daemon.startup.lines().skip(1);
    let is_log = |line: &str| line.starts_with('{') && line.ends_with('}');
    let before: Vec<_> = lines.by_ref().take_while(|line| is_log(line)).collect();
    assert!(
        before.iter().any(|line| line.contains("starting rustbgpd")),
        "{}",
        daemon.startup
    );
    // The empty line that starts the banner is taken already.
    assert!(
        lines
            .next()
            .is_some_and(|line| line.starts_with("  rustbgpd ")),
        "{}",
        daemon.startup
    );
    let topology = lines
        .by_ref()
        .take_while(|line| line.starts_with("  |- "))
        .count();
    assert_eq!(topology, 4, "{}", daemon.startup);
    // The empty line that ends it is taken too.
    assert!(lines.all(is_log), "{}", daemon.startup);
    daemon.process.stop_unread();
}

/// With stdout and stderr on one pipe, a reload that warns about `RUST_LOG`
/// on stderr and a contained panic must not wait for the reader or panic.
async fn stderr_messages_do_not_stop_routing(close_reader: bool) {
    let cache = TcpListener::bind("127.0.0.1:0").expect("bind RTR cache");
    let address = cache.local_addr().expect("cache address");
    // Longer than the page that a pipe with room is sure to take.
    let rust_log = format!("trace,{}=nolevel", "x".repeat(8192));
    let mut daemon = spawn(
        &rust_log,
        true,
        &format!("[[rpki.cache_servers]]\naddress = \"{address}\"\nretry_interval = 1\n"),
    );
    let (cache_session, _) = cache.accept().expect("RTR client connects");
    let session = establish(daemon.bgp);
    read_until_established(&mut daemon.stdout);

    // From here on nobody reads the output.
    let stdout = (!close_reader).then_some(daemon.stdout);
    load_until_lines_drop(daemon.grpc, daemon.metrics).await;
    daemon.process.signal(Signal::SIGHUP);
    wait_for_count(
        daemon.metrics,
        "bgp_sighup_reload_outcomes_total{outcome=\"complete\"}",
    );
    // The client panics when it connects again, and is restarted.
    drop(cache_session);
    wait_for_count(daemon.metrics, "bgp_rpki_rtr_client_restarts_total");
    assert_outlives_hold_time(&session);
    let reports = std::fs::read_dir(daemon.dir.path().join("state/crash")).expect("crash reports");
    assert_eq!(reports.count(), 1, "only the injected panic");
    daemon.process.stop_unread();
    drop(stdout);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_reader_of_both_streams_does_not_stop_routing() {
    stderr_messages_do_not_stop_routing(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_reader_of_both_streams_does_not_stop_routing() {
    stderr_messages_do_not_stop_routing(true).await;
}
