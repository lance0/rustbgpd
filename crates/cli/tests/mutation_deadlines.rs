//! Mutation RPCs stop at a deadline with an outcome-unknown error instead of
//! waiting forever on a daemon that accepts the connection but never answers.

// The shortened test budget is a debug-build hook; a release-profile test
// run would otherwise wait the real 11-31 minute budgets.
#![cfg(all(unix, debug_assertions))]

use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Exercise the real service and CLI across HTTP/2. Only the peer manager
/// supplies the late-Stop reply; the status must survive the round trip.
#[tokio::test]
async fn committed_disable_reports_a_late_stop_not_an_unknown_outcome() {
    use rustbgpd_api::authz::AuthTier;
    use rustbgpd_api::peer_types::{PeerLifecycleError, PeerManagerCommand};
    use rustbgpd_api::proto::neighbor_service_server::NeighborServiceServer;
    use rustbgpd_api::server::RuntimeConfigCoordinator;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::TcpListenerStream;

    let (peers, mut commands) = mpsc::channel(1);
    let (rib, _updates) = mpsc::channel(1);
    let service = rustbgpd_api::NeighborService::with_runtime_config_coordinator(
        65_001,
        AuthTier::OperatorOnly,
        peers,
        rib,
        None,
        RuntimeConfigCoordinator::new(),
        None,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(NeighborServiceServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args([
            "--addr",
            &address,
            "--no-color",
            "neighbor",
            "192.0.2.1",
            "disable",
        ])
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = tokio::time::timeout(Duration::from_secs(10), async {
        let Some(PeerManagerCommand::DisablePeer { peer, reply, .. }) = commands.recv().await
        else {
            panic!("expected DisablePeer");
        };
        reply
            .send(Err(PeerLifecycleError::DeadlineExceeded(format!(
                "peer {peer} is disabled, but its session has not taken the stop yet"
            ))))
            .unwrap();
        child.wait_with_output().await.unwrap()
    })
    .await
    .unwrap();
    server.abort();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(output.stdout.is_empty());
    assert!(error.contains("deadline exceeded: peer 192.0.2.1 is disabled, but its session has not taken the stop yet"), "{error}");
    assert!(!error.contains("outcome unknown"), "{error}");
}

#[test]
fn mutations_against_a_silent_daemon_report_an_unknown_outcome() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("silent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    // Accept every connection and hold it open without ever writing a byte.
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            held.push(stream);
        }
    });
    let address = format!("unix://{}", socket.display());

    let apply = "outcome unknown: the daemon may still apply this change; verify with";
    for (args, expected) in [
        (
            &["neighbor", "192.0.2.1", "disable"][..],
            &["DisableNeighbor", apply, "`rbgp neighbor 192.0.2.1`"][..],
        ),
        (
            &["neighbor", "192.0.2.1", "reset"][..],
            &["ResetNeighbor", apply, "`rbgp neighbor 192.0.2.1`"][..],
        ),
        (
            &["neighbor", "192.0.2.1", "delete"][..],
            &["DeleteNeighbor", apply, "`rbgp neighbor 192.0.2.1`"][..],
        ),
        (
            &["gshut", "--all", "--yes"][..],
            &["SetGracefulShutdown", apply, "`rbgp neighbor`"][..],
        ),
        (
            &[
                "rib",
                "add",
                "203.0.113.0/24",
                "--next-hop",
                "192.0.2.1",
                "--path-id",
                "7",
            ][..],
            &[
                "AddPath",
                apply,
                "`rbgp rib received 0.0.0.0 --prefix 203.0.113.0/24`",
                "path ID 7",
            ][..],
        ),
        (
            &["rib", "delete", "203.0.113.0/24", "--path-id", "7"][..],
            &[
                "DeletePath",
                apply,
                "`rbgp rib received 0.0.0.0 --prefix 203.0.113.0/24`",
                "path ID 7",
            ][..],
        ),
        (
            &[
                "flowspec",
                "add",
                "-a",
                "l3vpn_ipv6_flowspec",
                "--rd",
                "64500:40",
                "--route-target",
                "64500:777",
                "--match",
                "dest=2001:db8::/48",
                "--action",
                "drop",
            ][..],
            &[
                "AddFlowSpec",
                apply,
                "`rbgp flowspec received 0.0.0.0 -a l3vpn_ipv6_flowspec` ".trim_end(),
            ][..],
        ),
        (
            &[
                "flowspec",
                "delete",
                "-a",
                "l3vpn_ipv4_flowspec",
                "--rd",
                "64500:40",
                "--match",
                "dest=192.0.2.0/24",
            ][..],
            &[
                "DeleteFlowSpec",
                apply,
                "`rbgp flowspec received 0.0.0.0 -a l3vpn_ipv4_flowspec` ".trim_end(),
            ][..],
        ),
        // A stopped daemon answers no `rbgp health`.
        (
            &["shutdown", "--yes"][..],
            &["Shutdown", apply, "the daemon log or its service status"][..],
        ),
        (
            &["config", "confirm", "maint-1"][..],
            &[
                "ConfirmConfigTransaction",
                "outcome unknown: the transaction may still commit or roll back; verify with",
                "`rbgp config status`",
            ][..],
        ),
        // Cancellation can stop encoding/writing, but cannot undo publication.
        (
            &["mrt-dump"][..],
            &[
                "TriggerMrtDump",
                "disconnecting requests cancellation of an unfinished dump; a file \
                 already published is preserved",
                "`[mrt] output_dir`",
            ][..],
        ),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args(["--addr", &address, "--no-color"])
            .args(args)
            .env("RBGP_TEST_MUTATION_RPC_TIMEOUT_MS", "300")
            .env_remove("RUSTBGPD_TOKEN_FILE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start rbgp");
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                child.kill().unwrap();
                let output = child.wait_with_output().unwrap();
                panic!("{args:?} still waiting on a silent daemon: {output:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let output = child.wait_with_output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {error}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        if args == ["mrt-dump"] {
            assert!(!error.contains("outcome unknown"), "{error}");
        }
        for expected in ["deadline exceeded"].iter().chain(expected) {
            assert!(
                error.contains(expected),
                "{args:?}: missing {expected:?} in {error}"
            );
        }
    }
}
