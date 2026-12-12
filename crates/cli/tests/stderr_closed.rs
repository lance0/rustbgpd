#![cfg(unix)]

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

/// A direct-exit diagnostic must not turn a controlled exit into a panic
/// when stderr's reader is gone.
#[test]
fn direct_exit_diagnostic_survives_closed_stderr() {
    let (reader, writer) = UnixStream::pair().unwrap();
    drop(reader);
    let writer: OwnedFd = writer.into();
    let output = Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["policy", "check", "/nonexistent/policy.rpol"])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(writer))
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
}
