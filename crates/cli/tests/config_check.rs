//! `rbgp config check` delegates to the installed sibling, not a daemon on PATH.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

#[test]
fn config_check_executes_sibling_validator() {
    let binary = Path::new(env!("CARGO_BIN_EXE_rbgp"));
    let dir = tempfile::tempdir_in(binary.parent().unwrap()).unwrap();
    let bin = dir.path().canonicalize().unwrap();
    let cli = bin.join("rbgp");
    let daemon = bin.join("rustbgpd");
    fs::hard_link(binary, &cli).unwrap();
    let run = |args: &[&str]| {
        Command::new(&cli)
            .current_dir(&bin)
            .env("PATH", bin.join("empty-path"))
            .args(["--no-color", "config", "check"])
            .args(args)
            .output()
            .unwrap()
    };

    let missing = run(&["candidate.toml"]);
    assert!(!missing.status.success());
    assert!(
        String::from_utf8_lossy(&missing.stderr)
            .contains(&format!("cannot run {} --check:", daemon.display())),
        "{missing:?}"
    );

    fs::write(
        &daemon,
        b"#!/bin/sh\nprintf '%s\\n' \"$@\"\necho 'validator diagnostic' >&2\nexit 23\n",
    )
    .unwrap();
    fs::set_permissions(&daemon, fs::Permissions::from_mode(0o755)).unwrap();
    for (args, flags) in [
        (&["--", "-candidate.toml"][..], "--check\n"),
        (
            &["--strict", "--", "-candidate.toml"][..],
            "--check\n--strict\n",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(23), "{output:?}");
        assert_eq!(output.stderr, b"validator diagnostic\n");
        let candidate = bin.join("-candidate.toml");
        assert_eq!(
            output.stdout,
            format!("{flags}{}\n", candidate.display()).as_bytes()
        );
    }
}
