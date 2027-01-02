//! Real-binary proof of durable commit-confirm (ADR-0076 Decision 6).
//!
//! Each scenario drives the actual `rustbgpd` binary through `rbgp` over the
//! default runtime-dir UDS listener, then stops the daemon with SIGKILL or an
//! orderly SIGTERM to prove the boot-time revert journal closes the
//! "confirmed-by-restart" hole:
//!
//! - unconfirmed window + SIGKILL or orderly stop → restart follows the
//!   config-adjacent v3 locator, boots the PREVIOUS config, saves the
//!   unconfirmed candidate aside, consumes the fixed pending files, and prints
//!   a path-redacted loud banner;
//! - confirm + SIGKILL → the new config is retained and no v3 pending files remain;
//! - damaged v3 locator → boot leaves the files untouched and refuses to start.
//!   Repairing the locator lets the next start revert the transaction;
//! - in-process timeout auto-revert → all v3 pending files are consumed;
//! - an upgrade with retired v2 authority pending → startup refuses it
//!   untouched before loading the unconfirmed candidate;
//! - v2 history survives restart and restores only after source verification
//!   is available;
//! - any locator-free retired journal → boot refuses with N-1 recovery
//!   guidance and leaves the evidence untouched.

mod support;

use std::fs::File;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const JOURNAL_FILE_NAME: &str = "commit-confirm-journal.json";
const LOCATOR_SUFFIX: &str = ".commit-confirm-locator.json";
const V3_RAW_FILE_NAME: &str = "commit-confirm-v3-prior.toml";
const V3_METADATA_FILE_NAME: &str = "commit-confirm-v3-metadata.json";

struct Daemon {
    child: Child,
    stderr_path: PathBuf,
}

impl Daemon {
    fn spawn(config_path: &Path, stderr_path: PathBuf, env: &[(&str, &Path)]) -> Self {
        let stderr = File::create(&stderr_path).expect("failed to create daemon stderr log");
        let stdout = stderr
            .try_clone()
            .expect("failed to clone daemon audit log handle");
        let child = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
            .arg(config_path)
            .envs(env.iter().copied())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("failed to spawn rustbgpd binary");
        Self { child, stderr_path }
    }

    fn sigterm(mut self) {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.child.id().cast_signed()),
            nix::sys::signal::Signal::SIGTERM,
        )
        .expect("failed to signal rustbgpd");
        let exit = self.wait_for_exit();
        assert!(exit.success(), "orderly stop: {exit}\n{}", self.stderr());
    }

    fn wait_for_exit(&mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                Ok(None) => panic!(
                    "rustbgpd did not stop within 15s\nstderr:\n{}",
                    self.stderr()
                ),
                Err(e) => panic!("failed to query rustbgpd child status: {e}"),
            }
        }
    }

    fn assert_still_running(&mut self) {
        match self.child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => panic!(
                "rustbgpd exited before test completed: {status}\nstderr:\n{}",
                self.stderr()
            ),
            Err(e) => panic!("failed to query rustbgpd child status: {e}"),
        }
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_else(|e| {
            format!(
                "<failed to read daemon stderr {}: {e}>",
                self.stderr_path.display()
            )
        })
    }

    /// SIGKILL — no shutdown coordination, simulating a crash inside the
    /// confirm window.
    fn sigkill(mut self) {
        self.child.kill().expect("failed to SIGKILL rustbgpd");
        self.child.wait().expect("failed to reap rustbgpd");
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

fn rbgp(grpc_addr: &str, args: &[&str]) -> Output {
    Command::new(support::rbgp_binary())
        .arg("--addr")
        .arg(grpc_addr)
        .args(args)
        .output()
        .expect("failed to spawn rbgp subprocess")
}

fn rbgp_json(grpc_addr: &str, args: &[&str]) -> serde_json::Value {
    let output = rbgp(grpc_addr, args);
    // `config diff`/`config plan` exit 2 when changes are present (the
    // detailed exit-code contract); their JSON is still the successful
    // answer. Everything else must exit 0; 1 stays an error.
    let code = output.status.code();
    assert!(
        output.status.success() || code == Some(2),
        "rbgp {args:?} failed (exit {code:?})\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout).expect("rbgp JSON output must parse")
}

#[test]
fn actual_binary_rejects_retired_config_from_file_aliases() {
    // Load-bearing: restoring any hidden alias makes the real parser accept
    // that invocation, so its exit/stderr assertions go red before connect.
    for args in [
        vec!["config", "diff", "--from-file", "candidate.toml"],
        vec!["config", "plan", "--from-file", "candidate.toml"],
        vec![
            "config",
            "apply",
            "--from-file",
            "candidate.toml",
            "--expected-runtime-snapshot-token",
            "kv1:old:1",
        ],
    ] {
        let output = rbgp("http://127.0.0.1:1", &args);
        assert_eq!(output.status.code(), Some(64), "args: {args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("unexpected argument '--from-file'"),
            "args: {args:?}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// gRPC serves before the daemon accepts changes, so wait for its ready line.
fn wait_until_serving(grpc_addr: &str, daemon: &mut Daemon) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if rbgp(grpc_addr, &["--json", "config", "status"])
            .status
            .success()
            && daemon.stderr().contains("rustbgpd ready:")
        {
            return;
        }
        daemon.assert_still_running();
        thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "rustbgpd gRPC never became ready\ndaemon stderr:\n{}",
        daemon.stderr()
    );
}

struct Lab {
    config_path: PathBuf,
    candidate_path: PathBuf,
    journal_path: PathBuf,
    raw_path: PathBuf,
    metadata_path: PathBuf,
    locator_path: PathBuf,
    grpc_addr: String,
    dir: PathBuf,
}

fn base_toml(runtime_dir: &Path, extra: &str) -> String {
    format!(
        r#"
[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"rustbgpd://operator/commit-confirm-test" = "operator"

[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 0
runtime_state_dir = "{runtime_dir}"

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
path = "{runtime_dir}/grpc.sock"
principal = "rustbgpd://operator/commit-confirm-test"

[peer_groups.ix-members]
{extra}
"#,
        runtime_dir = runtime_dir.display()
    )
}

const DYNAMIC_NEIGHBOR_EXTRA: &str = r#"
[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix-members"
remote_asn = 65010
"#;

/// Set up config + candidate files in `dir` and return the paths.
fn lab(dir: &Path) -> Lab {
    // Causal destructive-red proof: removing either privacy clamp makes the
    // real v3 publisher reject the locator or pending parent before candidate
    // persistence, so every confirmed-apply scenario fails at `apply`.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .expect("failed to make config parent owner-only");
    let runtime_dir = dir.join("runtime");
    std::fs::create_dir_all(&runtime_dir).expect("failed to create runtime dir");
    std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700))
        .expect("failed to make runtime state dir owner-only");
    let config_path = dir.join("rustbgpd.toml");
    let mut locator_path = config_path.clone().into_os_string();
    locator_path.push(LOCATOR_SUFFIX);
    let locator_path = PathBuf::from(locator_path);
    let base = base_toml(&runtime_dir, "");
    let parsed: toml::Value = toml::from_str(&base).expect("base config must parse");
    let principal = "rustbgpd://operator/commit-confirm-test";
    assert_eq!(
        parsed["security"]["grpc"]["enforcement"].as_str(),
        Some("tier"),
        "mutation proof: binary fixture must exercise Tier authorization"
    );
    assert_eq!(
        parsed["global"]["telemetry"]["grpc_uds"]["principal"].as_str(),
        Some(principal)
    );
    assert_eq!(
        parsed["security"]["grpc"]["roles"][principal].as_str(),
        Some("operator")
    );
    std::fs::write(&config_path, base).expect("failed to write config");
    let candidate_path = dir.join("candidate.toml");
    std::fs::write(
        &candidate_path,
        base_toml(&runtime_dir, DYNAMIC_NEIGHBOR_EXTRA),
    )
    .expect("failed to write candidate");
    Lab {
        config_path,
        candidate_path,
        journal_path: runtime_dir.join(JOURNAL_FILE_NAME),
        raw_path: runtime_dir.join(V3_RAW_FILE_NAME),
        metadata_path: runtime_dir.join(V3_METADATA_FILE_NAME),
        locator_path,
        grpc_addr: format!("unix://{}", runtime_dir.join("grpc.sock").display()),
        dir: dir.to_path_buf(),
    }
}

fn large_prior_lab(dir: &Path) -> Lab {
    let lab = lab(dir);
    let mut members = String::new();
    for index in 1..=320 {
        use std::fmt::Write as _;
        writeln!(
            members,
            r#"
[[neighbors]]
address = "2001:db8::{index:x}"
remote_asn = 65010
peer_group = "ix-members"
description = {:?}
"#,
            "member-shape-".repeat(2_700)
        )
        .unwrap();
    }
    let runtime_dir = lab
        .journal_path
        .parent()
        .expect("journal has runtime parent");
    let prior = base_toml(runtime_dir, &members);
    let candidate = base_toml(runtime_dir, &format!("{members}\n{DYNAMIC_NEIGHBOR_EXTRA}"));
    assert!(prior.len() > 10 * 1024 * 1024);
    std::fs::write(&lab.config_path, prior).expect("failed to write large normalized prior input");
    std::fs::write(&lab.candidate_path, candidate).expect("failed to write large candidate");
    lab
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            write!(out, "{byte:02x}").unwrap();
            out
        })
}

fn write_v2_pending_authority(lab: &Lab, envelope: &serde_json::Value, confirm_id: &str) {
    let prior = envelope["normalized_toml"].as_str().unwrap();
    let prior_hex = envelope["sha256"].as_str().unwrap();
    let source_hex = envelope["source_sha256"].as_str().unwrap();
    let manifest = &envelope["manifest"];
    assert_eq!(manifest["toml_sha256"], prior_hex);
    assert_eq!(manifest["rpol_units"].as_array().map(Vec::len), Some(0));
    assert_eq!(manifest["datasets"].as_array().map(Vec::len), Some(0));
    let prior_json = serde_json::to_string(prior).unwrap();
    let journal = format!(
        "{{\"version\":2,\"confirm_id\":{confirm_id:?},\"deadline_unix_seconds\":9,\"rollback_failed\":false,\"prior\":{{\"sha256\":\"{prior_hex}\",\"source_sha256\":\"{source_hex}\",\"normalized_toml\":{prior_json},\"manifest\":{{\"toml_sha256\":\"{prior_hex}\",\"rpol_units\":[],\"datasets\":[]}}}}}}\n"
    );
    let path_wire = |path: &Path| {
        format!(
            "{{\"encoding\":\"unix-bytes-hex\",\"value\":\"{}\"}}",
            hex(path.as_os_str().as_bytes())
        )
    };
    let locator = format!(
        "{{\"version\":2,\"confirm_id\":{confirm_id:?},\"journal_path\":{},\"config_target\":{},\"prior_sha256\":\"{prior_hex}\",\"prior_source_sha256\":\"{source_hex}\"}}\n",
        path_wire(&lab.journal_path),
        path_wire(&lab.config_path),
    );
    std::fs::write(&lab.journal_path, journal).unwrap();
    std::fs::set_permissions(&lab.journal_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&lab.locator_path, locator).unwrap();
    std::fs::set_permissions(&lab.locator_path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

impl Lab {
    fn spawn(&self, stderr_name: &str) -> Daemon {
        self.spawn_with_env(stderr_name, &[])
    }

    fn spawn_with_env(&self, stderr_name: &str, env: &[(&str, &Path)]) -> Daemon {
        let mut daemon = Daemon::spawn(&self.config_path, self.dir.join(stderr_name), env);
        wait_until_serving(&self.grpc_addr, &mut daemon);
        daemon
    }

    fn assert_no_v3_authority(&self, context: &str) {
        assert!(!self.locator_path.exists(), "{context}: locator remains");
    }

    /// Wait for this many history rows. A start records its row in the
    /// background, after it begins to serve.
    fn history_with(&self, rows: usize) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let history = rbgp_json(&self.grpc_addr, &["--json", "config", "history"]);
            if history["entries"].as_array().map(Vec::len) == Some(rows) {
                return history;
            }
            assert!(Instant::now() < deadline, "not {rows} rows: {history}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn assert_no_v3_residue_eventually(&self, context: &str) {
        let raw_tombstone = self
            .raw_path
            .with_file_name("commit-confirm-v3-prior.cleanup");
        let metadata_tombstone = self
            .metadata_path
            .with_file_name("commit-confirm-v3-metadata.cleanup");
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.raw_path.exists()
            || self.metadata_path.exists()
            || raw_tombstone.exists()
            || metadata_tombstone.exists()
        {
            assert!(
                Instant::now() < deadline,
                "{context}: non-authoritative v3 residue remains"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn apply_plain(&self, candidate: &Path) {
        let plan = rbgp_json(
            &self.grpc_addr,
            &["--json", "config", "plan", candidate.to_str().unwrap()],
        );
        let token = plan["runtime_snapshot_token"].as_str().unwrap();
        let output = rbgp(
            &self.grpc_addr,
            &[
                "--json",
                "config",
                "apply",
                candidate.to_str().unwrap(),
                "--expected-runtime-snapshot-token",
                token,
            ],
        );
        assert!(
            output.status.success(),
            "plain apply failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The daemon's log with every line of the commands answered so far. The
    /// daemon writes its lines in order, but can answer a command before the
    /// command's lines are in the file. So send a command that changes nothing
    /// and wait for its audit line, which comes after all of them.
    fn settled_log(&self, daemon: &Daemon) -> String {
        static MARKERS: AtomicUsize = AtomicUsize::new(0);
        let marker = format!("log-marker-{}", MARKERS.fetch_add(1, Ordering::Relaxed));
        let refused = rbgp(&self.grpc_addr, &["config", "abort", &marker]);
        assert!(!refused.status.success(), "{refused:?}");
        let audit = format!("\"confirm_id={marker}\"");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let log = daemon.stderr();
            if log.contains(&audit) {
                return log;
            }
            assert!(Instant::now() < deadline, "no audit line {audit}:\n{log}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Plan + confirmed-apply the dynamic-neighbor candidate; asserts the
    /// transaction commits and enters the pending confirm window.
    fn apply_confirmed(&self, daemon: &Daemon, confirm_id: &str, timeout_seconds: &str) {
        let plan = rbgp_json(
            &self.grpc_addr,
            &[
                "--json",
                "config",
                "plan",
                self.candidate_path.to_str().unwrap(),
            ],
        );
        assert_eq!(plan["status"], "committable", "plan: {plan}");
        let plan_token = plan["plan_token"]
            .as_str()
            .expect("streamed plan JSON must expose its single-use plan token");
        assert!(
            !plan_token.is_empty(),
            "streamed plan token must not be empty"
        );
        let token = plan["runtime_snapshot_token"]
            .as_str()
            .expect("plan must return a runtime snapshot token");

        let apply_output = rbgp(
            &self.grpc_addr,
            &[
                "--json",
                "config",
                "apply",
                self.candidate_path.to_str().unwrap(),
                "--expected-runtime-snapshot-token",
                token,
                "--plan-token",
                plan_token,
                "--confirm-id",
                confirm_id,
                "--confirm-timeout",
                timeout_seconds,
            ],
        );
        assert!(
            apply_output.status.success(),
            "confirmed apply failed\nstdout:\n{}\nstderr:\n{}\ndaemon logs:\n{}",
            String::from_utf8_lossy(&apply_output.stdout),
            String::from_utf8_lossy(&apply_output.stderr),
            daemon.stderr()
        );
        let apply: serde_json::Value =
            serde_json::from_slice(&apply_output.stdout).expect("apply output must be JSON");
        assert_eq!(apply["status"], "committable", "apply: {apply}");
        assert_eq!(apply["confirmation"]["status"], "pending", "apply: {apply}");

        // Commit persisted the (unconfirmed) candidate to the config file and
        // journaled the revert state.
        let on_disk = std::fs::read_to_string(&self.config_path).unwrap();
        assert!(
            on_disk.contains("192.0.2.0/24"),
            "commit must persist the candidate:\n{on_disk}"
        );
        assert!(
            !self.journal_path.exists(),
            "v3 must not reuse the legacy path"
        );
        assert!(
            self.locator_path.exists(),
            "confirmed apply must publish the v3 locator last"
        );
        let raw = std::fs::read(&self.raw_path).unwrap();
        let metadata = std::fs::read(&self.metadata_path).unwrap();
        let locator = std::fs::read(&self.locator_path).unwrap();
        assert!(!raw.is_empty(), "real-binary writer must publish the prior");
        assert!(
            metadata.starts_with(b"{\"version\":3,"),
            "real-binary writer must emit canonical v3 metadata"
        );
        assert!(
            locator.starts_with(b"{\"version\":3,"),
            "real-binary writer must emit the canonical v3 locator"
        );
    }
}

fn metadata_history(lab: &Lab, expected_rows: usize) -> Vec<serde_json::Value> {
    let history = lab.history_with(expected_rows);
    let entries = history["entries"].as_array().expect("history entries");
    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(entry["index"], index);
        assert_eq!(entry["provenance_status"], "metadata_only");
        assert_eq!(entry["rollback_eligible"], false);
        assert_eq!(
            entry["metadata_only_reason"],
            "normalized_toml_exceeds_v2_payload_limit"
        );
        assert!(entry["normalized_toml_bytes"].as_u64().unwrap() > 10 * 1024 * 1024);
        assert_eq!(entry["source_sha256"].as_str().unwrap().len(), 64);
    }
    entries.clone()
}

fn assert_metadata_matches(entry: &serde_json::Value, accepted: &[u8]) {
    use sha2::Digest as _;

    assert_eq!(entry["normalized_toml_bytes"], accepted.len());
    assert_eq!(entry["sha256"], hex(&sha2::Sha256::digest(accepted)));
}

#[test]
fn streamed_confirmed_apply_above_eight_mib_aborts_to_previous_config() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = large_prior_lab(temp.path());
    // Load-bearing streamed-path proof: this candidate cannot traverse the
    // legacy unary RPC's four-MiB decoder. Reverting either CLI streaming call
    // site makes the confirmed apply fail before commit.
    assert!(
        std::fs::metadata(&lab.candidate_path).unwrap().len() > 8 * 1024 * 1024,
        "confirmed-apply fixture must stay above eight MiB"
    );

    let mut daemon = lab.spawn("daemon.stderr.log");
    let boot_history = metadata_history(&lab, 1);
    let human_plan = rbgp(
        &lab.grpc_addr,
        &["config", "plan", lab.candidate_path.to_str().unwrap()],
    );
    assert_eq!(human_plan.status.code(), Some(2));
    let human_stdout = String::from_utf8(human_plan.stdout).unwrap();
    let exposed_token = human_stdout
        .lines()
        .find_map(|line| line.strip_prefix("next: ")?.split_once(" --plan-token "))
        .expect("the apply command of a streamed plan must carry its plan token")
        .1;
    assert!(!exposed_token.is_empty());
    lab.apply_confirmed(&daemon, "stream-abort", "600");
    let plans = lab
        .settled_log(&daemon)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["fields"]["method"] == "StreamPlanConfigTransaction")
        .count();
    assert_eq!(
        plans, 2,
        "each Plan must emit one audit event, and an Apply with a plan token no other Plan"
    );
    assert!(
        std::fs::metadata(&lab.raw_path).unwrap().len() > 10 * 1024 * 1024,
        "real-binary writer must publish a genuinely normalized prior above 10 MiB"
    );
    // Boot preserves the operator file, so its normalized identity comes from
    // the independently persisted commit-confirm prior, not the raw input.
    assert_metadata_matches(&boot_history[0], &std::fs::read(&lab.raw_path).unwrap());
    let candidate_history = metadata_history(&lab, 2);
    assert_eq!(
        candidate_history[0]["principal"],
        "rustbgpd://operator/commit-confirm-test"
    );
    assert_eq!(candidate_history[1]["principal"], "");
    assert_metadata_matches(
        &candidate_history[0],
        &std::fs::read(&lab.config_path).unwrap(),
    );
    assert_ne!(candidate_history[0]["sha256"], boot_history[0]["sha256"]);
    let mut retained_boot = boot_history[0].clone();
    retained_boot["index"] = 1.into();
    assert_eq!(candidate_history[1], retained_boot);
    let abort = rbgp_json(
        &lab.grpc_addr,
        &["--json", "config", "abort", "stream-abort"],
    );
    assert_eq!(abort["confirmation"]["status"], "aborted", "{abort}");
    let persisted = std::fs::read_to_string(&lab.config_path).unwrap();
    let restored_history = metadata_history(&lab, 3);
    assert_eq!(
        restored_history[0]["principal"],
        "rustbgpd://operator/commit-confirm-test"
    );
    assert_metadata_matches(&restored_history[0], persisted.as_bytes());
    for field in ["sha256", "source_sha256", "normalized_toml_bytes"] {
        assert_eq!(restored_history[0][field], boot_history[0][field]);
    }
    for (index, entry) in candidate_history.iter().enumerate() {
        let mut retained = entry.clone();
        retained["index"] = (index + 1).into();
        assert_eq!(restored_history[index + 1], retained);
    }
    assert!(
        !persisted.contains("192.0.2.0/24"),
        "abort must restore the pre-transaction config"
    );
    lab.assert_no_v3_authority("abort must consume v3 authority");
    lab.assert_no_v3_residue_eventually("abort must clean v3 residue");
    let ranges = rbgp_json(&lab.grpc_addr, &["--json", "dynamic-neighbor", "list"]);
    assert_eq!(
        ranges.as_array().map(Vec::len),
        Some(0),
        "aborted daemon must run the previous config: {ranges}"
    );
    daemon.assert_still_running();
}

#[test]
fn unsafe_pending_slot_refuses_before_real_binary_apply() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let previous = std::fs::read(&lab.config_path).unwrap();
    let mut daemon = lab.spawn("daemon.stderr.log");
    let candidate = lab.candidate_path.to_str().unwrap();
    let slots = [&lab.raw_path, &lab.metadata_path, &lab.locator_path];
    for (blocked, id) in slots.into_iter().zip(["raw", "metadata", "locator"]) {
        let plan = rbgp_json(&lab.grpc_addr, &["--json", "config", "plan", candidate]);
        std::fs::create_dir(blocked).unwrap();
        let apply = rbgp(
            &lab.grpc_addr,
            &[
                "--json",
                "config",
                "apply",
                candidate,
                "--expected-runtime-snapshot-token",
                plan["runtime_snapshot_token"].as_str().unwrap(),
                "--plan-token",
                plan["plan_token"].as_str().unwrap(),
                "--confirm-id",
                id,
                "--confirm-timeout",
                "60",
            ],
        );
        assert!(!apply.status.success(), "{blocked:?}: {apply:?}");
        assert_eq!(std::fs::read(&lab.config_path).unwrap(), previous);
        assert!(blocked.is_dir(), "unsafe replacement must survive");
        std::fs::remove_dir(blocked).unwrap();
        for path in slots {
            assert!(!path.exists(), "refused apply left {path:?}");
        }
        let ranges = rbgp_json(&lab.grpc_addr, &["--json", "dynamic-neighbor", "list"]);
        assert_eq!(ranges.as_array().map(Vec::len), Some(0), "{blocked:?}");
        let status = rbgp_json(&lab.grpc_addr, &["--json", "config", "status"]);
        assert_ne!(status["confirmation"]["status"], "pending", "{status}");
        daemon.assert_still_running();
    }
}

#[test]
fn sigkill_in_confirm_window_boots_previous_config_and_saves_candidate_aside() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    use std::io::{Read as _, Write as _};

    for path in [&lab.config_path, &lab.candidate_path] {
        let config = std::fs::read_to_string(path).unwrap().replace(
            "[global.telemetry]\n",
            "[global.telemetry]\nprometheus_addr = \"127.0.0.1:0\"\n",
        );
        std::fs::write(path, config).unwrap();
    }

    let daemon = lab.spawn("first.stderr.log");
    lab.apply_confirmed(&daemon, "kill-window", "600");
    daemon.sigkill();

    // Restart: boot must revert BEFORE adopting the on-disk (unconfirmed)
    // candidate — regardless of the 600s deadline still having time left.
    let mut daemon = lab.spawn("second.stderr.log");
    let on_disk = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(
        !on_disk.contains("192.0.2.0/24"),
        "boot must restore the pre-transaction config:\n{on_disk}"
    );
    // The banner names the suffix the candidate was saved under; that file
    // must hold this transaction's candidate.
    let banner = daemon.stderr();
    let suffix_at = banner
        .find(".unconfirmed-")
        .unwrap_or_else(|| panic!("boot banner must name the backup suffix:\n{banner}"));
    let suffix = &banner[suffix_at..suffix_at + ".unconfirmed-".len() + 16];
    let backup_path = lab.dir.join(format!("rustbgpd.toml{suffix}"));
    let saved_aside = std::fs::read_to_string(&backup_path)
        .expect("the unconfirmed candidate must be saved aside");
    assert!(
        saved_aside.contains("192.0.2.0/24"),
        "saved-aside file must hold the unconfirmed candidate:\n{saved_aside}"
    );
    lab.assert_no_v3_authority("boot revert must consume v3 authority");
    let history = lab.history_with(3);
    assert_eq!(history["entries"][0]["principal"], "");
    assert_eq!(
        history["entries"][1]["principal"],
        "rustbgpd://operator/commit-confirm-test"
    );
    lab.assert_no_v3_residue_eventually("boot revert must clean v3 residue");
    let stderr = daemon.stderr();
    assert!(
        stderr.contains("commit-confirm boot revert")
            && stderr.contains("kill-window")
            && stderr.contains("saved beside its recorded target"),
        "boot banner must name the transaction without exposing paths:\n{stderr}"
    );
    for secret in [
        backup_path.to_string_lossy().as_ref(),
        lab.config_path.to_string_lossy().as_ref(),
        lab.journal_path.to_string_lossy().as_ref(),
        lab.raw_path.to_string_lossy().as_ref(),
        lab.metadata_path.to_string_lossy().as_ref(),
    ] {
        assert!(
            !stderr.contains(secret),
            "v3 boot banner must redact persisted path {secret:?}:\n{stderr}"
        );
    }

    // The reverted daemon is running the previous config.
    let ranges = rbgp_json(&lab.grpc_addr, &["--json", "dynamic-neighbor", "list"]);
    assert_eq!(
        ranges.as_array().map(Vec::len),
        Some(0),
        "reverted daemon must not run the candidate's dynamic neighbors: {ranges}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let addr = loop {
        if let Some(addr) = support::bound_metrics_addr(&daemon.stderr()) {
            break addr;
        }
        daemon.assert_still_running();
        assert!(Instant::now() < deadline, "no metrics listener: {stderr}");
        thread::sleep(Duration::from_millis(20));
    };
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.0\r\nHost: metrics\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(
        response.lines().any(|sample| matches!(
            sample,
            r#"bgp_config_transaction_lifecycle_total{operation="boot_revert",outcome="success"} 1"#
                | r#"bgp_config_transaction_lifecycle_total{outcome="success",operation="boot_revert"} 1"#
        )),
        "reverted daemon did not expose one successful boot revert"
    );
    daemon.assert_still_running();
}

#[test]
fn confirm_then_sigkill_retains_new_config_and_leaves_no_journal() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());

    let daemon = lab.spawn("first.stderr.log");
    lab.apply_confirmed(&daemon, "kill-confirmed", "600");
    let confirm = rbgp_json(
        &lab.grpc_addr,
        &["--json", "config", "confirm", "kill-confirmed"],
    );
    assert_eq!(confirm["confirmation"]["status"], "confirmed", "{confirm}");
    lab.assert_no_v3_authority("confirm must consume v3 authority");
    lab.assert_no_v3_residue_eventually("confirm must clean v3 residue");
    daemon.sigkill();

    let mut daemon = lab.spawn("second.stderr.log");
    let on_disk = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(
        on_disk.contains("192.0.2.0/24"),
        "the confirmed config must survive the restart:\n{on_disk}"
    );
    assert!(!daemon.stderr().contains("commit-confirm boot revert"));
    let ranges = rbgp_json(&lab.grpc_addr, &["--json", "dynamic-neighbor", "list"]);
    assert_eq!(
        ranges.as_array().map(Vec::len),
        Some(1),
        "confirmed daemon must run the new config: {ranges}"
    );
    daemon.assert_still_running();
}

#[test]
fn drain_all_and_undrain_all_change_both_neighbors() {
    let temp = tempfile::tempdir().unwrap();
    let lab = lab(temp.path());
    let peers = ["203.0.113.10", "203.0.113.11"];
    let neighbors = peers.map(|address| {
        format!("[[neighbors]]\naddress = \"{address}\"\nremote_asn = 65010\nadmin_down = true\n")
    });
    let config = base_toml(lab.journal_path.parent().unwrap(), &neighbors.concat());
    std::fs::write(&lab.config_path, config).unwrap();
    let _daemon = lab.spawn("drain.stderr.log");
    let check = |drained: bool| {
        for peer in peers {
            let state = rbgp_json(&lab.grpc_addr, &["--json", "neighbor", peer]);
            assert_eq!(
                state["graceful_shutdown_advertise_intent"], drained,
                "{peer}: {state}"
            );
        }
    };
    check(false);
    for (flag, drained) in [("--yes", true), ("--clear", false)] {
        let output = rbgp(&lab.grpc_addr, &["gshut", "--all", flag]);
        assert!(output.status.success(), "{output:?}");
        check(drained);
    }
}

/// A crash during the confirm window, and a confirm followed by a crash, both
/// start every neighbor from configuration. Runtime enable/disable toggles and
/// graceful-shutdown drains do not survive, including the drain that
/// `rbgp gshut --all` set on a neighbor the transaction deleted.
#[test]
fn boot_and_confirm_restart_discard_operator_state_for_config() {
    const DELETED: &str = "203.0.113.10";
    const DOWN: &str = "203.0.113.11";
    const CLEARED: &str = "203.0.113.12";
    let neighbors = |candidate: bool| {
        let mut text = DYNAMIC_NEIGHBOR_EXTRA.to_owned();
        for (address, down) in [(DELETED, false), (DOWN, true), (CLEARED, !candidate)] {
            if candidate && address == DELETED {
                continue;
            }
            use std::fmt::Write as _;
            writeln!(
                text,
                "[[neighbors]]\naddress = \"{address}\"\nremote_asn = 65010\nadmin_down = {down}"
            )
            .unwrap();
        }
        text
    };
    for confirm in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let lab = lab(temp.path());
        let runtime_dir = lab.journal_path.parent().unwrap();
        for (path, candidate) in [(&lab.config_path, false), (&lab.candidate_path, true)] {
            std::fs::write(path, base_toml(runtime_dir, &neighbors(candidate))).unwrap();
        }
        let daemon = lab.spawn("first.stderr.log");
        let run = |args: &[&str]| {
            let output = rbgp(&lab.grpc_addr, args);
            assert!(
                output.status.success(),
                "rbgp {args:?} failed\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        };
        let assert_state = |address: &str, admin: &str, drained: bool| {
            let state = rbgp_json(&lab.grpc_addr, &["--json", "neighbor", address]);
            assert_eq!(
                state["admin_state"], admin,
                "{address} admin state: {state}"
            );
            assert_eq!(
                state["graceful_shutdown_advertise_intent"],
                serde_json::json!(drained),
                "{address} drain: {state}"
            );
        };

        // Runtime toggles in the prior snapshot: disable a config-up peer and
        // enable two config-down peers.
        run(&["neighbor", DELETED, "disable"]);
        run(&["neighbor", DOWN, "enable"]);
        run(&["neighbor", CLEARED, "enable"]);
        assert_state(DELETED, "operator_disabled", false);
        assert_state(DOWN, "enabled", false);
        assert_state(CLEARED, "enabled", false);

        lab.apply_confirmed(&daemon, "op-window", "600");
        assert!(
            !rbgp(&lab.grpc_addr, &["--json", "neighbor", DELETED])
                .status
                .success(),
            "the transaction deletes {DELETED}"
        );
        assert_state(DOWN, "enabled", false);
        assert_state(CLEARED, "enabled", false);

        // A drain set inside the window reaches the deleted neighbor and the
        // live ones; a disable inside the window stays in force.
        run(&["gshut", "--all", "--yes"]);
        run(&["neighbor", CLEARED, "disable"]);
        assert_state(DOWN, "enabled", true);
        assert_state(CLEARED, "operator_disabled", true);

        if confirm {
            let confirmed = rbgp_json(
                &lab.grpc_addr,
                &["--json", "config", "confirm", "op-window"],
            );
            assert_eq!(
                confirmed["confirmation"]["status"], "confirmed",
                "{confirmed}"
            );
            // Confirm keeps the live runtime state; only the deleted
            // neighbor's saved state goes with the trial.
            assert_state(DOWN, "enabled", true);
            assert_state(CLEARED, "operator_disabled", true);
        }
        daemon.sigkill();

        let mut daemon = lab.spawn("second.stderr.log");
        lab.assert_no_v3_authority("restart after the confirm window");
        assert_state(DOWN, "config_admin_down", false);
        if confirm {
            assert!(
                !rbgp(&lab.grpc_addr, &["--json", "neighbor", DELETED])
                    .status
                    .success(),
                "the confirmed transaction keeps {DELETED} deleted"
            );
            assert_state(CLEARED, "enabled", false);
            assert!(!daemon.stderr().contains("commit-confirm boot revert"));
        } else {
            assert_state(DELETED, "enabled", false);
            assert_state(CLEARED, "config_admin_down", false);
            assert!(daemon.stderr().contains("commit-confirm boot revert"));
        }
        daemon.assert_still_running();
    }
}

#[test]
fn orderly_stop_in_confirm_window_leaves_the_revert_to_boot() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());

    let daemon = lab.spawn("first.stderr.log");
    lab.apply_confirmed(&daemon, "orderly-stop", "600");
    // Publication timing: all three pending objects and the committed
    // candidate are durable before the orderly stop arrives.
    for path in [&lab.raw_path, &lab.metadata_path, &lab.locator_path] {
        assert!(
            path.is_file(),
            "pending v3 object must be published before stop: {}",
            path.display()
        );
    }
    let unconfirmed = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(unconfirmed.contains("192.0.2.0/24"), "{unconfirmed}");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(daemon.child.id().cast_signed()),
        nix::sys::signal::Signal::SIGHUP,
    )
    .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let last = rbgp(&lab.grpc_addr, &["--json", "config", "last-reload"]);
        if String::from_utf8_lossy(&last.stdout).contains("transaction.preflight") {
            break;
        }
        assert!(Instant::now() < until, "{last:?}\n{}", daemon.stderr());
        thread::sleep(Duration::from_millis(20));
    }
    let live_ranges = rbgp_json(&lab.grpc_addr, &["--json", "dynamic-neighbor", "list"]);
    assert_eq!(
        live_ranges.as_array().map(Vec::len),
        Some(1),
        "the committed pending candidate must be live before the stop: {live_ranges}"
    );

    daemon.sigterm();
    // A graceful stop neither confirms nor rolls back a pending transaction:
    // the candidate stays on disk under its unchanged v3 revert authority, so
    // the next boot must revert it.
    assert_eq!(
        std::fs::read_to_string(&lab.config_path).unwrap(),
        unconfirmed,
        "orderly stop must not rewrite a pending candidate"
    );
    for path in [&lab.raw_path, &lab.metadata_path, &lab.locator_path] {
        assert!(
            path.is_file(),
            "orderly stop must retain pending v3 object {}",
            path.display()
        );
    }

    lab.assert_reverted_on_restart();
}

#[test]
fn damaged_v3_locator_refuses_boot_untouched_after_orderly_stop() {
    let temp = tempfile::tempdir().unwrap();
    let lab = lab(temp.path());
    let daemon = lab.spawn("first.stderr.log");
    lab.apply_confirmed(&daemon, "damage-refusal", "600");
    daemon.sigterm();

    let locator = std::fs::read(&lab.locator_path).unwrap();
    std::fs::write(&lab.locator_path, b"not v3\n").unwrap();
    let files = [
        &lab.config_path,
        &lab.raw_path,
        &lab.metadata_path,
        &lab.locator_path,
    ];
    let before = files.map(|path| std::fs::read(path).unwrap());
    let mut refused = Daemon::spawn(&lab.config_path, lab.dir.join("refusal.stderr.log"), &[]);
    let exit = refused.wait_for_exit();
    let stderr = refused.stderr();
    assert_eq!(exit.code(), Some(1), "{stderr}");
    for needle in [
        "v3 commit-confirm boot authority is invalid or unavailable",
        "inspect the config-adjacent locator and fixed owner-only pending files",
        "locator is not canonical v3",
    ] {
        assert!(stderr.contains(needle), "missing {needle:?}:\n{stderr}");
    }
    for (path, bytes) in files.into_iter().zip(before) {
        assert_eq!(std::fs::read(path).unwrap(), bytes, "{path:?}");
    }
    assert!(std::fs::read_dir(&lab.dir).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("rustbgpd.toml.unconfirmed")
    }));

    // Repairing just the locator must suffice to revert on the next start.
    std::fs::write(&lab.locator_path, locator).unwrap();
    lab.assert_reverted_on_restart();
    lab.assert_no_v3_authority("repaired authority must still boot-revert");
}

impl Lab {
    fn assert_reverted_on_restart(&self) {
        let _restarted = self.spawn("second.stderr.log");
        let on_disk = std::fs::read_to_string(&self.config_path).unwrap();
        assert!(!on_disk.contains("192.0.2.0/24"), "{on_disk}");
        let ranges = rbgp_json(&self.grpc_addr, &["--json", "dynamic-neighbor", "list"]);
        assert_eq!(ranges.as_array().map(Vec::len), Some(0), "{ranges}");
    }

    /// Edit a restart-required field in the config file and reload: the
    /// daemon accepts the file and keeps running the old value.
    fn accept_edit_that_waits_for_a_restart(&self, daemon: &Daemon) {
        self.edit_and_reload(
            daemon,
            "listen_port = 0",
            "listen_port = 0\nworker_threads = 3",
            "[global].worker_threads",
        );
        self.assert_edit_waits("after the reload");
    }

    /// Replace `from` in the config file and reload. The record of that reload
    /// mentions `reported`.
    fn edit_and_reload(&self, daemon: &Daemon, from: &str, to: &str, reported: &str) {
        let before = std::fs::read_to_string(&self.config_path).unwrap();
        let edited = before.replace(from, to);
        assert_ne!(edited, before);
        std::fs::write(&self.config_path, edited).unwrap();
        let record = self.reload(daemon).to_string();
        assert!(record.contains(reported), "{record}");
    }

    /// The edit is in the file and in the accepted config that history
    /// records, the daemon still runs without it, and it is the only
    /// difference between the two.
    fn assert_edit_waits(&self, context: &str) {
        use sha2::Digest as _;

        let no_rows = serde_json::json!([]);
        let file = std::fs::read(&self.config_path).unwrap();
        let text = String::from_utf8(file.clone()).unwrap();
        assert!(
            text.contains("worker_threads = 3"),
            "{context}: the file lost the edit that waits for a restart:\n{text}"
        );
        assert_eq!(
            self.effective()["global"].get("worker_threads"),
            None,
            "{context}: the edit must not take effect before a restart"
        );
        let diff = self.config_answer("diff");
        assert_eq!(
            diff["global_changes"].as_array().map(Vec::len),
            Some(1),
            "{context}: {diff}"
        );
        assert_eq!(diff["global_changes"][0]["field"], "worker_threads");
        assert_eq!(diff["reload_applied"]["neighbors"]["changed"], no_rows);
        assert_eq!(diff["reload_applied"]["neighbors"]["added"], no_rows);
        assert_eq!(diff["reload_applied"]["neighbors"]["removed"], no_rows);
        // A write by the daemon records the document it wrote.
        if text.starts_with("# This file is maintained by rustbgpd.") {
            let history = rbgp_json(&self.grpc_addr, &["--json", "config", "history"]);
            assert_eq!(
                history["entries"][0]["sha256"],
                hex(&sha2::Sha256::digest(&file)),
                "{context}: history must record the written file: {history}"
            );
        }
    }

    /// Plan `candidate` and apply it.
    fn apply_with(&self, candidate: &str, extra: &[&str]) -> Output {
        let plan = rbgp_json(&self.grpc_addr, &["--json", "config", "plan", candidate]);
        let token = plan["runtime_snapshot_token"].as_str().unwrap();
        let token = ["--expected-runtime-snapshot-token", token];
        let args = [&["config", "apply", candidate][..], &token, extra];
        rbgp(&self.grpc_addr, &args.concat())
    }

    /// SIGHUP the daemon and return the record of that reload.
    fn reload(&self, daemon: &Daemon) -> serde_json::Value {
        self.reload_with(daemon, || {})
    }

    /// As [`Self::reload`], with a call of `during` after the signal.
    fn reload_with(&self, daemon: &Daemon, during: impl FnOnce()) -> serde_json::Value {
        let record = || {
            let last = rbgp_json(&self.grpc_addr, &["--json", "config", "last-reload"]);
            last["record"].clone()
        };
        let before = record();
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(daemon.child.id().cast_signed()),
            nix::sys::signal::Signal::SIGHUP,
        )
        .unwrap();
        during();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let now = record();
            if now["started_unix_millis"] != before["started_unix_millis"] {
                return now;
            }
            assert!(Instant::now() < deadline, "no record of the reload: {now}");
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Reload a file with a comment and a default that it did not name.
    fn reload_in_other_words(&self, daemon: &Daemon) {
        let text = std::fs::read_to_string(&self.config_path).unwrap();
        std::fs::write(
            &self.config_path,
            format!("# note\nconfig_epoch = 1\n{text}"),
        )
        .unwrap();
        assert_eq!(self.reload(daemon)["outcome"], "complete");
    }

    /// The edits that `config last-reload` lists as waiting for a restart.
    fn waiting_fields(&self) -> Vec<String> {
        let answer = rbgp_json(&self.grpc_addr, &["--json", "config", "last-reload"]);
        let fields = &answer["record"]["pending_restart_required_fields"];
        serde_json::from_value(fields.clone()).unwrap_or_else(|e| panic!("{e}: {answer}"))
    }

    /// The file is the running config again, which is still `running`.
    fn assert_no_edit_waits(&self, running: &serde_json::Value, context: &str) {
        let text = std::fs::read_to_string(&self.config_path).unwrap();
        assert!(!text.contains("worker_threads"), "{context}:\n{text}");
        assert_eq!(&self.effective(), running, "{context}");
        assert_eq!(self.waiting_fields(), [""; 0], "{context}");
        let diff = self.config_answer("diff");
        assert_eq!(diff["global_changes"], serde_json::json!([]), "{context}");
    }

    /// `config diff` or `config plan` for the config file. Both exit nonzero
    /// when the file differs from the running config.
    fn config_answer(&self, command: &str) -> serde_json::Value {
        let output = rbgp(
            &self.grpc_addr,
            &[
                "--json",
                "config",
                command,
                self.config_path.to_str().unwrap(),
            ],
        );
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {output:?}"))
    }

    fn wait_for_auto_revert(&self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let status = rbgp_json(&self.grpc_addr, &["--json", "config", "status"]);
            if status["confirmation"]["status"] == "auto_reverted" {
                break;
            }
            assert!(Instant::now() < deadline, "no auto-revert: {status}");
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Accept an edit that names a token file and waits for a restart.
    fn accept_listener_with_token_file(&self, daemon: &Daemon) -> PathBuf {
        let token = self.dir.join("token");
        self.write_token(&token);
        let listener = token_listener(&token);
        self.edit_and_reload(
            daemon,
            "[peer_groups.ix-members]",
            &format!("{listener}\n[peer_groups.ix-members]"),
            "complete",
        );
        token
    }

    fn write_token(&self, token: &Path) {
        std::fs::write(token, "0123456789abcdef0123456789abcdef\n").unwrap();
        std::fs::set_permissions(token, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn effective(&self) -> serde_json::Value {
        rbgp_json(&self.grpc_addr, &["--json", "config", "effective"])
    }

    /// Restart on the file as it is. The new run must be the config that
    /// `daemon` runs plus the edit, and nothing else.
    fn restart_takes_only_the_edit(&self, mut daemon: Daemon) -> Daemon {
        let mut expected = self.effective();
        expected["global"]["worker_threads"] = 3.into();
        daemon.child.kill().unwrap();
        daemon.child.wait().unwrap();
        let restarted = self.spawn("restarted.stderr.log");
        assert_eq!(self.effective(), expected);
        restarted
    }

    /// One gNMI Set over the daemon's Unix socket that must succeed. It sets
    /// the `peer-as` of `neighbor`.
    fn gnmi_set(
        &self,
        neighbor: Option<&str>,
        commit: Option<(&str, rustbgpd_api::gnmi_ext::commit::Action)>,
    ) {
        let update = neighbor.map(|address| peer_as(address, 65010));
        self.try_gnmi_set(Vec::new(), update.into_iter().collect(), commit)
            .expect("gNMI Set must succeed");
    }

    fn try_gnmi_set(
        &self,
        delete: Vec<rustbgpd_api::gnmi::Path>,
        update: Vec<rustbgpd_api::gnmi::Update>,
        commit: Option<(&str, rustbgpd_api::gnmi_ext::commit::Action)>,
    ) -> Result<(), tonic::Status> {
        use rustbgpd_api::{gnmi, gnmi_ext};

        let extension = commit
            .map(|(id, action)| gnmi_ext::Extension {
                ext: Some(gnmi_ext::extension::Ext::Commit(gnmi_ext::Commit {
                    id: id.to_string(),
                    action: Some(action),
                })),
            })
            .into_iter()
            .collect();
        let address = self.grpc_addr.clone();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let channel = tonic::transport::Endpoint::from_shared(address)
                    .unwrap()
                    .timeout(Duration::from_secs(30))
                    .connect()
                    .await
                    .unwrap();
                gnmi::g_nmi_client::GNmiClient::new(channel)
                    .set(gnmi::SetRequest {
                        delete,
                        update,
                        extension,
                        ..Default::default()
                    })
                    .await
                    .map(|_| ())
            })
    }
}

/// A gRPC listener that names a token file.
fn token_listener(token: &Path) -> String {
    format!(
        "\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:0\"\ntoken_file = \"{}\"\n\
         principal = \"rustbgpd://operator/commit-confirm-test\"\n",
        token.display()
    )
}

/// The gNMI path of a neighbor, or of a leaf below it.
fn neighbor_path(address: &str, leaf: &[&str]) -> rustbgpd_api::gnmi::Path {
    let elem = |name: &str, key: &[(&str, &str)]| rustbgpd_api::gnmi::PathElem {
        name: name.to_string(),
        key: key
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect(),
    };
    rustbgpd_api::gnmi::Path {
        elem: [
            elem("network-instances", &[]),
            elem("network-instance", &[("name", "DEFAULT")]),
            elem("protocols", &[]),
            elem("protocol", &[("identifier", "BGP"), ("name", "BGP")]),
            elem("bgp", &[]),
            elem("neighbors", &[]),
            elem("neighbor", &[("neighbor-address", address)]),
        ]
        .into_iter()
        .chain(leaf.iter().map(|name| elem(name, &[])))
        .collect(),
        ..Default::default()
    }
}

fn set_neighbor(
    address: &str,
    leaf: &str,
    value: rustbgpd_api::gnmi::typed_value::Value,
) -> rustbgpd_api::gnmi::Update {
    rustbgpd_api::gnmi::Update {
        path: Some(neighbor_path(address, &["config", leaf])),
        val: Some(rustbgpd_api::gnmi::TypedValue { value: Some(value) }),
        ..Default::default()
    }
}

fn peer_as(address: &str, asn: u64) -> rustbgpd_api::gnmi::Update {
    let value = rustbgpd_api::gnmi::typed_value::Value::UintVal(asn);
    set_neighbor(address, "peer-as", value)
}

/// The answer to a streamed plan or apply names the folder that the daemon
/// cannot use and why. After the repair the next plan works, without a restart.
#[test]
fn streamed_config_calls_name_an_unusable_plan_folder() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let folder = lab.journal_path.with_file_name("stream-plan-v1");
    std::fs::write(&folder, "").unwrap();
    let daemon = lab.spawn("daemon.stderr.log");
    let named = |text: &str, context: &str| {
        for part in [folder.to_str().unwrap(), "Not a directory"] {
            assert!(text.contains(part), "{context}: {text}");
        }
    };
    named(&daemon.stderr(), "startup log");
    let candidate = lab.candidate_path.to_str().unwrap();
    let plan = ["--json", "config", "plan", candidate];
    let snapshot = "--expected-runtime-snapshot-token";
    // Without a plan token, `config apply` would ask for a plan first.
    let apply = ["config", "apply", candidate, snapshot, "any"];
    let apply = [&apply[..], &["--plan-token", "any"]].concat();
    for (args, call) in [(&plan[..], "planning"), (&apply[..], "apply")] {
        let output = rbgp(&lab.grpc_addr, args);
        assert!(!output.status.success(), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        named(&error, call);
        let refusal = format!("streamed config {call} storage is unavailable");
        assert!(error.contains(&refusal), "{error}");
    }
    std::fs::remove_file(&folder).unwrap();
    rbgp_json(&lab.grpc_addr, &plan);
    assert!(folder.is_dir());
}

/// The reasons a program sees on the wire during one commit-confirm window.
#[test]
fn a_client_reads_the_reasons_of_a_confirm_window() {
    use rustbgpd_api::proto;

    const WINDOW: &str = "reasons";
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("daemon.stderr.log");
    let candidate_toml = std::fs::read_to_string(&lab.candidate_path).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let channel = runtime.block_on(async {
        tonic::transport::Endpoint::from_shared(lab.grpc_addr.clone())
            .unwrap()
            .timeout(Duration::from_secs(30))
            .connect()
            .await
            .unwrap()
    });
    let config = proto::config_service_client::ConfigServiceClient::new(channel.clone());
    // One refused call. The reason is plain text inside the encoded detail.
    // Its copy of the message must be equal: grpcio-status raises an error
    // when the two differ.
    let refused = |status: Result<(), tonic::Status>, reason: &str| {
        let status = status.expect_err("the daemon must refuse this call");
        let details = String::from_utf8_lossy(status.details()).into_owned();
        assert!(details.contains(status.message()), "{status:?}");
        assert!(details.contains(reason), "{status:?}");
        assert!(details.contains("google.rpc.ErrorInfo"), "{status:?}");
    };
    let apply = |confirm_id: &str| {
        let mut config = config.clone();
        let request = proto::ApplyConfigTransactionRequest {
            candidate_toml: candidate_toml.clone(),
            expected_runtime_snapshot_token: "not-the-current-snapshot".to_string(),
            confirm_id: confirm_id.to_string(),
            confirm_timeout_seconds: 600,
            ..Default::default()
        };
        runtime.block_on(async move { config.apply_config_transaction(request).await.map(drop) })
    };
    let confirm = |confirm_id: &str| {
        let mut config = config.clone();
        let request = proto::ConfirmConfigTransactionRequest {
            confirm_id: confirm_id.to_string(),
        };
        runtime.block_on(async move { config.confirm_config_transaction(request).await.map(drop) })
    };
    let abort = |confirm_id: &str| {
        let mut config = config.clone();
        let request = proto::AbortConfigTransactionRequest {
            confirm_id: confirm_id.to_string(),
        };
        runtime.block_on(async move { config.abort_config_transaction(request).await.map(drop) })
    };

    refused(confirm(WINDOW), "CONFIG_NO_PENDING_TRANSACTION");
    refused(confirm(""), "CONFIG_INVALID_REQUEST");
    refused(apply(WINDOW), "CONFIG_REPLAN_REQUIRED");
    // The place and the cause of a TOML error must reach a client that limits
    // the size of the headers, also with a long line. The line can hold a
    // password, so neither the client nor the daemon's log gets it.
    let long_line = format!(
        "families = [{} oops, \"middle-of-the-line\", {}]",
        "\"192.0.2.0/24\", ".repeat(1_000),
        "\"192.0.2.0/24\", ".repeat(1_000)
    );
    std::fs::write(&lab.candidate_path, &long_line).unwrap();
    let output = rbgp(
        &lab.grpc_addr,
        &["config", "plan", lab.candidate_path.to_str().unwrap()],
    );
    std::fs::write(&lab.candidate_path, &candidate_toml).unwrap();
    let printed = String::from_utf8_lossy(&output.stderr).into_owned();
    let mut planner = config.clone();
    let plan = runtime.block_on(async move {
        planner
            .plan_config_transaction(proto::PlanConfigTransactionRequest {
                candidate_toml: long_line,
                ..Default::default()
            })
            .await
            .map(drop)
    });
    let status = plan.as_ref().unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    for text in [&printed, status.message()] {
        for part in [
            "candidate runtime config:1:",
            "families = <redacted>",
            "string values must be quoted",
        ] {
            assert!(text.contains(part), "{text}");
        }
        assert!(text.len() < 1_700 && !text.contains("middle-of-the-line"));
    }
    assert!(!daemon.stderr().contains("middle-of-the-line"));
    refused(plan, "CONFIG_INVALID_REQUEST");

    lab.apply_confirmed(&daemon, WINDOW, "600");
    // A repeated apply after a lost reply, and an ID that has ended.
    refused(apply(WINDOW), "CONFIG_TRANSACTION_PENDING");
    refused(confirm("ended-before"), "CONFIG_TRANSACTION_PENDING");
    refused(abort("ended-before"), "CONFIG_TRANSACTION_PENDING");
    // A single-object call is blocked with the same reason; gNMI names none.
    let mut neighbors = proto::neighbor_service_client::NeighborServiceClient::new(channel);
    let add = runtime.block_on(async move {
        neighbors
            .add_neighbor(proto::AddNeighborRequest {
                intent: Some(proto::NeighborCreateIntent {
                    config: Some(proto::NeighborConfig {
                        address: "198.51.100.7".to_string(),
                        remote_asn: 65007,
                        ..Default::default()
                    }),
                    override_mask: Some(Default::default()),
                }),
            })
            .await
            .unwrap_err()
    });
    let set = lab
        .try_gnmi_set(Vec::new(), vec![peer_as("198.51.100.7", 65007)], None)
        .unwrap_err();
    for status in [&add, &set] {
        assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{status:?}");
        assert!(status.message().contains("is blocked"), "{status:?}");
    }
    assert!(set.details().is_empty(), "{set:?}");
    refused(Err(add), "CONFIG_TRANSACTION_PENDING");

    abort(WINDOW).expect("the owner's abort must succeed");
    refused(abort(WINDOW), "CONFIG_NO_PENDING_TRANSACTION");
}

/// A rollback cannot take over an open confirm window, with or without a
/// confirm ID of its own. The refusal names the open one and changes nothing.
#[test]
fn a_rollback_in_the_confirm_window_is_refused_and_changes_nothing() {
    use rustbgpd_api::proto;

    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("daemon.stderr.log");
    lab.history_with(1);
    lab.apply_confirmed(&daemon, "open-window", "600");
    let state = || {
        let files = [
            &lab.config_path,
            &lab.locator_path,
            &lab.metadata_path,
            &lab.raw_path,
        ];
        (
            lab.effective(),
            lab.history_with(2),
            files.map(|path| std::fs::read(path).unwrap()),
        )
    };
    let before = state();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for confirm_id in ["", "another-window"] {
        let status = runtime.block_on(async {
            proto::config_service_client::ConfigServiceClient::connect(lab.grpc_addr.clone())
                .await
                .unwrap()
                .rollback_config_transaction(proto::RollbackConfigTransactionRequest {
                    index: 1,
                    confirm_id: confirm_id.to_string(),
                    ..Default::default()
                })
                .await
                .unwrap_err()
        });
        assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{status:?}");
        assert!(status.message().contains("\"open-window\""), "{status:?}");
        assert!(status.message().contains("awaiting confirmation"));
        let details = String::from_utf8_lossy(status.details()).into_owned();
        assert!(details.contains("CONFIG_TRANSACTION_PENDING"), "{status:?}");
        assert_eq!(state(), before, "confirm ID {confirm_id:?}");
    }
    // The owner still undoes its own change.
    let abort = rbgp_json(
        &lab.grpc_addr,
        &["--json", "config", "abort", "open-window"],
    );
    assert_eq!(abort["confirmation"]["status"], "aborted", "{abort}");
}

#[test]
fn abort_keeps_a_file_edit_that_waits_for_a_restart() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("daemon.stderr.log");
    lab.accept_edit_that_waits_for_a_restart(&daemon);
    let before = lab.effective();
    // `config apply` takes the document as given, so it refuses this one.
    let plan = lab.config_answer("plan");
    assert_eq!(plan["status"], "rejected", "{plan}");

    lab.apply_confirmed(&daemon, "pending-edit", "600");
    let abort = rbgp_json(
        &lab.grpc_addr,
        &["--json", "config", "abort", "pending-edit"],
    );
    assert_eq!(abort["confirmation"]["status"], "aborted", "{abort}");
    lab.assert_no_v3_authority("abort must consume v3 authority");
    lab.assert_edit_waits("after the abort");
    assert_eq!(lab.effective(), before);
    lab.restart_takes_only_the_edit(daemon);
}

#[test]
fn timeout_auto_revert_keeps_a_file_edit_that_waits_for_a_restart() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("daemon.stderr.log");
    lab.accept_edit_that_waits_for_a_restart(&daemon);
    let before = lab.effective();

    lab.apply_confirmed(&daemon, "pending-edit", "2");
    lab.wait_for_auto_revert();
    lab.assert_edit_waits("after the auto-revert");
    assert_eq!(lab.effective(), before);
}

/// The operator takes back an edit that waits for a restart: apply and rollback
/// write the document without it, although the running config stays as it is.
#[test]
fn a_document_without_the_waiting_edit_takes_it_out_of_the_file() {
    for rollback in [false, true] {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let lab = lab(temp.path());
        std::fs::copy(&lab.config_path, &lab.candidate_path).unwrap();
        let candidate = lab.candidate_path.to_str().unwrap();
        let daemon = lab.spawn("daemon.stderr.log");
        let before = lab.effective();
        lab.accept_edit_that_waits_for_a_restart(&daemon);
        let take_back = || {
            let output = if rollback {
                rbgp(&lab.grpc_addr, &["config", "rollback", "1"])
            } else {
                lab.apply_with(candidate, &[])
            };
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            (output, text)
        };

        // The daemon has not read this second edit, so it writes nothing.
        let accepted = std::fs::read(&lab.config_path).unwrap();
        let unread = [&accepted[..], b"# by hand\n"].concat();
        std::fs::write(&lab.config_path, &unread).unwrap();
        let (refused, _) = take_back();
        assert!(!refused.status.success(), "{refused:?}");
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(error.contains("changed on disk"), "{error}");
        assert_eq!(std::fs::read(&lab.config_path).unwrap(), unread);
        std::fs::write(&lab.config_path, accepted).unwrap();
        lab.assert_edit_waits("after the refusal");

        let plan = rbgp(&lab.grpc_addr, &["config", "plan", candidate]);
        assert_eq!(plan.status.code(), Some(2), "{plan:?}");
        let plan = String::from_utf8_lossy(&plan.stdout).into_owned();
        let (applied, answer) = take_back();
        assert!(applied.status.success(), "{applied:?}");
        for text in [plan, answer] {
            assert!(text.contains("[global].worker_threads"), "{text}");
        }
        lab.assert_no_edit_waits(&before, "after the write");

        // Now the file, the running config and the document are the same.
        let written = std::fs::metadata(&lab.config_path).unwrap();
        let unchanged = lab.apply_with(candidate, &[]);
        assert!(unchanged.status.success(), "{unchanged:?}");
        let answer = String::from_utf8_lossy(&unchanged.stdout);
        assert!(answer.contains("No changes."), "{answer}");
        let after = std::fs::metadata(&lab.config_path).unwrap();
        assert_eq!(after.ino(), written.ino(), "nothing may be written");

        daemon.sigterm();
        let _restarted = lab.spawn("restarted.stderr.log");
        assert_eq!(lab.effective(), before);
    }
}

/// With a confirmation, the edit is out of the file from the apply on. Confirm
/// keeps it out. Abort, timeout and a start in the window put the file back as
/// it was, so the edit waits again, or takes effect with that start.
#[test]
fn a_confirmed_apply_takes_the_waiting_edit_out_until_it_is_undone() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    std::fs::copy(&lab.config_path, &lab.candidate_path).unwrap();
    let candidate = lab.candidate_path.to_str().unwrap();
    let daemon = lab.spawn("daemon.stderr.log");
    let before = lab.effective();
    lab.accept_edit_that_waits_for_a_restart(&daemon);
    let apply = |seconds: &str| {
        let confirm = ["--confirm-id", "take-back", "--confirm-timeout", seconds];
        let applied = lab.apply_with(candidate, &confirm);
        assert!(applied.status.success(), "{applied:?}");
        let answer = String::from_utf8_lossy(&applied.stdout);
        assert!(answer.contains("[global].worker_threads"), "{answer}");
        lab.assert_no_edit_waits(&before, "in the confirm window");
    };
    let end = |command: &str| {
        rbgp_json(&lab.grpc_addr, &["--json", "config", command, "take-back"]);
    };
    for abort in [true, false] {
        if abort {
            apply("600");
            end("abort");
        } else {
            apply("2");
            lab.wait_for_auto_revert();
        }
        lab.assert_edit_waits(&format!("undone, abort {abort}"));
        assert_eq!(lab.waiting_fields(), ["[global].worker_threads"]);
        lab.assert_no_v3_authority("undone");
    }
    apply("600");
    end("confirm");
    lab.assert_no_edit_waits(&before, "confirmed");

    lab.accept_edit_that_waits_for_a_restart(&daemon);
    assert_eq!(lab.waiting_fields(), ["[global].worker_threads"]);
    apply("600");
    lab.restart_takes_only_the_edit(daemon);
}

/// A waiting edit can name a file that disappears. That must not keep the
/// unconfirmed change live, so the edit is dropped from the file instead.
#[test]
fn live_revert_drops_a_waiting_edit_that_no_longer_validates() {
    for (seconds, abort) in [("600", true), ("2", false)] {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let lab = lab(temp.path());
        let daemon = lab.spawn("daemon.stderr.log");
        let before = lab.effective();
        let token = lab.accept_listener_with_token_file(&daemon);
        lab.apply_confirmed(&daemon, "gone", seconds);
        std::fs::remove_file(token).unwrap();
        if abort {
            rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "gone"]);
        } else {
            lab.wait_for_auto_revert();
        }
        assert_eq!(lab.effective(), before);
        lab.assert_no_v3_authority("the revert must finish");
        let file = std::fs::read_to_string(&lab.config_path).unwrap();
        assert!(!file.contains("token_file"), "{file}");
        assert!(!file.contains("192.0.2.0/24"), "{file}");
        let log = lab.settled_log(&daemon);
        assert!(log.contains("no longer validates"), "{log}");
        assert!(
            log.contains("grpc_tcp"),
            "the warning names the edit: {log}"
        );
        daemon.sigkill();
        let _daemon = lab.spawn("restarted.stderr.log");
        assert_eq!(lab.effective(), before);
    }
}

/// The config that a revert restores can itself name a file that is missing
/// now. The revert still runs and warns about the next start. An unrelated edit
/// that waits for a restart stays in the file.
#[test]
fn abort_restores_a_config_that_names_a_missing_file() {
    revert_with_a_missing_file("600", |lab| {
        rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "gone"]);
    });
}

/// The undo brings back a neighbor whose interface is missing, as a start with
/// that config does. A new change that names a missing interface is refused.
#[test]
fn undo_restores_a_neighbor_whose_interface_is_missing() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    // The first transaction writes these two keys, so state them.
    let without = std::fs::read_to_string(&lab.config_path).unwrap().replace(
        "listen_port = 0",
        "listen_port = 0\nebgp_requires_policy = false",
    );
    let without = format!("config_epoch = 1\n{without}");
    let neighbor = |hold_time| {
        format!(
            "{without}\n[[neighbors]]\naddress = \"fe80::5\"\ninterface = \"rbgp-missing\"\n\
             remote_asn = 65005\nhold_time = {hold_time}\n"
        )
    };
    std::fs::write(&lab.config_path, neighbor(90)).unwrap();
    let _daemon = lab.spawn("daemon.stderr.log");
    let candidate = lab.candidate_path.to_str().unwrap();
    let before = lab.effective();
    for (seconds, abort) in [("600", true), ("2", false)] {
        std::fs::write(&lab.candidate_path, &without).unwrap();
        let plan = rbgp(&lab.grpc_addr, &["--json", "config", "plan", candidate]);
        let plan: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
        let token = plan["runtime_snapshot_token"].as_str().unwrap();
        let apply = ["--json", "config", "apply", candidate];
        let token = ["--expected-runtime-snapshot-token", token];
        let confirm = ["--confirm-id", "gone", "--confirm-timeout", seconds];
        rbgp_json(
            &lab.grpc_addr,
            &[&apply[..], &token[..], &confirm[..]].concat(),
        );
        if abort {
            assert_ne!(lab.effective(), before);
            rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "gone"]);
        } else {
            lab.wait_for_auto_revert();
        }
        assert_eq!(lab.effective(), before);
        lab.assert_no_v3_authority("undone");
        let peers = rbgp_json(&lab.grpc_addr, &["--json", "neighbor"]);
        assert!(peers.to_string().contains("fe80::5"), "{peers}");
    }
    std::fs::write(&lab.candidate_path, neighbor(45)).unwrap();
    let output = rbgp(&lab.grpc_addr, &["config", "plan", candidate]);
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("rbgp-missing"), "{error}");
}

/// See [`abort_restores_a_config_that_names_a_missing_file`].
#[test]
fn timeout_auto_revert_restores_a_config_that_names_a_missing_file() {
    revert_with_a_missing_file("2", Lab::wait_for_auto_revert);
}

fn revert_with_a_missing_file(seconds: &str, revert: impl Fn(&Lab)) {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let token = lab.dir.join("token");
    lab.write_token(&token);
    for path in [&lab.config_path, &lab.candidate_path] {
        let toml = std::fs::read_to_string(path).unwrap() + &token_listener(&token);
        std::fs::write(path, toml).unwrap();
    }
    let mut daemon = lab.spawn("daemon.stderr.log");
    lab.accept_edit_that_waits_for_a_restart(&daemon);
    let before = lab.effective();
    lab.apply_confirmed(&daemon, "gone", seconds);
    std::fs::remove_file(&token).unwrap();
    revert(&lab);
    assert_eq!(lab.effective(), before);
    lab.assert_no_v3_authority("the revert must finish");
    let file = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(file.contains("token_file"), "{file}");
    assert!(file.contains("worker_threads = 3"), "{file}");
    assert!(!file.contains("192.0.2.0/24"), "{file}");
    let log = lab.settled_log(&daemon);
    let warning = log
        .lines()
        .find(|line| line.contains("refuses to start with this config file"))
        .unwrap_or_else(|| panic!("no warning about the next start: {log}"));
    assert!(warning.contains(token.to_str().unwrap()), "{warning}");
    assert!(!log.contains("dropped_edits"), "{log}");

    daemon.child.kill().unwrap();
    daemon.child.wait().unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg(&lab.config_path)
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains(token.to_str().unwrap()), "{error}");
    lab.write_token(&token);
    let _daemon = lab.spawn("restarted.stderr.log");
    assert_eq!(
        lab.effective()["dynamic_neighbors"],
        before["dynamic_neighbors"]
    );
}

/// Every way to give the daemon a new config reads the files that it names
/// before anything changes.
#[test]
fn a_new_config_that_names_a_missing_or_invalid_file_changes_nothing() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let token = lab.dir.join("token");
    lab.write_token(&token);
    let original = std::fs::read_to_string(&lab.config_path).unwrap();
    let with_listener = format!("{original}{}", token_listener(&token));
    // The history row of the first start names the file. The config that runs
    // afterwards does not.
    std::fs::write(&lab.config_path, &with_listener).unwrap();
    let history = || rbgp_json(&lab.grpc_addr, &["--json", "config", "history"]);
    let mut first = lab.spawn("first.stderr.log");
    lab.history_with(1);
    first.child.kill().unwrap();
    first.child.wait().unwrap();
    std::fs::write(&lab.config_path, &original).unwrap();
    let daemon = lab.spawn("second.stderr.log");
    let effective = lab.effective();
    let rows = lab.history_with(2);

    let candidate = lab.dir.join("names-a-file.toml");
    std::fs::write(
        &candidate,
        format!("{with_listener}{DYNAMIC_NEIGHBOR_EXTRA}"),
    )
    .unwrap();
    let candidate = candidate.to_str().unwrap();
    let plan = rbgp_json(
        &lab.grpc_addr,
        &[
            "--json",
            "config",
            "plan",
            lab.candidate_path.to_str().unwrap(),
        ],
    );
    let snapshot = plan["runtime_snapshot_token"].as_str().unwrap();

    let token_error = "grpc_tcp.token_file";
    let apply = [
        "--json",
        "config",
        "apply",
        candidate,
        "--expected-runtime-snapshot-token",
        snapshot,
    ];
    let confirmed = [&apply[..], &["--confirm-id", "no"]].concat();
    for refusals in [1, 2] {
        if refusals == 1 {
            std::fs::remove_file(&token).unwrap();
        } else {
            std::fs::write(&token, "").unwrap();
        }
        for (args, expected) in [
            (&["--json", "config", "diff", candidate][..], token_error),
            (&["--json", "config", "plan", candidate], token_error),
            (&apply, token_error),
            (&confirmed, token_error),
            (&["--json", "config", "rollback", "1"], token_error),
        ] {
            let output = rbgp(&lab.grpc_addr, args);
            assert!(!output.status.success(), "{args:?}: {output:?}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains(expected), "{args:?}: {error}");
        }
        std::fs::write(&lab.config_path, &with_listener).unwrap();
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(daemon.child.id().cast_signed()),
            nix::sys::signal::Signal::SIGHUP,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let refused = |line: &&str| line.contains("\"ERROR\"") && line.contains(token_error);
        while daemon.stderr().lines().filter(refused).count() < refusals {
            assert!(Instant::now() < deadline, "{}", daemon.stderr());
            thread::sleep(Duration::from_millis(50));
        }
        std::fs::write(&lab.config_path, &original).unwrap();
        assert_eq!(lab.effective(), effective);
        assert_eq!(history(), rows);
        lab.assert_no_v3_authority("a refused config must leave no authority");
    }
}

/// The journal never holds a file that cannot start when the transaction
/// begins. If the named file disappears later, the start refuses until it is
/// back.
#[test]
fn boot_revert_with_a_waiting_edit_that_names_a_missing_file() {
    for gone_before in [true, false] {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let lab = lab(temp.path());
        let daemon = lab.spawn("daemon.stderr.log");
        let before = lab.effective();
        let token = lab.accept_listener_with_token_file(&daemon);
        if gone_before {
            std::fs::remove_file(&token).unwrap();
        }
        lab.apply_confirmed(&daemon, "gone", "600");
        if !gone_before {
            std::fs::remove_file(&token).unwrap();
        }
        daemon.sigkill();
        if !gone_before {
            let candidate = std::fs::read(&lab.config_path).unwrap();
            let output = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
                .arg(&lab.config_path)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(lab.locator_path.exists());
            assert_eq!(std::fs::read(&lab.config_path).unwrap(), candidate);
            lab.write_token(&token);
        }
        let _daemon = lab.spawn("restarted.stderr.log");
        lab.assert_no_v3_authority("the start must revert the transaction");
        let file = std::fs::read_to_string(&lab.config_path).unwrap();
        assert_eq!(file.contains("token_file"), !gone_before, "{file}");
        assert_eq!(
            lab.effective()["dynamic_neighbors"],
            before["dynamic_neighbors"]
        );
    }
}

#[test]
fn boot_revert_keeps_a_file_edit_that_waits_for_a_restart() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("first.stderr.log");
    lab.accept_edit_that_waits_for_a_restart(&daemon);
    let mut expected = lab.effective();
    expected["global"]["worker_threads"] = 3.into();

    lab.apply_confirmed(&daemon, "pending-edit", "600");
    daemon.sigkill();
    let _daemon = lab.spawn("second.stderr.log");
    lab.assert_no_v3_authority("boot revert must consume v3 authority");
    // The start that reverts the transaction is also the restart that the
    // edit was waiting for.
    let on_disk = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(on_disk.contains("worker_threads = 3"), "{on_disk}");
    assert_eq!(lab.effective(), expected);
}

#[test]
fn gnmi_set_keeps_a_file_edit_that_waits_for_a_restart() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("daemon.stderr.log");
    lab.accept_edit_that_waits_for_a_restart(&daemon);

    for address in ["203.0.113.1", "203.0.113.2"] {
        lab.gnmi_set(Some(address), None);
        lab.assert_edit_waits(address);
    }
    let neighbors = lab.effective()["neighbors"].clone();
    assert_eq!(neighbors.as_array().map(Vec::len), Some(2), "{neighbors}");

    // The same Set again changes nothing and still succeeds.
    let file = std::fs::read(&lab.config_path).unwrap();
    lab.gnmi_set(Some("203.0.113.1"), None);
    assert_eq!(std::fs::read(&lab.config_path).unwrap(), file);
    lab.restart_takes_only_the_edit(daemon);
}

/// The running neighbor has no `tcp_mss` until a restart. A Set that deletes
/// and recreates the neighbor changes nothing that runs, but it would remove
/// the edit from the file.
#[test]
fn gnmi_set_is_refused_when_it_would_change_only_the_file() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("daemon.stderr.log");
    let recreate = || {
        lab.try_gnmi_set(
            vec![neighbor_path("203.0.113.1", &[])],
            vec![peer_as("203.0.113.1", 65010)],
            None,
        )
    };
    lab.gnmi_set(Some("203.0.113.1"), None);
    // Nothing waits yet, so the same request succeeds.
    recreate().unwrap();
    lab.edit_and_reload(
        &daemon,
        "remote_asn = 65010",
        "remote_asn = 65010\ntcp_mss = 1400",
        "tcp_mss",
    );
    let running = lab.effective();
    assert_eq!(running["neighbors"][0].get("tcp_mss"), None, "{running}");
    let file = std::fs::read(&lab.config_path).unwrap();

    // This Set changes neither the running config nor the file.
    lab.gnmi_set(Some("203.0.113.1"), None);
    let error = recreate().expect_err("the file would keep a field that the Set removes");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error}");
    assert!(error.message().contains("nothing was changed"), "{error}");
    assert_eq!(std::fs::read(&lab.config_path).unwrap(), file);
    assert_eq!(lab.effective(), running);
}

/// A new neighbor with `tcp_mss` is in the accepted file only, until a
/// restart. Deleting it alone is refused. Together with a running change, a
/// Set writes both, and a canceled one restores both.
#[test]
fn gnmi_set_deletes_a_neighbor_that_waits_for_a_restart_only_with_a_running_change() {
    use rustbgpd_api::gnmi_ext::{CommitCancel, CommitRequest, commit::Action};

    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let mut daemon = lab.spawn("daemon.stderr.log");
    let held = || vec![neighbor_path("203.0.113.9", &[])];
    let file = || std::fs::read_to_string(&lab.config_path).unwrap();
    lab.gnmi_set(Some("203.0.113.1"), None);
    lab.edit_and_reload(
        &daemon,
        "[[neighbors]]",
        "[[neighbors]]\naddress = \"203.0.113.9\"\nremote_asn = 65010\ntcp_mss = 1400\n\n\
         [[neighbors]]",
        "tcp_mss",
    );
    // The daemon writes the file itself, so its bytes can be compared below.
    lab.gnmi_set(Some("203.0.113.2"), None);
    let before = (file(), lab.effective());
    assert!(before.0.contains("203.0.113.9"), "{}", before.0);
    assert!(
        !before.1.to_string().contains("203.0.113.9"),
        "{}",
        before.1
    );

    let error = lab
        .try_gnmi_set(held(), Vec::new(), None)
        .expect_err("the neighbor would come back at the restart");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error}");
    assert!(error.message().contains("nothing was changed"), "{error}");
    assert_eq!((file(), lab.effective()), before);

    let assert_both_changed = |context: &str| {
        let (file, running) = (file(), lab.effective().to_string());
        assert!(file.contains("203.0.113.3"), "{context}: {file}");
        assert!(!file.contains("203.0.113.9"), "{context}: {file}");
        assert!(running.contains("203.0.113.3"), "{context}: {running}");
    };
    let commit = Action::Commit(CommitRequest::default());
    lab.try_gnmi_set(
        held(),
        vec![peer_as("203.0.113.3", 65010)],
        Some(("both", commit)),
    )
    .unwrap();
    assert_both_changed("in the confirm window");
    lab.gnmi_set(None, Some(("both", Action::Cancel(CommitCancel {}))));
    assert_eq!((file(), lab.effective()), before, "after the cancel");

    lab.try_gnmi_set(held(), vec![peer_as("203.0.113.3", 65010)], None)
        .unwrap();
    assert_both_changed("after the plain Set");
    let running = lab.effective();
    daemon.child.kill().unwrap();
    daemon.child.wait().unwrap();
    let _daemon = lab.spawn("restarted.stderr.log");
    assert_eq!(lab.effective(), running, "after the restart");
}

/// Both the running config and the accepted file must accept a Set. A refusal
/// by either leaves no trace.
#[test]
fn gnmi_set_refused_by_the_file_or_the_running_config_changes_nothing() {
    use rustbgpd_api::gnmi_ext::{CommitRequest, commit::Action};

    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let base = std::fs::read_to_string(&lab.config_path).unwrap();
    let group = "[peer_groups.rs]\nroute_server_client = true\n";
    std::fs::write(&lab.config_path, base + group).unwrap();
    let daemon = lab.spawn("daemon.stderr.log");
    lab.edit_and_reload(&daemon, "asn = 65001", "asn = 65050", "[global].asn");
    let state = || {
        (
            std::fs::read_to_string(&lab.config_path).unwrap(),
            lab.effective(),
            rbgp_json(&lab.grpc_addr, &["--json", "config", "history"]),
        )
    };
    let before = state();
    let set = |asn, commit| {
        let group = rustbgpd_api::gnmi::typed_value::Value::StringVal("rs".to_string());
        let update = vec![
            peer_as("203.0.113.1", asn),
            set_neighbor("203.0.113.1", "peer-group", group),
        ];
        lab.try_gnmi_set(Vec::new(), update, commit)
    };
    // A route-server client must be eBGP. 65001 is the running ASN, 65050 the
    // one that waits in the file.
    for asn in [65001, 65050] {
        for confirmed in [false, true] {
            let commit = confirmed.then(|| ("no", Action::Commit(CommitRequest::default())));
            let error = set(asn, commit).unwrap_err();
            let reason = format!("local asn {asn}");
            assert!(error.message().contains(&reason), "{error}");
            assert_eq!(state(), before);
            lab.assert_no_v3_authority("a refused Set must leave no authority");
        }
    }
    set(65010, None).unwrap();
    let (file, running, _) = state();
    assert!(file.contains("asn = 65050") && file.contains("203.0.113.1"));
    assert_eq!(running["global"]["asn"], 65001);
}

/// Registry sync removes P before the neighbor-set step can install its
/// replacement. The running group still names P even with no members.
#[test]
fn new_neighbor_catalog_cannot_fill_an_existing_chain_after_partial_reload() {
    for live in [false, true] {
        let policy = PolicyLab::new(64);
        let lab = &policy.lab;
        let rpol = &policy.rpol;
        std::fs::write(
            rpol,
            "policy P { term all { add community 65000:100; accept } }\n",
        )
        .unwrap();
        let base = base_toml(
            lab.journal_path.parent().unwrap(),
            r#"
import_policy_chain = ["P"]
[[dynamic_neighbors]]
prefix = "127.9.4.0/24"
peer_group = "ix-members"
remote_asn = 64601
[[neighbors]]
address = "192.0.2.99"
remote_asn = 64999
"#,
        )
        .replace(
            "listen_port = 0",
            "listen_port = 0\nlisten_addresses = [\"127.0.0.1\"]\nebgp_requires_policy = false",
        );
        let base = format!("config_epoch = 1\n{base}");
        let old = format!("{base}\n[policy]\nrpol_files = [{rpol:?}]\n");
        std::fs::write(&lab.config_path, old).unwrap();
        let daemon = if live {
            policy.start()
        } else {
            lab.spawn("daemon.stderr.log")
        };
        let catalog = r#"
[policy.neighbor_sets.extra]
remote_asns = [64601]
[policy.definitions.P]
default_action = "permit"
[[policy.definitions.P.statements]]
action = "permit"
match_neighbor_set = "extra"
set_community_add = ["65000:200"]
"#;
        // The listener change selects the sequential reload path.
        let file = format!("{base}ttl_security = true\n{catalog}");
        std::fs::write(&lab.config_path, &file).unwrap();
        let reload = lab.reload(&daemon);
        assert_eq!(reload["outcome"], "known_partial", "{reload}");
        assert_eq!(reload["failure_bucket"], "neighbor_set.add", "{reload}");
        let before = lab.effective();
        assert_eq!(
            before["peer_groups"]["ix-members"]["import_policy_chain"][0],
            "P"
        );
        assert!(before["policy"]["definitions"]["P"].is_null());
        assert_eq!(before["policy"]["rpol_files"], serde_json::json!([]));

        let candidate = format!(
            "{base}{catalog}\n[[neighbors]]\naddress = \"127.9.5.64\"\nremote_asn = 65011\nimport_policy_chain = [\"P\"]\n"
        );
        std::fs::write(&lab.candidate_path, candidate).unwrap();
        let path = lab.candidate_path.to_str().unwrap();
        let plan = rbgp(&lab.grpc_addr, &["--json", "config", "plan", path]);
        let reply: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
        let token = reply["runtime_snapshot_token"].as_str().unwrap();
        let apply = rbgp(
            &lab.grpc_addr,
            &[
                "--json",
                "config",
                "apply",
                path,
                "--expected-runtime-snapshot-token",
                token,
            ],
        );
        for output in [plan, apply] {
            assert_eq!(output.status.code(), Some(3), "live={live}: {output:?}");
            let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(reply["status"], "rejected");
            assert!(
                reply["human_text"]
                    .as_str()
                    .unwrap()
                    .contains("policy \"P\" is already referenced"),
                "{reply}"
            );
        }
        assert_eq!(lab.effective(), before);
        assert_eq!(std::fs::read_to_string(&lab.config_path).unwrap(), file);
        if live {
            let rib = rbgp_json(&lab.grpc_addr, &["--json", "rib"]);
            assert!(rib.to_string().contains("65000:100"), "{rib}");
        }
    }
}

/// A reload that applied only in part leaves its other edits in the accepted
/// file. A Set and a cancel keep them there, and none starts to run.
#[test]
fn gnmi_set_after_a_partial_reload_keeps_the_edits_that_do_not_run() {
    use rustbgpd_api::gnmi_ext::{CommitCancel, CommitRequest, commit::Action};

    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let ip_vrf = "[[evpn_ip_vrfs]]\nname = \"tenant-blue\"\nvni = 5000\nrd = \"65000:5000\"\n\
                  route_targets = [\"65000:5000\"]\nlocal_vtep_ip = \"10.0.0.1\"\n\
                  router_mac = \"02:00:00:00:00:01\"\nvrf_device = \"vrf-blue\"\n\
                  l3vxlan_device = \"vni5000\"\ntable_id = 5000\n\n[global.telemetry]\n";
    let start = std::fs::read_to_string(&lab.config_path).unwrap();
    let start = start.replace("[global.telemetry]\n", ip_vrf);
    std::fs::write(&lab.config_path, start).unwrap();
    let daemon = lab.spawn("daemon.stderr.log");
    // A running IP-VRF cannot move to another table.
    let moved = ip_vrf.replace("table_id = 5000", "table_id = 5001");
    lab.edit_and_reload(
        &daemon,
        ip_vrf,
        &format!("honor_graceful_shutdown = true\n\n{moved}"),
        "known_partial",
    );
    let evpn = lab.effective()["evpn_ip_vrfs"].clone();
    let diff = lab.config_answer("diff");
    assert_eq!(
        diff["restart_required"]["evpn_ip_vrfs_changed"], true,
        "a reload refused the other table: {diff}"
    );

    lab.gnmi_set(Some("203.0.113.1"), None);
    let accepted = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(accepted.contains("table_id = 5001"), "{accepted}");
    assert_eq!(lab.effective()["evpn_ip_vrfs"], evpn);
    assert_eq!(lab.config_answer("diff"), diff);

    let commit = Action::Commit(CommitRequest::default());
    lab.gnmi_set(Some("203.0.113.2"), Some(("one", commit)));
    lab.gnmi_set(None, Some(("one", Action::Cancel(CommitCancel {}))));
    assert_eq!(std::fs::read_to_string(&lab.config_path).unwrap(), accepted);
    assert_eq!(lab.config_answer("diff"), diff);
}

#[test]
fn confirmed_gnmi_set_keeps_a_file_edit_that_waits_for_a_restart() {
    use rustbgpd_api::gnmi_ext::{CommitCancel, CommitConfirm, CommitRequest, commit::Action};

    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("daemon.stderr.log");
    lab.accept_edit_that_waits_for_a_restart(&daemon);
    let before = lab.effective();
    let request = || Action::Commit(CommitRequest::default());

    lab.gnmi_set(Some("203.0.113.1"), Some(("first", request())));
    lab.assert_edit_waits("in the confirm window");
    lab.gnmi_set(None, Some(("first", Action::Cancel(CommitCancel {}))));
    lab.assert_edit_waits("after the cancel");
    assert_eq!(lab.effective(), before);

    lab.gnmi_set(Some("203.0.113.1"), Some(("second", request())));
    lab.gnmi_set(None, Some(("second", Action::Confirm(CommitConfirm {}))));
    lab.assert_edit_waits("after the confirm");
    lab.restart_takes_only_the_edit(daemon);
}

#[test]
fn in_process_timeout_auto_revert_consumes_journal() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());

    let mut daemon = lab.spawn("daemon.stderr.log");
    lab.apply_confirmed(&daemon, "timeout-revert", "2");

    // Poll for the auto-revert (2s timer + rollback work).
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let status = rbgp_json(&lab.grpc_addr, &["--json", "config", "status"]);
        match status["confirmation"]["status"].as_str() {
            Some("pending") => {}
            Some("auto_reverted") => break,
            other => panic!("unexpected confirmation status {other:?}: {status}"),
        }
        assert!(
            Instant::now() < deadline,
            "auto-revert did not happen in time\ndaemon stderr:\n{}",
            daemon.stderr()
        );
        daemon.assert_still_running();
        thread::sleep(Duration::from_millis(200));
    }

    lab.assert_no_v3_authority("timeout auto-revert must consume v3 authority");
    let history = rbgp_json(&lab.grpc_addr, &["--json", "config", "history"]);
    assert_eq!(history["entries"][0]["principal"], "");
    assert_eq!(
        history["entries"][1]["principal"],
        "rustbgpd://operator/commit-confirm-test"
    );
    lab.assert_no_v3_residue_eventually("timeout auto-revert must clean v3 residue");
    let on_disk = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(
        !on_disk.contains("192.0.2.0/24"),
        "auto-revert must restore the pre-transaction config:\n{on_disk}"
    );
    daemon.assert_still_running();
}

#[test]
fn real_binary_refuses_v2_authority_untouched_before_candidate_load() {
    // Destructive proof: restoring v2 dispatch mutates/removes the authority;
    // ignoring it boots the candidate. Both break the exact refusal and
    // byte-identical evidence assertions below.
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("prior.stderr.log");
    let effective = rbgp(&lab.grpc_addr, &["config", "effective"]);
    assert!(effective.status.success());
    let prior_path = lab.dir.join("normalized-prior.toml");
    std::fs::write(&prior_path, effective.stdout).unwrap();
    lab.apply_plain(&lab.candidate_path);
    lab.apply_plain(&prior_path);
    let history_dir = lab.journal_path.parent().unwrap().join("config-history");
    let latest = std::fs::read_dir(&history_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("v4-"))
        .max_by_key(|entry| entry.file_name())
        .unwrap();
    let envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(latest.path()).unwrap()).unwrap();
    daemon.sigkill();

    std::fs::copy(&lab.candidate_path, &lab.config_path).unwrap();
    write_v2_pending_authority(&lab, &envelope, "upgrade-v2");
    std::fs::write(&lab.config_path, "invalid candidate = [").unwrap();
    let locator_before = std::fs::read(&lab.locator_path).unwrap();
    let journal_before = std::fs::read(&lab.journal_path).unwrap();
    let candidate_before = std::fs::read(&lab.config_path).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg(&lab.config_path)
        .output()
        .expect("failed to spawn rustbgpd binary");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    for needle in [
        "retired v2 commit-confirm authority",
        "rustbgpd v0.64.0",
        "left untouched",
    ] {
        assert!(stderr.contains(needle), "missing {needle:?}:\n{stderr}");
    }
    assert_eq!(std::fs::read(&lab.locator_path).unwrap(), locator_before);
    assert_eq!(std::fs::read(&lab.journal_path).unwrap(), journal_before);
    assert_eq!(std::fs::read(&lab.config_path).unwrap(), candidate_before);
    assert!(
        std::fs::read_dir(&lab.dir).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("rustbgpd.toml.unconfirmed")),
        "no candidate may be saved aside"
    );
}

#[test]
fn locator_free_retired_journal_refuses_boot_untouched() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    // Any occupant may be pending authority; v0.65 never parses or removes it.
    let retired = "{\"confirm_id\": \"deploy-1\", \"dead";
    std::fs::write(&lab.journal_path, retired).expect("failed to write torn journal");

    let output = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg(&lab.config_path)
        .output()
        .expect("failed to spawn rustbgpd binary");
    assert_eq!(
        output.status.code(),
        Some(1),
        "daemon must refuse to boot on a torn journal"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    for needle in [
        "refusing to boot",
        &*lab.journal_path.to_string_lossy(),
        "rustbgpd v0.64.0",
        "delete it only after proving",
        "left untouched",
    ] {
        assert!(
            stderr.contains(needle),
            "refusal must mention {needle:?}:\n{stderr}"
        );
    }
    // Fail closed: nothing touched.
    assert_eq!(std::fs::read_to_string(&lab.journal_path).unwrap(), retired);
    assert!(
        std::fs::read_to_string(&lab.config_path)
            .unwrap()
            .contains("[peer_groups.ix-members]")
    );
}

/// Red proof: removing v2 provenance, restart deduplication, or the verified
/// v2 restore changes the exact history/receipt assertions and leaves disk or
/// the live dynamic-neighbor roster on the candidate generation.
#[test]
fn v2_history_survives_restart_and_restores_after_source_verification() {
    // End-to-end proof over the real binary: apply a config, restart the daemon
    // (history must survive without a duplicate boot row), then prove a v2 row
    // is verified and restored through the normal transaction path.
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    std::fs::write(
        lab.dir.join("external.rpol"),
        "policy external { term rest { accept } }\n",
    )
    .unwrap();
    let runtime_dir = lab.dir.join("runtime");
    let external = format!(
        "\n[policy]\nrpol_files = [{:?}]\n",
        lab.dir.join("external.rpol").display().to_string()
    );
    let base_extra = format!(
        "{external}\n[[fib_tables]]\nname = \"history-proof\"\ntable_id = 1001\nmetric = 200\nfamilies = [\"ipv4_unicast\"]\n"
    );
    std::fs::write(&lab.config_path, base_toml(&runtime_dir, &base_extra)).unwrap();
    std::fs::write(
        &lab.candidate_path,
        base_toml(
            &runtime_dir,
            &format!(
                "{external}\n[[fib_tables]]\nname = \"history-proof\"\ntable_id = 1001\nmetric = 201\nfamilies = [\"ipv4_unicast\"]\n"
            ),
        ),
    )
    .unwrap();

    let daemon = lab.spawn("first.stderr.log");
    // Plain (unconfirmed) pure-FIB apply while external policy is declared.
    let plan = rbgp_json(
        &lab.grpc_addr,
        &[
            "--json",
            "config",
            "plan",
            lab.candidate_path.to_str().unwrap(),
        ],
    );
    assert_eq!(plan["status"], "committable", "plan: {plan}");
    let token = plan["runtime_snapshot_token"].as_str().unwrap();
    let apply = rbgp_json(
        &lab.grpc_addr,
        &[
            "--json",
            "config",
            "apply",
            lab.candidate_path.to_str().unwrap(),
            "--expected-runtime-snapshot-token",
            token,
        ],
    );
    assert_eq!(apply["status"], "committable", "apply: {apply}");

    // History: boot config + applied candidate, newest first.
    let history = rbgp_json(&lab.grpc_addr, &["--json", "config", "history"]);
    let entries = history["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 2, "boot + apply must be recorded: {history}");
    assert_eq!(
        entries[0]["principal"],
        "rustbgpd://operator/commit-confirm-test"
    );
    assert_eq!(entries[1]["principal"], "");
    assert!(entries.iter().all(|entry| {
        entry["provenance_status"] == "recorded"
            && entry["source_sha256"]
                .as_str()
                .is_some_and(|digest| !digest.is_empty())
    }));
    assert_ne!(
        entries[0]["sha256"], entries[1]["sha256"],
        "distinct configs must have distinct hashes: {history}"
    );
    let expected_history = history.clone();

    // Restart: history survives on disk, and the boot-time re-record of the
    // unchanged running config deduplicates instead of growing history.
    daemon.sigkill();
    let mut daemon = lab.spawn("second.stderr.log");
    let history = rbgp_json(&lab.grpc_addr, &["--json", "config", "history"]);
    assert_eq!(
        history, expected_history,
        "history must survive a restart without duplicate boot entries"
    );

    // Rolling back past the retained history fails cleanly.
    let out_of_range = rbgp(&lab.grpc_addr, &["--json", "config", "rollback", "5"]);
    assert!(
        !out_of_range.status.success(),
        "rollback past history must fail"
    );
    let stderr = String::from_utf8_lossy(&out_of_range.stderr);
    assert!(
        stderr.contains("out of range"),
        "out-of-range rollback must say so:\n{stderr}"
    );
    // ...and must not have changed anything.
    let after_failed = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(
        after_failed.contains("metric = 201"),
        "failed rollback must not touch the config:\n{after_failed}"
    );

    let on_disk = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(
        on_disk.contains("metric = 201"),
        "candidate must still be active before rollback:\n{on_disk}"
    );
    assert!(!lab.journal_path.exists());
    assert!(!lab.locator_path.exists());

    // The retained manifest is verification authority, not adoption authority:
    // changed live external bytes refuse without touching runtime or disk.
    std::fs::write(
        lab.dir.join("external.rpol"),
        "policy external { term rest { reject } }\n",
    )
    .unwrap();
    let changed = rbgp(&lab.grpc_addr, &["--json", "config", "rollback", "1"]);
    assert!(!changed.status.success(), "changed provenance must refuse");
    let changed_error = String::from_utf8_lossy(&changed.stderr);
    assert!(
        changed_error.contains("missing, unreadable, or changed"),
        "{changed_error}"
    );
    assert!(!changed_error.contains(lab.dir.to_string_lossy().as_ref()));
    assert_eq!(std::fs::read_to_string(&lab.config_path).unwrap(), on_disk);
    std::fs::write(
        lab.dir.join("external.rpol"),
        "policy external { term rest { accept } }\n",
    )
    .unwrap();

    let rollback = rbgp_json(&lab.grpc_addr, &["--json", "config", "rollback", "1"]);
    assert!(
        rollback["human_text"]
            .as_str()
            .is_some_and(|text| text.contains("Rolled back to applied config 1")),
        "v2 rollback receipt must name the exact common index: {rollback}"
    );

    // MUTATION PROOF: verified rollback changes durable and live state to the
    // older accepted generation without opening a commit-confirm journal.
    assert!(
        !std::fs::read_to_string(&lab.config_path)
            .unwrap()
            .contains("metric = 201"),
        "verified v2 rollback must persist metric 200"
    );
    let restored = rbgp_json(&lab.grpc_addr, &["--json", "config", "history"]);
    assert_eq!(
        restored["entries"][0]["principal"],
        "rustbgpd://operator/commit-confirm-test"
    );
    assert_eq!(
        restored["entries"].as_array().map(Vec::len),
        Some(3),
        "restoring a non-newest generation must append an accepted receipt"
    );
    assert!(!lab.journal_path.exists());
    assert!(!lab.locator_path.exists());
    daemon.assert_still_running();
}

/// `rbgp doctor --pre-upgrade CONFIG` against the real binary: a pending
/// confirmed transaction turns the upgrade check red with the exact next
/// action and resolves nothing on the operator's behalf; a staged posture
/// change is red without any rewrite; after explicit settlement the same
/// command is green, and the documented sequence continues with the
/// coordinated stop, the inactive check, and the candidate check on the
/// stopped daemon's file. Every green result is dated and never claims a
/// fence.
#[test]
fn doctor_pre_upgrade_stops_on_pending_confirmation_and_passes_after_settlement() {
    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    // Doctor probes the BGP listen port of a reachable daemon, so the lab
    // config must bind a real port rather than `listen_port = 0`.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind an ephemeral port")
        .local_addr()
        .expect("local addr")
        .port();
    for path in [&lab.config_path, &lab.candidate_path] {
        let text = std::fs::read_to_string(path).expect("read lab config");
        let rewritten = text.replace("listen_port = 0", &format!("listen_port = {port}"));
        assert_ne!(rewritten, text, "lab config must declare listen_port = 0");
        // The post-stop strict check requires explicit policy on the dynamic
        // range added by the transaction, even for intentional permit-all.
        let rewritten = rewritten.replace(
            "[peer_groups.ix-members]",
            "[peer_groups.ix-members]\nimport_policy_chain = [\"permit-all\"]\nexport_policy_chain = [\"permit-all\"]",
        );
        let rewritten =
            format!("{rewritten}\n[policy.definitions.permit-all]\ndefault_action = \"permit\"\n");
        std::fs::write(path, rewritten).expect("write lab config");
    }
    let mut daemon = lab.spawn("doctor-pre-upgrade.log");
    wait_until_serving(&lab.grpc_addr, &mut daemon);
    let config = lab.config_path.to_str().expect("utf-8 config path");
    let doctor = |bundle: &str| {
        let output = rbgp(
            &lab.grpc_addr,
            &[
                "--json",
                "doctor",
                "--pre-upgrade",
                config,
                "--output",
                &temp.path().join(bundle).display().to_string(),
            ],
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("doctor output must be JSON: {e}\n{output:?}"));
        (output.status.code(), report)
    };
    let check = |report: &serde_json::Value, name: &str| -> (String, String) {
        let check = report["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|check| check["name"] == name)
            .unwrap_or_else(|| panic!("missing check {name}: {report}"));
        (
            check["status"].as_str().expect("status").to_string(),
            check["detail"].as_str().expect("detail").to_string(),
        )
    };

    // Green observation before any transaction exists.
    let (code, report) = doctor("pre-upgrade-1.tar.gz");
    assert_eq!(code, Some(0), "green pre-upgrade run: {report}");
    assert_eq!(report["pre_upgrade"]["ok"], true, "{report}");
    let start = report["pre_upgrade"]["observation_started_at_unix_seconds"]
        .as_u64()
        .unwrap();
    let end = report["pre_upgrade"]["observed_at_unix_seconds"]
        .as_u64()
        .unwrap();
    assert!(start <= end, "{report}");
    for name in [
        "upgrade.transaction",
        "upgrade.settlement",
        "upgrade.posture",
    ] {
        let (status, detail) = check(&report, name);
        assert_eq!(status, "ok", "{name}: {detail}");
        assert!(
            detail.contains(&format!("from unix {start} through unix {end}")),
            "{name} must identify its observation window: {detail}"
        );
    }

    // A transaction that starts after that observation makes the same
    // command red with the exact next action; doctor resolves nothing.
    lab.apply_confirmed(&daemon, "upgrade-window", "600");
    let on_disk_before = std::fs::read(&lab.config_path).expect("read config");
    let (code, report) = doctor("pre-upgrade-2.tar.gz");
    assert_eq!(code, Some(2), "pending confirmation is red: {report}");
    assert_eq!(report["pre_upgrade"]["ok"], false, "{report}");
    let (status, detail) = check(&report, "upgrade.transaction");
    assert_eq!(status, "fail", "{detail}");
    for fragment in [
        "upgrade-window is pending until unix",
        "rbgp config confirm upgrade-window",
        "rbgp config abort upgrade-window",
        "before the coordinated stop",
    ] {
        assert!(detail.contains(fragment), "missing {fragment:?}: {detail}");
    }
    let status = rbgp_json(&lab.grpc_addr, &["--json", "config", "status"]);
    assert_eq!(
        status["confirmation"]["status"], "pending",
        "doctor must not confirm or abort: {status}"
    );
    assert_eq!(
        std::fs::read(&lab.config_path).expect("read config"),
        on_disk_before,
        "doctor must not rewrite the config"
    );

    // Explicit settlement, then the same command is green again.
    let confirmed = rbgp_json(
        &lab.grpc_addr,
        &["--json", "config", "confirm", "upgrade-window"],
    );
    assert_eq!(
        confirmed["confirmation"]["status"], "confirmed",
        "{confirmed}"
    );
    let (code, report) = doctor("pre-upgrade-3.tar.gz");
    assert_eq!(code, Some(0), "settled transaction is green: {report}");
    let (status, detail) = check(&report, "upgrade.transaction");
    assert_eq!(status, "ok", "{detail}");
    assert!(
        detail.contains("terminal (confirmed)") && detail.contains("not a fence"),
        "{detail}"
    );

    // A staged epoch-2 file against the live epoch-1 daemon is red and
    // names the offline migration without performing it.
    let staged = temp.path().join("staged-epoch2.toml");
    // The confirmed apply materialized the live posture into the file
    // (`config_epoch = 1` plus explicit `false`); stage epoch 2 on top of it.
    let live_file = std::fs::read_to_string(&lab.config_path).expect("read config");
    let staged_text = if live_file.contains("config_epoch = 1") {
        live_file.replace("config_epoch = 1", "config_epoch = 2")
    } else {
        format!("config_epoch = 2\n{live_file}")
    };
    std::fs::write(&staged, staged_text).expect("write staged");
    let staged_bytes = std::fs::read(&staged).expect("read staged");
    let output = rbgp(
        &lab.grpc_addr,
        &[
            "--json",
            "doctor",
            "--pre-upgrade",
            staged.to_str().expect("utf-8"),
            "--output",
            &temp
                .path()
                .join("pre-upgrade-4.tar.gz")
                .display()
                .to_string(),
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("doctor output must be JSON");
    let (status, detail) = check(&report, "upgrade.posture");
    assert_eq!(status, "fail", "{detail}");
    assert!(
        detail.contains("changes the RFC 8212 posture")
            && detail.contains("--migrate-config pin-legacy --offline"),
        "{detail}"
    );
    assert_eq!(std::fs::read(&staged).expect("read staged"), staged_bytes);

    // The documented sequence continues outside doctor: coordinated stop,
    // verify inactive and authority, correct the staged posture, then check
    // the final candidate bytes with the candidate binary.
    let sigterm = Command::new("kill")
        .args(["-TERM", &daemon.child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(sigterm.success(), "kill -TERM failed: {sigterm}");
    let exit = daemon.child.wait().expect("reap rustbgpd");
    assert!(exit.success(), "coordinated stop must exit 0: {exit}");
    assert!(
        matches!(daemon.child.try_wait(), Ok(Some(_))),
        "daemon must be inactive before the candidate check"
    );
    lab.assert_no_v3_authority("post-stop pre-upgrade check");
    let migration = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .args(["--migrate-config", "pin-legacy", "--offline"])
        .arg(&staged)
        .output()
        .expect("restore the staged file's live posture offline");
    assert!(
        migration.status.success(),
        "offline migration failed: {migration:?}"
    );
    let migrated = std::fs::read_to_string(&staged).expect("read migrated candidate");
    assert!(migrated.contains("config_epoch = 1"));
    assert!(migrated.contains("ebgp_requires_policy = false"));
    let candidate_check = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .args(["--check", "--strict"])
        .arg(&staged)
        .output()
        .expect("run candidate --check");
    assert!(
        candidate_check.status.success(),
        "candidate check on the stopped daemon's file failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&candidate_check.stdout),
        String::from_utf8_lossy(&candidate_check.stderr)
    );
    drop(daemon);
}

const MEMBERS_RPOL: &str = "dataset asn-set customers\n\
    policy members {\n\
    \x20   term customers { if route.origin-as in customers { accept } }\n\
    \x20   term rest { reject }\n\
    }\n\
    policy closed { term rest { reject } }\n";

/// A daemon whose global import chain is an `.rpol` policy that reads a
/// dataset, and a BGP peer that announces 203.0.113.0/24. The running policy
/// `members` accepts the route; the candidate's policy `closed` does not.
struct PolicyLab {
    lab: Lab,
    rpol: PathBuf,
    peer: std::net::Ipv4Addr,
    _temp: tempfile::TempDir,
}

impl PolicyLab {
    fn new(case: u8) -> Self {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let lab = lab(temp.path());
        let rpol = lab.dir.join("members.rpol");
        std::fs::write(&rpol, MEMBERS_RPOL).unwrap();
        std::fs::write(lab.dir.join("customers.list"), "64601\n").unwrap();
        let peer = std::net::Ipv4Addr::new(127, 9, 4, case);
        let toml = |chain: &str| {
            let toml = base_toml(
                lab.journal_path.parent().unwrap(),
                &format!(
                    "\n[[neighbors]]\naddress = \"{peer}\"\nremote_asn = 64601\n\
                     families = [\"ipv4_unicast\"]\n\n\
                     [policy]\nrpol_files = [{rpol:?}]\nimport_chain = [\"{chain}\"]\n\n\
                     [policy.datasets.customers]\npath = {:?}\n",
                    lab.dir.join("customers.list"),
                ),
            )
            .replace(
                "listen_port = 0",
                "listen_port = 0\nlisten_addresses = [\"127.0.0.1\"]\n\
                 ebgp_requires_policy = false",
            );
            format!("config_epoch = 1\n{toml}")
        };
        std::fs::write(&lab.config_path, toml("members")).unwrap();
        std::fs::write(&lab.candidate_path, toml("closed")).unwrap();
        Self {
            lab,
            rpol,
            peer,
            _temp: temp,
        }
    }

    /// Start the daemon and the peer, and wait for the route.
    fn start(&self) -> Daemon {
        let daemon = self.lab.spawn("daemon.stderr.log");
        let address = support::bound_bgp_addr(&daemon.stderr()).expect("bound BGP address");
        let peer = self.peer;
        thread::spawn(move || announce_from(peer, address));
        self.wait_for_route(true, "the running policy accepts the route");
        daemon
    }

    fn apply(&self, timeout_seconds: &str) -> Output {
        let candidate = self.lab.candidate_path.to_str().unwrap();
        let plan = rbgp(
            &self.lab.grpc_addr,
            &["--json", "config", "plan", candidate],
        );
        let plan: serde_json::Value = serde_json::from_slice(&plan.stdout)
            .unwrap_or_else(|error| panic!("{error}: {plan:?}"));
        let token = plan["runtime_snapshot_token"].as_str().unwrap();
        #[rustfmt::skip]
        let output = rbgp(&self.lab.grpc_addr, &[
            "--json", "config", "apply", candidate,
            "--expected-runtime-snapshot-token", token,
            "--confirm-id", "policy", "--confirm-timeout", timeout_seconds,
        ]);
        output
    }

    fn apply_closed(&self, timeout_seconds: &str) {
        let output = self.apply(timeout_seconds);
        assert!(output.status.success(), "{output:?}");
        self.wait_for_route(false, "the candidate's policy rejects the route");
    }

    fn wait_for_route(&self, present: bool, context: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let rib = rbgp(&self.lab.grpc_addr, &["--json", "rib"]);
            assert!(rib.status.success(), "{context}: {rib:?}");
            let found = String::from_utf8_lossy(&rib.stdout).contains("203.0.113.0");
            if found == present {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{context}: {rib:?}\n{:?}",
                rbgp(&self.lab.grpc_addr, &["--json", "config", "status"])
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

/// A BGP peer at `local` that announces one route, and announces it again for
/// each ROUTE-REFRESH, until the daemon closes the connection.
fn announce_from(local: std::net::Ipv4Addr, daemon: std::net::SocketAddr) {
    use rustbgpd_wire::capability::{Afi, Capability, Safi};
    use rustbgpd_wire::message::{Message, decode_message, encode_message};
    use rustbgpd_wire::update::{Ipv4UnicastMode, UpdateMessage};
    use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4NlriEntry, Ipv4Prefix, Origin, PathAttribute};
    use std::io::{Read as _, Write as _};

    let socket = nix::sys::socket::socket(
        nix::sys::socket::AddressFamily::Inet,
        nix::sys::socket::SockType::Stream,
        nix::sys::socket::SockFlag::SOCK_CLOEXEC,
        None,
    )
    .unwrap();
    let source = nix::sys::socket::SockaddrIn::from(std::net::SocketAddrV4::new(local, 0));
    nix::sys::socket::bind(std::os::fd::AsRawFd::as_raw_fd(&socket), &source).unwrap();
    let std::net::SocketAddr::V4(daemon) = daemon else {
        panic!("IPv4 listener expected");
    };
    nix::sys::socket::connect(
        std::os::fd::AsRawFd::as_raw_fd(&socket),
        &nix::sys::socket::SockaddrIn::from(daemon),
    )
    .unwrap();
    let mut stream = std::net::TcpStream::from(socket);
    let mut reader = stream.try_clone().unwrap();

    let update = Message::Update(UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(std::net::Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![64601])],
            }),
            PathAttribute::NextHop(std::net::Ipv4Addr::new(10, 9, 4, 1)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    ));
    let open = Message::Open(rustbgpd_wire::open::OpenMessage {
        version: 4,
        my_as: 64601,
        hold_time: 180,
        bgp_identifier: std::net::Ipv4Addr::new(240, 9, 4, 1),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: 64601 },
            Capability::RouteRefresh,
        ],
    });
    let mut send = |message: &Message| stream.write_all(&encode_message(message).unwrap()).is_ok();
    send(&open);
    let mut established = false;
    let mut header = [0; 19];
    while reader.read_exact(&mut header).is_ok() {
        let mut frame = header.to_vec();
        frame.resize(usize::from(u16::from_be_bytes([header[16], header[17]])), 0);
        if reader.read_exact(&mut frame[19..]).is_err() {
            return;
        }
        match decode_message(&mut bytes::Bytes::from(frame), 4096) {
            Ok(Message::Open(_)) => {
                send(&Message::Keepalive);
            }
            Ok(Message::Keepalive) if !established => {
                established = true;
                send(&update);
            }
            Ok(Message::RouteRefresh(_)) => {
                send(&update);
            }
            _ => {}
        }
    }
}

/// An abort or a timeout brings back the policy that ran before, whatever
/// happened to its file since. The undo reads no policy file.
#[test]
fn undo_restores_the_rpol_policy_that_ran_before() {
    let cases = [
        ("unchanged", true, false),
        ("unchanged", false, false),
        ("changed", true, false),
        ("deleted", false, false),
        ("changed", false, true),
        ("deleted", true, true),
    ];
    thread::scope(|scope| {
        for (index, (file, abort, waiting_edit)) in cases.into_iter().enumerate() {
            scope.spawn(move || {
                let case = format!("file {file}, abort {abort}, waiting edit {waiting_edit}");
                let policy = PolicyLab::new(u8::try_from(index).unwrap() + 1);
                let lab = &policy.lab;
                let daemon = policy.start();
                if waiting_edit {
                    lab.accept_edit_that_waits_for_a_restart(&daemon);
                }
                let before = lab.effective();
                policy.apply_closed(if abort { "600" } else { "3" });
                match file {
                    "changed" => std::fs::write(
                        &policy.rpol,
                        MEMBERS_RPOL.replace("{ accept }", "{ reject }"),
                    )
                    .unwrap(),
                    "deleted" => std::fs::remove_file(&policy.rpol).unwrap(),
                    _ => {}
                }
                if abort {
                    let abort = rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "policy"]);
                    assert_eq!(
                        abort["confirmation"]["status"], "aborted",
                        "{case}: {abort}"
                    );
                } else {
                    lab.wait_for_auto_revert();
                }
                policy.wait_for_route(true, &case);
                assert_eq!(lab.effective(), before, "{case}");
                lab.assert_no_v3_authority(&case);
                if waiting_edit {
                    // The comparison with the config file reads the policy.
                    std::fs::write(&policy.rpol, MEMBERS_RPOL).unwrap();
                    lab.assert_edit_waits(&case);
                }
                if file == "unchanged" {
                    // The next transaction and its undo work too.
                    policy.apply_closed("600");
                    rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "policy"]);
                    policy.wait_for_route(true, &case);
                }
            });
        }
    });
}

fn effective_trial(case: u8, timeout: &str) -> (PolicyLab, Daemon) {
    let policy = PolicyLab::new(case);
    let lab = &policy.lab;
    let base = std::fs::read_to_string(&lab.config_path).unwrap().replace(
        "[[neighbors]]",
        "[peer_groups.edge]\nhold_time = 48\n[[neighbors]]\npeer_group = \"edge\"",
    );
    std::fs::write(&lab.config_path, base).unwrap();
    let daemon = policy.start();
    let effective = rbgp(&lab.grpc_addr, &["config", "effective"]);
    assert!(effective.status.success());
    std::fs::write(&lab.candidate_path, effective.stdout).unwrap();
    let applied = policy.apply(timeout);
    assert!(applied.status.success(), "{applied:?}");
    let text = std::fs::read_to_string(&lab.config_path).unwrap();
    let saved: toml::Value = toml::from_str(&text).unwrap();
    assert_eq!(saved["neighbors"][0]["hold_time"].as_integer(), Some(48));
    (policy, daemon)
}

fn check_original_session(policy: &PolicyLab) {
    let peer = policy.peer.to_string();
    let state = rbgp_json(&policy.lab.grpc_addr, &["--json", "neighbor", &peer]);
    assert_eq!(state["state"], "Established", "{state}");
    assert_eq!(state["flap_count"], 0);
    policy.wait_for_route(true, "the original peer announced only once");
}

fn check_inheritance_restored(lab: &Lab) {
    let text = std::fs::read_to_string(&lab.config_path).unwrap();
    let saved: toml::Value = toml::from_str(&text).unwrap();
    assert!(saved["neighbors"][0].get("hold_time").is_none());
    std::fs::write(
        &lab.candidate_path,
        text.replace("hold_time = 48", "hold_time = 60"),
    )
    .unwrap();
    lab.apply_plain(&lab.candidate_path);
    assert_eq!(lab.effective()["neighbors"][0]["hold_time"], 60);
}

#[test]
fn effective_roundtrip_abort_preserves_the_session_and_restores_inheritance() {
    let (policy, _daemon) = effective_trial(41, "600");
    rbgp_json(
        &policy.lab.grpc_addr,
        &["--json", "config", "abort", "policy"],
    );
    check_original_session(&policy);
    check_inheritance_restored(&policy.lab);
}

#[test]
fn effective_roundtrip_timeout_preserves_the_session_and_restores_inheritance() {
    let (policy, _daemon) = effective_trial(42, "3");
    policy.lab.wait_for_auto_revert();
    check_original_session(&policy);
    check_inheritance_restored(&policy.lab);
}

#[test]
fn effective_roundtrip_restart_restores_inheritance() {
    let (policy, daemon) = effective_trial(43, "600");
    let peer = policy.peer.to_string();
    let state = rbgp_json(&policy.lab.grpc_addr, &["--json", "neighbor", &peer]);
    daemon.sigkill();
    let _restart = policy.lab.spawn("restarted.log");
    check_inheritance_restored(&policy.lab);
    assert_eq!(state["state"], "Established", "session before restart");
}

#[test]
fn effective_roundtrip_confirm_pins_the_member_against_later_group_edits() {
    let (policy, _daemon) = effective_trial(44, "600");
    let lab = &policy.lab;
    rbgp_json(&lab.grpc_addr, &["--json", "config", "confirm", "policy"]);
    check_original_session(&policy);
    let text = std::fs::read_to_string(&lab.config_path).unwrap();
    let mut saved: toml::Value = toml::from_str(&text).unwrap();
    saved["peer_groups"]["edge"]["hold_time"] = 60.into();
    std::fs::write(&lab.candidate_path, toml::to_string(&saved).unwrap()).unwrap();
    lab.apply_plain(&lab.candidate_path);
    assert_eq!(lab.effective()["neighbors"][0]["hold_time"], 48);
    check_original_session(&policy);
}

#[test]
fn effective_roundtrip_reload_and_both_diffs_keep_the_session() {
    let policy = PolicyLab::new(45);
    let lab = &policy.lab;
    let daemon = policy.start();
    let base = std::fs::read_to_string(&lab.config_path).unwrap();
    let effective = rbgp(&lab.grpc_addr, &["config", "effective"]);
    let text = String::from_utf8(effective.stdout).unwrap();
    std::fs::write(&lab.candidate_path, &text).unwrap();
    let path = lab.candidate_path.to_str().unwrap();
    let online = rbgp(&lab.grpc_addr, &["config", "diff", path]);
    let local = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .args(["--diff", path])
        .arg(&lab.config_path)
        .output()
        .unwrap();
    lab.edit_and_reload(&daemon, &base, &text, "complete");
    check_original_session(&policy);
    for output in [online, local] {
        let diff = String::from_utf8(output.stdout).unwrap();
        assert!(
            diff.contains("hold_time: (unset) → 90  [configuration only]"),
            "{diff}"
        );
        assert!(diff.contains("no session resets expected"), "{diff}");
    }
}

/// A GTSM edit of another neighbor makes a reload take its steps one by one.
#[test]
fn a_stepwise_reload_saves_an_override_that_later_group_edits_leave_alone() {
    let policy = PolicyLab::new(46);
    let lab = &policy.lab;
    let base = std::fs::read_to_string(&lab.config_path).unwrap();
    let text = |group: u32, own: &str, hops: u32| {
        let member = format!(
            "[peer_groups.edge]\nhold_time = {group}\n[[neighbors]]\npeer_group = \"edge\"\n{own}"
        );
        let other = format!(
            "\n[[neighbors]]\naddress = \"192.0.2.99\"\nremote_asn = 64999\nttl_security = true\nttl_security_hops = {hops}\n"
        );
        base.replace("[[neighbors]]\n", &member) + &other
    };
    std::fs::write(&lab.config_path, text(48, "", 1)).unwrap();
    let daemon = policy.start();
    let peer = policy.peer.to_string();
    // The other neighbor counts as one reset each time.
    let reload = |text: &str, hold_time: u32, resets: &str| {
        std::fs::write(&lab.candidate_path, text).unwrap();
        let path = lab.candidate_path.to_str().unwrap();
        let diff = rbgp(&lab.grpc_addr, &["config", "diff", path]);
        let diff = String::from_utf8(diff.stdout).unwrap();
        assert!(diff.contains(resets), "{diff}");
        let running = std::fs::read_to_string(&lab.config_path).unwrap();
        lab.edit_and_reload(&daemon, &running, text, "complete");
        // A rebuilt neighbor goes to the end of the running config.
        let effective = lab.effective();
        let neighbors = effective["neighbors"].as_array().unwrap();
        let own = neighbors.iter().find(|row| row["address"] == peer);
        assert_eq!(own.unwrap()["hold_time"], hold_time);
        rbgp_json(&lab.grpc_addr, &["--json", "neighbor", &peer])["flap_count"].clone()
    };
    let own = "hold_time = 48\n";
    assert_eq!(reload(&text(48, own, 2), 48, "1 session will reset"), 0);
    assert_eq!(reload(&text(60, own, 3), 48, "1 session will reset"), 0);
    policy.wait_for_route(true, "the original peer announced only once");
    assert_ne!(reload(&text(60, "", 4), 60, "2 sessions will reset"), 0);
    assert!(daemon.stderr().contains("sequential without generation"));
}

/// An edit that a transaction can make in place keeps the session on every
/// path of the transaction. The plan says so, and names the reset of any other.
#[test]
fn an_edit_in_place_keeps_the_session_through_a_transaction() {
    let policy = PolicyLab::new(40);
    let lab = &policy.lab;
    let running = std::fs::read_to_string(&lab.config_path).unwrap();
    let label = |edit: &str| {
        let edited = running.replace(
            "remote_asn = 64601\n",
            &format!("remote_asn = 64601\n{edit}"),
        );
        assert_ne!(edited, running);
        std::fs::write(&lab.candidate_path, edited).unwrap();
    };
    let _daemon = policy.start();
    let peer = policy.peer.to_string();
    let neighbor = || rbgp_json(&lab.grpc_addr, &["--json", "neighbor", &peer]);
    let check = |context: &str, description: &str| {
        let now = neighbor();
        assert_eq!(now["state"], "Established", "{context}: {now}");
        assert_eq!(now["flap_count"], 0, "{context}: {now}");
        assert_eq!(now["description"], description, "{context}: {now}");
        policy.wait_for_route(true, context);
    };
    check("start", &peer);

    let plan = || {
        let candidate = lab.candidate_path.to_str().unwrap();
        let plan = rbgp(&lab.grpc_addr, &["config", "plan", candidate]);
        String::from_utf8_lossy(&plan.stdout).into_owned()
    };
    const RESET: &str = "effective neighbor session reshape";
    label("max_prefixes = 200\n");
    let limit = plan();
    assert!(limit.contains(RESET), "{limit}");
    assert!(limit.contains("1 session will reset"), "{limit}");

    label("description = \"rack 1\"\n");
    let labeled = plan();
    lab.apply_plain(&lab.candidate_path);
    check("apply", "rack 1");
    assert!(!labeled.contains(RESET), "{labeled}");
    assert!(labeled.contains("no session resets expected"), "{labeled}");

    label(
        "description = \"rack 2\"\nlog_level = \"debug\"\nadmin_down_reason = \"moved\"\n\
         gr_eor_grace_time = 60\ngr_peer_restart_time_max = 80\ngr_stale_routes_time = 200\n\
         local_ipv6_nexthop = \"2001:db8::1\"\nremove_private_as = \"all\"\n",
    );
    assert!(policy.apply("600").status.success());
    check("confirmed apply", "rack 2");
    rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "policy"]);
    check("abort", "rack 1");

    assert!(policy.apply("3").status.success());
    check("confirmed apply before the timeout", "rack 2");
    lab.wait_for_auto_revert();
    check("timeout", "rack 1");

    assert!(policy.apply("600").status.success());
    rbgp_json(&lab.grpc_addr, &["--json", "config", "confirm", "policy"]);
    check("confirm", "rack 2");
}

/// While a transaction waits for its confirmation, a reload of a changed
/// policy or dataset file is refused. The undo still brings back the policy
/// and the dataset that ran before, and the next reload loads the changed file.
#[test]
fn undo_after_a_refused_reload_of_a_policy_input() {
    let changed_policy = MEMBERS_RPOL.replace("{ accept }", "{ reject }");
    for (case, file, changed) in [
        (11, "members.rpol", changed_policy.as_str()),
        (15, "customers.list", "64999\n"),
    ] {
        let policy = PolicyLab::new(case);
        let lab = &policy.lab;
        let daemon = policy.start();
        policy.apply_closed("600");
        std::fs::write(lab.dir.join(file), changed).unwrap();
        let reload = || {
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(daemon.child.id().cast_signed()),
                nix::sys::signal::Signal::SIGHUP,
            )
            .unwrap();
        };
        reload();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let output = rbgp(&lab.grpc_addr, &["--json", "config", "last-reload"]);
            if String::from_utf8_lossy(&output.stdout).contains("rejected_no_effect") {
                break;
            }
            assert!(Instant::now() < deadline, "{file}: {output:?}");
            thread::sleep(Duration::from_millis(50));
        }
        rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "policy"]);
        policy.wait_for_route(true, &format!("{file}: the undo restores what ran before"));
        reload();
        policy.wait_for_route(false, &format!("{file}: the reload loads the changed file"));
    }
}

/// A transaction that changes only `[[fib_tables]]` has its own executor. The
/// daemon has no peer here, so it installs no route. The undo brings back even
/// the only table: the FIB reconciler still runs.
#[test]
fn undo_of_a_fib_table_change_with_policy_files() {
    let policy = PolicyLab::new(14);
    let lab = &policy.lab;
    let base = std::fs::read_to_string(&lab.config_path).unwrap();
    let with_table = |max_routes| {
        format!(
            "{base}\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n\
             families = [\"ipv4_unicast\"]\nmax_routes = {max_routes}\n"
        )
    };
    std::fs::write(&lab.config_path, with_table(10)).unwrap();
    let _daemon = lab.spawn("daemon.stderr.log");
    let before = lab.effective();
    for candidate in [with_table(20), base.clone()] {
        std::fs::write(&lab.candidate_path, candidate).unwrap();
        for (timeout, abort) in [("600", true), ("2", false)] {
            let output = policy.apply(timeout);
            assert!(output.status.success(), "{output:?}");
            if abort {
                assert_ne!(lab.effective(), before);
                rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "policy"]);
            } else {
                lab.wait_for_auto_revert();
            }
            assert_eq!(lab.effective(), before);
            lab.assert_no_v3_authority("undone");
        }
    }
}

/// A transaction cannot change which policy files are loaded, so no undo has
/// to load one.
#[test]
fn a_transaction_that_changes_the_policy_files_is_refused() {
    let policy = PolicyLab::new(12);
    let lab = &policy.lab;
    let _daemon = policy.start();
    let added = lab.dir.join("added.rpol");
    std::fs::write(&added, "policy added { term rest { reject } }\n").unwrap();
    let candidate = std::fs::read_to_string(&lab.candidate_path).unwrap();
    std::fs::write(
        &lab.candidate_path,
        candidate
            .replace("rpol_files = [", &format!("rpol_files = [{added:?}, "))
            .replace("[\"closed\"]", "[\"added\"]"),
    )
    .unwrap();
    let file = std::fs::read(&lab.config_path).unwrap();
    let output = policy.apply("600");
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(answer["status"], "rejected", "{answer}");
    assert!(
        answer["human_text"]
            .as_str()
            .unwrap()
            .contains("[policy] external inputs"),
        "{answer}"
    );
    assert_eq!(std::fs::read(&lab.config_path).unwrap(), file);
    lab.assert_no_v3_authority("refused transaction");
    policy.wait_for_route(true, "the running policy stays");
}

/// A confirmed transaction keeps its policy, also after a restart.
#[test]
fn confirm_keeps_the_new_rpol_policy() {
    let policy = PolicyLab::new(13);
    let lab = &policy.lab;
    let daemon = policy.start();
    policy.apply_closed("600");
    rbgp_json(&lab.grpc_addr, &["--json", "config", "confirm", "policy"]);
    lab.assert_no_v3_authority("confirmed");
    drop(daemon);
    let _daemon = lab.spawn("second.stderr.log");
    assert_eq!(
        lab.effective()["policy"]["import_chain"],
        serde_json::json!(["closed"])
    );
}

/// A config whose `.rpol` file imports a module, and a dataset. All of them
/// are reached through the symlink `current`, as in a release directory.
struct SourcesLab {
    lab: Lab,
    _temp: tempfile::TempDir,
}

impl SourcesLab {
    /// `change` turns the config into the candidate.
    fn new(change: impl Fn(&str) -> String) -> Self {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let lab = lab(&std::fs::canonicalize(temp.path()).unwrap());
        for release in ["v1", "v2"] {
            let release = lab.dir.join(release);
            std::fs::create_dir(&release).unwrap();
            std::fs::write(release.join("main.rpol"), "import \"module.rpol\"\n").unwrap();
            std::fs::write(release.join("module.rpol"), MEMBERS_RPOL).unwrap();
            std::fs::write(release.join("customers.list"), "64601\n").unwrap();
        }
        std::os::unix::fs::symlink("v1", lab.dir.join("current")).unwrap();
        let toml = std::fs::read_to_string(&lab.config_path).unwrap()
            + "\n[policy]\nrpol_files = [\"current/main.rpol\"]\n\n\
               [policy.datasets.customers]\npath = \"current/customers.list\"\n\n\
               [[fib_tables]]\nname = \"edge\"\ntable_id = 1001\nmetric = 200\n\
               families = [\"ipv4_unicast\"]\n";
        std::fs::write(&lab.config_path, &toml).unwrap();
        std::fs::write(&lab.candidate_path, change(&toml)).unwrap();
        Self { lab, _temp: temp }
    }

    /// Point `current` at another release.
    fn move_to(&self, release: &str) {
        let next = self.lab.dir.join("next");
        std::os::unix::fs::symlink(release, &next).unwrap();
        std::fs::rename(&next, self.lab.dir.join("current")).unwrap();
    }

    fn apply(&self, confirm: &[&str]) -> Output {
        let candidate = self.lab.candidate_path.to_str().unwrap();
        let plan = rbgp_json(
            &self.lab.grpc_addr,
            &["--json", "config", "plan", candidate],
        );
        let token = plan["runtime_snapshot_token"].as_str().unwrap();
        let mut args = vec!["--json", "config", "apply", candidate];
        args.extend(["--expected-runtime-snapshot-token", token]);
        args.extend(confirm);
        rbgp(&self.lab.grpc_addr, &args)
    }

    /// Start the daemon and return why it refuses.
    fn refusal(&self) -> String {
        let mut refused =
            Daemon::spawn(&self.lab.config_path, self.lab.dir.join("refused.log"), &[]);
        let exit = refused.wait_for_exit();
        assert_eq!(exit.code(), Some(1), "{}", refused.stderr());
        refused.stderr()
    }
}

/// A start that ends the confirm window needs the accepted policy files and
/// datasets, so a confirmed transaction does not begin with other ones.
#[test]
fn a_confirmed_fib_change_needs_the_accepted_policy_files() {
    const CONFIRM: [&str; 4] = ["--confirm-id", "fib", "--confirm-timeout", "600"];

    let sources = SourcesLab::new(|toml| toml.replace("metric = 200", "metric = 201"));
    let lab = &sources.lab;
    let dataset = lab.dir.join("v1/customers.list");
    let daemon = lab.spawn("first.stderr.log");
    let file = std::fs::read_to_string(&lab.config_path).unwrap();
    let refused = |context: &str, first: &str| {
        let output = sources.apply(&CONFIRM);
        assert_eq!(output.status.code(), Some(1), "{context}: {output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("a restart could not undo") && error.contains(first),
            "{context}: {error}"
        );
        assert_eq!(std::fs::read_to_string(&lab.config_path).unwrap(), file);
        lab.assert_no_v3_authority(context);
        lab.assert_no_v3_residue_eventually(context);
    };
    std::fs::write(&dataset, "64602\n").unwrap();
    refused("edited dataset", "v1/customers.list");
    std::fs::write(&dataset, "64601\n").unwrap();
    sources.move_to("v2");
    refused("moved symlink", "v2/main.rpol");

    // A reload accepts the files of the other release.
    lab.edit_and_reload(&daemon, "metric = 200", "metric = 200 # v2", "complete");
    let output = sources.apply(&CONFIRM);
    assert!(output.status.success(), "{output:?}");
    daemon.sigkill();

    // The journaled config needs the accepted files as well.
    let dataset = lab.dir.join("v2/customers.list");
    std::fs::write(&dataset, "64602\n").unwrap();
    let refusal = sources.refusal();
    let first = format!("{dataset:?} is the first file that differs");
    assert!(refusal.contains(&first), "{refusal}");
    assert!(lab.locator_path.exists());
    std::fs::write(&dataset, "64601\n").unwrap();
    let _daemon = lab.spawn("second.stderr.log");
    lab.assert_no_v3_authority("the start must revert the transaction");
    assert_eq!(lab.effective()["fib_tables"][0]["metric"], 200);

    // Without a confirm window there is nothing to undo at a start.
    let file = std::fs::read_to_string(&lab.config_path).unwrap();
    let candidate = file.replace("metric = 200", "metric = 201");
    std::fs::write(&lab.candidate_path, candidate).unwrap();
    std::fs::write(&dataset, "64602\n").unwrap();
    let output = sources.apply(&[]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(lab.effective()["fib_tables"][0]["metric"], 201);
}

/// The daemon is killed after an abort wrote the running config and before the
/// abort ended. The next start takes that config only with its policy files.
#[cfg(debug_assertions)]
#[test]
fn a_start_after_an_interrupted_undo_needs_the_accepted_policy_files() {
    const VERSION: &str = "version=settlement-control-v1";

    let sources = SourcesLab::new(|toml| format!("{toml}{DYNAMIC_NEIGHBOR_EXTRA}"));
    let lab = &sources.lab;
    let control = lab.dir.join("control");
    std::fs::create_dir(&control).unwrap();
    std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o700)).unwrap();
    let write = |name: &str, body: String| {
        let temporary = control.join("temporary");
        std::fs::write(&temporary, body).unwrap();
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&temporary, control.join(name)).unwrap();
    };
    write(
        "settings.v1",
        format!("{VERSION}\nbudget_ms=60000\ngrace_ms=5000\n"),
    );
    let stderr_path = lab.dir.join("first.stderr.log");
    let stderr = File::create(&stderr_path).unwrap();
    let mut daemon = Daemon {
        child: Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
            .arg(&lab.config_path)
            .env("RUSTBGPD_TEST_SETTLEMENT_CONTROL_DIR", &control)
            .stdout(Stdio::from(stderr.try_clone().unwrap()))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap(),
        stderr_path,
    };
    wait_until_serving(&lab.grpc_addr, &mut daemon);
    let before = lab.effective();
    let token = lab.accept_listener_with_token_file(&daemon);
    lab.apply_confirmed(&daemon, "undo", "600");
    // The accepted config no longer loads, so the abort writes the running one.
    std::fs::remove_file(&token).unwrap();
    write(
        "arm.v1",
        format!(
            "{VERSION}\nnonce=00000000000000000000000000002901\n\
             checkpoint=staged_commit_before_publish\naction=drop_ack\n"
        ),
    );
    let mut abort = Command::new(support::rbgp_binary())
        .args(["--addr", &lab.grpc_addr, "config", "abort", "undo"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let config = || std::fs::read_to_string(&lab.config_path).unwrap();
    while config().contains("192.0.2.0/24") {
        assert!(Instant::now() < deadline, "{}", daemon.stderr());
        thread::sleep(Duration::from_millis(5));
    }
    daemon.sigkill();
    abort.wait().unwrap();
    assert!(lab.locator_path.exists());
    assert!(!config().contains("token_file"));

    let state = || {
        [
            &lab.config_path,
            &lab.locator_path,
            &lab.raw_path,
            &lab.metadata_path,
        ]
        .map(|path| std::fs::read(path).unwrap())
    };
    let written = state();
    for name in ["main.rpol", "module.rpol", "customers.list"] {
        let source = lab.dir.join("v1").join(name);
        let original = std::fs::read_to_string(&source).unwrap();
        std::fs::write(&source, format!("# edited\n{original}")).unwrap();
        let refusal = sources.refusal();
        let first = format!("{source:?} is the first file that differs");
        assert!(refusal.contains(&first), "{name}: {refusal}");
        std::fs::remove_file(&source).unwrap();
        let refusal = sources.refusal();
        assert!(refusal.contains(name), "{name}: {refusal}");
        assert!(state() == written, "{name}: a refused start wrote a file");
        std::fs::write(&source, original).unwrap();
    }

    let _daemon = lab.spawn("second.stderr.log");
    assert_eq!(lab.effective(), before);
    assert_eq!(std::fs::read(&lab.config_path).unwrap(), written[0]);
    lab.assert_no_v3_authority("the start must finish the undo");
}

/// A first route-reflector client is in the running config after the reload,
/// but reflection starts at a restart: no document that keeps the client takes
/// the entry out of `last-reload`.
#[test]
fn a_waiting_derived_cluster_id_stays_in_last_reload() {
    const WAITS: &str = "[global].cluster_id (derived)";
    let temp = tempfile::tempdir().unwrap();
    let lab = lab(temp.path());
    let plain = format!(
        "{}\n[[neighbors]]\naddress = \"192.0.2.9\"\nremote_asn = 65001\ndescription = \"one\"\n",
        std::fs::read_to_string(&lab.config_path).unwrap()
    );
    std::fs::write(&lab.config_path, &plain).unwrap();
    let daemon = lab.spawn("daemon.stderr.log");
    lab.edit_and_reload(
        &daemon,
        "description = \"one\"",
        "description = \"one\"\nroute_reflector_client = true",
        WAITS,
    );
    let client = std::fs::read_to_string(&lab.config_path).unwrap();
    let candidate = lab.candidate_path.to_str().unwrap();
    let apply = |document: &str, extra: &[&str]| {
        std::fs::write(&lab.candidate_path, document).unwrap();
        let output = lab.apply_with(candidate, extra);
        assert!(output.status.success(), "{output:?}");
    };

    apply(&client.replace("\"one\"", "\"two\""), &[]);
    assert_eq!(lab.waiting_fields(), [WAITS], "after an apply");

    let confirm = ["--confirm-id", "third", "--confirm-timeout", "600"];
    apply(&client.replace("\"one\"", "\"three\""), &confirm);
    assert_eq!(lab.waiting_fields(), [WAITS], "in the confirm window");
    rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "third"]);
    assert_eq!(lab.waiting_fields(), [WAITS], "after the abort");

    apply(&plain, &[]);
    assert!(lab.waiting_fields().is_empty(), "without the client");
}

/// A reload that runs has no record yet. Until it has one, `last-reload` must
/// not list an edit again that a transaction took out of the file.
#[test]
fn a_running_reload_does_not_list_a_removed_edit_again() {
    use std::io::{Read as _, Write as _};

    const DERIVED: &str = "[global].cluster_id (derived)";
    const THREADS: &str = "[global].worker_threads";
    let temp = tempfile::tempdir().unwrap();
    let lab = lab(temp.path());
    let plain = format!(
        "{}\n[[neighbors]]\naddress = \"192.0.2.9\"\nremote_asn = 65001\n",
        std::fs::read_to_string(&lab.config_path).unwrap()
    );
    std::fs::write(&lab.config_path, &plain).unwrap();

    // Every reload stops after it read the file, until it gets a byte.
    let hold = temp.path().join("read.sock");
    let listener = std::os::unix::net::UnixListener::bind(&hold).unwrap();
    let (arrive, arrived) = std::sync::mpsc::channel();
    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            stream.read_exact(&mut [0]).unwrap();
            if arrive.send(stream).is_err() {
                break;
            }
        }
    });
    let daemon = lab.spawn_with_env(
        "daemon.stderr.log",
        &[("RUSTBGPD_TEST_SIGHUP_READ_HOLD", &hold)],
    );
    let reload = |while_held: Option<&[&str]>| {
        lab.reload_with(&daemon, || {
            let mut stream = arrived.recv_timeout(Duration::from_secs(30)).unwrap();
            if let Some(waiting) = while_held {
                assert_eq!(lab.waiting_fields(), waiting, "while the reload runs");
            }
            stream.write_all(&[1]).unwrap();
        })
    };

    let client = format!("{plain}route_reflector_client = true\n");
    let both = client.replace("listen_port = 0", "listen_port = 0\nworker_threads = 3");
    std::fs::write(&lab.config_path, &both).unwrap();
    assert_eq!(reload(None)["outcome"], "complete");
    assert_eq!(lab.waiting_fields(), [DERIVED, THREADS]);

    // The document keeps the client, so only the other edit goes.
    std::fs::write(&lab.candidate_path, &client).unwrap();
    let applied = lab.apply_with(lab.candidate_path.to_str().unwrap(), &[]);
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(lab.waiting_fields(), [DERIVED]);

    // A reload that fails before it compares the file lists nothing.
    let written = std::fs::read_to_string(&lab.config_path).unwrap();
    std::fs::write(&lab.config_path, "not a config").unwrap();
    let failed = reload(Some(&[DERIVED]));
    assert_eq!(failed["outcome"], "rejected_no_effect", "{failed}");
    assert_eq!(lab.waiting_fields(), [""; 0]);

    std::fs::write(&lab.config_path, written).unwrap();
    assert_eq!(reload(Some(&[]))["outcome"], "complete");
    assert_eq!(lab.waiting_fields(), [DERIVED]);
}

/// The token of a plan stands for the accepted config file too: after a SIGHUP
/// that accepts an edit, the apply must not remove what the plan did not name.
#[test]
fn an_edit_accepted_after_the_plan_needs_a_new_plan() {
    let temp = tempfile::tempdir().unwrap();
    let lab = lab(temp.path());
    let plain = std::fs::read_to_string(&lab.config_path).unwrap();
    let candidate = lab.candidate_path.to_str().unwrap();
    let daemon = lab.spawn("daemon.stderr.log");
    let plan = || {
        let answer = rbgp_json(&lab.grpc_addr, &["--json", "config", "plan", candidate]);
        let text = |field: &str| answer[field].as_str().unwrap_or_default().to_string();
        (
            text("status"),
            text("runtime_snapshot_token"),
            text("plan_token"),
        )
    };
    let refused = |token: &str, extra: &[&str]| {
        let apply = ["config", "apply", candidate];
        let token = ["--expected-runtime-snapshot-token", token];
        let output = rbgp(&lab.grpc_addr, &[&apply[..], &token, extra].concat());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{output:?}");
        assert!(
            error.contains("runtime config snapshot changed"),
            "{output:?}"
        );
        lab.assert_edit_waits("after the refused apply");
    };

    std::fs::write(&lab.candidate_path, &plain).unwrap();
    let (status, noop, _) = plan();
    assert_eq!(status, "noop");
    let group = "[peer_groups.ix-members]";
    let other = plain.replace(group, &format!("[peer_groups.other]\n\n{group}"));
    std::fs::write(&lab.candidate_path, &other).unwrap();
    let (status, token, plan_token) = plan();
    assert_eq!((status.as_str(), &token), ("committable", &noop));

    // The same settings in other words change no token.
    lab.reload_in_other_words(&daemon);
    assert_eq!(plan().1, token);

    lab.accept_edit_that_waits_for_a_restart(&daemon);
    refused(&token, &[]);
    refused(&token, &["--plan-token", &plan_token]);
    refused(
        &token,
        &["--confirm-id", "late", "--confirm-timeout", "600"],
    );
    std::fs::write(&lab.candidate_path, &plain).unwrap();
    refused(&noop, &[]);

    let edit = plan().1;
    let file = std::fs::read_to_string(&lab.config_path).unwrap();
    std::fs::write(&lab.config_path, file.replace("threads = 3", "threads = 4")).unwrap();
    assert_eq!(lab.reload(&daemon)["outcome"], "complete");
    assert_ne!(plan().1, edit, "another edit waits");

    // The new plan names the edit, and its token is good. The answer has the
    // token of the next plan.
    assert_eq!(plan().0, "committable");
    let output = lab.apply_with(candidate, &["--json"]);
    assert!(output.status.success(), "{output:?}");
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(answer["runtime_snapshot_token"], plan().1);
    assert_eq!(plan().1, noop, "file and running config are the same again");
}

/// A SIGHUP that is refused because a transaction waits for its confirmation
/// compared nothing: what the reload before it found is still true.
#[test]
fn a_reload_refused_in_the_confirm_window_keeps_the_waiting_edits() {
    let temp = tempfile::tempdir().unwrap();
    let lab = lab(temp.path());
    std::fs::copy(&lab.config_path, &lab.candidate_path).unwrap();
    let daemon = lab.spawn("daemon.stderr.log");
    lab.accept_edit_that_waits_for_a_restart(&daemon);
    let confirm = ["--confirm-id", "window", "--confirm-timeout", "600"];
    let applied = lab.apply_with(lab.candidate_path.to_str().unwrap(), &confirm);
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(lab.reload(&daemon)["reason_code"], "transaction_pending");
    assert_eq!(lab.waiting_fields(), [""; 0], "the edit is out of the file");
    let aborted = rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "window"]);
    lab.assert_edit_waits("after the abort");
    assert_eq!(lab.waiting_fields(), ["[global].worker_threads"]);
    // The token of the undo does not cover the edit, so it is not accepted.
    let token = aborted["runtime_snapshot_token"].as_str().unwrap();
    let apply = ["config", "apply", lab.candidate_path.to_str().unwrap()];
    let token = ["--expected-runtime-snapshot-token", token];
    let output = rbgp(&lab.grpc_addr, &[apply.as_slice(), &token].concat());
    assert!(!output.status.success(), "{output:?}");
    lab.assert_edit_waits("after the refused apply");
}

#[test]
fn a_file_edit_in_the_confirm_window_blocks_the_undo_until_restored() {
    let temp = tempfile::tempdir().unwrap();
    let lab = lab(temp.path());
    let daemon = lab.spawn("daemon.stderr.log");
    let original = std::fs::read(&lab.config_path).unwrap();
    lab.apply_confirmed(&daemon, "window", "600");
    let applied = std::fs::read(&lab.config_path).unwrap();
    let history = lab.history_with(2);

    // Even a file that requests the same change as the abort is an unadopted edit.
    std::fs::write(&lab.config_path, &original).unwrap();
    let diff = lab.config_answer("diff");
    assert_eq!(diff["reload_applied"]["dynamic_neighbors_changed"], true);
    assert_eq!(lab.reload(&daemon)["reason_code"], "transaction_pending");
    let abort = ["--json", "config", "abort", "window"];
    let refused = rbgp(&lab.grpc_addr, &abort);
    assert!(!refused.status.success(), "{refused:?}");
    let status = rbgp_json(&lab.grpc_addr, &["--json", "config", "status"]);
    assert_eq!(status["confirmation"]["status"], "abort_failed");
    assert_eq!(std::fs::read(&lab.config_path).unwrap(), original);
    assert_eq!(lab.config_answer("diff"), diff);
    assert_eq!(lab.history_with(2), history);

    std::fs::write(&lab.config_path, applied).unwrap();
    let retry = rbgp_json(&lab.grpc_addr, &abort);
    assert_eq!(retry["confirmation"]["status"], "aborted");
    let restored = lab.config_answer("diff");
    assert_eq!(
        restored["reload_applied"]["dynamic_neighbors_changed"],
        false
    );
    let ranges = rbgp_json(&lab.grpc_addr, &["--json", "dynamic-neighbor", "list"]);
    assert_eq!(ranges, serde_json::json!([]));
}

#[test]
fn targeted_writes_keep_the_dataset_accepted_at_the_last_reload() {
    let sources = SourcesLab::new(str::to_owned);
    let lab = &sources.lab;
    let daemon = lab.spawn("daemon.stderr.log");
    let dataset = lab.dir.join("v1/customers.list");
    std::fs::write(&dataset, "64602\n").unwrap();

    let prefix = "192.0.2.0/24";
    let add = rbgp(
        &lab.grpc_addr,
        &[
            "dynamic-neighbor",
            "add",
            prefix,
            "--peer-group",
            "ix-members",
        ],
    );
    assert!(add.status.success(), "{add:?}");
    let file = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(file.contains(prefix));
    let diff = lab.config_answer("diff");
    let change = &diff["policy_files"]["datasets"][0];
    assert_eq!(change["name"], "customers");
    assert_eq!(change["added"], 1);
    assert_eq!(change["removed"], 1);

    assert_eq!(lab.reload(&daemon)["outcome"], "complete");
    assert_eq!(std::fs::read_to_string(&lab.config_path).unwrap(), file);
    let history = lab.history_with(3);
    let rows = &history["entries"];
    assert_eq!(rows[0]["sha256"], rows[1]["sha256"]);
    assert_ne!(rows[0]["source_sha256"], rows[1]["source_sha256"]);

    let delete = rbgp(&lab.grpc_addr, &["dynamic-neighbor", "delete", prefix]);
    assert!(delete.status.success(), "{delete:?}");
    let file = std::fs::read_to_string(&lab.config_path).unwrap();
    assert!(!file.contains(prefix));
    assert_eq!(std::fs::read_to_string(dataset).unwrap(), "64602\n");
    let diff = lab.config_answer("diff");
    assert_eq!(diff["policy_files"]["datasets"], serde_json::json!([]));
}

/// Rolling back or previewing a retained config-history entry that validation
/// now refuses must name the offending setting and validation reason, state
/// that nothing was changed, keep `FAILED_PRECONDITION`, and omit secrets.
#[test]
fn actual_binary_rollback_and_preview_explain_refused_history_entry_without_leaking_secrets() {
    use sha2::{Digest as _, Sha256};

    let temp = tempfile::tempdir().expect("failed to create temp dir");
    let lab = lab(temp.path());
    let daemon = lab.spawn("first.stderr.log");

    // Apply a valid second config so config history has two retained v2 rows.
    let applied = lab.apply_with(lab.candidate_path.to_str().unwrap(), &["--json"]);
    assert!(applied.status.success(), "{applied:?}");
    let _ = lab.history_with(2);
    daemon.sigterm();

    // Rewrite the older retained v2 history row (sequence 1) to hold a setting
    // validation refuses alongside an md5_password secret, updating its
    // envelope digests so it passes integrity checks and reaches validation.
    let history_dir = lab.journal_path.parent().unwrap().join("config-history");
    let older_path = std::fs::read_dir(&history_dir)
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .contains("-00000000000000000001-")
        })
        .expect("expected sequence 1 v2 history row")
        .path();
    let envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&older_path).unwrap()).unwrap();
    let original_toml = envelope["normalized_toml"]
        .as_str()
        .unwrap()
        .lines()
        .filter(|line| line.trim() != "neighbors = []")
        .collect::<Vec<_>>()
        .join("\n");
    let refused_toml = format!(
        "{original_toml}\n[[neighbors]]\naddress = \"192.0.2.77\"\nremote_asn = 65077\nmd5_password = \"binary-history-secret\"\ndiscard_path_attributes = [8]\n"
    );
    let toml_sha: [u8; 32] = Sha256::digest(refused_toml.as_bytes()).into();
    let mut source_digest = Sha256::new();
    source_digest.update(b"rustbgpd.config-source.v2\0");
    source_digest.update((toml_sha.len() as u64).to_be_bytes());
    source_digest.update(toml_sha);
    source_digest.update(8u64.to_be_bytes());
    source_digest.update(0u64.to_be_bytes());
    source_digest.update(8u64.to_be_bytes());
    source_digest.update(0u64.to_be_bytes());
    let source_sha: [u8; 32] = source_digest.finalize().into();
    let to_hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let toml_hex = to_hex(toml_sha);
    let source_hex = to_hex(source_sha);
    #[derive(serde::Serialize)]
    struct CanonicalManifest {
        toml_sha256: String,
        rpol_units: Vec<serde_json::Value>,
        datasets: Vec<serde_json::Value>,
    }
    #[derive(serde::Serialize)]
    struct CanonicalEnvelope {
        version: u64,
        sequence: u64,
        timestamp_unix_seconds: u64,
        sha256: String,
        source_sha256: String,
        normalized_toml: String,
        manifest: CanonicalManifest,
        #[serde(skip_serializing_if = "Option::is_none")]
        principal: Option<String>,
    }
    let version = envelope["version"].as_u64().unwrap();
    let sequence = envelope["sequence"].as_u64().unwrap();
    let timestamp = envelope["timestamp_unix_seconds"].as_u64().unwrap();
    let principal = envelope
        .get("principal")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let canonical = CanonicalEnvelope {
        version,
        sequence,
        timestamp_unix_seconds: timestamp,
        sha256: toml_hex.clone(),
        source_sha256: source_hex.clone(),
        normalized_toml: refused_toml,
        manifest: CanonicalManifest {
            toml_sha256: toml_hex,
            rpol_units: Vec::new(),
            datasets: Vec::new(),
        },
        principal,
    };
    let mut bytes = serde_json::to_vec(&canonical).unwrap();
    bytes.push(b'\n');
    let rewritten_path = history_dir.join(format!(
        "v{version}-{sequence:020}-{timestamp}-{source_hex}.json"
    ));
    std::fs::remove_file(&older_path).unwrap();
    std::fs::write(&rewritten_path, bytes).unwrap();
    std::fs::set_permissions(&rewritten_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let daemon = lab.spawn("second.stderr.log");
    let before = std::fs::read_to_string(&lab.config_path).unwrap();

    for (args, expected_exit) in [
        (&["config", "diff", "--history", "1"][..], 2),
        (&["config", "rollback", "1"][..], 1),
    ] {
        let output = rbgp(&lab.grpc_addr, args);
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{args:?}: {output:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with("Error: precondition failed:"),
            "{args:?}: expected FAILED_PRECONDITION, got: {stderr}"
        );
        assert!(
            stderr.contains("discard_path_attributes")
                && stderr.contains("route_server_client = true")
                && stderr.contains("nothing was changed"),
            "{args:?}: expected setting, validation reason, and no-change note: {stderr}"
        );
        assert!(
            !stderr.contains("external source is missing, unreadable, or changed"),
            "{args:?}: must not blame external sources: {stderr}"
        );
        assert!(
            !stderr.contains("binary-history-secret"),
            "{args:?}: must not leak secret: {stderr}"
        );
    }

    assert_eq!(
        std::fs::read_to_string(&lab.config_path).unwrap(),
        before,
        "refused rollback must not change the config file"
    );
    daemon.sigterm();
}

/// Only the peer added by the transaction connects. Its first UPDATE must
/// already run through the new group's import chain and neighbor set.
fn new_customer(case: u8) -> PolicyLab {
    let policy = PolicyLab::new(case);
    let lab = &policy.lab;
    let base = std::fs::read_to_string(&lab.config_path).unwrap();
    std::fs::write(
        &lab.candidate_path,
        format!(
            r#"{base}
[policy.neighbor_sets.customers]
remote_asns = [64601]
[policy.definitions.tag-customer]
default_action = "deny"
[[policy.definitions.tag-customer.statements]]
action = "permit"
match_neighbor_set = "customers"
set_community_add = ["65001:77"]
[peer_groups.customers]
import_policy_chain = ["tag-customer"]
[[neighbors]]
address = "127.9.5.{case}"
remote_asn = 64601
peer_group = "customers"
families = ["ipv4_unicast"]
"#
        ),
    )
    .unwrap();
    policy
}

#[test]
fn new_neighbor_catalog_history_readds_and_deletes_the_bundle() {
    let policy = new_customer(61);
    let lab = &policy.lab;
    let _daemon = lab.spawn("daemon.stderr.log");
    let before = lab.effective();
    let original = lab.history_with(1);
    let candidate = lab.candidate_path.to_str().unwrap();
    let plan = rbgp_json(&lab.grpc_addr, &["--json", "config", "plan", candidate]);
    assert_eq!(
        plan["supported_sections"],
        serde_json::json!([
            "[[neighbors]] add",
            "[policy] definitions",
            "[policy] neighbor_sets",
            "[peer_groups] catalog"
        ])
    );
    let applied = rbgp_json(
        &lab.grpc_addr,
        &[
            "--json",
            "config",
            "apply",
            candidate,
            "--expected-runtime-snapshot-token",
            plan["runtime_snapshot_token"].as_str().unwrap(),
            "--plan-token",
            plan["plan_token"].as_str().unwrap(),
            "--confirm-id",
            "customer",
            "--confirm-timeout",
            "60",
        ],
    );
    assert_eq!(applied["committed_sections"], plan["supported_sections"]);
    assert_eq!(applied["confirmation"]["status"], "pending");
    let added = lab.effective();
    assert_eq!(added["neighbors"].as_array().unwrap().len(), 2);
    let history = lab.history_with(2);
    assert_eq!(
        history["entries"][1]["sha256"],
        original["entries"][0]["sha256"]
    );
    rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "customer"]);
    assert_eq!(lab.effective(), before);
    lab.assert_no_v3_authority("abort");
    let undone = lab.history_with(3);
    assert_eq!(
        undone["entries"][1]["sha256"],
        history["entries"][0]["sha256"]
    );
    let stale = rbgp(
        &lab.grpc_addr,
        &[
            "config",
            "apply",
            candidate,
            "--expected-runtime-snapshot-token",
            applied["runtime_snapshot_token"].as_str().unwrap(),
        ],
    );
    assert!(!stale.status.success());
    assert!(
        String::from_utf8_lossy(&stale.stderr).contains("runtime config snapshot changed"),
        "{stale:?}"
    );
    assert_eq!(lab.effective(), before);
    assert_eq!(
        rbgp_json(&lab.grpc_addr, &["--json", "config", "history"]),
        undone
    );

    let rollback = rbgp_json(&lab.grpc_addr, &["--json", "config", "rollback", "1"]);
    assert_eq!(rollback["status"], "committable");
    assert_eq!(lab.effective(), added);
    let restored = lab.history_with(4);
    assert_eq!(
        restored["entries"][3]["sha256"],
        original["entries"][0]["sha256"]
    );
    // One generation deletes the neighbor with its group and policy.
    let deleted = rbgp_json(&lab.grpc_addr, &["--json", "config", "rollback", "3"]);
    assert_eq!(deleted["status"], "committable", "{deleted}");
    assert_eq!(lab.effective(), before);
    lab.assert_no_v3_authority("rollback");
    lab.history_with(5);
}

#[test]
fn new_neighbor_catalog_first_route_expiry_and_confirm() {
    let policy = new_customer(63);
    let lab = &policy.lab;
    let daemon = lab.spawn("daemon.stderr.log");
    let before = lab.effective();
    let trial = policy.apply("6");
    assert!(trial.status.success(), "{trial:?}");
    let address = support::bound_bgp_addr(&daemon.stderr()).expect("bound BGP address");
    let peer = std::net::Ipv4Addr::new(127, 9, 5, 63);
    let session = thread::spawn(move || announce_from(peer, address));
    policy.wait_for_route(true, "first announcement");
    let rib = rbgp_json(&lab.grpc_addr, &["--json", "rib"]);
    assert!(rib.to_string().contains("65001:77"), "{rib}");
    let state = rbgp_json(&lab.grpc_addr, &["--json", "neighbor", &peer.to_string()]);
    assert_eq!(state["state"], "Established");
    lab.wait_for_auto_revert();
    policy.wait_for_route(false, "expired neighbor");
    assert_eq!(lab.effective(), before);
    lab.assert_no_v3_authority("expiry");
    session.join().unwrap();

    let again = policy.apply("60");
    assert!(again.status.success(), "{again:?}");
    let confirmed = rbgp_json(&lab.grpc_addr, &["--json", "config", "confirm", "policy"]);
    assert_eq!(confirmed["confirmation"]["status"], "confirmed");
    assert_eq!(lab.effective()["neighbors"].as_array().unwrap().len(), 2);
    lab.assert_no_v3_authority("confirm");
}

#[test]
fn new_neighbor_catalog_takes_unused_groups_and_rejects_duplicate_addresses() {
    let policy = new_customer(62);
    let lab = &policy.lab;
    let _daemon = lab.spawn("daemon.stderr.log");
    let original = std::fs::read(&lab.config_path).unwrap();
    let before = lab.effective();
    let candidate = std::fs::read_to_string(&lab.candidate_path).unwrap();
    std::fs::write(
        &lab.candidate_path,
        format!("{candidate}\n[peer_groups.spare]\n"),
    )
    .unwrap();
    let path = lab.candidate_path.to_str().unwrap();
    let plan = rbgp_json(&lab.grpc_addr, &["--json", "config", "plan", path]);
    assert_eq!(plan["status"], "committable", "{plan}");

    std::fs::write(
        &lab.candidate_path,
        candidate.replace("127.9.5.62", "127.9.4.62"),
    )
    .unwrap();
    let rejected = rbgp(
        &lab.grpc_addr,
        &["config", "plan", lab.candidate_path.to_str().unwrap()],
    );
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("duplicate neighbor address/interface"),
        "{rejected:?}"
    );
    assert_eq!(lab.effective(), before);
    assert_eq!(std::fs::read(&lab.config_path).unwrap(), original);
}

/// A neighbor does not start again while an abort or the timer undoes a change
/// of neighbors and policy. The daemon does not go back to the change, and it
/// does not stay between the two: it stops, and its next start has the earlier
/// config.
#[test]
fn an_undo_that_fails_at_a_neighbor_is_finished_by_the_restart() {
    for (case, timeout) in [(65, "600"), (66, "3")] {
        let policy = PolicyLab::new(case);
        let lab = &policy.lab;
        let other = format!("127.9.5.{case}");
        for (path, hold) in [(&lab.config_path, 90), (&lab.candidate_path, 45)] {
            let with_other = std::fs::read_to_string(path).unwrap().replace(
                "\n[policy]\n",
                &format!(
                    "\n[[neighbors]]\naddress = \"{other}\"\nremote_asn = 64602\n\
                     hold_time = {hold}\n\n[policy]\n"
                ),
            );
            assert!(with_other.contains(&other));
            std::fs::write(path, with_other).unwrap();
        }
        // The change rebuilds the neighbor once, and the undo fails to.
        let fault = format!("{other},1");
        let fault = (
            "RUSTBGPD_TEST_SIGHUP_RECONFIGURE_FAILURE_PEER",
            Path::new(&fault),
        );
        let mut daemon = lab.spawn_with_env("first.stderr.log", &[fault]);
        let before = lab.effective();
        let applied = policy.apply(timeout);
        assert!(applied.status.success(), "{applied:?}");
        assert_ne!(lab.effective(), before);
        if timeout == "600" {
            let abort = rbgp(&lab.grpc_addr, &["config", "abort", "policy"]);
            assert!(!abort.status.success(), "{abort:?}");
        }
        let exit = daemon.wait_for_exit();
        let log = daemon.stderr();
        assert_eq!(exit.code(), Some(70), "{log}");
        assert!(log.contains("not completely back"), "{log}");

        let daemon = lab.spawn("second.stderr.log");
        assert!(daemon.stderr().contains("commit-confirm boot revert"));
        assert_eq!(lab.effective(), before);
        lab.assert_no_v3_authority("boot revert");
    }
}

/// A file edit blocks the timeout undo without disturbing the session.
#[test]
fn a_file_edit_blocks_the_timeout_undo_until_restored() {
    let (policy, _daemon) = effective_trial(47, "3");
    let lab = &policy.lab;
    let applied = std::fs::read(&lab.config_path).unwrap();
    let edited = [applied.as_slice(), b"\n# waiting edit\n"].concat();
    std::fs::write(&lab.config_path, &edited).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let status = rbgp_json(&lab.grpc_addr, &["--json", "config", "status"]);
        if status["confirmation"]["status"] == "auto_revert_failed" {
            break;
        }
        assert!(Instant::now() < deadline, "no failed auto-revert: {status}");
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(std::fs::read(&lab.config_path).unwrap(), edited);
    check_original_session(&policy);
    std::fs::write(&lab.config_path, applied).unwrap();
    let aborted = rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "policy"]);
    assert_eq!(aborted["confirmation"]["status"], "aborted", "{aborted}");
    lab.assert_no_v3_authority("abort after restoring the applied bytes");
    check_original_session(&policy);
    check_inheritance_restored(lab);
}

/// Rollback while a confirmed transaction waits reports the pending
/// transaction before history or external-source errors.
#[test]
fn a_pending_transaction_is_named_before_rollback_history_errors() {
    use rustbgpd_api::proto;

    let sources = SourcesLab::new(|toml| toml.replace("metric = 200", "metric = 201"));
    let lab = &sources.lab;
    let _daemon = lab.spawn("daemon.stderr.log");
    let _ = lab.history_with(1);
    let applied = sources.apply(&["--confirm-id", "fib", "--confirm-timeout", "600"]);
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(lab.effective()["fib_tables"][0]["metric"], 201);
    assert_eq!(
        lab.history_with(2)["entries"].as_array().map(Vec::len),
        Some(2)
    );

    let dataset = lab.dir.join("v1/customers.list");
    std::fs::write(&dataset, "64602\n").unwrap();
    let state = || {
        let files = [
            &lab.config_path,
            &lab.locator_path,
            &lab.metadata_path,
            &lab.raw_path,
        ];
        (
            lab.effective(),
            lab.history_with(2),
            files.map(|path| std::fs::read(path).unwrap()),
        )
    };
    let before = state();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for index in [1, 9] {
        let status = runtime.block_on(async {
            proto::config_service_client::ConfigServiceClient::connect(lab.grpc_addr.clone())
                .await
                .unwrap()
                .rollback_config_transaction(proto::RollbackConfigTransactionRequest {
                    index,
                    ..Default::default()
                })
                .await
                .unwrap_err()
        });
        assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{status:?}");
        assert!(status.message().contains("\"fib\""), "{status:?}");
        assert!(
            status.message().contains("awaiting confirmation"),
            "{status:?}"
        );
        let details = String::from_utf8_lossy(status.details()).into_owned();
        assert!(details.contains("CONFIG_TRANSACTION_PENDING"), "{status:?}");
        assert!(!details.contains("CONFIG_OPERATOR_REQUIRED"), "{status:?}");
        assert!(!details.contains("CONFIG_INVALID_REQUEST"), "{status:?}");
        assert_eq!(state(), before, "rollback index {index}");
    }

    std::fs::write(&dataset, "64601\n").unwrap();
    let abort = rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "fib"]);
    assert_eq!(abort["confirmation"]["status"], "aborted", "{abort}");
    lab.assert_no_v3_authority("abort after refused rollback");
    assert_eq!(lab.effective()["fib_tables"][0]["metric"], 200);
}

/// A pinned definition stays in the accepted file, not in the running
/// snapshot. Undo restores both sides of this split after a later addition.
#[test]
fn bfd_catalog_undo_after_mixed_reload() {
    let temp = tempfile::tempdir().unwrap();
    let lab = lab(temp.path());
    let base = std::fs::read_to_string(&lab.config_path).unwrap();
    let initial = format!(
        "{base}\nbfd = {{ profile = \"fast\" }}\n[[bfd_profiles]]\nname = \"fast\"\nmultiplier = 3\n[[neighbors]]\naddress = \"127.0.0.2\"\nremote_asn = 65002\nhold_time = 90\n"
    );
    std::fs::write(&lab.config_path, &initial).unwrap();
    let daemon = lab.spawn("daemon.stderr.log");
    let running = format!(
        "{}\n[[bfd_profiles]]\nname = \"new\"\n",
        initial.replace("hold_time = 90", "hold_time = 45")
    );
    let waiting = running.replace("multiplier = 3", "multiplier = 5");
    std::fs::write(&lab.config_path, &waiting).unwrap();
    let preview = lab.config_answer("diff");
    assert_eq!(
        preview["reload_applied"]["bfd_profiles"]["added"],
        serde_json::json!(["new"])
    );
    assert_eq!(
        preview["reload_applied"]["bfd_profiles"]["changed"],
        serde_json::json!([])
    );
    assert_eq!(preview["restart_required"]["bfd_changed"], true);
    assert_eq!(
        preview["restart_required"]["bfd_profiles"]["fast"],
        serde_json::json!([r#"peer group "ix-members""#])
    );
    for _ in 0..2 {
        let record = lab.reload(&daemon);
        assert_eq!(record["outcome"], "complete", "{record}");
        assert_eq!(lab.waiting_fields(), ["[[bfd_profiles]]"]);
    }
    let before = lab.effective();
    assert_eq!(before["neighbors"][0]["hold_time"], 45);
    assert_eq!(before["bfd_profiles"][0]["multiplier"], 3);
    assert_eq!(before["bfd_profiles"][1]["name"], "new");
    let candidate = format!("{running}\n[[bfd_profiles]]\nname = \"trial\"\n");
    std::fs::write(&lab.candidate_path, &candidate).unwrap();
    for expiry in [false, true] {
        let args = [
            "--confirm-id",
            if expiry { "timer" } else { "undo" },
            "--confirm-timeout",
            if expiry { "2" } else { "600" },
        ];
        let applied = lab.apply_with(lab.candidate_path.to_str().unwrap(), &args);
        assert!(applied.status.success(), "{applied:?}");
        assert_eq!(lab.effective()["bfd_profiles"][2]["name"], "trial");
        if expiry {
            lab.wait_for_auto_revert();
        } else {
            let saved = std::fs::read(&lab.config_path).unwrap();
            let attach = candidate.replace(
                "hold_time = 45",
                "hold_time = 45\nbfd = { profile = \"trial\" }",
            );
            std::fs::write(&lab.config_path, attach).unwrap();
            assert_eq!(lab.reload(&daemon)["reason_code"], "transaction_pending");
            assert!(lab.effective()["neighbors"][0].get("bfd").is_none());
            // The unpublished file edit must not be overwritten by abort.
            std::fs::write(&lab.config_path, saved).unwrap();
            let aborted = rbgp_json(&lab.grpc_addr, &["--json", "config", "abort", "undo"]);
            assert_eq!(aborted["confirmation"]["status"], "aborted");
        }
        assert_eq!(lab.effective(), before);
        let restored = std::fs::read_to_string(&lab.config_path).unwrap();
        let file: toml::Value = toml::from_str(&restored).unwrap();
        assert_eq!(file["bfd_profiles"][0]["multiplier"].as_integer(), Some(5));
        assert_eq!(file["bfd_profiles"].as_array().unwrap().len(), 2);
        assert_eq!(lab.waiting_fields(), ["[[bfd_profiles]]"]);
    }
}
