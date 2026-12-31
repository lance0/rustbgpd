#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rs_config_render::activation::{Error, Options, Status, activate};
use rs_config_render::ixp_manager_host::Binding;
use sha2::{Digest, Sha256};

const FIXTURE: &[u8] = include_bytes!("fixtures/ixp-manager-v1-supported.json");
const SECRET: &str = "activation-secret-must-not-escape";
/// The fake daemon's reload ledger: a preinitialized outcome row set,
/// coalesced signal counter and process identity, with no settlement owner
/// registered.
const METRICS: &str = "# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000000
# TYPE bgp_sighup_reload_outcomes_total counter
bgp_sighup_reload_outcomes_total{outcome=\"complete\"} 3
bgp_sighup_reload_outcomes_total{outcome=\"known_partial\"} 0
bgp_sighup_reload_outcomes_total{outcome=\"rejected_no_effect\"} 0
bgp_sighup_reload_outcomes_total{outcome=\"task_failed\"} 0
# TYPE bgp_sighup_signals_coalesced_total counter
bgp_sighup_signals_coalesced_total 0
";
const SETTLING: &str = "bgp_runtime_config_settlement_active{fence_reason=\"none\",kind=\"sighup_reload\",phase=\"mutating\",response_attached=\"detached\"} 1";
/// Settle window every `Rig::run` activation is given. The fake daemon
/// settles on its first poll, so this only bounds a hang: one deadline covers
/// the activation command, the health loop and `rbgp config diff`, a dozen or
/// more `/bin/sh` spawns that a loaded host may not finish within the 1 s
/// product minimum.
const SETTLE: Duration = Duration::from_secs(30);
/// The product minimum, for the test that must reach the settle deadline.
const DEADLINE_SETTLE: Duration = Duration::from_secs(1);
// Serialize the binary. `Command::spawn` in any thread copies every open
// descriptor into its child until that child execs, and flock locks live on
// the open file description: a host lock one test just dropped stays held by
// the ghost copy inside a sibling test's not-yet-exec'd child, and the
// sibling's next claim is refused with "another host command holds
// ixp-manager-host.lock; wait for it to finish".
static ACTIVATION_TEST_LOCK: Mutex<()> = Mutex::new(());

fn activation_test_guard() -> std::sync::MutexGuard<'static, ()> {
    ACTIVATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn assert_mode(path: &Path, want: u32) {
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        want
    );
}

fn executable(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    mode(path, 0o700);
}

fn assert_refused(result: Result<Status, Error>) {
    assert!(matches!(result, Err(Error::Refused(_))));
}

/// Restore owner access to every directory under `dir` without following
/// symlinks, so `TempDir` can remove a tree a test left unwritable.
fn make_removable(dir: &Path) {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            make_removable(&entry.path());
        }
    }
}

struct Rig {
    _temp: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    runtime: PathBuf,
    host: PathBuf,
    checker: PathBuf,
    rbgp: PathBuf,
    activation: PathBuf,
}

// A test that panics between a `chmod` and its restore must not leave its
// rig, which lives under the crate directory, behind in the source tree.
impl Drop for Rig {
    fn drop(&mut self) {
        make_removable(&self.root);
    }
}

impl Rig {
    fn new() -> Self {
        let current = std::env::current_dir().unwrap();
        let temp = tempfile::Builder::new()
            .prefix("activation-")
            .tempdir_in(&current)
            .unwrap();
        let root = temp.path().to_path_buf();
        for (name, value) in [
            ("version", "0.65.0"),
            ("checker-mode", "ok"),
            ("health-mode", "ok"),
            ("activation-mode", "ok"),
            ("metrics", METRICS),
        ] {
            fs::write(root.join(name), value).unwrap();
        }
        let checker = root.join("checker.sh");
        executable(
            &checker,
            &format!(
                r#"#!/bin/sh
root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
printf '%s\n' "$*" >> "$root/checker.log"
if [ "$1" = --version ]; then
  if [ -f "$root/version-stderr" ]; then
    printf 'rustbgpd %s\n' "$(cat "$root/version")" >&2
  else
    printf 'rustbgpd %s {SECRET}\n' "$(cat "$root/version")"
    printf '{SECRET}\n' >&2
  fi
  exit 0
fi
[ "$(cat "$root/checker-mode")" = ok ] || exit 9
printf '{SECRET}\n' >&2
exit 0
"#
            ),
        );
        let rbgp = root.join("rbgp.sh");
        executable(
            &rbgp,
            r#"#!/bin/sh
root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
printf '%s\n' "$*" >> "$root/rbgp.log"
case "$*" in
  *" health")
    case "$(cat "$root/health-mode")" in
      malformed) printf 'not-json\n'; exit 0 ;;
      auth) printf 'Error: permission denied\n' >&2; exit 1 ;;
      rpc-unavailable) printf 'Error: temporarily unavailable: config persistence unavailable\n' >&2; exit 1 ;;
    esac
    if [ ! -f "$root/runtime" ]; then
      printf 'Error: cannot reach rustbgpd at test (connection refused)\n' >&2
      exit 1
    fi
    [ "$(cat "$root/health-mode")" = unhealthy ] && healthy=false || healthy=true
    printf '{"healthy":%s}\n' "$healthy"
    exit 0
    ;;
  *" metrics")
    [ -f "$root/metrics" ] || { printf 'Error: cannot reach rustbgpd at test (connection refused)\n' >&2; exit 1; }
    cat "$root/metrics"
    # A staged next page is served from the following read on.
    if [ -f "$root/metrics-then" ]; then mv "$root/metrics-then" "$root/metrics"; fi
    exit 0
    ;;
esac
for arg do candidate=$arg; done
target=$(cat "$root/runtime")
current=$(CDPATH= cd -- "$root/b2-rs1-lan1-ipv4/activation" && pwd -P)/current
grep -F "\"$current/policy/ixp-hygiene.rpol\"" "$candidate" >/dev/null || exit 8
printf 'ABSOLUTE_CURRENT_OK\n' >> "$root/rbgp.log"
cp "$candidate" "$root/last-diff"
# A daemon that kept (or partially left) its runtime equals only that document.
if [ -f "$root/runtime-toml" ]; then cmp -s "$candidate" "$root/runtime-toml" && exit 0; exit 1; fi
if [ -f "$root/reject" ] && [ "$target" = "$(cat "$root/reject")" ]; then exit 1; fi
exit 0
"#,
        );
        let activation = root.join("activate.sh");
        executable(
            &activation,
            &format!(
                r#"#!/bin/sh
root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
target=$(readlink "$root/b2-rs1-lan1-ipv4/activation/current") || exit 7
printf '%s\n' "$target" >> "$root/activation.log"
printf '%s\n' "$target" > "$root/runtime"
case "$(cat "$root/activation-mode")" in
  fail-once)
    if [ ! -f "$root/failed-once" ]; then touch "$root/failed-once"; printf '{SECRET}\n'; exit 9; fi ;;
  hang-once)
    if [ ! -f "$root/hung-once" ]; then touch "$root/hung-once"; exec sleep 120; fi ;;
  reject-current)
    [ -f "$root/reject" ] || printf '%s\n' "$target" > "$root/reject" ;;
  no-effect-*|partial|down|repoint-*)
    # The last comparison before the command is the known-good prior runtime.
    cp "$root/last-diff" "$root/runtime-toml"
    # Stage the whole ledger change and install it with one rename, as the
    # daemon records a reload's outcome at once. The tool kills this command
    # at the settle deadline, which a stalled host can reach between two
    # separately installed edits and leave a ledger no daemon publishes.
    cp "$root/metrics" "$root/metrics.next"
    edit() {{ sed "$1" "$root/metrics.next" > "$root/metrics.new" && mv "$root/metrics.new" "$root/metrics.next"; }}
    count() {{ edit "s/outcome=\"$1\"}} 0/outcome=\"$1\"}} 1/"; }}
    coalesce() {{ edit 's/^bgp_sighup_signals_coalesced_total 0$/bgp_sighup_signals_coalesced_total 1/'; }}
    case "$(cat "$root/activation-mode")" in
      no-effect-rejected|repoint-*) count rejected_no_effect ;;
      no-effect-coalesced) count rejected_no_effect; coalesce ;;
      no-effect-restarted)
        count rejected_no_effect
        edit 's/^process_start_time_seconds .*/process_start_time_seconds 1700000100/' ;;
      no-effect-settling)
        count rejected_no_effect
        printf '%s\n' '{SETTLING}' >> "$root/metrics.next" ;;
      no-effect-no-metrics) rm "$root/metrics.next" "$root/metrics" ;;
      partial) count known_partial; printf 'partial\n' > "$root/runtime-toml" ;;
      down) rm "$root/metrics.next" "$root/metrics" "$root/runtime" ;;
    esac
    case "$(cat "$root/activation-mode")" in
      repoint-settling) cp "$root/metrics.next" "$root/metrics-then"; printf '%s\n' '{SETTLING}' >> "$root/metrics-then" ;;
      repoint-down) rm "$root/runtime" ;;
    esac
    [ ! -f "$root/metrics.next" ] || mv "$root/metrics.next" "$root/metrics" ;;
esac
printf '{SECRET}\n' >&2
[ ! -f "$root/activation-fails" ] || exit 9
exit 0
"#
            ),
        );
        let runtime = root.join("b2-rs1-lan1-ipv4");
        fs::create_dir(&runtime).unwrap();
        mode(&runtime, 0o700);
        let state = runtime.join("activation");
        let host = root.join("host-state");
        for path in [&state, &host] {
            fs::create_dir(path).unwrap();
            mode(path, 0o700);
        }
        Self {
            _temp: temp,
            root,
            state,
            runtime,
            host,
            checker,
            rbgp,
            activation,
        }
    }

    fn candidate(&self, name: &str, max_prefix: u64) -> PathBuf {
        self.candidate_with_alias(name, max_prefix, 3, 42, "10.1.0.36")
    }

    fn candidate_with_alias(
        &self,
        name: &str,
        max_prefix: u64,
        vli: u64,
        asn: u64,
        address: &str,
    ) -> PathBuf {
        let mut input: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
        input["clients"][0]["max_prefix"] = max_prefix.into();
        input["clients"][0]["vlan_interface_id"] = vli.into();
        input["clients"][0]["asn"] = asn.into();
        input["clients"][0]["address"] = address.into();
        input["clients"][0]["peering_ips"] = serde_json::json!([address]);
        input["clients"][0]["origins"] = serde_json::json!([asn]);
        let context = self.root.join(format!("{name}.json"));
        fs::write(&context, serde_json::to_vec(&input).unwrap()).unwrap();
        mode(&context, 0o600);
        let out = self.root.join(name);
        rs_config_render::ixp_manager::write_checked_candidate(
            &context,
            &out,
            300,
            &self.checker,
            &self.binding(&self.state).render_binding(),
            rs_config_render::ixp_manager::SchemaVersion::V1,
        )
        .unwrap();
        out
    }

    fn binding(&self, state: &Path) -> Binding {
        Binding::new(
            "b2-rs1-lan1-ipv4",
            &self.runtime,
            state,
            &self.host,
            &format!("unix://{}", self.runtime.join("grpc.sock").display()),
        )
        .unwrap()
    }

    fn run(&self, candidate: &Path, initial: bool, command: &Path) -> Result<Status, Error> {
        self.run_with_settle(candidate, initial, command, SETTLE)
    }

    fn run_with_settle(
        &self,
        candidate: &Path,
        initial: bool,
        command: &Path,
        settle: Duration,
    ) -> Result<Status, Error> {
        let args = Vec::new();
        activate(&Options {
            candidate,
            state_dir: &self.state,
            checker: &self.checker,
            rbgp: &self.rbgp,
            rbgp_addr: self.binding(&self.state).rbgp_addr(),
            settle,
            initial,
            activation_command: command,
            activation_args: &args,
            binding: &self.binding(&self.state),
        })
    }

    fn current(&self) -> String {
        fs::read_link(self.state.join("current"))
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    fn current_alias(&self) -> String {
        fs::read_to_string(self.state.join("current/birdwatcher-protocol-aliases.conf")).unwrap()
    }

    fn set(&self, name: &str, value: &str) {
        fs::write(self.root.join(name), value).unwrap();
    }

    fn receipt(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.state.join("activation-receipt.json")).unwrap())
            .unwrap()
    }
}

#[test]
fn initial_activation_and_noop_are_private_exact_and_secret_free() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let candidate = rig.candidate("candidate-a", 100);
    fs::write(rig.root.join("version-stderr"), "").unwrap();
    assert_eq!(
        rig.run(&candidate, true, &rig.activation),
        Ok(Status::Activated)
    );
    let target = rig.current();
    assert!(target.starts_with("generations/"));
    assert_eq!(
        target,
        fs::read_to_string(rig.root.join("runtime")).unwrap().trim()
    );
    assert!(
        fs::read_to_string(rig.root.join("rbgp.log"))
            .unwrap()
            .contains("ABSOLUTE_CURRENT_OK")
    );
    let receipt = rig.receipt();
    assert_eq!(receipt["status"], "activated");
    assert_eq!(receipt["initial"], true);
    assert_eq!(receipt["strict_check"]["binary_version"], "rustbgpd 0.65.0");
    assert_eq!(receipt["phases"]["initial_unreachable_checked"], true);
    assert_eq!(receipt["phases"]["runtime_equal"], true);
    assert_eq!(
        receipt["host"],
        serde_json::to_value(rig.binding(&rig.state)).unwrap()
    );
    assert!(!serde_json::to_string(&receipt).unwrap().contains(SECRET));
    assert_mode(&rig.state, 0o700);
    assert_mode(&rig.state.join("activation.lock"), 0o600);
    let aliases = rig.state.join("current/birdwatcher-protocol-aliases.conf");
    assert_eq!(
        fs::read_to_string(&aliases).unwrap(),
        "pb_0003_as42=10.1.0.36@master4\n"
    );
    assert_mode(&aliases, 0o600);
    let check_log = fs::read_to_string(rig.root.join("checker.log")).unwrap();
    assert!(
        check_log
            .lines()
            .last()
            .unwrap()
            .contains("activation/generations/")
    );

    let activations = fs::read_to_string(rig.root.join("activation.log")).unwrap();
    assert_eq!(
        rig.run(&candidate, false, Path::new("/bin/false")),
        Ok(Status::Noop)
    );
    assert_eq!(
        fs::read_to_string(rig.root.join("activation.log")).unwrap(),
        activations
    );
    assert_eq!(rig.receipt()["status"], "noop");

    let limited_rig = Rig::new();
    let limited_candidate = limited_rig.candidate("candidate-limited", 100);
    let limited = Command::new("/bin/sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_rs-config-render"))
        .args(["activate", "--candidate"])
        .arg(&limited_candidate)
        .arg("--state-dir")
        .arg(&limited_rig.state)
        .args(["--router-handle", "b2-rs1-lan1-ipv4"])
        .arg("--runtime-state-dir")
        .arg(&limited_rig.runtime)
        .arg("--host-state-dir")
        .arg(&limited_rig.host)
        .arg("--check-with")
        .arg(&limited_rig.checker)
        .arg("--rbgp")
        .arg(&limited_rig.rbgp)
        .arg("--rbgp-addr")
        .arg(limited_rig.binding(&limited_rig.state).rbgp_addr())
        .arg("--activation-command")
        .arg("/bin/false")
        .output()
        .unwrap();
    assert_eq!(limited.status.code(), Some(5));
    assert!(fs::read_dir(&limited_rig.state).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".compare-")
    }));

    rig.set("version", "0.66.0");
    assert_refused(rig.run(&candidate, false, &rig.activation));
    rig.set("version", "0.65.0");
    let second_state = rig.root.join("state-2");
    fs::create_dir(&second_state).unwrap();
    mode(&second_state, 0o700);
    rig.set("health-mode", "malformed");
    let args = Vec::new();
    let result = activate(&Options {
        candidate: &candidate,
        state_dir: &second_state,
        checker: &rig.checker,
        rbgp: &rig.rbgp,
        rbgp_addr: rig.binding(&rig.state).rbgp_addr(),
        settle: Duration::from_secs(1),
        initial: true,
        activation_command: &rig.activation,
        activation_args: &args,
        binding: &rig.binding(&rig.state),
    });
    assert_refused(result);
    assert!(!second_state.join("current").exists());
}

#[test]
fn initial_rpc_unavailable_is_invalid_not_unreachable() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let candidate = rig.candidate("candidate-rpc-unavailable", 101);
    rig.set("health-mode", "rpc-unavailable");

    assert!(matches!(
        rig.run(&candidate, true, &rig.activation),
        Err(Error::Refused(message)) if message == "--initial requires no reachable daemon"
    ));
    assert!(!rig.state.join("current").exists());
    assert!(!rig.root.join("activation.log").exists());
}

#[test]
fn receipt_and_toml_runtime_bindings_are_independently_enforced() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let receipt_mismatch = rig.candidate("candidate-receipt-mismatch", 120);
    let receipt_path = receipt_mismatch.join("render-receipt.json");
    let mut receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    receipt["host"]["runtime_state_dir"] = "/tmp/foreign".into();
    fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
    assert_refused(rig.run(&receipt_mismatch, true, &rig.activation));
    assert!(!rig.host.join("ixp-manager-host-fence.json").exists());

    let toml_mismatch = rig.candidate("candidate-toml-mismatch", 121);
    let config_path = toml_mismatch.join("config.toml");
    let config = fs::read_to_string(&config_path)
        .unwrap()
        .replace(rig.runtime.to_str().unwrap(), "/tmp/b2-rs1-lan1-ipv4");
    fs::write(&config_path, &config).unwrap();
    let receipt_path = toml_mismatch.join("render-receipt.json");
    let mut receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    receipt["generated_files"]["config.toml"] = Sha256::digest(config.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
        .into();
    fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
    assert_refused(rig.run(&toml_mismatch, true, &rig.activation));
    assert!(!rig.state.join("current").exists());

    // A correctly bound 7.5 receipt must pass the same activation checks.
    check_ixp_manager_75_activation(&rig);
}

#[test]
fn changed_candidate_rolls_back_exactly_and_refuses_mutable_aliases() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let first = rig.candidate_with_alias("candidate-a", 100, 3, 42, "10.1.0.36");
    rig.run(&first, true, &rig.activation).unwrap();
    let first_generation = rig.current();
    let second = rig.candidate_with_alias("candidate-b", 101, 4, 43, "10.1.0.37");
    rig.run(&second, false, &rig.activation).unwrap();
    let prior = rig.current();
    assert_ne!(prior, first_generation);
    let prior_alias = "pb_0004_as43=10.1.0.37@master4\n";
    assert_eq!(rig.current_alias(), prior_alias);

    let stop = Arc::new(AtomicBool::new(false));
    let observed_bad = Arc::new(AtomicBool::new(false));
    let state = rig.state.clone();
    let watcher = {
        let stop = Arc::clone(&stop);
        let observed_bad = Arc::clone(&observed_bad);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if fs::read_link(state.join("current")).is_err() {
                    observed_bad.store(true, Ordering::Relaxed);
                }
            }
        })
    };
    let tampered = rig.candidate_with_alias("candidate-c", 102, 5, 44, "10.1.0.38");
    fs::write(
        tampered.join("birdwatcher-protocol-aliases.conf"),
        "tampered\n",
    )
    .unwrap();
    assert_refused(rig.run(&tampered, false, &rig.activation));
    assert_eq!(rig.current_alias(), prior_alias);
    let linked = rig.candidate_with_alias("candidate-linked", 103, 6, 45, "10.1.0.39");
    let aliases = linked.join("birdwatcher-protocol-aliases.conf");
    fs::hard_link(&aliases, rig.root.join("mutable-alias.conf")).unwrap();
    assert_refused(rig.run(&linked, false, &rig.activation));
    assert_eq!(rig.current_alias(), prior_alias);

    let third = rig.candidate_with_alias("candidate-d", 104, 7, 46, "10.1.0.40");
    let activations = fs::read_to_string(rig.root.join("activation.log")).unwrap();
    assert_eq!(
        rig.run(&third, false, &rig.root.join("missing-command")),
        Err(Error::RolledBack)
    );
    stop.store(true, Ordering::Relaxed);
    watcher.join().unwrap();
    assert!(!observed_bad.load(Ordering::Relaxed));
    assert_eq!(rig.current(), prior);
    assert_eq!(rig.current_alias(), prior_alias);
    assert_eq!(
        fs::read_to_string(rig.root.join("runtime")).unwrap().trim(),
        prior
    );
    let receipt = rig.receipt();
    assert_eq!(receipt["status"], "rolled_back");
    assert_eq!(receipt["activation_runs"], 0);
    assert_eq!(receipt["phases"]["candidate_activation_ran"], false);
    assert_eq!(receipt["phases"]["rollback_activation_ran"], false);
    assert_eq!(receipt["phases"]["runtime_equal"], true);
    assert_eq!(
        fs::read_to_string(rig.root.join("activation.log")).unwrap(),
        activations
    );
}

#[test]
fn started_failure_timeout_and_unsettled_retain_candidate_without_rollback() {
    let _serial = activation_test_guard();
    // The only absolute bound, and it only catches a hang: the hang-once
    // fixture sleeps 120 s, so an activation that is not killed at the settle
    // deadline (or a settle loop that never gives up) overshoots this by far,
    // while scheduler load cannot reach it.
    const HANG_MARGIN: Duration = Duration::from_secs(30);
    // Besides a failed, hung, or never-settling command, a daemon that kept
    // its prior runtime is still ambiguous without its own terminal
    // no-effect outcome for exactly the one observed reload: no outcome yet,
    // a signal coalesced into a follow-up reload, a restarted process, a registered
    // settlement owner, an unreadable ledger, a partial apply, or a daemon
    // that went away.
    for mode_name in [
        "fail-once",
        "hang-once",
        "reject-current",
        "no-effect-silent",
        "no-effect-coalesced",
        "no-effect-restarted",
        "no-effect-settling",
        "no-effect-no-metrics",
        "partial",
        "down",
    ] {
        let rig = Rig::new();
        let first = rig.candidate("candidate-a", 110);
        rig.run(&first, true, &rig.activation).unwrap();
        let candidate = rig.candidate("candidate-ambiguous", 111);
        let prior = rig.current();
        let activations = fs::read_to_string(rig.root.join("activation.log")).unwrap();
        rig.set("activation-mode", mode_name);
        let started = Instant::now();
        assert_eq!(
            rig.run_with_settle(&candidate, false, &rig.activation, DEADLINE_SETTLE),
            Err(Error::RecoveryRequired),
            "{mode_name}"
        );
        let elapsed = started.elapsed();
        // A failed command is reported at once; a hung command is killed at
        // the settle deadline and a never-settling runtime is polled until
        // it, so those two are given the whole configured window and no more.
        if mode_name != "fail-once" {
            assert!(
                elapsed >= DEADLINE_SETTLE,
                "{mode_name}: gave up before the settle window: {elapsed:?}"
            );
        }
        assert!(
            elapsed < DEADLINE_SETTLE + HANG_MARGIN,
            "{mode_name}: ran past the settle deadline: {elapsed:?}"
        );
        let receipt = rig.receipt();
        assert_ne!(rig.current(), prior, "{mode_name}");
        assert!(
            rig.current()
                .ends_with(receipt["candidate_sha256"].as_str().unwrap())
        );
        assert_eq!(receipt["status"], "recovery_required");
        assert_eq!(receipt["activation_runs"], 1);
        assert_eq!(receipt["phases"]["rollback_link"]["published"], false);
        assert_eq!(receipt["phases"]["rollback_activation_ran"], false);
        assert_eq!(receipt["phases"]["candidate_activation_ran"], true);
        assert_eq!(receipt["phases"]["runtime_equal"], false);
        assert_eq!(
            fs::read_to_string(rig.root.join("activation.log"))
                .unwrap()
                .lines()
                .count(),
            activations.lines().count() + 1
        );
    }
}

fn cli_activate(rig: &Rig, candidate: &Path, initial: bool) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rs-config-render"));
    command
        .args(["activate", "--candidate"])
        .arg(candidate)
        .arg("--state-dir")
        .arg(&rig.state)
        .args(["--router-handle", "b2-rs1-lan1-ipv4"])
        .arg("--runtime-state-dir")
        .arg(&rig.runtime)
        .arg("--host-state-dir")
        .arg(&rig.host)
        .arg("--check-with")
        .arg(&rig.checker)
        .arg("--rbgp")
        .arg(&rig.rbgp)
        .arg("--rbgp-addr")
        .arg(rig.binding(&rig.state).rbgp_addr())
        .arg("--settle-seconds")
        .arg(SETTLE.as_secs().to_string())
        .arg("--activation-command")
        .arg(&rig.activation);
    if initial {
        command.arg("--initial");
    }
    command.output().unwrap()
}

#[test]
fn rejected_reload_without_effect_rolls_back_to_the_previous_generation() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let first = rig.candidate("candidate-a", 120);
    rig.run(&first, true, &rig.activation).unwrap();
    let prior = rig.current();
    let activations = fs::read_to_string(rig.root.join("activation.log")).unwrap();
    // Complete the fake reload, then fail its command: classification reads
    // the installed outcome instead of racing a deadline that could kill the
    // command first. SETTLE only bounds a hang.
    rig.set("activation-fails", "");
    rig.set("activation-mode", "no-effect-rejected");
    let output = cli_activate(&rig, &rig.candidate("candidate-rejected", 121), false);
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "rs-config-render: activation: candidate not applied; prior generation restored\n"
    );
    assert_eq!(rig.current(), prior);
    let receipt = rig.receipt();
    assert_eq!(receipt["status"], "rolled_back");
    assert_eq!(receipt["previous_generation"], prior.as_str());
    assert_eq!(receipt["activation_runs"], 1);
    assert_eq!(receipt["phases"]["candidate_activation_ran"], true);
    assert_eq!(receipt["phases"]["rollback_link"]["durable"], true);
    assert_eq!(receipt["phases"]["rollback_activation_ran"], false);
    assert_eq!(receipt["phases"]["runtime_equal"], true);
    // One activation command only: the rejected reload is not signalled again.
    assert_eq!(
        fs::read_to_string(rig.root.join("activation.log"))
            .unwrap()
            .lines()
            .count(),
        activations.lines().count() + 1
    );
    assert!(!rig.host.join("ixp-manager-host-fence.json").exists());
}

#[test]
fn rejection_evidence_lost_after_repointing_requires_recovery() {
    let _serial = activation_test_guard();
    // The ledger proves a no-effect rejection before `current` is re-pointed,
    // but a settlement owner registers (it may have read the candidate) or the
    // daemon goes away before the re-proof: `current` stays on the previous
    // generation, which is not proven to be running.
    for mode_name in ["repoint-settling", "repoint-down"] {
        let rig = Rig::new();
        let first = rig.candidate("candidate-a", 130);
        rig.run(&first, true, &rig.activation).unwrap();
        let prior = rig.current();
        // As above: the outcome is installed before the command fails.
        rig.set("activation-fails", "");
        rig.set("activation-mode", mode_name);
        let output = cli_activate(&rig, &rig.candidate("candidate-raced", 131), false);
        assert_eq!(output.status.code(), Some(5), "{mode_name}: {output:?}");
        assert_eq!(rig.current(), prior, "{mode_name}");
        let receipt = rig.receipt();
        assert_eq!(receipt["status"], "recovery_required", "{mode_name}");
        assert_eq!(receipt["phases"]["candidate_activation_ran"], true);
        assert_eq!(receipt["phases"]["rollback_link"]["durable"], true);
        assert_eq!(receipt["phases"]["rollback_activation_ran"], false);
        assert_eq!(receipt["phases"]["runtime_equal"], false, "{mode_name}");
        assert!(rig.host.join("ixp-manager-host-fence.json").exists());
    }
}

/// `recover rollback --apply` with the rollback's own activation command in
/// `command` (the rig's, unless it is `None`: a path that cannot start).
fn cli_recover_rollback(rig: &Rig, command: Option<&Path>) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rs-config-render"))
        .args(["recover", "rollback", "--apply", "--state-dir"])
        .arg(&rig.state)
        .args(["--router-handle", "b2-rs1-lan1-ipv4"])
        .arg("--runtime-state-dir")
        .arg(&rig.runtime)
        .arg("--host-state-dir")
        .arg(&rig.host)
        .arg("--rbgp")
        .arg(&rig.rbgp)
        .arg("--rbgp-addr")
        .arg(rig.binding(&rig.state).rbgp_addr())
        .arg("--settle-seconds")
        .arg(SETTLE.as_secs().to_string())
        .arg("--activation-command")
        .arg(command.map_or_else(|| rig.root.join("missing-command"), Path::to_path_buf))
        .output()
        .unwrap()
}

#[test]
fn recover_rollback_reports_a_reload_not_applied_as_nothing_changed() {
    let _serial = activation_test_guard();
    const NOT_SETTLED: &str = "rs-config-render: recover rollback: rollback did not settle: current is re-pointed but the daemon did not prove it; inspect with status\n";
    // What the rollback's own reload does, and what the verb must report:
    // settled is success; a reload provably not applied (never started, or
    // the daemon's own terminal no-effect outcome for exactly that reload,
    // re-proven after `current` is restored) changed nothing, exit 2 with
    // `current` back on the generation it was rolled away from; anything
    // else is exit 5, on the target unless the restore itself was reached.
    for (mode_name, code, on_target, stderr) in [
        ("ok", 0, true, ""),
        (
            "no-effect-rejected",
            2,
            false,
            "rs-config-render: recover rollback: daemon rejected the rollback reload without runtime effect; current restored, nothing changed; the daemon log names the reason\n",
        ),
        (
            "missing-command",
            2,
            false,
            "rs-config-render: recover rollback: activation command did not start; current restored, nothing changed\n",
        ),
        (
            "repoint-settling",
            5,
            false,
            "rs-config-render: recover rollback: rollback target was not applied, but restoring current could not be re-proven; inspect with status\n",
        ),
        ("no-effect-silent", 5, true, NOT_SETTLED),
        ("no-effect-coalesced", 5, true, NOT_SETTLED),
        ("no-effect-restarted", 5, true, NOT_SETTLED),
        ("no-effect-settling", 5, true, NOT_SETTLED),
        ("no-effect-no-metrics", 5, true, NOT_SETTLED),
        ("partial", 5, true, NOT_SETTLED),
        ("down", 5, true, NOT_SETTLED),
    ] {
        let rig = Rig::new();
        let first = rig.candidate("candidate-a", 140);
        rig.run(&first, true, &rig.activation).unwrap();
        let target = rig.current();
        // Complete each fake reload, then fail its command so classification
        // cannot race a deadline partway through installing its outcome.
        // Deadline enforcement is covered separately; SETTLE only bounds hangs.
        rig.set("activation-fails", "");
        rig.set("activation-mode", "partial");
        assert_eq!(
            rig.run(
                &rig.candidate("candidate-partial", 141),
                false,
                &rig.activation
            ),
            Err(Error::RecoveryRequired)
        );
        assert_eq!(
            fs::read(rig.root.join("runtime-toml")).unwrap(),
            b"partial\n"
        );
        // A no-effect rollback keeps the actual partial runtime, not the last diff.
        fs::copy(rig.root.join("runtime-toml"), rig.root.join("last-diff")).unwrap();
        let from = rig.current();
        let receipt = fs::read(rig.state.join("activation-receipt.json")).unwrap();
        let activations = fs::read_to_string(rig.root.join("activation.log")).unwrap();
        rig.set("activation-mode", mode_name);
        if mode_name == "ok" {
            // A full reload replaces the partially applied runtime.
            fs::remove_file(rig.root.join("runtime-toml")).unwrap();
            fs::remove_file(rig.root.join("activation-fails")).unwrap();
        }
        let output = cli_recover_rollback(
            &rig,
            (mode_name != "missing-command").then_some(rig.activation.as_path()),
        );
        assert_eq!(output.status.code(), Some(code), "{mode_name}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            stderr,
            "{mode_name}"
        );
        assert_eq!(
            rig.current(),
            if on_target { &*target } else { &*from },
            "{mode_name}"
        );
        assert_eq!(
            fs::read_to_string(rig.root.join("activation.log"))
                .unwrap()
                .lines()
                .count(),
            activations.lines().count() + usize::from(mode_name != "missing-command"),
            "{mode_name}"
        );
        assert_eq!(
            rig.host.join("ixp-manager-host-fence.json").exists(),
            code != 0,
            "{mode_name}"
        );
        if code == 2 {
            assert_eq!(
                fs::read(rig.state.join("activation-receipt.json")).unwrap(),
                receipt,
                "{mode_name}: the receipt must be untouched"
            );
        } else {
            let receipt = rig.receipt();
            let status = if code == 0 {
                "rolled_back"
            } else {
                "recovery_required"
            };
            assert_eq!(receipt["status"], status, "{mode_name}");
            assert_eq!(receipt["phases"]["runtime_equal"], code == 0, "{mode_name}");
        }
    }
}

#[test]
fn initial_failed_command_exits_five_with_last_recovery_receipt() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let candidate = rig.candidate("candidate-recovery", 105);
    rig.set("activation-mode", "fail-once");
    let output = Command::new(env!("CARGO_BIN_EXE_rs-config-render"))
        .args(["activate", "--candidate"])
        .arg(&candidate)
        .arg("--state-dir")
        .arg(&rig.state)
        .args(["--router-handle", "b2-rs1-lan1-ipv4"])
        .arg("--runtime-state-dir")
        .arg(&rig.runtime)
        .arg("--host-state-dir")
        .arg(&rig.host)
        .arg("--check-with")
        .arg(&rig.checker)
        .arg("--rbgp")
        .arg(&rig.rbgp)
        .arg("--rbgp-addr")
        .arg(rig.binding(&rig.state).rbgp_addr())
        .arg("--initial")
        .arg("--activation-command")
        .arg(&rig.activation)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains(SECRET));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(SECRET));
    let receipt = rig.receipt();
    assert_eq!(receipt["status"], "recovery_required");
    assert_eq!(receipt["activation_runs"], 1);
    let candidate_hash = receipt["candidate_sha256"].as_str().unwrap();
    assert!(rig.current().ends_with(candidate_hash));
    assert_eq!(receipt["phases"]["runtime_equal"], false);
    assert!(!serde_json::to_string(&receipt).unwrap().contains(SECRET));
    assert!(rig.host.join("ixp-manager-host-fence.json").exists());
}

#[test]
fn cli_help_pins_the_additive_literal_command_contract() {
    let _serial = activation_test_guard();
    let output = Command::new(env!("CARGO_BIN_EXE_rs-config-render"))
        .args(["activate", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    for flag in "--candidate --state-dir --check-with --rbgp --rbgp-addr --settle-seconds --initial --activation-command --activation-arg".split_whitespace() {
        assert!(help.contains(flag), "missing {flag}: {help}");
    }
    assert!(help.contains("[default: 30]"));

    let missing = Command::new(env!("CARGO_BIN_EXE_rs-config-render"))
        .output()
        .unwrap();
    let error = String::from_utf8(missing.stderr).unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(error.contains("--context <CONTEXT>\n  --out-dir <OUT_DIR>"));
}

#[test]
fn recovery_boundaries_refuse_before_publication_and_clean_partial_staging() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let candidate = rig.candidate("candidate-boundaries", 106);
    let args = Vec::new();
    let run = |state: &Path, settle| {
        let binding = rig.binding(&rig.state);
        let address = binding.rbgp_addr();
        activate(&Options {
            candidate: &candidate,
            state_dir: state,
            checker: &rig.checker,
            rbgp: &rig.rbgp,
            rbgp_addr: address,
            settle,
            initial: true,
            activation_command: &rig.activation,
            activation_args: &args,
            binding: &binding,
        })
    };
    let subsecond = rig.root.join("subsecond-state");
    fs::create_dir(&subsecond).unwrap();
    mode(&subsecond, 0o700);
    assert_refused(run(&subsecond, Duration::from_millis(999)));
    assert_eq!(fs::read_dir(&subsecond).unwrap().count(), 0);
    let relative = rig
        .state
        .strip_prefix(std::env::current_dir().unwrap())
        .unwrap();
    assert_refused(run(relative, Duration::from_secs(1)));
    let absent = rig.root.join("absent-state");
    assert_refused(run(&absent, Duration::from_secs(1)));
    assert!(!absent.exists());
    let linked_state = rig.root.join("linked-state");
    symlink(&rig.state, &linked_state).unwrap();
    assert_refused(run(&linked_state, Duration::from_secs(1)));
    let wrong_mode = rig.root.join("wrong-mode-state");
    fs::create_dir(&wrong_mode).unwrap();
    mode(&wrong_mode, 0o755);
    assert_refused(run(&wrong_mode, Duration::from_secs(1)));

    let candidate = rig.candidate("candidate-oversized", 106);
    let config = format!("[oversized]\nvalue = \"{}\"\n", "x".repeat(4_194_300));
    fs::write(candidate.join("config.toml"), &config).unwrap();
    let mut receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(candidate.join("render-receipt.json")).unwrap()).unwrap();
    let hash = Sha256::digest(config.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    receipt["generated_files"]["config.toml"] = hash.into();
    fs::write(
        candidate.join("render-receipt.json"),
        serde_json::to_vec_pretty(&receipt).unwrap(),
    )
    .unwrap();
    assert_refused(rig.run(&candidate, true, &rig.activation));
    assert!(!rig.state.join("generations").exists());
    assert!(!rig.state.join("current").exists());
    assert!(!rig.state.join("activation.lock").exists());

    let partial = rig.candidate("candidate-partial", 107);
    // The edit must land after activation verified the candidate and before
    // it copies it. The delayed checker's `--version` run sits between the
    // two: it blocks reading a fifo, so the test's open of the write end
    // returns only once the checker has started, and the checker continues
    // only when the test closes that end after editing.
    let gate = rig.root.join("startup-gate");
    assert!(
        Command::new("mkfifo")
            .arg(&gate)
            .status()
            .unwrap()
            .success()
    );
    let delayed = rig.root.join("delayed-checker.sh");
    executable(
        &delayed,
        "#!/bin/sh\nroot=$(CDPATH= cd -- \"$(dirname \"$0\")\" && pwd)\n[ \"$1\" = --version ] && cat \"$root/startup-gate\" >/dev/null\nexec \"$root/checker.sh\" \"$@\"\n",
    );
    let state = rig.state.clone();
    let rbgp = rig.rbgp.clone();
    let activation = rig.activation.clone();
    let binding = rig.binding(&state);
    let paths = [partial.clone(), state.clone(), delayed, rbgp, activation];
    let worker = std::thread::spawn(move || {
        let args = Vec::new();
        activate(&Options {
            candidate: &paths[0],
            state_dir: &paths[1],
            checker: &paths[2],
            rbgp: &paths[3],
            rbgp_addr: binding.rbgp_addr(),
            settle: SETTLE,
            initial: true,
            activation_command: &paths[4],
            activation_args: &args,
            binding: &binding,
        })
    });
    let (opened, started) = std::sync::mpsc::channel();
    std::thread::spawn(move || opened.send(fs::OpenOptions::new().write(true).open(gate)));
    // Only a hang guard: the open returns as soon as the checker starts.
    let gate_writer = started
        .recv_timeout(Duration::from_secs(120))
        .expect("delayed checker did not open the startup gate within 120 s")
        .unwrap();
    fs::write(partial.join("policy/client-3.rpol"), "changed after verify").unwrap();
    drop(gate_writer);
    // The candidate already passed verification before the checker started,
    // so this mismatch is the re-verification of the staged copy.
    assert_eq!(
        worker.join().unwrap(),
        Err(Error::Refused(
            "candidate file hash mismatch; re-render the candidate"
        ))
    );
    assert_eq!(fs::read_dir(state.join("generations")).unwrap().count(), 0);
    let source = include_str!("../src/activation.rs");
    assert_eq!(source.matches("sync_dir(&generations)?;").count(), 2);
    assert!(source.contains("staging.0.take();\n        sync_dir(&generations)?;"));
    assert!(source.contains(
        ".and_then(|file| file.sync_all())\n            .map_err(|_| Error::RecoveryRequired)"
    ));
}

/// Relative path → kind and content (file digest or symlink target).
fn snapshot(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(root).unwrap().display().to_string();
            let metadata = fs::symlink_metadata(&path).unwrap();
            if metadata.file_type().is_symlink() {
                out.insert(
                    name,
                    format!("link:{}", fs::read_link(&path).unwrap().display()),
                );
            } else if metadata.is_dir() {
                out.insert(name, "dir".to_owned());
                walk(root, &path, out);
            } else {
                let digest: String = Sha256::digest(fs::read(&path).unwrap())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                out.insert(name, format!("file:{digest}"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn refused_after_generation_copy_leaves_the_state_directory_unchanged() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let first = rig.candidate("candidate-first", 100);
    assert_eq!(
        rig.run(&first, true, &rig.activation),
        Ok(Status::Activated)
    );
    let second = rig.candidate("candidate-second", 101);
    let before = snapshot(&rig.state);

    rig.set("checker-mode", "fail");
    assert_eq!(
        rig.run(&second, false, &rig.activation),
        Err(Error::Refused("strict candidate check failed"))
    );
    assert_eq!(
        snapshot(&rig.state),
        before,
        "strict-check refusal left a trace"
    );

    rig.set("checker-mode", "ok");
    rig.set("health-mode", "unhealthy");
    assert_eq!(
        rig.run(&second, false, &rig.activation),
        Err(Error::Refused("current runtime is not known-good"))
    );
    assert_eq!(
        snapshot(&rig.state),
        before,
        "known-good refusal left a trace"
    );

    rig.set("health-mode", "ok");
    assert_eq!(
        rig.run(&second, false, &rig.activation),
        Ok(Status::Activated)
    );
    assert_ne!(snapshot(&rig.state), before);
}

#[test]
fn rig_drop_removes_a_tree_with_an_unwritable_directory() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let root = rig.root.clone();
    let locked = rig.state.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("entry"), "cannot be unlinked while locked").unwrap();
    mode(&locked, 0o500);
    drop(rig);
    assert!(!root.exists(), "{} outlived its rig", root.display());
}

#[test]
fn every_activation_test_acquires_the_process_guard_first() {
    let _serial = activation_test_guard();
    let lines: Vec<_> = include_str!("activation.rs").lines().collect();
    let tests = lines
        .windows(3)
        .filter(|window| window[0].trim() == "#[test]")
        .inspect(|window| {
            assert_eq!(
                window[2].trim(),
                "let _serial = activation_test_guard();",
                "{} must acquire the process guard before fixtures or children",
                window[1].trim()
            );
        })
        .count();
    assert_eq!(tests, 21);
}

#[test]
fn an_over_limit_health_answer_is_not_trusted_from_its_prefix() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let first = rig.candidate("candidate-a", 160);
    rig.run(&first, true, &rig.activation).unwrap();
    let prior = rig.current();
    // A healthy answer padded past the 64 MiB output cap: the capped read
    // ends at the limit, not at EOF, so its parseable prefix must not count.
    let wrapper = rig.root.join("rbgp-padded.sh");
    executable(
        &wrapper,
        &format!(
            "#!/bin/sh\n\"{}\" \"$@\"; rc=$?\ncase \"$*\" in *\" health\") head -c 67108880 /dev/zero | tr '\\0' ' ' ;; esac\nexit $rc\n",
            rig.rbgp.display()
        ),
    );
    let result = activate(&Options {
        candidate: &rig.candidate("candidate-b", 161),
        state_dir: &rig.state,
        checker: &rig.checker,
        rbgp: &wrapper,
        rbgp_addr: rig.binding(&rig.state).rbgp_addr(),
        settle: SETTLE,
        initial: false,
        activation_command: &rig.activation,
        activation_args: &[],
        binding: &rig.binding(&rig.state),
    });
    assert_eq!(
        result,
        Err(Error::Refused("current runtime is not known-good"))
    );
    assert_eq!(rig.current(), prior);
}

mod prune {
    use super::*;
    use rs_config_render::prune::{Error as PruneError, Kept, Options as PruneOptions, prune};

    impl Rig {
        fn prune(
            &self,
            keep: usize,
            apply: bool,
        ) -> Result<rs_config_render::prune::Plan, PruneError> {
            prune(&PruneOptions {
                state_dir: &self.state,
                keep,
                apply,
                binding: &self.binding(&self.state),
            })
        }

        /// Activate `count` distinct candidates in order and return their
        /// generation digests, oldest first.
        fn generations(&self, count: u64) -> Vec<String> {
            (0..count)
                .map(|index| {
                    let candidate = self.candidate(&format!("candidate-{index}"), 100 + index);
                    // Distinct directory mtimes order the keep-N window.
                    std::thread::sleep(Duration::from_millis(20));
                    assert_eq!(
                        self.run(&candidate, index == 0, &self.activation),
                        Ok(Status::Activated)
                    );
                    self.current().trim_start_matches("generations/").to_owned()
                })
                .collect()
        }

        fn generation_exists(&self, digest: &str) -> bool {
            self.state.join("generations").join(digest).is_dir()
        }

        /// Dot-prefixed entries of `generations/`: staging leftovers.
        fn staging_leftovers(&self) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(self.state.join("generations"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with('.'))
                .collect();
            names.sort_unstable();
            names
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn kept(digest: &str, reasons: &[&'static str]) -> Kept {
        Kept {
            digest: digest.to_owned(),
            reasons: reasons.to_vec(),
        }
    }

    #[test]
    fn prune_keeps_current_predecessor_receipt_and_journal_and_refuses_under_a_fence() {
        let _serial = activation_test_guard();
        let rig = Rig::new();
        let g = rig.generations(5);

        // keep 0: only references survive — current (+receipt candidate) and predecessor.
        let plan = rig.prune(0, false).unwrap();
        assert_eq!(
            plan.kept,
            vec![
                kept(&g[4], &["current", "receipt"]),
                kept(&g[3], &["predecessor"])
            ]
        );
        assert_eq!(plan.removed, vec![g[2].clone(), g[1].clone(), g[0].clone()]);
        assert!(plan.failed.is_empty());
        assert!(
            g.iter().all(|digest| rig.generation_exists(digest)),
            "dry run removed nothing"
        );

        // A pending lifecycle journal naming g[1]'s render receipt keeps g[1].
        let journal = serde_json::json!({
            "schema": "rustbgpd.ixp-manager.lifecycle/v1",
            "ixp_manager_version": "7.4.0",
            "origin": "https://ixp.example.net",
            "router_handle": "b2-rs1-lan1-ipv4",
            "host": rig.binding(&rig.state),
            "phase": "manual_recovery",
            "callback": null,
            "callback_attempts": 0,
            "candidate_sha256": sha256_hex(
                &fs::read(rig.state.join("generations").join(&g[1]).join("render-receipt.json")).unwrap()
            ),
            "activation_outcome": "recovery_required",
            "error_class": "activation"
        });
        let journal_path = rig.state.join("ixp-manager-lifecycle.json");
        fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
        mode(&journal_path, 0o600);
        let plan = rig.prune(0, false).unwrap();
        assert_eq!(
            plan.kept,
            vec![
                kept(&g[4], &["current", "receipt"]),
                kept(&g[3], &["predecessor"]),
                kept(&g[1], &["journal"]),
            ]
        );
        assert_eq!(plan.removed, vec![g[2].clone(), g[0].clone()]);

        // New journals identify the generation even if its receipt differs.
        let mut reused = journal.clone();
        reused["candidate_generation_sha256"] = g[0].clone().into();
        fs::write(&journal_path, serde_json::to_vec(&reused).unwrap()).unwrap();
        let reused_plan = rig.prune(0, false).unwrap();
        assert!(reused_plan.kept.contains(&kept(&g[0], &["journal"])));
        assert_eq!(reused_plan.removed, vec![g[2].clone(), g[1].clone()]);

        // An unparseable journal is forensic state: refuse.
        fs::write(&journal_path, b"{not json").unwrap();
        assert!(matches!(rig.prune(0, true), Err(PruneError::Refused(_))));
        fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();

        // Any host fence refuses outright, even with --apply.
        let fence = rig.host.join("ixp-manager-host-fence.json");
        fs::write(&fence, b"{}").unwrap();
        assert_eq!(
            rig.prune(0, true),
            Err(PruneError::Refused(
                "ixp-manager-host-fence.json exists; resolve it with recover or remove it by hand before pruning (retained state is forensic)"
            ))
        );
        assert!(
            g.iter().all(|digest| rig.generation_exists(digest)),
            "refusal removed nothing"
        );
        fs::remove_file(&fence).unwrap();

        // Apply removes exactly the plan and leaves a coherent state.
        let applied = rig.prune(0, true).unwrap();
        assert_eq!(applied.removed, vec![g[2].clone(), g[0].clone()]);
        assert!(applied.failed.is_empty());
        for (index, digest) in g.iter().enumerate() {
            assert_eq!(
                rig.generation_exists(digest),
                [1, 3, 4].contains(&index),
                "{index}"
            );
        }
        assert_eq!(rig.current(), format!("generations/{}", g[4]));
        let again = rig.prune(0, true).unwrap();
        assert!(again.removed.is_empty(), "{again:?}");
        assert_eq!(again.kept.len(), 3);
        fs::remove_file(&journal_path).unwrap();
        let candidate = rig.candidate("candidate-noop", 104);
        assert_eq!(
            rig.run(&candidate, false, Path::new("/bin/false")),
            Ok(Status::Noop)
        );
    }

    #[test]
    fn prune_cli_dry_run_lists_exactly_what_apply_removes_and_is_idempotent() {
        let _serial = activation_test_guard();
        let rig = Rig::new();
        let g = rig.generations(4);
        let run = |apply: bool| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_rs-config-render"));
            command
                .args([
                    "prune",
                    "--router-handle",
                    "b2-rs1-lan1-ipv4",
                    "--keep",
                    "1",
                ])
                .arg("--runtime-state-dir")
                .arg(&rig.runtime)
                .arg("--state-dir")
                .arg(&rig.state)
                .arg("--host-state-dir")
                .arg(&rig.host)
                .arg("--rbgp-addr")
                .arg(rig.binding(&rig.state).rbgp_addr());
            if apply {
                command.arg("--apply");
            }
            let output = command.output().unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            let removed: Vec<String> = stdout
                .lines()
                .filter_map(|line| line.strip_prefix("remove "))
                .map(str::to_owned)
                .collect();
            (output.status.code(), stdout, removed)
        };

        let (code, stdout, dry) = run(false);
        assert_eq!(code, Some(0), "{stdout}");
        assert_eq!(dry, vec![g[1].clone(), g[0].clone()]);
        assert!(
            stdout.contains(&format!("keep {} current,receipt,keep-N\n", g[3])),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("keep {} predecessor\n", g[2])),
            "{stdout}"
        );
        assert!(
            stdout.ends_with("prune: dry run — 2 generation(s) would be removed, 2 kept; pass --apply to remove\n"),
            "{stdout}"
        );
        assert!(g.iter().all(|digest| rig.generation_exists(digest)));

        let (code, stdout, applied) = run(true);
        assert_eq!(code, Some(0), "{stdout}");
        assert_eq!(applied, dry);
        assert!(
            stdout.ends_with("prune: removed 2 generation(s), kept 2\n"),
            "{stdout}"
        );
        for (index, digest) in g.iter().enumerate() {
            assert_eq!(rig.generation_exists(digest), index >= 2, "{index}");
        }

        let (code, stdout, second) = run(true);
        assert_eq!(code, Some(0), "{stdout}");
        assert!(second.is_empty(), "{stdout}");
        assert!(
            stdout.ends_with("prune: removed 0 generation(s), kept 2\n"),
            "{stdout}"
        );
    }

    #[test]
    fn prune_apply_failure_leaves_a_staging_leftover_never_a_torn_generation() {
        let _serial = activation_test_guard();
        let rig = Rig::new();
        let g = rig.generations(4);
        let generations = rig.state.join("generations");
        // g[0]'s policy directory cannot be emptied: its removal fails midway.
        mode(&generations.join(&g[0]).join("policy"), 0o500);
        let plan = rig.prune(0, true).unwrap();
        assert_eq!(plan.removed, vec![g[1].clone()]);
        assert_eq!(plan.failed.len(), 1, "{plan:?}");
        assert_eq!(plan.failed[0].0, g[0]);
        // The torn tree left its content-addressed name before the removal
        // started, so it is a staging leftover, not a generation …
        assert!(!rig.generation_exists(&g[0]));
        let leftovers = rig.staging_leftovers();
        assert_eq!(leftovers.len(), 1, "{leftovers:?}");
        assert!(leftovers[0].starts_with(&format!(".{}.", g[0])));
        // … and activating the same content again publishes it afresh.
        let again = rig.candidate("candidate-0-again", 100);
        assert_eq!(
            rig.run(&again, false, &rig.activation),
            Ok(Status::Activated)
        );
        assert_eq!(rig.current(), format!("generations/{}", g[0]));
        // Once removable, the leftover is swept by the next --apply.
        mode(&generations.join(&leftovers[0]).join("policy"), 0o700);
        let plan = rig.prune(0, true).unwrap();
        assert!(plan.failed.is_empty(), "{plan:?}");
        assert_eq!(plan.removed, vec![g[2].clone()]);
        assert!(rig.staging_leftovers().is_empty());
        let plan = rig.prune(0, false).unwrap();
        assert_eq!(plan.kept.len(), 2, "{plan:?}");
    }

    #[test]
    fn prune_holds_the_host_lock_from_the_fence_check_through_the_removals() {
        let _serial = activation_test_guard();
        let rig = Rig::new();
        let g = rig.generations(3);
        let all_present = || g.iter().all(|digest| rig.generation_exists(digest));
        // The fence is written and cleared under the host lock: while a guard
        // holds it (fence present), prune is refused and removes nothing.
        let guard =
            rs_config_render::ixp_manager_host::Guard::claim_new(&rig.binding(&rig.state)).unwrap();
        assert!(matches!(rig.prune(0, true), Err(PruneError::Refused(_))));
        assert!(all_present());
        guard.clear().unwrap();
        drop(guard);
        // The bare lock with no fence refuses too: prune never plans against a
        // fence check it cannot hold until its removals are done.
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(rig.host.join("ixp-manager-host.lock"))
            .unwrap();
        lock.try_lock().unwrap();
        assert_eq!(
            rig.prune(0, true),
            Err(PruneError::Refused(
                "another host command holds ixp-manager-host.lock; wait for it to finish"
            ))
        );
        assert!(all_present());
        drop(lock);
        let plan = rig.prune(0, true).unwrap();
        assert_eq!(plan.removed, vec![g[0].clone()]);
        assert!(!rig.generation_exists(&g[0]));
        // The lock is taken before the fence is read and lives to the end.
        let source = include_str!("../src/prune.rs");
        let lock_at = source.find("ixp_manager_host::host_lock(").unwrap();
        let fence_at = source.find("ixp_manager_host::fence_present(").unwrap();
        assert!(lock_at < fence_at, "host lock must precede the fence check");
        assert!(source.contains("let _host_lock ="));
    }
}

/// Zero dataset counts are only consistent with a receipt that names every
/// client as IRRDB-disabled; a six-key receipt (rendered before those keys
/// existed) keeps the original non-zero requirement.
#[test]
fn zero_dataset_counts_require_every_client_irrdb_disabled() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let candidate = rig.candidate("candidate-counts", 120);
    let receipt_path = candidate.join("render-receipt.json");
    let mut receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    // Two clients so duplicate entries can match the count.
    receipt["counts"]["clients"] = 2.into();
    receipt["counts"]["prefixes"] = 0.into();
    receipt["counts"]["origins"] = 0.into();
    let write = |receipt: &serde_json::Value| {
        fs::write(&receipt_path, serde_json::to_vec(receipt).unwrap()).unwrap();
    };
    let vli = |id: u64| serde_json::json!({ "vlan_interface_id": id, "name": "member" });
    write(&receipt);
    assert_refused(rig.run(&candidate, true, &rig.activation));
    receipt["irrdb_disabled_clients"] = serde_json::json!([vli(1)]);
    write(&receipt);
    assert_refused(rig.run(&candidate, true, &rig.activation));
    let mut legacy = receipt.clone();
    let object = legacy.as_object_mut().unwrap();
    object.remove("irrdb_disabled_clients");
    object.remove("warnings");
    write(&legacy);
    assert_refused(rig.run(&candidate, true, &rig.activation));
    let accepted = [
        serde_json::json!([{}, {}]),
        serde_json::json!([vli(1), vli(1)]),
        serde_json::json!([vli(1), 2]),
        serde_json::json!([vli(1), vli(0)]),
    ]
    .into_iter()
    .filter(|entries| {
        receipt["irrdb_disabled_clients"] = entries.clone();
        write(&receipt);
        rig.run(&candidate, true, &rig.activation)
            != Err(Error::Refused(
                "render-receipt.json contract does not match; re-render the candidate",
            ))
    })
    .collect::<Vec<_>>();
    assert!(
        accepted.is_empty(),
        "accepted malformed entries: {accepted:?}"
    );
    receipt["irrdb_disabled_clients"] = serde_json::json!([vli(1), vli(2)]);
    write(&receipt);
    assert_eq!(
        rig.run(&candidate, true, &rig.activation),
        Ok(Status::Activated)
    );
}

fn check_ixp_manager_75_activation(rig: &Rig) {
    let mut input: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    input["ixp_manager"]["version"] = "7.5.65536".into();
    let context = rig.root.join("candidate-75.json");
    fs::write(&context, serde_json::to_vec(&input).unwrap()).unwrap();
    mode(&context, 0o600);
    let candidate = rig.root.join("candidate-75");
    rs_config_render::ixp_manager::write_checked_candidate(
        &context,
        &candidate,
        300,
        &rig.checker,
        &rig.binding(&rig.state).render_binding(),
        rs_config_render::ixp_manager::SchemaVersion::V1,
    )
    .unwrap();
    let render_receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(candidate.join("render-receipt.json")).unwrap()).unwrap();
    assert_eq!(render_receipt["input"]["ixp_manager_version"], "7.5.65536");
    assert_eq!(
        rig.run(&candidate, true, &rig.activation),
        Ok(Status::Activated)
    );
    assert_eq!(rig.receipt()["status"], "activated");
}

#[test]
fn an_inherited_pipe_held_open_after_exit_is_cut_at_the_settle_deadline() {
    let _serial = activation_test_guard();
    let rig = Rig::new();
    let first = rig.candidate("candidate-a", 150);
    rig.run(&first, true, &rig.activation).unwrap();
    let prior = rig.current();
    // A wrapper that answers correctly, then exits while a background child
    // keeps its inherited stdout and stderr open: the healthy answer must not
    // be waited for past the deadline, nor trusted when the pipe is cut.
    let wrapper = rig.root.join("rbgp-wrapper.sh");
    let holder = rig.root.join("holder.pid");
    executable(
        &wrapper,
        &format!(
            "#!/bin/sh\n\"{}\" \"$@\"; rc=$?\nsleep 300 &\necho $! >> \"{}\"\nexit $rc\n",
            rig.rbgp.display(),
            holder.display()
        ),
    );
    let started = Instant::now();
    let result = activate(&Options {
        candidate: &rig.candidate("candidate-b", 151),
        state_dir: &rig.state,
        checker: &rig.checker,
        rbgp: &wrapper,
        rbgp_addr: rig.binding(&rig.state).rbgp_addr(),
        settle: DEADLINE_SETTLE,
        initial: false,
        activation_command: &rig.activation,
        activation_args: &[],
        binding: &rig.binding(&rig.state),
    });
    let elapsed = started.elapsed();
    for pid in fs::read_to_string(&holder).unwrap().lines() {
        Command::new("kill").arg(pid).status().unwrap();
    }
    assert_eq!(
        result,
        Err(Error::Refused("current runtime is not known-good"))
    );
    // Hang guard only: the held pipe would otherwise last the full 300 s.
    assert!(elapsed < Duration::from_secs(60), "{elapsed:?}");
    assert_eq!(rig.current(), prior);
}
