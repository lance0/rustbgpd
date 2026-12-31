#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

use rs_config_render::activation;
use rs_config_render::ixp_manager;
use rs_config_render::ixp_manager_host::{Binding, Guard};
use rs_config_render::prune;
use rs_config_render::recover;
use serde_json::{Value, json};

const FIXTURE: &[u8] = include_bytes!("fixtures/ixp-manager-v2-supported.json");
const HANDLE: &str = "b2-rs1-lan1-ipv4";
const RECEIPT: &str = "render-receipt.json";
const ACT_RECEIPT: &str = "activation-receipt.json";
const FENCE: &str = "ixp-manager-host-fence.json";
const JOURNAL: &str = "ixp-manager-lifecycle.json";
const HOST_LOCK: &str = "ixp-manager-host.lock";
const ACT_LOCK: &str = "activation.lock";
const LIFE_LOCK: &str = "ixp-manager-lifecycle.lock";
static STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[rustfmt::skip]
fn guard() -> std::sync::MutexGuard<'static, ()> {
    STATE_LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

#[rustfmt::skip]
fn mode(path: &Path, value: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(value)).unwrap();
}

#[rustfmt::skip]
fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    mode(path, 0o700);
}

#[rustfmt::skip]
fn make_removable(dir: &Path) {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            make_removable(&entry.path());
        }
    }
}

type Snapshot = BTreeMap<String, (u32, Vec<u8>)>;

#[rustfmt::skip]
fn snapshot(root: &Path) -> Snapshot {
    fn walk(root: &Path, dir: &Path, out: &mut Snapshot) {
        let Ok(entries) = fs::read_dir(dir) else { return; };
        for entry in entries {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(&path).unwrap();
            let bytes = if meta.file_type().is_symlink() {
                fs::read_link(&path).unwrap().into_os_string().into_encoded_bytes()
            } else if meta.is_dir() {
                walk(root, &path, out);
                Vec::new()
            } else {
                fs::read(&path).unwrap()
            };
            out.insert(name, (meta.permissions().mode() & 0o777, bytes));
        }
    }
    let mut out = Snapshot::new();
    walk(root, root, &mut out);
    out
}

#[rustfmt::skip]
fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    mode(path, 0o600);
}

#[rustfmt::skip]
fn half(path: &Path) {
    let bytes = fs::read(path).unwrap();
    write(path, &bytes[..bytes.len() / 2]);
}

#[rustfmt::skip]
fn edit(path: &Path, mutate: impl FnOnce(&mut Value)) {
    let mut value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    mutate(&mut value);
    write(path, &serde_json::to_vec(&value).unwrap());
}

#[rustfmt::skip]
fn symlink_over(path: &Path, target: &Path) {
    fs::remove_file(path).unwrap();
    symlink(target, path).unwrap();
}

#[rustfmt::skip]
fn save_copy(rig: &Rig, path: &Path, name: &str) -> PathBuf {
    let saved = rig.root.join(name);
    fs::copy(path, &saved).unwrap();
    mode(&saved, 0o600);
    saved
}

#[rustfmt::skip]
struct Rig {
    _temp: tempfile::TempDir,
    root: PathBuf,
    runtime: PathBuf,
    state: PathBuf,
    host: PathBuf,
    key: PathBuf,
    checker: PathBuf,
    rbgp: PathBuf,
    activate: PathBuf,
    binding: Binding,
    next: PathBuf,
}

#[rustfmt::skip]
impl Drop for Rig {
    fn drop(&mut self) {
        make_removable(&self.root);
    }
}

#[rustfmt::skip]
impl Rig {
    fn new() -> Self {
        let cwd = std::env::current_dir().unwrap();
        let temp = tempfile::Builder::new().prefix("damaged-state-").tempdir_in(cwd).unwrap();
        let root = temp.path().to_path_buf();
        mode(&root, 0o700);
        let runtime = root.join(HANDLE);
        let state = runtime.join("activation");
        let host = root.join("host-state");
        private_dir(&runtime);
        private_dir(&state);
        private_dir(&host);
        let key = root.join("api-key");
        write(&key, b"damaged-state-api-key\n");
        let checker = root.join("checker");
        fs::write(&checker, "#!/bin/sh\n[ \"$1\" = --version ] && { echo 'rustbgpd 0.65.0'; exit 0; }\nexit 0\n").unwrap();
        mode(&checker, 0o700);
        let rbgp = root.join("rbgp");
        let script = format!(
            "#!/bin/sh\nroot=$(CDPATH= cd -- \"$(dirname \"$0\")\" && pwd)\ncase \"$*\" in\n  *\" health\")\n    [ -f \"$root/runtime\" ] || {{ echo 'Error: cannot reach rustbgpd at test (connection refused)' >&2; exit 1; }}\n    echo '{{\"healthy\":true}}'; exit 0;;\n  *\" metrics\")\n    printf '%s\\n' 'process_start_time_seconds 1700000000' 'bgp_sighup_reload_outcomes_total{{outcome=\"rejected_no_effect\"}} 0' 'bgp_sighup_signals_coalesced_total 0'; exit 0;;\nesac\n[ \"$(cat \"$root/runtime\" 2>/dev/null)\" = \"$(readlink \"$root/{HANDLE}/activation/current\" 2>/dev/null)\" ] && exit 0\nexit 1\n"
        );
        fs::write(&rbgp, script).unwrap();
        mode(&rbgp, 0o700);
        let activate = root.join("activate");
        let script = format!(
            "#!/bin/sh\nroot=$(CDPATH= cd -- \"$(dirname \"$0\")\" && pwd)\ntarget=$(readlink \"$root/{HANDLE}/activation/current\") || exit 7\nprintf '%s\\n' \"$target\" > \"$root/runtime\"\n"
        );
        fs::write(&activate, script).unwrap();
        mode(&activate, 0o700);
        let binding = Binding::new(
            HANDLE,
            &runtime,
            &state,
            &host,
            &format!("unix://{}", runtime.join("grpc.sock").display()),
        )
        .unwrap();
        let rig = Self {
            _temp: temp, root, runtime, state, host, key, checker, rbgp, activate, binding,
            next: PathBuf::new(),
        };
        let mut rig = rig;
        rig.next = rig.root.join("next-candidate");
        rig.activate_library(&rig.render_candidate(&rig.root.join("first"), 300), true);
        rig.activate_library(&rig.render_candidate(&rig.root.join("second"), 301), false);
        rig.render_candidate(&rig.next, 302);
        write(&rig.path(LIFE_LOCK), b"");
        rig
    }
    fn path(&self, name: &str) -> PathBuf {
        if name == FENCE || name == HOST_LOCK {
            self.host.join(name)
        } else {
            self.state.join(name)
        }
    }
    fn render_candidate(&self, out: &Path, max_prefix: u64) -> PathBuf {
        if out.exists() {
            make_removable(out);
            fs::remove_dir_all(out).unwrap();
        }
        let mut input: Value = serde_json::from_slice(FIXTURE).unwrap();
        input["clients"][0]["max_prefix"] = max_prefix.into();
        ixp_manager::write_checked_candidate_bytes(
            &serde_json::to_vec(&input).unwrap(),
            out,
            300,
            &self.checker,
            &self.binding.render_binding(),
        )
        .unwrap();
        out.to_path_buf()
    }
    fn activate_library(&self, candidate: &Path, initial: bool) {
        let result = activation::activate(&activation::Options {
            candidate,
            state_dir: &self.state,
            checker: &self.checker,
            rbgp: &self.rbgp,
            rbgp_addr: self.binding.rbgp_addr(),
            settle: Duration::from_secs(5),
            initial,
            activation_command: &self.activate,
            activation_args: &[],
            binding: &self.binding,
        });
        assert!(result.is_ok(), "{result:?}");
    }
    fn current(&self) -> String {
        fs::read_link(self.state.join("current")).unwrap().to_string_lossy().into_owned()
    }
    fn receipt_json(&self) -> Value {
        serde_json::from_slice(&fs::read(self.path(ACT_RECEIPT)).unwrap()).unwrap()
    }
    fn receipt_candidate(&self) -> String {
        self.receipt_json()["candidate_sha256"].as_str().unwrap().to_owned()
    }
    fn previous_generation(&self) -> String {
        self.receipt_json()["previous_generation"].as_str().unwrap().to_owned()
    }
    fn place_fence(&self) {
        drop(Guard::claim_new(&self.binding).unwrap());
    }
    fn journal_value(&self) -> Value {
        json!({
            "schema": "rustbgpd.ixp-manager.lifecycle/v1", "ixp_manager_version": "7.4.0",
            "origin": "https://ixp.example.net", "router_handle": HANDLE, "host": self.binding,
            "phase": "manual_recovery", "callback": null, "callback_attempts": 0,
            "candidate_sha256": null, "activation_outcome": "recovery_required",
            "error_class": "activation", "lock_released": false,
        })
    }
    fn write_journal(&self, value: &Value) {
        write(&self.path(JOURNAL), &serde_json::to_vec(value).unwrap());
    }
    fn binding_args(&self) -> Vec<String> {
        vec![
            "--router-handle".into(), HANDLE.into(),
            "--runtime-state-dir".into(), self.runtime.display().to_string(),
            "--state-dir".into(), self.state.display().to_string(),
            "--host-state-dir".into(), self.host.display().to_string(),
            "--rbgp-addr".into(), self.binding.rbgp_addr().into(),
        ]
    }
    fn output(&self, args: &[String], limit_zero: bool) -> Output {
        let mut command = if limit_zero { Command::new("/bin/sh") } else { Command::new(env!("CARGO_BIN_EXE_rs-config-render")) };
        if limit_zero {
            command.args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$@\"", "sh"]);
            command.arg(env!("CARGO_BIN_EXE_rs-config-render"));
        }
        command.args(args).output().unwrap()
    }
    fn activate_cli(&self, candidate: &Path, initial: bool, limit_zero: bool) -> Output {
        self.output(&self.activate_args(candidate, initial), limit_zero)
    }
    fn activate_args(&self, candidate: &Path, initial: bool) -> Vec<String> {
        let mut args = vec![
            "activate".into(), "--candidate".into(), candidate.display().to_string(),
            "--check-with".into(), self.checker.display().to_string(),
            "--rbgp".into(), self.rbgp.display().to_string(),
            "--settle-seconds".into(), "2".into(),
            "--activation-command".into(), self.activate.display().to_string(),
        ];
        args.extend(self.binding_args());
        if initial {
            args.push("--initial".into());
        }
        args
    }
    fn status_cli(&self) -> (i32, BTreeMap<String, String>, String) {
        let before = snapshot(&self.root);
        let mut args = vec!["status".to_owned()];
        args.extend(self.binding_args());
        let output = self.output(&args, false);
        assert_eq!(snapshot(&self.root), before, "status changed state");
        let fields = String::from_utf8(output.stdout).unwrap().lines().map(|line| {
            let (key, value) = line.split_once(": ").unwrap();
            (key.to_owned(), value.to_owned())
        }).collect();
        (output.status.code().unwrap(), fields, String::from_utf8(output.stderr).unwrap())
    }
    fn prune_cli(&self, apply: bool) -> Output {
        let mut args = vec!["prune".into(), "--keep".into(), "0".into()];
        args.extend(self.binding_args());
        if apply {
            args.push("--apply".into());
        }
        self.output(&args, false)
    }
    fn lifecycle_run(&self, origin: &str) -> Output {
        let candidate = self.root.join(".lifecycle-candidate");
        let _ = fs::remove_dir_all(&candidate);
        let mut args = vec![
            "ixp-manager-lifecycle".into(), "run".into(), "--ixp-origin".into(), origin.into(),
            "--api-key-file".into(), self.key.display().to_string(),
            "--candidate-dir".into(), candidate.display().to_string(),
            "--check-with".into(), self.checker.display().to_string(),
            "--max-prefix-restart-seconds".into(), "300".into(),
            "--rbgp".into(), self.rbgp.display().to_string(),
            "--settle-seconds".into(), "2".into(),
            "--activation-command".into(), self.activate.display().to_string(),
        ];
        args.extend(self.binding_args());
        args.push("--allow-http-loopback".into());
        self.output(&args, false)
    }
    fn lifecycle_resume(&self, origin: &str) -> Output {
        let mut args = vec![
            "ixp-manager-lifecycle".into(), "resume".into(), "--ixp-origin".into(), origin.into(),
            "--api-key-file".into(), self.key.display().to_string(),
        ];
        args.extend(self.binding_args());
        args.push("--allow-http-loopback".into());
        self.output(&args, false)
    }
    fn recover_cli(&self, verb: Vec<&str>, apply: bool, origin: &str, limit_zero: bool) -> Output {
        let mut args: Vec<String> = vec!["recover".into()];
        args.extend(verb.into_iter().map(str::to_owned));
        args.extend(self.binding_args());
        if apply {
            args.push("--apply".into());
        }
        for part in ["--ixp-origin", origin, "--api-key-file", self.key.to_str().unwrap(), "--request-timeout-seconds", "2", "--allow-http-loopback"] {
            args.push(part.to_owned());
        }
        self.output(&args, limit_zero)
    }
    fn set_current(&self, target: &str) {
        let temporary = self.state.join(".current.test-repair");
        let _ = fs::remove_file(&temporary);
        symlink(target, &temporary).unwrap();
        fs::rename(&temporary, self.state.join("current")).unwrap();
        assert!(Command::new(&self.activate).status().unwrap().success());
    }
    fn next_activation_succeeds(&self) {
        let output = self.activate_cli(&self.next, false, false);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    }
}

#[rustfmt::skip]
fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[rustfmt::skip]
fn failed(output: &Output, code: i32, needles: &[&str], label: &str) {
    let text = stderr(output);
    assert_eq!(output.status.code(), Some(code), "{label}: {text}");
    for needle in needles {
        assert!(text.contains(needle), "{label}: missing {needle:?} in {text:?}");
    }
    assert!(output.stdout.is_empty(), "{label}: unexpected stdout");
}

#[rustfmt::skip]
fn unchanged(rig: &Rig, before: &Snapshot, label: &str) {
    assert_eq!(snapshot(&rig.root), *before, "{label}: state changed");
}

#[rustfmt::skip]
struct HttpOnce {
    origin: String,
    join: thread::JoinHandle<String>,
}

const CONTROL: &[u8] = br#"{"last_update_started":"2026-08-20T00:00:00+00:00","last_update_started_unix":1787184000,"last_updated":"2026-08-20T00:00:00+00:00","last_updated_unix":1787184000}"#;

#[rustfmt::skip]
impl HttpOnce {
    fn start(status: u16, body: &'static [u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let join = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 2048];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&chunk[..count]);
            }
            let _ = write!(stream, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = stream.write_all(body);
            String::from_utf8_lossy(&request).into_owned()
        });
        Self { origin, join }
    }
    fn request(self) -> String {
        self.join.join().unwrap()
    }
}

#[rustfmt::skip]
type Damage = fn(&Rig);
type Needles = &'static [&'static str];
type SimpleCase = (&'static str, Damage, Needles);
type CurrentCase = (&'static str, Damage, &'static str, Needles, &'static str);
type FenceCase = (&'static str, Damage, &'static str);
type ReceiptCase = (&'static str, Damage, &'static str, bool);
type PruneCase = (&'static str, Damage, Needles, Damage);

macro_rules! cases {
    ($($label:expr, $damage:expr, $needles:expr;)+) => {
        vec![$(($label, $damage as Damage, $needles)),+]
    };
}

#[test]
#[rustfmt::skip]
fn candidate_receipt_damage_refuses_and_rerender_recovers() {
    let _guard = guard();
    let rows: Vec<SimpleCase> = cases! {
        "missing", |r| fs::remove_file(r.next.join(RECEIPT)).unwrap(), &["render-receipt.json", "re-render the candidate"];
        "empty", |r| write(&r.next.join(RECEIPT), b""), &["render-receipt.json is invalid", "re-render"];
        "half", |r| half(&r.next.join(RECEIPT)), &["render-receipt.json is invalid", "re-render"];
        "missing field", |r| edit(&r.next.join(RECEIPT), |v| { v.as_object_mut().unwrap().remove("strict_check"); }), &["render-receipt.json contract does not match", "re-render"];
        "newer schema", |r| edit(&r.next.join(RECEIPT), |v| v["input"]["schema"] = "rustbgpd.ixp-manager.router-config/v3".into()), &["render-receipt.json contract does not match", "re-render"];
        "wrong mode", |r| mode(&r.next.join(RECEIPT), 0o644), &["render-receipt.json", "re-render"];
        "symlink", |r| { let saved = save_copy(r, &r.next.join(RECEIPT), "saved-receipt"); symlink_over(&r.next.join(RECEIPT), &saved); }, &["render-receipt.json", "re-render"];
        "foreign binding", |r| edit(&r.next.join(RECEIPT), |v| { v["host"]["router_handle"] = "other".into(); v["input"]["router_handle"] = "other".into(); }), &["render-receipt.json host binding", "this handle"];
        "tree differs", |r| write(&r.next.join("extra.conf"), b"extra"), &["candidate tree differs from render-receipt.json", "re-render"];
    };
    for (label, damage, needles) in rows {
        let rig = Rig::new();
        let current = rig.current();
        damage(&rig);
        let before = snapshot(&rig.root);
        let output = rig.activate_cli(&rig.next, false, false);
        failed(&output, 2, needles, label);
        unchanged(&rig, &before, label);
        assert_eq!(rig.current(), current, "{label}: current moved");
        rig.render_candidate(&rig.next, 302);
        rig.next_activation_succeeds();
    }
}

#[test]
#[rustfmt::skip]
fn current_and_generation_damage_refuses_and_repoint_recovers() {
    let _guard = guard();
    let current_row = &["current must be a relative generations/<digest> symlink", "re-point current"];
    let initial = Rig::new();
    let current = initial.current();
    let before = snapshot(&initial.root);
    let output = initial.activate_cli(&initial.next, true, false);
    failed(&output, 2, &["--initial requires no existing current generation", "omit --initial"], "initial existing current");
    unchanged(&initial, &before, "initial existing current");
    assert_eq!(initial.current(), current);
    let rows: Vec<CurrentCase> = vec![
        ("missing", |r| fs::remove_file(r.state.join("current")).unwrap(), "none", &["no current generation exists", "--initial"], ""),
        ("regular file", |r| { fs::remove_file(r.state.join("current")).unwrap(); write(&r.state.join("current"), b"generations/x"); mode(&r.state.join("current"), 0o644); }, "invalid", current_row, "current must be a relative"),
        ("absolute link", |r| { let abs = r.state.join(r.current()); symlink_over(&r.state.join("current"), &abs); }, "invalid", current_row, "current must be a relative"),
        ("non-digest", |r| { private_dir(&r.state.join("generations/not-a-digest")); symlink_over(&r.state.join("current"), Path::new("generations/not-a-digest")); }, "invalid", &["current generation is invalid (target is not a generation digest)", "re-point current"], "target is not a generation digest"),
        ("generation receipt missing", |r| fs::remove_file(r.state.join(r.current()).join(RECEIPT)).unwrap(), "invalid", &["current generation is invalid (candidate directory and render-receipt.json", "re-point current"], "render-receipt.json"),
        ("generation hash mismatch", |r| write(&r.state.join(r.current()).join("config.toml"), b"corrupted = true\n"), "invalid", &["current generation is invalid (candidate file hash mismatch", "re-point current"], "candidate file hash mismatch"),
        ("generation foreign binding", |r| edit(&r.state.join(r.current()).join(RECEIPT), |v| { v["host"]["router_handle"] = "other".into(); v["input"]["router_handle"] = "other".into(); }), "invalid", &["current generation is invalid (render-receipt.json host binding does not match", "re-point current"], "host binding does not match"),
    ];
    for (label, damage, status_value, needles, status_reason) in rows {
        let rig = Rig::new();
        let current = rig.current();
        let previous = rig.previous_generation();
        let previous_digest = previous.strip_prefix("generations/").unwrap().to_owned();
        damage(&rig);
        let before = snapshot(&rig.root);
        let (code, fields, text) = rig.status_cli();
        assert_eq!(code, 0, "{label}: {text}");
        let field = &fields["current"];
        assert!(if status_value == "none" { field == "none" } else { field.starts_with("invalid") }, "{label}: {field}");
        if !status_reason.is_empty() {
            assert!(field.contains(status_reason), "{label}: status reason missing: {field}");
        }
        unchanged(&rig, &before, label);
        let output = rig.activate_cli(&rig.next, false, false);
        failed(&output, 2, needles, label);
        unchanged(&rig, &before, label);
        if label == "missing" {
            assert!(fs::symlink_metadata(rig.state.join("current")).is_err());
            rig.set_current(&format!("generations/{}", rig.receipt_candidate()));
        } else if label.starts_with("generation ") {
            fs::remove_dir_all(rig.state.join(&current)).unwrap();
            rig.set_current(&format!("generations/{previous_digest}"));
        } else {
            rig.set_current(&format!("generations/{}", rig.receipt_candidate()));
        }
        rig.next_activation_succeeds();
    }
}

#[test]
#[rustfmt::skip]
fn lock_file_damage_refuses_and_repair_recovers() {
    let _guard = guard();
    enum Kind { Host, Activation, Lifecycle }
    struct Row {
        label: &'static str, kind: Kind, damage: fn(&Rig),
        needles: &'static [&'static str], repair: fn(&Rig),
    }
    let rows = vec![
        Row { label: "host lock wrong mode", kind: Kind::Host, damage: |r| mode(&r.path(HOST_LOCK), 0o644), needles: &["ixp-manager-host.lock", "fix its mode or remove it"], repair: |r| mode(&r.path(HOST_LOCK), 0o600) },
        Row { label: "host lock symlink", kind: Kind::Host, damage: |r| { let s = r.root.join("saved-host-lock"); write(&s, b""); symlink_over(&r.path(HOST_LOCK), &s); }, needles: &["ixp-manager-host.lock", "remove it while no host command runs"], repair: |r| fs::remove_file(r.path(HOST_LOCK)).unwrap() },
        Row { label: "activation lock wrong mode", kind: Kind::Activation, damage: |r| mode(&r.path(ACT_LOCK), 0o644), needles: &["activation.lock", "fix its mode or remove it"], repair: |r| mode(&r.path(ACT_LOCK), 0o600) },
        Row { label: "activation lock symlink", kind: Kind::Activation, damage: |r| { let s = r.root.join("saved-act-lock"); write(&s, b""); symlink_over(&r.path(ACT_LOCK), &s); }, needles: &["activation.lock", "remove it while no activation runs"], repair: |r| fs::remove_file(r.path(ACT_LOCK)).unwrap() },
        Row { label: "lifecycle lock wrong mode", kind: Kind::Lifecycle, damage: |r| mode(&r.path(LIFE_LOCK), 0o644), needles: &["ixp-manager-lifecycle.lock", "fix its mode or remove it"], repair: |r| mode(&r.path(LIFE_LOCK), 0o600) },
        Row { label: "lifecycle lock symlink", kind: Kind::Lifecycle, damage: |r| { let s = r.root.join("saved-life-lock"); write(&s, b""); symlink_over(&r.path(LIFE_LOCK), &s); }, needles: &["ixp-manager-lifecycle.lock", "remove it while no lifecycle command runs"], repair: |r| fs::remove_file(r.path(LIFE_LOCK)).unwrap() },
    ];
    for row in rows {
        let rig = Rig::new();
        (row.damage)(&rig);
        let current = rig.current();
        let before = snapshot(&rig.root);
        let output = match row.kind {
            Kind::Host | Kind::Activation => rig.activate_cli(&rig.next, false, false),
            Kind::Lifecycle => rig.lifecycle_run("https://127.0.0.1:1"),
        };
        failed(&output, 2, row.needles, row.label);
        unchanged(&rig, &before, row.label);
        assert_eq!(rig.current(), current, "{}: current moved", row.label);
        (row.repair)(&rig);
        match row.kind {
            Kind::Host | Kind::Activation => rig.next_activation_succeeds(),
            Kind::Lifecycle => {
                let server = HttpOnce::start(423, b"");
                let output = rig.lifecycle_run(&server.origin);
                let request = server.request();
                failed(&output, 2, &["IXP Manager update lock was not acquired"], row.label);
                assert!(request.contains("get-update-lock"), "{request}");
                assert!(!rig.path(FENCE).exists() && !rig.path(JOURNAL).exists());
            }
        }
    }
}

#[test]
#[rustfmt::skip]
fn dangling_lock_symlinks_are_refused_without_creating_target() {
    let _guard = guard();
    enum Kind { Host, Activation, Lifecycle }
    for (name, kind) in [(HOST_LOCK, Kind::Host), (ACT_LOCK, Kind::Activation), (LIFE_LOCK, Kind::Lifecycle)] {
        let rig = Rig::new();
        let target = rig.root.join(format!("dangling-{name}-target"));
        symlink_over(&rig.path(name), &target);
        let before = snapshot(&rig.root);
        let output = match kind {
            Kind::Host | Kind::Activation => rig.activate_cli(&rig.next, false, false),
            Kind::Lifecycle => rig.lifecycle_run("https://127.0.0.1:1"),
        };
        failed(&output, 2, &[name, "is not a private mode-0600 regular file", "fix its mode or remove it while no"], name);
        assert!(!target.exists(), "{name}: symlink target was created");
        unchanged(&rig, &before, name);
        fs::remove_file(rig.path(name)).unwrap();
        match kind {
            Kind::Host | Kind::Activation => rig.next_activation_succeeds(),
            Kind::Lifecycle => {
                let server = HttpOnce::start(423, b"");
                let output = rig.lifecycle_run(&server.origin);
                server.request();
                failed(&output, 2, &["IXP Manager update lock was not acquired"], name);
            }
        }
    }
}

#[test]
fn a_new_lock_with_write_permission_masked_out_refuses_before_fencing() {
    let _guard = guard();
    let rig = Rig::new();
    fs::remove_file(rig.path(HOST_LOCK)).unwrap();
    let out = Command::new("/bin/sh")
        .args(["-c", "umask 0277; exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_rs-config-render"))
        .args(rig.activate_args(&rig.root.join("absent"), false))
        .output()
        .unwrap();
    failed(&out, 2, &[HOST_LOCK], "masked host lock");
    assert!(!rig.path(FENCE).exists());
}

#[test]
#[rustfmt::skip]
fn missing_locks_are_created_and_commands_succeed() {
    let _guard = guard();
    let rig = Rig::new();
    fs::remove_file(rig.path(ACT_LOCK)).unwrap();
    fs::remove_file(rig.path(HOST_LOCK)).unwrap();
    rig.next_activation_succeeds();
    for name in [ACT_LOCK, HOST_LOCK] {
        assert_eq!(fs::metadata(rig.path(name)).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let rig = Rig::new();
    fs::remove_file(rig.path(LIFE_LOCK)).unwrap();
    let server = HttpOnce::start(423, b"");
    let output = rig.lifecycle_run(&server.origin);
    let request = server.request();
    failed(&output, 2, &["IXP Manager update lock was not acquired"], "missing lifecycle lock");
    assert!(request.contains("get-update-lock"), "{request}");
    assert_eq!(fs::metadata(rig.path(LIFE_LOCK)).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!rig.path(FENCE).exists());
}

#[test]
#[rustfmt::skip]
fn fence_damage_refuses_and_hand_removal_recovers() {
    let _guard = guard();
    let rig = Rig::new();
    let (code, fields, text) = rig.status_cli();
    assert_eq!(code, 0, "{text}");
    assert_eq!(fields["fence"], "absent");
    let before = snapshot(&rig.root);
    let output = rig.recover_cli(vec!["clear"], true, "https://ixp.example.net", false);
    failed(&output, 2, &["ixp-manager-host-fence.json is absent", "nothing to recover"], "fence missing");
    unchanged(&rig, &before, "fence missing");
    let output = rig.prune_cli(true);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    unchanged(&rig, &before, "fence missing");
    rig.next_activation_succeeds();
    let rows: Vec<FenceCase> = vec![
        ("empty", |r| write(&r.path(FENCE), b""), "unreadable"),
        ("half", |r| write(&r.path(FENCE), b"{\"router_handle\":\"b2-"), "unreadable"),
        ("missing field", |r| edit(&r.path(FENCE), |v| { v.as_object_mut().unwrap().remove("rbgp_addr"); }), "unreadable"),
        ("newer schema", |r| edit(&r.path(FENCE), |v| v["schema"] = "v2".into()), "unreadable"),
        ("wrong mode", |r| mode(&r.path(FENCE), 0o644), "unreadable"),
        ("symlink", |r| { let saved = save_copy(r, &r.path(FENCE), "saved-fence"); symlink_over(&r.path(FENCE), &saved); }, "unreadable"),
        ("foreign handle", |r| {
            let runtime = r.root.join("foreign-ipv4"); private_dir(&runtime);
            let state = runtime.join("activation"); private_dir(&state);
            let foreign = Binding::new("foreign-ipv4", &runtime, &state, &r.host, &format!("unix://{}/grpc.sock", runtime.display())).unwrap();
            write(&r.path(FENCE), &serde_json::to_vec(&foreign).unwrap());
        }, "foreign"),
    ];
    for (label, damage, expected) in rows {
        let rig = Rig::new();
        rig.place_fence();
        damage(&rig);
        let current = rig.current();
        let before = snapshot(&rig.root);
        let (code, fields, text) = rig.status_cli();
        assert_eq!(code, 0, "{label}: {text}");
        assert_eq!(fields["fence"], expected, "{label}");
        unchanged(&rig, &before, label);
        let action = if expected == "foreign" { "resolve it under its own binding" } else { "remove it by hand before recovering" };
        let output = rig.recover_cli(vec!["clear"], true, "https://ixp.example.net", false);
        failed(&output, 2, &["ixp-manager-host-fence.json", action], label);
        unchanged(&rig, &before, label);
        let output = rig.prune_cli(true);
        failed(&output, 2, &["ixp-manager-host-fence.json", "resolve it with recover or remove it by hand"], label);
        unchanged(&rig, &before, label);
        let output = rig.activate_cli(&rig.next, false, false);
        failed(&output, 5, &["recovery required; inspect private activation state"], label);
        unchanged(&rig, &before, label);
        assert_eq!(rig.current(), current, "{label}: current moved");
        fs::remove_file(rig.path(FENCE)).unwrap();
        rig.next_activation_succeeds();
    }
}

#[test]
#[rustfmt::skip]
fn prune_refuses_damaged_lifecycle_journals() {
    let _guard = guard();
    enum Kind { NewSchema, NonPrivate, Symlink, ForeignHost, ForeignHandle }
    let rows = vec![
        ("newer schema", Kind::NewSchema),
        ("wrong mode", Kind::NonPrivate),
        ("symlink", Kind::Symlink),
        ("foreign host", Kind::ForeignHost),
        ("foreign handle", Kind::ForeignHandle),
    ];
    for (label, kind) in rows {
        let rig = Rig::new();
        let mut value = rig.journal_value();
        match kind {
            Kind::NewSchema => { value["schema"] = "rustbgpd.ixp-manager.lifecycle/v2".into(); rig.write_journal(&value); }
            Kind::NonPrivate => { rig.write_journal(&value); mode(&rig.path(JOURNAL), 0o644); }
            Kind::Symlink => {
                let saved = rig.root.join("saved-journal.json");
                write(&saved, &serde_json::to_vec(&value).unwrap());
                rig.write_journal(&value);
                symlink_over(&rig.path(JOURNAL), &saved);
            }
            Kind::ForeignHost => {
                let runtime = rig.root.join("foreign-ipv4"); private_dir(&runtime);
                let state = runtime.join("activation"); private_dir(&state);
                let foreign = Binding::new("foreign-ipv4", &runtime, &state, &rig.host, &format!("unix://{}/grpc.sock", runtime.display())).unwrap();
                value["host"] = serde_json::to_value(foreign).unwrap();
                rig.write_journal(&value);
            }
            Kind::ForeignHandle => { value["router_handle"] = "other-ipv4".into(); rig.write_journal(&value); }
        }
        let before = snapshot(&rig.root);
        let output = rig.prune_cli(true);
        failed(&output, 2, &[JOURNAL], label);
        unchanged(&rig, &before, label);
        fs::remove_file(rig.path(JOURNAL)).unwrap();
        let output = rig.prune_cli(true);
        assert_eq!(output.status.code(), Some(0), "{label}: {}", stderr(&output));
    }
}

#[test]
#[rustfmt::skip]
fn journal_damage_refuses_and_hand_removal_recovers() {
    let _guard = guard();
    let rig = Rig::new();
    rig.place_fence();
    let (code, fields, text) = rig.status_cli();
    assert_eq!(code, 0, "{text}");
    assert_eq!(fields["journal"], "absent");
    let before = snapshot(&rig.root);
    let output = rig.lifecycle_resume("https://ixp.example.net");
    failed(&output, 2, &["no ixp-manager-lifecycle.json exists", "nothing to resume"], "journal missing");
    unchanged(&rig, &before, "journal missing");
    let output = rig.recover_cli(vec!["clear"], true, "https://ixp.example.net", false);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(!rig.path(FENCE).exists());
    rig.next_activation_succeeds();
    enum Kind { Empty, Half, MissingField, NewSchema, NonPrivate, Symlink, ForeignHost, ForeignOrigin }
    let rows: Vec<(&str, Kind, &str)> = vec![
        ("empty", Kind::Empty, "unreadable"),
        ("half", Kind::Half, "unreadable"),
        ("missing field", Kind::MissingField, "unreadable"),
        ("newer schema", Kind::NewSchema, "unreadable"),
        ("wrong mode", Kind::NonPrivate, "unreadable"),
        ("symlink", Kind::Symlink, "unreadable"),
        ("foreign host", Kind::ForeignHost, "present"),
        ("foreign origin", Kind::ForeignOrigin, "present"),
    ];
    for (label, kind, journal_field) in rows {
        let rig = Rig::new();
        let mut value = rig.journal_value();
        match kind {
            Kind::Empty => write(&rig.path(JOURNAL), b""),
            Kind::Half => write(&rig.path(JOURNAL), &serde_json::to_vec(&value).unwrap()[..10]),
            Kind::MissingField => { value.as_object_mut().unwrap().remove("phase"); rig.write_journal(&value); }
            Kind::NewSchema => { value["schema"] = "rustbgpd.ixp-manager.lifecycle/v2".into(); rig.write_journal(&value); }
            Kind::NonPrivate => { rig.write_journal(&value); mode(&rig.path(JOURNAL), 0o644); }
            Kind::Symlink => { let saved = rig.root.join("saved-journal.json"); write(&saved, &serde_json::to_vec(&value).unwrap()); rig.write_journal(&value); symlink_over(&rig.path(JOURNAL), &saved); }
            Kind::ForeignHost => {
                let runtime = rig.root.join("foreign-ipv4"); private_dir(&runtime);
                let state = runtime.join("activation"); private_dir(&state);
                let foreign = Binding::new("foreign-ipv4", &runtime, &state, &rig.host, &format!("unix://{}/grpc.sock", runtime.display())).unwrap();
                value["host"] = serde_json::to_value(foreign).unwrap();
                rig.write_journal(&value);
            }
            Kind::ForeignOrigin => { value["origin"] = "https://other.example.net".into(); rig.write_journal(&value); }
        }
        let before = snapshot(&rig.root);
        let (code, fields, text) = rig.status_cli();
        assert_eq!(code, 0, "{label}: {text}");
        assert_eq!(fields["journal"], journal_field, "{label}");
        unchanged(&rig, &before, label);
        let current = rig.current();
        let output = rig.lifecycle_run("https://127.0.0.1:1");
        if matches!(kind, Kind::NonPrivate | Kind::Symlink) {
            failed(&output, 5, &["ixp-manager-lifecycle.json", "manual-recovery runbook", "removing the journal and any host fence by hand"], label);
            assert!(rig.path(FENCE).exists(), "{label}: run must leave its forensic fence");
            // The fence stops the next run until the operator has removed both.
            let output = rig.lifecycle_run("https://127.0.0.1:1");
            failed(&output, 5, &["manual recovery required"], label);
            fs::remove_file(rig.path(FENCE)).unwrap();
        } else if matches!(kind, Kind::ForeignHost | Kind::ForeignOrigin) {
            failed(&output, 2, &["ixp-manager-lifecycle.json", "another handle or host"], label);
            unchanged(&rig, &before, label);
        } else {
            failed(&output, 2, &["ixp-manager-lifecycle.json", "manual-recovery runbook"], label);
            unchanged(&rig, &before, label);
        }
        rig.place_fence();
        let before_fenced = snapshot(&rig.root);
        let foreign = matches!(kind, Kind::ForeignHost | Kind::ForeignOrigin);
        let action = if foreign { "resolve it under its own binding" } else { "manual-recovery runbook" };
        let output = rig.lifecycle_resume("https://ixp.example.net");
        failed(&output, if foreign { 2 } else { 5 }, &["ixp-manager-lifecycle.json", action], label);
        unchanged(&rig, &before_fenced, label);
        let output = rig.recover_cli(vec!["clear"], true, "https://ixp.example.net", false);
        failed(&output, 2, &["ixp-manager-lifecycle.json", action], label);
        unchanged(&rig, &before_fenced, label);
        assert_eq!(rig.current(), current, "{label}: current moved");
        fs::remove_file(rig.path(JOURNAL)).unwrap();
        fs::remove_file(rig.path(FENCE)).unwrap();
        rig.next_activation_succeeds();
    }
}

#[test]
#[rustfmt::skip]
fn activation_receipt_damage_is_reported_and_repaired() {
    let _guard = guard();
    let rows: Vec<ReceiptCase> = vec![
        ("missing", |r| fs::remove_file(r.path(ACT_RECEIPT)).unwrap(), "absent", false),
        ("empty", |r| write(&r.path(ACT_RECEIPT), b""), "unreadable", true),
        ("half", |r| half(&r.path(ACT_RECEIPT)), "unreadable", true),
        ("missing field", |r| edit(&r.path(ACT_RECEIPT), |v| { v.as_object_mut().unwrap().remove("candidate_sha256"); }), "unreadable", true),
        ("newer schema", |r| edit(&r.path(ACT_RECEIPT), |v| v["schema"] = "rustbgpd.ixp-manager.activation/v2".into()), "matches-current", false),
        ("wrong mode", |r| mode(&r.path(ACT_RECEIPT), 0o644), "matches-current", false),
        ("symlink", |r| { let saved = r.root.join("saved-activation-receipt"); fs::rename(r.path(ACT_RECEIPT), &saved).unwrap(); symlink(&saved, r.path(ACT_RECEIPT)).unwrap(); }, "matches-current", false),
        ("invalid previous", |r| edit(&r.path(ACT_RECEIPT), |v| v["previous_generation"] = "not-a-generation".into()), "matches-current", true),
    ];
    for (label, damage, advisory, prune_refuses) in rows {
        let rig = Rig::new();
        let path = rig.path(ACT_RECEIPT);
        let saved = save_copy(&rig, &path, "original-activation-receipt");
        let current = rig.current();
        damage(&rig);
        let before = snapshot(&rig.root);
        let (code, fields, text) = rig.status_cli();
        assert_eq!(code, 0, "{label}: {text}");
        assert_eq!(fields["advisory_receipt"], advisory, "{label}");
        unchanged(&rig, &before, label);
        let output = rig.prune_cli(prune_refuses);
        if prune_refuses {
            failed(&output, 2, &["activation-receipt.json", "restore or remove it before pruning"], label);
        } else {
            assert_eq!(output.status.code(), Some(0), "{label}: {}", stderr(&output));
            unchanged(&rig, &before, label);
        }
        assert_eq!(rig.current(), current, "{label}: current moved");
        if fs::symlink_metadata(&path).is_ok() {
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                fs::remove_dir(&path).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
            }
        }
        fs::copy(&saved, &path).unwrap();
        mode(&path, 0o600);
        let output = rig.prune_cli(false);
        assert_eq!(output.status.code(), Some(0), "{label}: {}", stderr(&output));
        rig.next_activation_succeeds();
    }
}

#[test]
#[rustfmt::skip]
fn activation_receipt_write_failure_names_file_and_retry_succeeds() {
    let _guard = guard();
    let rig = Rig::new();
    rig.place_fence();
    let receipt = rig.path(ACT_RECEIPT);
    let saved = save_copy(&rig, &receipt, "original-receipt");
    fs::remove_file(&receipt).unwrap();
    private_dir(&receipt);
    let server = HttpOnce::start(200, CONTROL);
    let mut journal = rig.journal_value();
    journal["origin"] = server.origin.clone().into();
    rig.write_journal(&journal);
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(fs::read(rig.state.join(rig.current()).join(RECEIPT)).unwrap());
    journal["candidate_sha256"] = hash.iter().fold(String::new(), |mut s, byte| { use std::fmt::Write as _; write!(s, "{byte:02x}").unwrap(); s }).into();
    rig.write_journal(&journal);
    let before = snapshot(&rig.root);
    let verb = vec!["keep-current", "--rbgp", rig.rbgp.to_str().unwrap()];
    let output = rig.recover_cli(verb.clone(), true, &server.origin, false);
    let text = stderr(&output);
    assert_eq!(output.status.code(), Some(5), "{text}");
    assert!(text.contains("activation-receipt.json could not be written"), "{text}");
    assert!(text.contains("fix state directory permissions and free space"), "{text}");
    assert!(String::from_utf8_lossy(&output.stdout).ends_with("keep-current: probe: daemon healthy, runtime equals current\n"));
    unchanged(&rig, &before, "receipt write failure");
    fs::remove_dir(&receipt).unwrap();
    fs::copy(&saved, &receipt).unwrap();
    mode(&receipt, 0o600);
    let output = rig.recover_cli(verb, true, &server.origin, false);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let request = server.request();
    assert!(request.contains("POST /admin/api/v4/router/updated/"), "{request}");
    assert!(!rig.path(FENCE).exists() && !rig.path(JOURNAL).exists());
    let (code, fields, text) = rig.status_cli();
    assert_eq!(code, 0, "{text}");
    assert_eq!(fields["advisory_receipt"], "matches-current");
    rig.next_activation_succeeds();
}

#[test]
#[rustfmt::skip]
fn prune_state_damage_refuses_and_repair_recovers() {
    let _guard = guard();
    let rows: Vec<PruneCase> = vec![
        ("generations symlink", |r| { fs::rename(r.state.join("generations"), r.root.join("gen-backup")).unwrap(); symlink(r.root.join("gen-backup"), r.state.join("generations")).unwrap(); }, &["generations/ is unreadable"], |r| { fs::remove_file(r.state.join("generations")).unwrap(); fs::rename(r.root.join("gen-backup"), r.state.join("generations")).unwrap(); }),
        ("generations unreadable", |r| mode(&r.state.join("generations"), 0o000), &["generations/ is unreadable", "fix its permissions or restore it"], |r| mode(&r.state.join("generations"), 0o700)),
        ("generations file", |r| { fs::rename(r.state.join("generations"), r.root.join("gen-backup")).unwrap(); write(&r.state.join("generations"), b"not a directory"); }, &["generations/ is unreadable", "fix its permissions or restore it"], |r| { fs::remove_file(r.state.join("generations")).unwrap(); fs::rename(r.root.join("gen-backup"), r.state.join("generations")).unwrap(); }),
        ("current unreadable", |r| { fs::remove_file(r.state.join("current")).unwrap(); write(&r.state.join("current"), b"not a symlink"); }, &["current generation symlink is unreadable", "re-point current"], |r| { fs::remove_file(r.state.join("current")).unwrap(); symlink(format!("generations/{}", r.receipt_candidate()), r.state.join("current")).unwrap(); }),
        ("current unpublished", |r| { fs::remove_file(r.state.join("current")).unwrap(); symlink(format!("generations/{}", "1".repeat(64)), r.state.join("current")).unwrap(); }, &["current target is not a published generation under generations/", "re-point current"], |r| { fs::remove_file(r.state.join("current")).unwrap(); symlink(format!("generations/{}", r.receipt_candidate()), r.state.join("current")).unwrap(); }),
        ("activation receipt unreadable", |r| write(&r.path(ACT_RECEIPT), b"{broken"), &["activation-receipt.json is unreadable", "restore or remove it before pruning"], |r| fs::remove_file(r.path(ACT_RECEIPT)).unwrap()),
        ("journal unreadable", |r| write(&r.path(JOURNAL), b"{broken"), &["ixp-manager-lifecycle.json is unreadable", "resolve or remove it before pruning"], |r| fs::remove_file(r.path(JOURNAL)).unwrap()),
    ];
    for (label, damage, needles, repair) in rows {
        let rig = Rig::new();
        damage(&rig);
        let before = snapshot(&rig.root);
        let output = rig.prune_cli(true);
        failed(&output, 2, needles, label);
        unchanged(&rig, &before, label);
        repair(&rig);
        let output = rig.prune_cli(true);
        assert_eq!(output.status.code(), Some(0), "{label}: {}", stderr(&output));
    }
}

#[test]
#[rustfmt::skip]
fn prune_refuses_altered_current_generation() {
    let _guard = guard();
    let rig = Rig::new();
    let current = rig.current();
    write(&rig.state.join(&current).join("config.toml"), b"corrupted = true\n");
    let before = snapshot(&rig.root);
    let output = rig.prune_cli(true);
    failed(&output, 2, &["current", "generation"], "altered current");
    unchanged(&rig, &before, "altered current");
    assert_eq!(rig.current(), current);
}

#[test]
#[rustfmt::skip]
fn crash_between_writes_leftovers_are_ignored_and_cleaned() {
    let _guard = guard();
    let rig = Rig::new();
    let staging = rig.state.join(format!("generations/.{}.999.1", rig.receipt_candidate()));
    private_dir(&staging);
    write(&staging.join("partial"), b"torn");
    let backup = rig.state.join("generations/.saved");
    private_dir(&backup);
    write(&backup.join("config"), b"backup");
    let current = rig.current();
    let (code, fields, text) = rig.status_cli();
    assert_eq!(code, 0, "{text}");
    assert_eq!(fields["current"], current);
    let output = rig.prune_cli(true);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(!staging.exists());
    assert_eq!(fs::read(backup.join("config")).unwrap(), b"backup");
    rig.next_activation_succeeds();
    let rig = Rig::new();
    let current = rig.current();
    write(&rig.state.join(".activation-receipt.json.999.1"), b"partial");
    write(&rig.state.join(".ixp-manager-lifecycle.json.999.1.1.tmp"), b"partial");
    symlink(&current, rig.state.join(".current.999.1")).unwrap();
    let (code, fields, text) = rig.status_cli();
    assert_eq!(code, 0, "{text}");
    assert_eq!(fields["current"], current);
    rig.next_activation_succeeds();
    let rig = Rig::new();
    rig.place_fence();
    let (code, fields, text) = rig.status_cli();
    assert_eq!(code, 0, "{text}");
    assert_eq!(fields["fence"], "present");
    assert_eq!(fields["journal"], "absent");
    let output = rig.recover_cli(vec!["clear"], true, "https://ixp.example.net", false);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(!rig.path(FENCE).exists());
    rig.next_activation_succeeds();
    let rig = Rig::new();
    rig.write_journal(&rig.journal_value());
    let (code, fields, text) = rig.status_cli();
    assert_eq!(code, 0, "{text}");
    assert_eq!(fields["journal"], "present");
    assert_eq!(fields["fence"], "absent");
    let output = rig.recover_cli(vec!["clear"], true, "https://ixp.example.net", false);
    failed(&output, 2, &["ixp-manager-host-fence.json is absent", "nothing to recover"], "journal without fence");
    fs::remove_file(rig.path(JOURNAL)).unwrap();
    rig.next_activation_succeeds();
}

#[test]
#[rustfmt::skip]
fn state_directory_named_pipes_are_refused_without_blocking() {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    fn wait<T: Send + 'static>(fifo: &Path, label: &str, run: impl FnOnce() -> T + Send + 'static) -> T {
        use std::os::unix::fs::OpenOptionsExt as _;
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || { let _ = tx.send(run()); });
        let Ok(value) = rx.recv_timeout(Duration::from_secs(10)) else {
            let _ = fs::OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK).open(fifo);
            let _ = worker.join();
            panic!("{label} blocked on a named pipe");
        };
        value
    }
    fn mkpipe(path: &Path) -> u64 {
        let _ = fs::remove_file(path);
        assert!(Command::new("mkfifo").arg(path).status().unwrap().success());
        mode(path, 0o600);
        fs::symlink_metadata(path).unwrap().ino()
    }
    fn pipe_unchanged(path: &Path, ino: u64) {
        let metadata = fs::symlink_metadata(path).unwrap();
        assert!(metadata.file_type().is_fifo());
        assert_eq!(metadata.ino(), ino);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    let _guard = guard();

    let rig = Rig::new();
    let receipt = rig.path(ACT_RECEIPT);
    let ino = mkpipe(&receipt);
    let (state, binding) = (rig.state.clone(), rig.binding.clone());
    let result = wait(&receipt, "activation receipt", move || {
        recover::status(&recover::StatusOptions { state_dir: &state, binding: &binding, rbgp: None }).map(|_| ())
    });
    assert!(result.is_ok(), "{result:?}");
    pipe_unchanged(&receipt, ino);
    let (state, binding) = (rig.state.clone(), rig.binding.clone());
    let result = wait(&receipt, "prune activation receipt", move || {
        prune::prune(&prune::Options { state_dir: &state, keep: 0, apply: false, binding: &binding }).map(|_| ())
    });
    assert!(matches!(result, Err(prune::Error::Refused(_))), "{result:?}");
    pipe_unchanged(&receipt, ino);

    let rig = Rig::new();
    let journal = rig.path(JOURNAL);
    let ino = mkpipe(&journal);
    let (state, binding) = (rig.state.clone(), rig.binding.clone());
    let result = wait(&journal, "prune journal", move || {
        prune::prune(&prune::Options { state_dir: &state, keep: 0, apply: false, binding: &binding }).map(|_| ())
    });
    assert!(matches!(result, Err(prune::Error::Refused(_))), "{result:?}");
    pipe_unchanged(&journal, ino);

    let rig = Rig::new();
    let generation_receipt = rig.state.join(rig.current()).join(RECEIPT);
    let ino = mkpipe(&generation_receipt);
    let mut journal = rig.journal_value();
    journal["candidate_sha256"] = Value::String("1".repeat(64));
    rig.write_journal(&journal);
    let (state, binding) = (rig.state.clone(), rig.binding.clone());
    let result = wait(&generation_receipt, "prune generation receipt", move || {
        prune::prune(&prune::Options { state_dir: &state, keep: 0, apply: false, binding: &binding }).map(|_| ())
    });
    assert!(matches!(result, Err(prune::Error::Refused(_))), "{result:?}");
    pipe_unchanged(&generation_receipt, ino);

    let rig = Rig::new();
    let fence = rig.path(FENCE);
    let ino = mkpipe(&fence);
    let (state, binding) = (rig.state.clone(), rig.binding.clone());
    let result = wait(&fence, "host fence", move || {
        recover::status(&recover::StatusOptions { state_dir: &state, binding: &binding, rbgp: None }).map(|_| ())
    });
    assert!(result.is_ok(), "{result:?}");
    pipe_unchanged(&fence, ino);
}

#[test]
#[rustfmt::skip]
fn renderer_write_failure_leaves_incomplete_candidate_that_rerender_replaces() {
    let _guard = guard();
    let rig = Rig::new();
    let input = rig.root.join("input.json");
    write(&input, FIXTURE);
    let out = rig.root.join("damaged-output");
    let args: Vec<String> = [
        "--input-format", "ixp-manager-v2", "--context", input.to_str().unwrap(),
        "--out-dir", out.to_str().unwrap(), "--max-prefix-restart-seconds", "300",
        "--check-with", rig.checker.to_str().unwrap(), "--router-handle", HANDLE,
        "--runtime-state-dir", rig.runtime.to_str().unwrap(),
    ].iter().map(|part| (*part).to_owned()).collect();
    let output = rig.output(&args, true);
    failed(&output, 8, &["cannot write", "birdwatcher-protocol-aliases.conf"], "renderer write failure");
    assert!(out.exists() && !out.join(RECEIPT).exists());
    make_removable(&out);
    fs::remove_dir_all(&out).unwrap();
    let output = rig.output(&args, false);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(out.join(RECEIPT).is_file());
}

#[test]
#[rustfmt::skip]
fn rollback_with_corrupt_receipt_uses_explicit_target() {
    let _guard = guard();
    let rig = Rig::new();
    let previous = rig.previous_generation();
    rig.place_fence();
    write(&rig.path(ACT_RECEIPT), b"{broken");
    let base = vec!["rollback", "--rbgp", rig.rbgp.to_str().unwrap(), "--activation-command", rig.activate.to_str().unwrap()];
    let before = snapshot(&rig.root);
    let output = rig.recover_cli(base.clone(), false, "https://ixp.example.net", false);
    failed(&output, 2, &["activation-receipt.json absent or stale", "pass --to generations/<digest>"], "rollback without receipt");
    unchanged(&rig, &before, "rollback without receipt");
    let mut with_to = base;
    with_to.extend(["--to", previous.as_str()]);
    let wrong = format!("generations/{}", "0".repeat(64));
    fs::rename(rig.state.join(&previous), rig.state.join(&wrong)).unwrap();
    let mut renamed = with_to.clone();
    *renamed.last_mut().unwrap() = &wrong;
    let before = snapshot(&rig.root);
    for apply in [false, true] {
        let output = rig.recover_cli(renamed.clone(), apply, "https://ixp.example.net", false);
        failed(&output, 2, &["not a published generation"], "misnamed rollback target");
        unchanged(&rig, &before, "misnamed rollback target");
    }
    fs::rename(rig.state.join(&wrong), rig.state.join(&previous)).unwrap();
    let output = rig.recover_cli(with_to.clone(), false, "https://ixp.example.net", false);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let output = rig.recover_cli(with_to, true, "https://ixp.example.net", false);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(rig.current(), previous);
    assert!(!rig.path(FENCE).exists());
    assert_eq!(rig.status_cli().1["advisory_receipt_status"], "rolled_back");
}

#[test]
#[rustfmt::skip]
fn status_reports_single_damaged_current_reason() {
    let _guard = guard();
    let rig = Rig::new();
    let current = rig.current();
    write(&rig.state.join(&current).join("config.toml"), b"corrupted = true\n");
    let before = snapshot(&rig.root);
    let (code, fields, text) = rig.status_cli();
    assert_eq!(code, 0, "{text}");
    assert_eq!(fields["current"], "invalid (candidate file hash mismatch)");
    unchanged(&rig, &before, "damaged current status");
    assert_eq!(rig.current(), current);
}
