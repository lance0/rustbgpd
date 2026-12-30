#![no_main]
//! Fuzz commit-confirm v3 boot recovery with a raw earlier configuration
//! (`commit-confirm-v3-prior.toml`) and the route-server renderer's durable
//! receipt and state files (`render-receipt.json`, `activation-receipt.json`,
//! `ixp-manager-lifecycle.json`, and `ixp-manager-host-fence.json`).
//!
//! Oracles:
//! - Commit-confirm v3: any refusal leaves `config.toml` byte-for-byte
//!   unchanged; any accepted revert restores the verified prior config,
//!   removes the locator, reloads cleanly, and fails closed if a single byte
//!   of `commit-confirm-v3-prior.toml` is tampered with.
//! - Renderer receipts: `recover::status(rbgp: None)` and dry-run
//!   `prune::prune(apply: false)` never create, modify, or delete any file in
//!   the state or host directories; tampering with `config.toml` under a
//!   previously valid `render-receipt.json` is always rejected; unreadable
//!   receipts, journals, or any present/foreign/unreadable host fence always
//!   make `prune` fail closed.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use libfuzzer_sys::fuzz_target;
use rs_config_render::ixp_manager_host::Binding;
use rs_config_render::{prune, recover};
use rustbgpd::state_fuzz::{check_commit_confirm_v3_raw_files, check_commit_confirm_v3_resealed};
use sha2::{Digest as _, Sha256};

const MAX_INPUT_BYTES: usize = 65_536;

const CANDIDATE_TOML: &[u8] = br#"config_epoch = 2
dynamic_neighbors = []
evpn_instances = []
ethernet_segments = []
evpn_ip_vrfs = []
fib_tables = []
bfd_profiles = []
apply_bum_enforcement = true

[global]
asn = 65001
router_id = "192.0.2.1"
listen_port = 1179
runtime_state_dir = "/var/lib/rustbgpd"

[global.telemetry]
log_format = "json"
"#;

fn private_dir(path: &Path) {
    fs::create_dir_all(path).expect("create private dir");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write private file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(base).expect("prefix").to_path_buf();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).expect("readlink");
                out.insert(rel, target.to_string_lossy().as_bytes().to_vec());
            } else if meta.is_dir() {
                walk(base, &path, out);
            } else if meta.is_file() {
                out.insert(rel, fs::read(&path).expect("read file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn split_three(data: &[u8]) -> (&[u8], &[u8], &[u8]) {
    if data.len() < 4 {
        return (data, &[], &[]);
    }
    let n1 = usize::from(u16::from_be_bytes([data[0], data[1]]));
    let n2 = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let rest = &data[4..];
    let a_end = n1.min(rest.len());
    let b_end = (a_end + n2).min(rest.len());
    (&rest[..a_end], &rest[a_end..b_end], &rest[b_end..])
}

fn make_renderer_env() -> (tempfile::TempDir, Binding, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().expect("renderer tempdir");
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).expect("chmod temp");
    let runtime = temp.path().join("rs-fuzz");
    let activation = runtime.join("activation");
    let host = temp.path().join("host");
    private_dir(&runtime);
    private_dir(&activation);
    private_dir(&activation.join("generations"));
    private_dir(&host);
    let rbgp_addr = format!("unix://{}/grpc.sock", runtime.display());
    let binding =
        Binding::new("rs-fuzz", &runtime, &activation, &host, &rbgp_addr).expect("valid binding");
    (temp, binding, activation, host)
}

fn check_renderer_readonly_and_cross_checks(
    temp_root: &Path,
    binding: &Binding,
    activation: &Path,
) -> (recover::Report, Result<prune::Plan, prune::Error>) {
    let before = snapshot_tree(temp_root);
    let opts = recover::StatusOptions {
        state_dir: activation,
        binding,
        rbgp: None,
    };
    let report = recover::status(&opts).expect("recover::status must succeed on readable dir");
    let report2 = recover::status(&opts).expect("recover::status repeat");
    assert_eq!(report, report2, "recover::status was non-deterministic");

    let prune_opts = prune::Options {
        state_dir: activation,
        keep: 2,
        apply: false,
        binding,
    };
    let plan = prune::prune(&prune_opts);
    let plan2 = prune::prune(&prune_opts);
    assert_eq!(
        plan.as_ref().ok(),
        plan2.as_ref().ok(),
        "dry-run prune was non-deterministic"
    );

    // Neither `status` nor dry-run `prune` may alter any file outside lock files.
    let mut after = snapshot_tree(temp_root);
    after.retain(|p, _| !p.to_string_lossy().ends_with(".lock"));
    let mut before_filtered = before;
    before_filtered.retain(|p, _| !p.to_string_lossy().ends_with(".lock"));
    assert_eq!(
        after, before_filtered,
        "read-only status/dry-run prune modified state files"
    );

    // Cross-module fail-closed invariants:
    let fence = report.get("fence");
    let journal = report.get("journal");
    if fence != Some("absent") || journal == Some("unreadable") {
        assert!(
            plan.is_err(),
            "dry-run prune succeeded despite fence={fence:?} journal={journal:?}"
        );
    }
    if let Ok(receipt_bytes) = fs::read(activation.join("activation-receipt.json")) {
        let valid_candidate = serde_json::from_slice::<serde_json::Value>(&receipt_bytes)
            .ok()
            .and_then(|v| v["candidate_sha256"].as_str().map(str::to_owned))
            .is_some_and(|d| {
                d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            });
        if !valid_candidate {
            assert!(
                plan.is_err(),
                "dry-run prune succeeded despite activation-receipt.json lacking valid candidate_sha256"
            );
        }
    }

    (report, plan)
}

fn fuzz_render_receipt(payload: &[u8], reseal: bool) {
    let (temp, binding, activation, _host) = make_renderer_env();
    let runtime = binding.render_binding();
    let runtime_str = temp.path().join("rs-fuzz").to_string_lossy().into_owned();
    let config_toml = format!(
        "[global]\nasn = 65001\nrouter_id = \"192.0.2.1\"\nlisten_port = 179\nruntime_state_dir = \"{runtime_str}\"\n\n[global.telemetry]\nlog_format = \"json\"\n\n[global.telemetry.grpc_uds]\npath = \"{runtime_str}/grpc.sock\"\n"
    );
    let config_sha = sha256_hex(config_toml.as_bytes());
    let gen_digest = {
        let mut hasher = Sha256::new();
        hasher.update(b"config.toml\0");
        hasher.update(config_sha.as_bytes());
        hasher.update(b"\0");
        sha256_hex(&hasher.finalize())
    };
    let gen_dir = activation.join("generations").join(&gen_digest);
    private_dir(&gen_dir);
    write_private(&gen_dir.join("config.toml"), config_toml.as_bytes());

    let receipt_bytes = if reseal {
        if let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(payload) {
            if let Some(obj) = val.as_object_mut() {
                obj.insert("host".to_string(), serde_json::to_value(&runtime).unwrap());
                if let Some(files) = obj
                    .get_mut("generated_files")
                    .and_then(|v| v.as_object_mut())
                {
                    files.clear();
                    files.insert(
                        "config.toml".to_string(),
                        serde_json::Value::String(config_sha),
                    );
                }
            }
            serde_json::to_vec(&val).unwrap_or_else(|_| payload.to_vec())
        } else {
            payload.to_vec()
        }
    } else {
        payload.to_vec()
    };

    write_private(&gen_dir.join("render-receipt.json"), &receipt_bytes);
    symlink(
        format!("generations/{gen_digest}"),
        activation.join("current"),
    )
    .expect("create current symlink");

    let (report, _plan) =
        check_renderer_readonly_and_cross_checks(temp.path(), &binding, &activation);
    let expected_target = format!("generations/{gen_digest}");
    if report.get("current") == Some(expected_target.as_str()) {
        // Tamper with config.toml (keeping valid TOML and identical binding
        // paths) without updating render-receipt.json: verify_candidate MUST
        // reject the tampered candidate via its SHA-256 check!
        let bad_cfg = config_toml.replacen("asn = 65001", "asn = 65002", 1);
        write_private(&gen_dir.join("config.toml"), bad_cfg.as_bytes());
        let tampered = recover::status(&recover::StatusOptions {
            state_dir: &activation,
            binding: &binding,
            rbgp: None,
        })
        .expect("status on tampered candidate");
        assert!(
            tampered
                .get("current")
                .is_some_and(|v| v.starts_with("invalid")),
            "tampered config.toml was still accepted as valid current: {tampered:?}"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Some((&mode, payload)) = data.split_first() else {
        return;
    };
    match mode % 7 {
        0 | 1 => {
            let dir_a = tempfile::tempdir().expect("v3 dir a");
            let dir_b = tempfile::tempdir().expect("v3 dir b");
            fs::set_permissions(dir_a.path(), fs::Permissions::from_mode(0o700)).expect("chmod a");
            fs::set_permissions(dir_b.path(), fs::Permissions::from_mode(0o700)).expect("chmod b");
            check_commit_confirm_v3_resealed(
                dir_a.path(),
                dir_b.path(),
                CANDIDATE_TOML,
                payload,
                mode % 7 == 1,
            )
            .expect("commit-confirm v3 resealed invariants");
        }
        2 => {
            let (loc, meta, prior) = split_three(payload);
            let dir1 = tempfile::tempdir().expect("v3 raw dir1");
            let dir2 = tempfile::tempdir().expect("v3 raw dir2");
            fs::set_permissions(dir1.path(), fs::Permissions::from_mode(0o700)).expect("chmod 1");
            fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o700)).expect("chmod 2");
            let r1 =
                check_commit_confirm_v3_raw_files(dir1.path(), CANDIDATE_TOML, loc, meta, prior)
                    .expect("commit-confirm v3 raw invariants 1");
            let r2 =
                check_commit_confirm_v3_raw_files(dir2.path(), CANDIDATE_TOML, loc, meta, prior)
                    .expect("commit-confirm v3 raw invariants 2");
            assert_eq!(
                r1, r2,
                "raw commit-confirm v3 outcome was non-deterministic"
            );
        }
        3 => fuzz_render_receipt(payload, false),
        4 => fuzz_render_receipt(payload, true),
        5 => {
            let (temp, binding, activation, _host) = make_renderer_env();
            write_private(&activation.join("activation-receipt.json"), payload);
            let _ = check_renderer_readonly_and_cross_checks(temp.path(), &binding, &activation);
        }
        _ => {
            let (temp, binding, activation, host) = make_renderer_env();
            let (journal_bytes, fence_bytes, receipt_bytes) = split_three(payload);
            if !journal_bytes.is_empty() {
                write_private(
                    &activation.join("ixp-manager-lifecycle.json"),
                    journal_bytes,
                );
            }
            if !fence_bytes.is_empty() {
                write_private(&host.join("ixp-manager-host-fence.json"), fence_bytes);
            }
            if !receipt_bytes.is_empty() {
                write_private(&activation.join("activation-receipt.json"), receipt_bytes);
            }
            let _ = check_renderer_readonly_and_cross_checks(temp.path(), &binding, &activation);
        }
    }
});
