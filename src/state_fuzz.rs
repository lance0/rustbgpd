//! Real startup state-file readers exposed to the fuzz target without copying
//! any parser. The helpers only orchestrate a temporary fixture directory and
//! assert writer/reader round-trip consistency.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use sha2::{Digest as _, Sha256};

use crate::blackhole_owned_state::{OwnedStateStore, decode, encode};
use crate::config::{Config, FibTableConfig};
use crate::config_history::{self, HistoryStatus, RollbackPayload, v2};
use crate::fib_runtime::FibRuntimeConfig;
use crate::fib_runtime::{encode_owned_state, load_owned_state};
use crate::gr_restart_marker::{
    GrRestartMarker, ValidGrRestartMarker, encode_gr_restart_marker, parse_gr_restart_marker,
    read_gr_restart_marker_file,
};
use crate::{PinnedRuntimeStateDirectory, confirm_journal::v3};

/// The advisories of `config`, each as the daemon logs it.
#[must_use]
pub fn config_advisories(config: &Config) -> Vec<String> {
    let advisories = config.advisories();
    advisories.iter().map(|item| item.one_line()).collect()
}

/// Result of probing one state file or structured v3 object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateFileOutcome {
    /// The real reader accepted the input; the string is a deterministic
    /// summary suitable for comparing repeated probes.
    Accepted(String),
    /// The real reader refused the input; the string is its stable error.
    Refused(String),
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|error| format!("write state fixture: {error}"))?;
    let mut permissions = std::fs::metadata(path)
        .map_err(|error| format!("stat state fixture: {error}"))?
        .permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(path, permissions)
        .map_err(|error| format!("chmod state fixture: {error}"))
}

fn fixture_fib_table() -> FibTableConfig {
    FibTableConfig {
        name: "fixture".to_string(),
        protocol: crate::config::DEFAULT_FIB_PROTOCOL,
        resolve_via_table: None,
        table_id: 1000,
        vrf: None,
        metric: 200,
        families: vec!["ipv4_unicast".to_string()],
        allowed_peer_groups: Vec::new(),
        allowed_neighbors: vec!["192.0.2.3".to_string()],
        max_routes: None,
        maximum_paths: None,
        maximum_paths_ebgp: None,
        maximum_paths_ibgp: None,
        policy: None,
        allow_default_route: false,
        preferred_sources: Vec::new(),
    }
}

/// Exercise the real `fib-owned.json` reader, then write its recovered state
/// with the production serializer and reload it through the same reader.
pub fn check_fib_owned_state(directory: &Path) -> Result<StateFileOutcome, String> {
    let path = directory.join("fib-owned.json");
    let table = fixture_fib_table();
    let config = FibRuntimeConfig {
        tables: vec![table.clone()],
        owned_state_path: Some(path.clone()),
        policies: crate::fib_runtime::Policies::default(),
        accepted: None,
        owned_state_directory: None,
        multipath_relax: false,
        link_bandwidth_weighted: false,
    };
    let owned = load_owned_state(&config);
    let original_present = path.exists();
    let stale_present = path.with_extension("json.stale").exists();
    if !original_present
        && stale_present
        && (!owned.routes.is_empty()
            || !owned.in_flight.is_empty()
            || !owned.transition_tables.is_empty()
            || owned.transition_empty)
    {
        return Err("quarantined FIB owned-state still adopted ownership".to_string());
    }
    let bytes = encode_owned_state(&config.tables, &owned)?;
    let roundtrip = directory.join("fib-owned-roundtrip.json");
    write_private(&roundtrip, &bytes)?;
    let reload_config = FibRuntimeConfig {
        tables: vec![table],
        owned_state_path: Some(roundtrip),
        policies: crate::fib_runtime::Policies::default(),
        accepted: None,
        owned_state_directory: None,
        multipath_relax: false,
        link_bandwidth_weighted: false,
    };
    let reloaded = load_owned_state(&reload_config);
    if reloaded != owned {
        return Err(format!(
            "fib-owned writer/reader round trip differs: original={owned:?}, reloaded={reloaded:?}"
        ));
    }
    Ok(StateFileOutcome::Accepted(format!(
        "routes={} in_flight={} transition_tables={} transition_empty={} original_present={original_present} stale_present={stale_present}",
        owned.routes.len(),
        owned.in_flight.len(),
        owned.transition_tables.len(),
        owned.transition_empty,
    )))
}

/// Exercise the real `blackhole-owned.json` receipt reader through a pinned
/// runtime-state directory, then round-trip the accepted prefix set through
/// the production encoder and decoder.
pub fn check_blackhole_owned_state(directory: &Path) -> Result<StateFileOutcome, String> {
    let pinned = Arc::new(
        PinnedRuntimeStateDirectory::prepare(directory)
            .map_err(|error| format!("prepare state directory: {error}"))?,
    );
    let (store, prefixes) = match OwnedStateStore::load(pinned) {
        Ok(loaded) => loaded,
        Err(error) => return Ok(StateFileOutcome::Refused(error)),
    };
    let encoded =
        encode(&prefixes).map_err(|error| format!("encode blackhole receipt: {error}"))?;
    let decoded =
        decode(&encoded).map_err(|error| format!("decode encoded blackhole receipt: {error}"))?;
    if decoded != prefixes {
        return Err("blackhole receipt writer/reader round trip differs".to_string());
    }
    let on_disk = store
        .read()
        .map_err(|error| format!("reread blackhole receipt: {error}"))?;
    if on_disk.as_ref() != Some(&prefixes) {
        return Err("blackhole receipt changed between load and reread".to_string());
    }
    Ok(StateFileOutcome::Accepted(format!(
        "prefixes={}",
        prefixes.len()
    )))
}

fn marker_from_valid(marker: &ValidGrRestartMarker) -> Result<GrRestartMarker, String> {
    let expires_at_unix = marker
        .expires_at
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("marker expiry predates Unix epoch: {error}"))?
        .as_secs();
    let (
        boot_id,
        time_namespace_dev,
        time_namespace_ino,
        boottime_offset_secs,
        boottime_offset_nanos,
        expires_at_boottime_ms,
    ) = match &marker.clock_domain {
        Some(domain) => (
            Some(domain.boot_id.clone()),
            Some(
                i64::try_from(domain.time_namespace_dev)
                    .map_err(|_| "time namespace device does not fit i64".to_string())?,
            ),
            Some(
                i64::try_from(domain.time_namespace_ino)
                    .map_err(|_| "time namespace inode does not fit i64".to_string())?,
            ),
            Some(domain.boottime_offset_secs),
            Some(domain.boottime_offset_nanos),
            Some(
                i64::try_from(domain.expires_at_boottime_ms)
                    .map_err(|_| "boottime expiry does not fit i64".to_string())?,
            ),
        ),
        None => (None, None, None, None, None, None),
    };
    Ok(GrRestartMarker {
        version: marker.version,
        expires_at_unix,
        checkpoint_generation: marker.checkpoint_generation.clone(),
        boot_id,
        time_namespace_dev,
        time_namespace_ino,
        boottime_offset_secs,
        boottime_offset_nanos,
        expires_at_boottime_ms,
        duration_ms: marker
            .duration
            .map(|duration| u64::try_from(duration.as_millis()))
            .transpose()
            .map_err(|_| "duration does not fit milliseconds".to_string())?,
    })
}

fn same_valid_marker(a: &ValidGrRestartMarker, b: &ValidGrRestartMarker) -> bool {
    a.version == b.version
        && a.expires_at == b.expires_at
        && a.checkpoint_generation == b.checkpoint_generation
        && a.clock_domain == b.clock_domain
        && a.duration == b.duration
}

/// Exercise the real `gr-restart.toml` file reader and the production
/// marker encoder/parser round trip.
pub fn check_gr_restart_marker(directory: &Path) -> Result<StateFileOutcome, String> {
    let pinned = PinnedRuntimeStateDirectory::prepare(directory)
        .map_err(|error| format!("prepare state directory: {error}"))?;
    let marker = match read_gr_restart_marker_file(&pinned) {
        Ok(Some(marker)) => marker,
        Ok(None) => return Ok(StateFileOutcome::Refused("missing marker".to_string())),
        Err(error) => return Ok(StateFileOutcome::Refused(error)),
    };
    let raw = marker_from_valid(&marker)?;
    let encoded = encode_gr_restart_marker(&raw)?;
    let encoded_again = encode_gr_restart_marker(&raw)?;
    if encoded != encoded_again {
        return Err("gr-restart marker encoder is not deterministic".to_string());
    }
    let reparsed = parse_gr_restart_marker(&encoded)?;
    if !same_valid_marker(&marker, &reparsed) {
        return Err(format!(
            "gr-restart marker writer/reader round trip differs: original={marker:?}, reparsed={reparsed:?}"
        ));
    }
    Ok(StateFileOutcome::Accepted(format!(
        "version={}",
        marker.version
    )))
}

/// Exercise the real v3 commit-confirm locator decoder and encoder.
pub fn check_commit_locator(bytes: &[u8]) -> Result<StateFileOutcome, String> {
    match v3::decode_locator(bytes) {
        Ok(locator) => {
            let encoded = v3::encode_locator(&locator)
                .map_err(|error| format!("encode commit-confirm locator: {error}"))?;
            if encoded != bytes {
                return Err("commit-confirm locator encoder does not reproduce input".to_string());
            }
            let reparsed = v3::decode_locator(&encoded)
                .map_err(|error| format!("redecode commit-confirm locator: {error}"))?;
            if reparsed != locator {
                return Err("commit-confirm locator decode/encode round trip differs".to_string());
            }
            Ok(StateFileOutcome::Accepted(format!("bytes={}", bytes.len())))
        }
        Err(error) => Ok(StateFileOutcome::Refused(error.to_string())),
    }
}

/// Exercise the real v3 commit-confirm metadata decoder and encoder.
pub fn check_commit_metadata(bytes: &[u8]) -> Result<StateFileOutcome, String> {
    match v3::decode_metadata(bytes) {
        Ok(metadata) => {
            let encoded = v3::encode_metadata(&metadata)
                .map_err(|error| format!("encode commit-confirm metadata: {error}"))?;
            if encoded != bytes {
                return Err("commit-confirm metadata encoder does not reproduce input".to_string());
            }
            let reparsed = v3::decode_metadata(&encoded)
                .map_err(|error| format!("redecode commit-confirm metadata: {error}"))?;
            if reparsed != metadata {
                return Err("commit-confirm metadata decode/encode round trip differs".to_string());
            }
            Ok(StateFileOutcome::Accepted(format!("bytes={}", bytes.len())))
        }
        Err(error) => Ok(StateFileOutcome::Refused(error.to_string())),
    }
}

/// Store `bytes` under the name that the daemon would give this history file
/// and read it back through the bounded directory reader. An accepted payload
/// must be the file's own text, under the digest that the file states.
pub fn check_config_history(directory: &Path, bytes: &[u8]) -> Result<StateFileOutcome, String> {
    let file: serde_json::Value = serde_json::from_slice(bytes).unwrap_or_default();
    let number = |field: &str| file[field].as_u64().unwrap_or(0);
    let source = file["source_sha256"].as_str().unwrap_or_default();
    let is_digest = source.len() == 64 && source.bytes().all(|byte| byte.is_ascii_hexdigit());
    let no_digest = "0".repeat(64);
    let name = format!(
        "v{}-{:020}-{}-{}.json",
        number("version"),
        number("sequence"),
        number("timestamp_unix_seconds"),
        if is_digest { source } else { &no_digest },
    );
    let path = directory.join(name);
    write_private(&path, bytes)?;
    let rows = config_history::list_mixed_at(directory, None)
        .map_err(|error| format!("list config history: {error}"))?;
    let served = rows.first().map(|row| {
        (
            row,
            config_history::read_mixed_rollback_at(directory, None, row),
        )
    });
    std::fs::remove_file(&path).map_err(|error| format!("remove history fixture: {error}"))?;
    match served {
        Some((
            row,
            Ok(RollbackPayload::V2 {
                normalized_toml, ..
            }),
        )) if row.status == HistoryStatus::Recorded => {
            let digest = v2::encode_hex(&Sha256::digest(&normalized_toml));
            if file["normalized_toml"] != normalized_toml
                || file["sha256"] != digest
                || row.sha256 != Some(digest)
            {
                return Err("config history served text that its file does not vouch for".into());
            }
            Ok(StateFileOutcome::Accepted("payload".into()))
        }
        Some((row, Err(_))) if row.status == HistoryStatus::MetadataOnly => {
            Ok(StateFileOutcome::Accepted("metadata".into()))
        }
        Some((row, Err(_))) if row.status == HistoryStatus::Unreadable => {
            Ok(StateFileOutcome::Refused(row.summary.clone()))
        }
        None => Ok(StateFileOutcome::Refused("not a history file".into())),
        Some((row, _)) => Err(format!("a {:?} row served the wrong payload", row.status)),
    }
}

/// Recompute the digests of a history file, which arbitrary input cannot
/// guess, so that changed content reaches the checks behind them.
#[must_use]
pub fn reseal_config_history(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut envelope: v2::Envelope = serde_json::from_slice(bytes).ok()?;
    envelope.sha256 = Sha256::digest(&envelope.normalized_toml).into();
    envelope.manifest.toml_sha256 = envelope.sha256;
    envelope.source_sha256 = v2::manifest_source_sha256(&envelope.manifest);
    let mut sealed = serde_json::to_vec(&envelope).ok()?;
    sealed.push(b'\n');
    Some(sealed)
}

fn hex_encode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn build_v3_bundle_files(
    dir: &Path,
    candidate_bytes: &[u8],
    raw_prior_bytes: &[u8],
    with_undo_match: bool,
) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf), String> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("create state dir: {e}"))?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state dir: {e}"))?;

    let config_path = dir.join("config.toml");
    write_private(&config_path, candidate_bytes)?;

    let raw_path = state_dir.join("commit-confirm-v3-prior.toml");
    write_private(&raw_path, raw_prior_bytes)?;
    let raw_meta = std::fs::metadata(&raw_path).map_err(|e| format!("stat raw prior: {e}"))?;

    let raw_sha = Sha256::digest(raw_prior_bytes);
    let raw_sha_hex = hex_encode_bytes(&raw_sha);
    let manifest = v2::Manifest {
        toml_sha256: raw_sha.into(),
        rpol_units: Vec::new(),
        datasets: Vec::new(),
    };
    let source_sha = v2::manifest_source_sha256(&manifest);
    let source_sha_hex = hex_encode_bytes(&source_sha);

    let metadata_path = state_dir.join("commit-confirm-v3-metadata.json");
    let undo_field = if with_undo_match {
        let undo_hex = hex_encode_bytes(&Sha256::digest(candidate_bytes));
        format!(",\"undo_sha256\":\"{undo_hex}\"")
    } else {
        String::new()
    };
    let metadata_json = format!(
        "{{\"version\":3,\"confirm_id\":\"fuzz-v3\",\"deadline_unix_seconds\":1798467623,\"rollback_failed\":false{undo_field},\"raw_name\":{{\"encoding\":\"unix-bytes-hex\",\"value\":\"{}\"}},\"raw_length\":{},\"raw_sha256\":\"{raw_sha_hex}\",\"raw_source_sha256\":\"{source_sha_hex}\",\"raw_device\":{},\"raw_inode\":{},\"manifest\":{{\"toml_sha256\":\"{raw_sha_hex}\",\"rpol_units\":[],\"datasets\":[]}}}}\n",
        hex_encode_bytes(b"commit-confirm-v3-prior.toml"),
        raw_prior_bytes.len(),
        raw_meta.dev(),
        raw_meta.ino(),
    );
    write_private(&metadata_path, metadata_json.as_bytes())?;

    let locator_path = dir.join("config.toml.commit-confirm-locator.json");
    let locator_json = format!(
        "{{\"version\":3,\"confirm_id\":\"fuzz-v3\",\"metadata_path\":{{\"encoding\":\"unix-bytes-hex\",\"value\":\"{}\"}},\"config_target\":{{\"encoding\":\"unix-bytes-hex\",\"value\":\"{}\"}},\"prior_sha256\":\"{raw_sha_hex}\",\"prior_source_sha256\":\"{source_sha_hex}\"}}\n",
        hex_encode_bytes(metadata_path.as_os_str().as_bytes()),
        hex_encode_bytes(config_path.as_os_str().as_bytes()),
    );
    write_private(&locator_path, locator_json.as_bytes())?;

    Ok((config_path, state_dir, raw_path))
}

/// Exercise `v3::LaunchIdentity::boot_revert_check` on a resealed v3 bundle
/// holding arbitrary `raw_prior_bytes` and `candidate_bytes`.
///
/// Verifies:
/// 1. Any refusal leaves `config.toml` byte-for-byte unchanged.
/// 2. Any accepted revert restores `raw_prior_bytes` (or retains `candidate`
///    on `undo_sha256` match), removes the locator, and reloads cleanly.
/// 3. Flipping one byte in `commit-confirm-v3-prior.toml` on a fresh copy of
///    an accepted bundle causes `boot_revert_check` to refuse and leave
///    `config.toml` untouched.
pub fn check_commit_confirm_v3_resealed(
    dir_a: &Path,
    dir_b: &Path,
    candidate_bytes: &[u8],
    raw_prior_bytes: &[u8],
    with_undo_match: bool,
) -> Result<StateFileOutcome, String> {
    let (config_path, state_dir, _raw_path) =
        build_v3_bundle_files(dir_a, candidate_bytes, raw_prior_bytes, with_undo_match)?;
    let pinned = Arc::new(PinnedRuntimeStateDirectory::prepare(&state_dir)?);
    let identity = v3::LaunchIdentity::resolve(&config_path)
        .map_err(|e| format!("resolve launch identity: {e}"))?
        .with_pending_directory(pinned);

    match identity.boot_revert_check() {
        Ok(Some(_reverted)) => {
            let after = std::fs::read(&config_path)
                .map_err(|e| format!("read restored config.toml: {e}"))?;
            let (expected, mismatch) = if with_undo_match {
                (
                    candidate_bytes,
                    "boot_revert_check accepted but did not retain the candidate on undo_sha256 match",
                )
            } else {
                (
                    raw_prior_bytes,
                    "boot_revert_check accepted without restoring raw prior bytes",
                )
            };
            if after != expected {
                return Err(mismatch.into());
            }
            if identity.locator_path().exists() {
                return Err("boot_revert_check accepted but left locator behind".into());
            }
            let after_text = std::str::from_utf8(&after)
                .map_err(|e| format!("restored config is not UTF-8: {e}"))?;
            Config::load_toml_with_diagnostics(after_text, "restored-v3.toml")
                .map_err(|e| format!("restored v3 config failed to reload: {e}"))?;

            // Tamper check: flipping 1 byte of raw prior on a fresh directory MUST fail closed.
            if !raw_prior_bytes.is_empty() {
                let (cfg_b, state_b, raw_b) = build_v3_bundle_files(
                    dir_b,
                    candidate_bytes,
                    raw_prior_bytes,
                    with_undo_match,
                )?;
                let mut tampered = raw_prior_bytes.to_vec();
                tampered[0] ^= 0x01;
                write_private(&raw_b, &tampered)?;
                let pinned_b = Arc::new(PinnedRuntimeStateDirectory::prepare(&state_b)?);
                let id_b = v3::LaunchIdentity::resolve(&cfg_b)
                    .map_err(|e| format!("resolve tamper identity: {e}"))?
                    .with_pending_directory(pinned_b);
                if id_b.boot_revert_check().is_ok() {
                    return Err(
                        "boot_revert_check accepted a bundle with a tampered raw prior file".into(),
                    );
                }
                let candidate_after = std::fs::read(&cfg_b)
                    .map_err(|e| format!("read candidate after tamper refusal: {e}"))?;
                if candidate_after != candidate_bytes {
                    return Err(
                        "boot_revert_check mutated config.toml after refusing tampered raw prior"
                            .into(),
                    );
                }
            }
            Ok(StateFileOutcome::Accepted(format!(
                "reverted={}",
                after.len()
            )))
        }
        Ok(None) => Err("boot_revert_check returned None despite present v3 locator".into()),
        Err(reason) => {
            let after = std::fs::read(&config_path)
                .map_err(|e| format!("read candidate after refusal: {e}"))?;
            if after != candidate_bytes {
                return Err(format!(
                    "boot_revert_check mutated config.toml after refusal: {reason}"
                ));
            }
            Ok(StateFileOutcome::Refused(reason))
        }
    }
}

/// Exercise `v3::LaunchIdentity::boot_revert_check` on arbitrary unsealed
/// `(locator, metadata, raw_prior)` bytes, asserting determinism and zero
/// mutation of `config.toml` on refusal.
pub fn check_commit_confirm_v3_raw_files(
    dir: &Path,
    candidate_bytes: &[u8],
    locator_bytes: &[u8],
    metadata_bytes: &[u8],
    raw_prior_bytes: &[u8],
) -> Result<StateFileOutcome, String> {
    let state_dir = dir.join("state");
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("create state dir: {e}"))?;
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod state dir: {e}"))?;
    let config_path = dir.join("config.toml");
    write_private(&config_path, candidate_bytes)?;
    write_private(
        &state_dir.join("commit-confirm-v3-prior.toml"),
        raw_prior_bytes,
    )?;
    write_private(
        &state_dir.join("commit-confirm-v3-metadata.json"),
        metadata_bytes,
    )?;
    write_private(
        &dir.join("config.toml.commit-confirm-locator.json"),
        locator_bytes,
    )?;
    let pinned = Arc::new(PinnedRuntimeStateDirectory::prepare(&state_dir)?);
    let identity = v3::LaunchIdentity::resolve(&config_path)
        .map_err(|e| format!("resolve launch identity: {e}"))?
        .with_pending_directory(pinned);
    match identity.boot_revert_check() {
        Ok(Some(_)) => Ok(StateFileOutcome::Accepted("reverted".into())),
        Ok(None) => Ok(StateFileOutcome::Accepted("none".into())),
        Err(reason) => {
            let after = std::fs::read(&config_path)
                .map_err(|e| format!("read candidate after raw refusal: {e}"))?;
            if after != candidate_bytes {
                return Err(format!(
                    "boot_revert_check mutated config.toml on raw-file refusal: {reason}"
                ));
            }
            Ok(StateFileOutcome::Refused(reason))
        }
    }
}
