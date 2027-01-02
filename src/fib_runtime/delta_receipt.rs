//! Bounded cumulative sidecar for general FIB owned-state deltas.
//!
//! A full owned-state receipt holds every route (millions of rows) and is
//! expensive to rewrite. This sidecar records only the keys changed since the
//! last full receipt write, tied to that receipt's unique persisted
//! `base_generation`. A full receipt write always publishes a new generation
//! and retires this file, so an overlay left over from an earlier full write
//! or a config change can never apply to a different base.
//!
//! Recovery composes the sidecar over the base receipt one dirty key at a
//! time. Each dirty key records the owned row before the attempt (`previous`)
//! and the write-ahead target (`attempted`):
//! - `previous = Some, attempted = Some`: the previous row stays owned and the
//!   target is an in-flight alternate (a replace may have reached the kernel).
//! - `previous = Some, attempted = None`: the previous row stays owned (a
//!   removal or metadata refresh may still be pending or was not sent).
//! - `previous = None, attempted = Some`: the target may have been installed for
//!   a key that had no owned row (an add write-ahead).
//! - `previous = None, attempted = None`: an explicit tombstone that removes a
//!   row from the base receipt.
//!
//! `stage` publishes the touched keys before a batch reaches the kernel;
//! `settled` replaces only the touched keys with the exact final rows from the
//! actor. An unconfirmed kernel outcome leaves its in-flight row in place.
//! Capacity is bounded to [`DELTA_CAPACITY`] distinct dirty keys; callers must
//! compact with a full receipt write when a method returns `Err`.
//!
//! The first line is published atomically and names the base generation. Each
//! later `stage` or `settled` appends one line: a checksum and the entries it
//! touched, which replace earlier ones for the same key. Every line is written
//! before the actor goes on, so a crash of the daemon can only damage the last
//! one. Lines are not synced: after a crash of the host the boot ID voids the
//! base receipt and this file with it, and the routes are gone. Where the
//! boot ID cannot be read, every line is synced. A damaged
//! last line is ignored: its batch never reached the kernel (`stage`), or the
//! staged entries still describe it (`settled`). Damage before that fails
//! closed. One case is not noticed: if a line break is lost together with the
//! end of the record before it, both lines count as the damaged last one.
//!
//! On load, entries for tables whose persisted signature no longer matches
//! the current config are ignored by the same rules that filter base rows.
//! Excluded entries remain as tombstones so base rows cannot revive. Unreadable, malformed, oversized, or
//! stale-generation files fail closed and are quarantined aside.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead as _, Read as _, Write as _};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tracing::{info, warn};

use super::{
    FibRuntimeConfig, PersistedFibRoute, open_owned_state_file, owned_state_shape_mismatch,
    prefix_from_addr_len,
};
use crate::config_history::v2::encode_hex;
use crate::confirm_journal::{write_state_at_with, write_state_atomic_with};
use crate::fib::{FibOp, FibOwnedState, FibRoute, FibRouteKey, FibTableKey, interface_scope};

/// Version of the delta sidecar envelope.
const DELTA_VERSION: u32 = 1;
/// Most distinct dirty keys the sidecar may hold.
pub(crate) const DELTA_CAPACITY: usize = 16_384;
/// Read ceiling for a private sidecar; a valid file is far smaller.
const DELTA_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// File size at which an append rewrites the sidecar with only its latest entries.
const DELTA_COMPACT_BYTES: u64 = 16 * 1024 * 1024;
const DELTA_READ_BUFFER_BYTES: usize = 64 * 1024;
const DELTA_WRITE_BUFFER_BYTES: usize = 64 * 1024;

fn sidecar_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".delta");
    PathBuf::from(name)
}

fn stale_sidecar_path(path: &Path) -> PathBuf {
    let mut name = sidecar_path(path).into_os_string();
    name.push(".stale");
    PathBuf::from(name)
}

#[derive(Clone, Debug)]
struct Entry {
    previous: Option<FibRoute>,
    attempted: Option<FibRoute>,
}

type Entries = BTreeMap<FibRouteKey, Entry>;

/// One dirty key's persisted form while composing the sidecar.
struct EntryRef<'a> {
    key: FibRouteKey,
    previous: Option<&'a FibRoute>,
    attempted: Option<&'a FibRoute>,
}

struct RowRef<'a>(&'a FibRoute);

impl Serialize for RowRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PersistedFibRoute::from(self.0).serialize(serializer)
    }
}

impl Serialize for EntryRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            table_id: u32,
            metric: u32,
            prefix_addr: std::net::IpAddr,
            prefix_len: u8,
            #[serde(skip_serializing_if = "Option::is_none")]
            previous: Option<RowRef<'a>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            attempted: Option<RowRef<'a>>,
        }
        Wire {
            table_id: self.key.table_id,
            metric: self.key.metric,
            prefix_addr: super::prefix_addr(self.key.prefix),
            prefix_len: self.key.prefix.prefix_len(),
            previous: self.previous.map(RowRef),
            attempted: self.attempted.map(RowRef),
        }
        .serialize(serializer)
    }
}

struct EntriesRef<'a>(&'a Entries);

impl Serialize for EntriesRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for (key, entry) in self.0 {
            sequence.serialize_element(&EntryRef {
                key: *key,
                previous: entry.previous.as_ref(),
                attempted: entry.attempted.as_ref(),
            })?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct ReceiptRef<'a> {
    version: u32,
    base_generation: &'a str,
    entries: EntriesRef<'a>,
}

#[derive(Deserialize)]
struct PersistedReceipt {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    base_generation: String,
    entries: Vec<PersistedEntry>,
}

#[derive(Deserialize)]
struct PersistedEntry {
    table_id: u32,
    metric: u32,
    prefix_addr: std::net::IpAddr,
    prefix_len: u8,
    #[serde(default)]
    previous: Option<PersistedFibRoute>,
    #[serde(default)]
    attempted: Option<PersistedFibRoute>,
}

fn decode_row(row: PersistedFibRoute) -> Result<FibRoute, String> {
    if let Some(detail) = owned_state_shape_mismatch(&row) {
        return Err(format!("delta receipt row shape: {detail}"));
    }
    let interface = row.peer_interface.clone();
    let mut route = row
        .into_route()
        .ok_or_else(|| "delta receipt row has invalid route fields".to_string())?;
    if let Some(interface) = interface {
        route.restore_peer_scope(interface_scope(&interface));
    }
    Ok(route)
}

/// Merge one record. The last entry for a key wins.
fn merge_entries(entries: &mut Entries, raw: Vec<PersistedEntry>) -> Result<(), String> {
    for entry in raw {
        let prefix = prefix_from_addr_len(entry.prefix_addr, entry.prefix_len)
            .ok_or_else(|| "delta receipt has invalid prefix".to_string())?;
        let key = FibRouteKey {
            table_id: entry.table_id,
            metric: entry.metric,
            prefix,
        };
        let previous = entry.previous.map(decode_row).transpose()?;
        if previous.as_ref().is_some_and(|row| row.key != key) {
            return Err("delta receipt previous row key mismatch".to_string());
        }
        let attempted = entry.attempted.map(decode_row).transpose()?;
        if attempted.as_ref().is_some_and(|row| row.key != key) {
            return Err("delta receipt attempted row key mismatch".to_string());
        }
        entries.insert(
            key,
            Entry {
                previous,
                attempted,
            },
        );
    }
    if entries.len() > DELTA_CAPACITY {
        return Err(format!(
            "delta receipt has {} dirty keys, over capacity {DELTA_CAPACITY}",
            entries.len()
        ));
    }
    Ok(())
}

/// What a sidecar holds up to its last complete line.
struct Recovered {
    entries: Entries,
    first_line: u64,
    length: u64,
}

fn line_checksum(payload: &[u8]) -> String {
    encode_hex(&Sha256::digest(payload)[..8])
}

/// The entries of an appended line, or `None` if it is incomplete or damaged.
fn appended_payload(line: &[u8]) -> Option<&[u8]> {
    let (checksum, payload) = line.strip_suffix(b"\n")?.split_at_checked(16)?;
    let payload = payload.strip_prefix(b" ")?;
    (checksum == line_checksum(payload).as_bytes()).then_some(payload)
}

/// Whether a damaged line starts with a whole record: then only the end of that
/// record is damaged, and another record follows. A torn append stops inside
/// its record or loses just the line end.
fn hides_a_record(line: &[u8]) -> bool {
    let Some((checksum, rest)) = line.split_at_checked(16) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(b" ") else {
        return false;
    };
    let mut values =
        serde_json::Deserializer::from_slice(rest).into_iter::<serde::de::IgnoredAny>();
    if !matches!(values.next(), Some(Ok(_))) {
        return false;
    }
    let (payload, tail) = rest.split_at(values.byte_offset());
    tail.len() > 1 && checksum == line_checksum(payload).as_bytes()
}

/// `None` means the file belongs to another full receipt.
fn read_sidecar(file: &File, base_generation: &str) -> Result<Option<Recovered>, String> {
    let file_length = file.metadata().map_err(|e| e.to_string())?.len();
    if file_length > DELTA_MAX_BYTES {
        return Err(format!(
            "delta receipt is {file_length} bytes, over limit {DELTA_MAX_BYTES}"
        ));
    }
    let mut reader = io::BufReader::with_capacity(DELTA_READ_BUFFER_BYTES, file.take(file_length));
    let mut line = Vec::new();
    let mut length = reader
        .read_until(b'\n', &mut line)
        .map_err(|e| e.to_string())? as u64;
    let receipt: PersistedReceipt =
        serde_json::from_slice(&line).map_err(|e| format!("failed to parse delta receipt: {e}"))?;
    if receipt.version != DELTA_VERSION {
        return Err(format!(
            "unsupported delta receipt version {} (expected {DELTA_VERSION})",
            receipt.version
        ));
    }
    if receipt.base_generation.is_empty() {
        return Err("delta receipt has no base generation".to_string());
    }
    if receipt.base_generation != base_generation {
        return Ok(None);
    }
    if line.last() != Some(&b'\n') {
        return Err("delta receipt has an incomplete first line".to_string());
    }
    let first_line = length;
    let mut entries = Entries::new();
    merge_entries(&mut entries, receipt.entries)?;
    while length < file_length {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())? as u64;
        let Some(payload) = appended_payload(&line) else {
            if length + read == file_length && !hides_a_record(&line) {
                break;
            }
            return Err("delta receipt is damaged before its last line".to_string());
        };
        let raw = serde_json::from_slice(payload)
            .map_err(|e| format!("failed to parse delta receipt line: {e}"))?;
        merge_entries(&mut entries, raw)?;
        length += read;
    }
    Ok(Some(Recovered {
        entries,
        first_line,
        length,
    }))
}

fn open_sidecar(config: &FibRuntimeConfig, writable: bool) -> Result<Option<File>, String> {
    let Some(base) = &config.owned_state_path else {
        return Ok(None);
    };
    let path = sidecar_path(base);
    let directory = config.owned_state_directory.as_ref().map(|dir| &dir.file);
    match open_owned_state_file(&path, directory, writable) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot open delta receipt {}: {e}", path.display())),
    }
}

fn sidecar_is_regular(config: &FibRuntimeConfig) -> bool {
    let Some(base) = &config.owned_state_path else {
        return false;
    };
    let path = sidecar_path(base);
    if let Some(directory) = &config.owned_state_directory {
        use nix::sys::stat::{SFlag, fstatat};
        fstatat(
            &directory.file,
            path.file_name().expect("delta receipt name"),
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .is_ok_and(|stat| SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFREG)
    } else {
        path.symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file())
    }
}

fn quarantine_sidecar(config: &FibRuntimeConfig, reason: &str) {
    if !sidecar_is_regular(config) {
        return;
    }
    let Some(base) = &config.owned_state_path else {
        return;
    };
    let path = sidecar_path(base);
    let stale = stale_sidecar_path(base);
    let result = if let Some(directory) = &config.owned_state_directory {
        nix::fcntl::renameat(
            &directory.file,
            path.file_name().expect("delta receipt name"),
            &directory.file,
            stale.file_name().expect("stale delta receipt name"),
        )
        .map_err(io::Error::from)
    } else {
        std::fs::rename(&path, &stale)
    };
    if let Err(error) = result {
        warn!(
            path = %path.display(),
            stale_path = %stale.display(),
            reason,
            error = %error,
            "failed to quarantine ignored general FIB delta receipt"
        );
    } else {
        warn!(
            path = %path.display(),
            stale_path = %stale.display(),
            reason,
            "quarantined ignored general FIB delta receipt"
        );
    }
}

fn remove_sidecar_path(config: &FibRuntimeConfig, path: &Path) {
    let result = if let Some(directory) = &config.owned_state_directory {
        match nix::unistd::unlinkat(
            &directory.file,
            path.file_name().expect("delta receipt name"),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        ) {
            Ok(()) | Err(nix::errno::Errno::ENOENT) => Ok(()),
            Err(error) => Err(io::Error::from_raw_os_error(error as i32)),
        }
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    };
    if let Err(error) = result {
        warn!(
            path = %path.display(),
            error = %error,
            "failed to retire general FIB delta receipt"
        );
    }
}

/// Remove the sidecar after a full base receipt has been published. A crash
/// before this call leaves a file tied to the old generation, which the next
/// load quarantines.
pub(crate) fn retire_after_base(config: &FibRuntimeConfig) {
    let Some(base) = &config.owned_state_path else {
        return;
    };
    remove_sidecar_path(config, &sidecar_path(base));
}

/// Retire a sidecar whenever the base receipt itself cannot be used.
pub(crate) fn discard_unusable_base(config: &FibRuntimeConfig, reason: &'static str) {
    quarantine_sidecar(config, reason);
}

/// The open sidecar. `length` is the end of its last complete line.
struct Log {
    file: File,
    length: u64,
    compact_at: u64,
}

impl Log {
    fn new(file: File, first_line: u64, length: u64) -> Self {
        Self {
            file,
            length,
            // Twice the first line, so wide rows do not rewrite on every append.
            compact_at: (2 * first_line).clamp(DELTA_COMPACT_BYTES, DELTA_MAX_BYTES),
        }
    }

    fn append(&mut self, line: &[u8], sync: bool) -> io::Result<()> {
        let metadata = self.file.metadata()?;
        if metadata.nlink() != 1 || metadata.len() != self.length {
            return Err(io::Error::other("delta receipt was replaced or resized"));
        }
        let mut result = write_line(&self.file, line, self.length);
        if sync && result.is_ok() {
            result = self.file.sync_data();
            #[cfg(test)]
            SYNCED.set(self.length + line.len() as u64);
        }
        if result.is_ok() {
            self.length += line.len() as u64;
        } else {
            // A later reader must not build on part of a line.
            let _ = self.file.set_len(self.length);
        }
        result
    }
}

// Test-only fault: write this many bytes of the next append on this thread,
// then report a full disk.
#[cfg(test)]
thread_local! { pub(super) static SHORT_APPEND: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) }; }

// Test-only: how much of the sidecar its last sync covered.
#[cfg(test)]
thread_local! { static SYNCED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }

fn write_line(file: &File, line: &[u8], offset: u64) -> io::Result<()> {
    #[cfg(test)]
    if let Some(short) = SHORT_APPEND.take() {
        file.write_all_at(&line[..short.min(line.len())], offset)?;
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    file.write_all_at(line, offset)
}

/// Replace the sidecar with one line that holds every entry.
fn publish_sidecar(
    config: &FibRuntimeConfig,
    base_generation: &str,
    entries: &Entries,
) -> Result<Log, String> {
    let path = sidecar_path(
        config
            .owned_state_path
            .as_deref()
            .expect("persisted journal"),
    );
    if config.owned_state_directory.is_none()
        && let Some(parent) = path.parent()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create delta receipt directory: {e}"))?;
    }
    let mut log = None;
    let write = |file: &mut File| -> io::Result<()> {
        let receipt = ReceiptRef {
            version: DELTA_VERSION,
            base_generation,
            entries: EntriesRef(entries),
        };
        let mut writer = io::BufWriter::with_capacity(DELTA_WRITE_BUFFER_BYTES, file);
        serde_json::to_writer(&mut writer, &receipt)
            .map_err(|e| io::Error::other(format!("serialize delta receipt: {e}")))?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        let length = writer.get_ref().metadata()?.len();
        if length > DELTA_MAX_BYTES {
            return Err(io::Error::other(
                "FIB delta receipt exceeds recovery byte limit",
            ));
        }
        log = Some(Log::new(writer.get_ref().try_clone()?, length, length));
        Ok(())
    };
    let result = if let Some(directory) = &config.owned_state_directory {
        write_state_at_with(&directory.file, &path, true, write)
    } else {
        write_state_atomic_with(&path, write)
    };
    result.map_err(|e| format!("persist delta receipt {}: {e}", path.display()))?;
    Ok(log.expect("published delta receipt"))
}

/// Read only the canonical header. A no-op startup pass need not rewrite a
/// base that pre-dates a table edit. Never stage against that base: recovery
/// would discard the new row because its signature is missing. The same holds
/// for the boot ID: unsynced lines need a base that is void after a reboot.
/// A legacy or reordered header simply requires one full write first.
fn read_base_generation(
    config: &FibRuntimeConfig,
    boot_id: Option<&str>,
) -> Result<String, String> {
    let path = config
        .owned_state_path
        .as_deref()
        .expect("persisted journal");
    let directory = config.owned_state_directory.as_ref().map(|dir| &dir.file);
    let mut file =
        open_owned_state_file(path, directory, false).map_err(|error| error.to_string())?;
    // A table may already be back on BGP while a previous custom route
    // still requires v6. The reverse is not safe: a v5 reader would assume
    // BGP for a custom installation recorded only in the sidecar.
    let header = |version| format!("{{\"version\":{version},\"base_generation\":\"");
    let start = header(super::PROTOCOL_STATE_VERSION);
    let tables = serde_json::to_string(&super::table_signatures(&config.tables))
        .map_err(|error| error.to_string())?;
    let boot_id = boot_id.map_or_else(String::new, |id| format!(",\"boot_id\":\"{id}\""));
    let end = format!("\"{boot_id},\"tables\":{tables},\"routes\":[");
    let mut buffer = vec![0u8; start.len() + 32 + end.len()];
    file.read_exact(&mut buffer)
        .map_err(|error| error.to_string())?;
    buffer
        .strip_prefix(start.as_bytes())
        .or_else(|| {
            if config
                .tables
                .iter()
                .any(|table| table.protocol != super::DEFAULT_FIB_PROTOCOL)
            {
                return None;
            }
            buffer.strip_prefix(header(super::OWNED_STATE_VERSION).as_bytes())
        })
        .and_then(|tail| tail.strip_suffix(end.as_bytes()))
        .and_then(|token| std::str::from_utf8(token).ok())
        .filter(|token| token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(str::to_owned)
        .ok_or_else(|| {
            "general FIB base receipt needs current table signatures and boot ID".to_string()
        })
}

/// Apply the sidecar to a base receipt already validated by
/// `load_owned_state`. `allowed_tables` is the same valid/withdraw set used to
/// filter base rows. Entries outside it become tombstones, even across a later config revert.
pub(crate) fn apply_loaded(
    config: &FibRuntimeConfig,
    base_generation: &str,
    allowed_tables: &std::collections::BTreeSet<FibTableKey>,
    owned: &mut FibOwnedState,
) {
    let Some(base) = &config.owned_state_path else {
        return;
    };
    if base_generation.is_empty() {
        quarantine_sidecar(config, "base_generation_missing");
        return;
    }
    let recovered = match open_sidecar(config, false) {
        Ok(Some(file)) => read_sidecar(&file, base_generation),
        Ok(None) => return,
        Err(error) => {
            warn!(error = %error, "failed to read general FIB delta receipt");
            super::quarantine_owned_state_file(config, "delta_read_error");
            *owned = FibOwnedState::default();
            return;
        }
    };
    let mut kept = match recovered {
        Ok(Some(recovered)) => recovered.entries,
        Ok(None) => {
            quarantine_sidecar(config, "base_generation_mismatch");
            return;
        }
        Err(error) => {
            warn!(
                path = %sidecar_path(base).display(),
                error = %error,
                "ignoring unusable general FIB delta receipt"
            );
            super::quarantine_owned_state_file(config, "delta_parse_error");
            *owned = FibOwnedState::default();
            return;
        }
    };
    // Excluded keys must still shadow their base rows. Deleting just the
    // overlay would resurrect a confirmed removal on an offline config revert.
    let mut rewrite = false;
    for (key, entry) in &mut kept {
        if !allowed_tables.contains(&key.table_key())
            && (entry.previous.is_some() || entry.attempted.is_some())
        {
            *entry = Entry {
                previous: None,
                attempted: None,
            };
            rewrite = true;
        }
    }
    if rewrite && let Err(error) = publish_sidecar(config, base_generation, &kept) {
        warn!(%error,"failed to invalidate general FIB delta entries for changed tables");
        // Nothing is lost yet: both files are unchanged. Write no delta on top
        // of them until a full record has replaced them.
        owned.receipt_pending = true;
    }
    let applied = kept.len();
    for (key, entry) in kept {
        match (entry.previous, entry.attempted) {
            (Some(previous), Some(attempted)) => {
                owned.routes.insert(key, previous);
                owned.in_flight.insert(key, attempted);
            }
            (Some(previous), None) => {
                owned.routes.insert(key, previous);
                owned.in_flight.remove(&key);
            }
            (None, Some(attempted)) => {
                owned.in_flight.remove(&key);
                owned.routes.insert(key, attempted);
            }
            (None, None) => {
                owned.routes.remove(&key);
                owned.in_flight.remove(&key);
            }
        }
    }
    if applied != 0 {
        info!(
            path = %sidecar_path(base).display(),
            entries = applied,
            "applied general FIB delta receipt"
        );
    }
}

fn op_key(op: &FibOp) -> FibRouteKey {
    match op {
        FibOp::Add(route) | FibOp::Adopt(route) | FibOp::Remove(route) => route.key,
        FibOp::Replace { desired, .. } => desired.key,
        FibOp::Forget(key) => *key,
    }
}

fn op_attempt(op: &FibOp) -> Option<FibRoute> {
    match op {
        FibOp::Add(route) | FibOp::Replace { desired: route, .. } => Some(route.clone()),
        FibOp::Adopt(_) | FibOp::Remove(_) | FibOp::Forget(_) => None,
    }
}

/// Cumulative sidecar for delta writes. Keep one per actor lifetime
/// and drop it after a successful full base receipt compaction.
#[derive(Default)]
pub(crate) struct Journal {
    initialized: bool,
    base_generation: String,
    entries: Entries,
    log: Option<Log>,
    /// The base is not tied to this boot, so appended lines must be synced.
    sync: bool,
}

impl Journal {
    fn load_existing(
        &mut self,
        config: &FibRuntimeConfig,
        base_generation: String,
    ) -> Result<(), String> {
        self.initialized = false;
        self.entries.clear();
        self.log = None;
        self.base_generation = base_generation;
        if let Some(file) = open_sidecar(config, true)?
            && let Some(recovered) = read_sidecar(&file, &self.base_generation)?
        {
            // Cut a damaged last line before anything follows it.
            file.set_len(recovered.length).map_err(|e| e.to_string())?;
            self.entries = recovered.entries;
            self.log = Some(Log::new(file, recovered.first_line, recovered.length));
        }
        self.initialized = true;
        Ok(())
    }

    fn ensure_ready(&mut self, config: &FibRuntimeConfig) -> Result<(), String> {
        if !self.initialized {
            let boot_id = super::current_boot_id();
            self.sync = boot_id.is_none();
            self.load_existing(config, read_base_generation(config, boot_id.as_deref())?)?;
        }
        Ok(())
    }

    fn record(&mut self, config: &FibRuntimeConfig, touched: Entries) -> Result<(), String> {
        let payload = serde_json::to_vec(&EntriesRef(&touched)).map_err(|e| e.to_string())?;
        self.entries.extend(touched);
        let mut line = line_checksum(&payload).into_bytes();
        line.push(b' ');
        line.extend(payload);
        line.push(b'\n');
        match &mut self.log {
            Some(log) if log.length + line.len() as u64 <= log.compact_at => log
                .append(&line, self.sync)
                .map_err(|e| format!("append to delta receipt: {e}")),
            _ => {
                let log = publish_sidecar(config, &self.base_generation, &self.entries)?;
                self.log = Some(log);
                Ok(())
            }
        }
    }

    /// The actor discards this journal on *any* error. No undo log is
    /// necessary: a failed write leaves the previous lines or the whole
    /// new one, and a full pass settles the in-memory ownership.
    pub(super) fn stage(
        &mut self,
        config: &FibRuntimeConfig,
        owned: &FibOwnedState,
        ops: &[FibOp],
    ) -> Result<(), String> {
        if config.owned_state_path.is_none() || ops.is_empty() {
            return Ok(());
        }
        self.ensure_ready(config)?;
        let new = ops
            .iter()
            .filter(|op| !self.entries.contains_key(&op_key(op)))
            .count();
        if self.entries.len().saturating_add(new) > DELTA_CAPACITY {
            return Err(format!(
                "general FIB delta receipt would exceed {DELTA_CAPACITY} dirty keys"
            ));
        }
        let touched = ops.iter().map(|op| {
            let key = op_key(op);
            let previous = owned.routes.get(&key).cloned();
            let attempted = op_attempt(op);
            (
                key,
                Entry {
                    previous,
                    attempted,
                },
            )
        });
        self.record(config, touched.collect())
    }

    pub(super) fn settled(
        &mut self,
        config: &FibRuntimeConfig,
        owned: &FibOwnedState,
        ops: &[FibOp],
    ) -> Result<(), String> {
        if config.owned_state_path.is_none() || ops.is_empty() {
            return Ok(());
        }
        let touched = ops.iter().map(|op| {
            let key = op_key(op);
            let previous = owned.routes.get(&key).cloned();
            let attempted = owned.in_flight.get(&key).cloned();
            (
                key,
                Entry {
                    previous,
                    attempted,
                },
            )
        });
        self.record(config, touched.collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fib::{FibRouteTarget, Replay};
    use crate::test_support::{RuntimeStateRedirect, fib_table, ip};
    use rustbgpd_rib::RouteOrigin;
    use rustbgpd_rib::route::AspaContextId;
    use rustbgpd_telemetry::BgpMetrics;
    use rustbgpd_wire::{Ipv4Prefix, Prefix};
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn prefix(last: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, last), 32))
    }

    fn config(path: Option<PathBuf>) -> FibRuntimeConfig {
        FibRuntimeConfig {
            tables: vec![fib_table("edge", 1000, 200, &["ipv4_unicast"])],
            owned_state_path: path,
            policies: crate::fib_runtime::Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        }
    }

    fn route(last: u8, next_hop: &str) -> FibRoute {
        FibRoute::new(
            crate::test_support::fib_route_key(prefix(last)),
            "edge".to_string(),
            FibRouteTarget::single(ip(next_hop)),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        )
    }

    fn owned_with(routes: &[FibRoute]) -> FibOwnedState {
        let mut owned = FibOwnedState::default();
        for route in routes {
            owned.routes.insert(route.key, route.clone());
        }
        owned
    }

    fn base_and_journal(dir: &std::path::Path) -> (FibRuntimeConfig, Journal) {
        let config = config(Some(dir.join("fib-owned.json")));
        (config, Journal::default())
    }

    #[test]
    fn restart_mark_survives_a_delta_line_and_a_kept_record_replaces_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let mut owned = owned_with(&[route(1, "192.0.2.1"), route(2, "192.0.2.2")]);
        super::super::persist_owned_state(&config, &owned, &BgpMetrics::new()).unwrap();
        // Only the line says that the route must not wait again.
        let key = route(1, "192.0.2.1").key;
        owned.routes.get_mut(&key).unwrap().replay = Replay::Ended;
        let blocked = owned.routes[&key].clone();
        journal
            .stage(&config, &owned, &[FibOp::Remove(blocked)])
            .unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert_eq!(loaded.routes[&key].replay, Replay::Ended);

        // A prepared stop writes the full record. A crash before the old delta
        // file is removed must not bring its route back.
        let sidecar = sidecar_path(config.owned_state_path.as_ref().unwrap());
        let saved = dir.path().join("old.delta");
        std::fs::copy(&sidecar, &saved).unwrap();
        owned.routes.remove(&key);
        super::super::keep_for_next_start(&config, &mut owned, &BgpMetrics::new());
        assert!(!sidecar.exists());
        std::fs::rename(&saved, &sidecar).unwrap();
        let next = super::super::load_owned_state(&config);
        assert!(next.receipt_pending, "the record says kept on purpose");
        assert!(next.routes.keys().eq(owned.routes.keys()));
    }

    #[test]
    fn stage_and_settled_compose_add_replace_and_tombstone_over_base() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let base = owned_with(&[route(1, "192.0.2.1"), route(2, "192.0.2.2")]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();

        // Replace route 1 and add route 3, then settle both as confirmed.
        let replaced = route(1, "192.0.2.9");
        let added = route(3, "192.0.2.3");
        let ops = vec![
            FibOp::Replace {
                previous: base.routes[&route(1, "192.0.2.1").key].clone(),
                desired: replaced.clone(),
            },
            FibOp::Add(added.clone()),
        ];
        journal.stage(&config, &base, &ops).unwrap();
        let staged = super::super::load_owned_state(&config);
        assert_eq!(
            staged.routes.get(&replaced.key).unwrap().target,
            base.routes[&replaced.key].target,
            "previous owned row stays while the replacement is in flight"
        );
        assert_eq!(
            staged.in_flight.get(&replaced.key).unwrap().target,
            replaced.target
        );
        assert_eq!(staged.routes[&added.key].target, added.target);

        // Settled keeps the previous row for an unknown replace (still in flight).
        let mut unknown = base.clone();
        unknown.in_flight.insert(replaced.key, replaced.clone());
        journal.settled(&config, &unknown, &ops[..1]).unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert_eq!(
            loaded.routes[&replaced.key].target,
            base.routes[&replaced.key].target
        );
        assert_eq!(loaded.in_flight[&replaced.key].target, replaced.target);

        // Confirmed settle replaces exact row and removes the old one.
        let mut confirmed = base.clone();
        confirmed.routes.insert(replaced.key, replaced.clone());
        confirmed.routes.insert(added.key, added.clone());
        journal.settled(&config, &confirmed, &ops).unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert_eq!(loaded.routes[&replaced.key].target, replaced.target);
        assert!(loaded.in_flight.is_empty());
        assert_eq!(loaded.routes[&added.key].target, added.target);

        // Confirmed removal of route 2 is a tombstone over the base receipt.
        let removed = base.routes[&route(2, "192.0.2.2").key].clone();
        let remove_op = vec![FibOp::Remove(removed.clone())];
        journal.stage(&config, &confirmed, &remove_op).unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert!(loaded.routes.contains_key(&removed.key));
        confirmed.routes.remove(&removed.key);
        journal.settled(&config, &confirmed, &remove_op).unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert!(!loaded.routes.contains_key(&removed.key));
        assert!(!loaded.in_flight.contains_key(&removed.key));
    }

    #[test]
    fn custom_delta_needs_a_protocol_aware_base() {
        let dir = tempfile::tempdir().unwrap();
        let (mut config, mut journal) = base_and_journal(dir.path());
        let base = FibOwnedState::default();
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        config.tables[0].protocol = 201;
        let mut added = route(1, "192.0.2.1");
        added.protocol = 201;
        let ops = [FibOp::Add(added.clone())];
        assert!(journal.stage(&config, &base, &ops).is_err());
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        journal.stage(&config, &base, &ops).unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert_eq!(loaded.routes[&added.key], added);
    }

    #[test]
    fn second_stage_preserves_untouched_dirty_entries() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let base = owned_with(&[route(1, "192.0.2.1"), route(2, "192.0.2.2")]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let first = route(5, "192.0.2.5");
        journal
            .stage(&config, &base, &[FibOp::Add(first.clone())])
            .unwrap();
        let second = route(6, "192.0.2.6");
        journal
            .stage(&config, &base, &[FibOp::Add(second.clone())])
            .unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert!(loaded.routes.contains_key(&first.key));
        assert!(loaded.routes.contains_key(&second.key));
    }

    #[test]
    fn stale_generation_overlay_is_ignored_and_does_not_revive() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let base = owned_with(&[route(1, "192.0.2.1")]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let added = route(7, "192.0.2.7");
        journal
            .stage(&config, &base, &[FibOp::Add(added.clone())])
            .unwrap();
        // A full base rewrite publishes a new generation and retires the sidecar.
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        assert!(!sidecar_path(&config.owned_state_path.clone().unwrap()).exists());
        // Even a leftover old-generation sidecar cannot apply or revive.
        let old = ReceiptRef {
            version: DELTA_VERSION,
            base_generation: "old-generation",
            entries: EntriesRef(&journal.entries),
        };
        let mut bytes = Vec::new();
        serde_json::to_writer(&mut bytes, &old).unwrap();
        std::fs::write(
            sidecar_path(&config.owned_state_path.clone().unwrap()),
            bytes,
        )
        .unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert!(!loaded.routes.contains_key(&added.key));
        assert!(!sidecar_path(&config.owned_state_path.clone().unwrap()).exists());
        let loaded_again = super::super::load_owned_state(&config);
        assert!(!loaded_again.routes.contains_key(&added.key));
    }

    #[test]
    fn offline_config_edit_keeps_unchanged_table_delta_and_purges_old_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib-owned.json");
        let new_table = fib_table("new", 2000, 200, &["ipv4_unicast"]);
        let mut config = config(Some(path.clone()));
        config.tables.push(new_table.clone());
        let mut journal = Journal::default();
        let base = owned_with(&[route(1, "192.0.2.1")]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let added = FibRoute::new(
            crate::fib::FibRouteKey {
                table_id: 2000,
                metric: 200,
                prefix: prefix(9),
            },
            "new".to_string(),
            FibRouteTarget::single(ip("192.0.2.9")),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let unchanged = route(2, "192.0.2.2");
        journal
            .stage(
                &config,
                &base,
                &[FibOp::Add(added.clone()), FibOp::Add(unchanged.clone())],
            )
            .unwrap();
        // Restart with the extra table removed offline: table 2000 is a
        // signature mismatch, table 1000 is unchanged and keeps its delta.
        let offline = config_from_tables(
            Some(path.clone()),
            vec![fib_table("edge", 1000, 200, &["ipv4_unicast"])],
        );
        let loaded = super::super::load_owned_state(&offline);
        assert!(loaded.routes.contains_key(&unchanged.key));
        assert!(!loaded.routes.contains_key(&added.key));
        // Reverting config cannot revive the dropped row.
        let loaded = super::super::load_owned_state(&config);
        assert!(!loaded.routes.contains_key(&added.key));
        assert!(loaded.routes.contains_key(&unchanged.key));
    }

    fn config_from_tables(
        path: Option<PathBuf>,
        tables: Vec<crate::config::FibTableConfig>,
    ) -> FibRuntimeConfig {
        FibRuntimeConfig {
            tables,
            owned_state_path: path,
            policies: crate::fib_runtime::Policies::default(),
            accepted: None,
            owned_state_directory: None,
            multipath_relax: false,
            link_bandwidth_weighted: false,
        }
    }

    #[test]
    fn capacity_is_bounded_to_16384_dirty_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let base = FibOwnedState::default();
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let mut ops = Vec::with_capacity(DELTA_CAPACITY + 1);
        for index in 0..=DELTA_CAPACITY {
            let key = crate::fib::FibRouteKey {
                table_id: 1000,
                metric: 200,
                prefix: Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::from(0x0a00_0000_u32 + u32::try_from(index).unwrap()),
                    32,
                )),
            };
            let route = FibRoute::new(
                key,
                "edge".to_string(),
                FibRouteTarget::single(ip("192.0.2.1")),
                ip("198.51.100.1"),
                AspaContextId::DEFAULT,
                RouteOrigin::Ebgp,
                0,
            );
            ops.push(FibOp::Add(route));
        }
        let error = journal.stage(&config, &base, &ops).unwrap_err();
        assert!(error.contains("16384"), "{error}");
        assert_eq!(journal.entries.len(), 0, "failed stage publishes nothing");
        journal
            .stage(&config, &base, &ops[..DELTA_CAPACITY])
            .unwrap();
        assert_eq!(journal.entries.len(), DELTA_CAPACITY);
        // Updating existing dirty keys stays within capacity.
        journal.stage(&config, &base, &ops[..1]).unwrap();
        assert_eq!(journal.entries.len(), DELTA_CAPACITY);
    }

    #[test]
    fn pinned_directory_keeps_sidecar_in_original_directory_after_redirect() {
        let state = RuntimeStateRedirect::new();
        let pinned = Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&state.path).unwrap());
        let mut config = config(Some(state.path.join("fib-owned.json")));
        config.owned_state_directory = Some(Arc::clone(&pinned));
        let base = owned_with(&[route(1, "192.0.2.1")]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let mut journal = Journal::default();
        let added = route(4, "192.0.2.4");
        journal
            .stage(&config, &base, &[FibOp::Add(added.clone())])
            .unwrap();
        let sidecar = sidecar_path(&state.original.join("fib-owned.json"));
        assert!(sidecar.exists());
        state.redirect();
        assert_eq!(std::fs::read_dir(&state.replacement).unwrap().count(), 0);
        let loaded = super::super::load_owned_state(&config);
        assert!(loaded.routes.contains_key(&added.key));
        journal
            .settled(
                &config,
                &owned_with(&[route(1, "192.0.2.1"), added.clone()]),
                &[FibOp::Add(added.clone())],
            )
            .unwrap();
        assert!(sidecar.exists());
        assert_eq!(std::fs::read_dir(&state.replacement).unwrap().count(), 0);
    }

    #[test]
    fn read_errors_fail_closed_and_quarantine_malformed_or_shared_sidecar() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let base = owned_with(&[route(1, "192.0.2.1")]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let path = sidecar_path(&config.owned_state_path.clone().unwrap());
        std::fs::write(&path, b"{not json").unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert!(
            loaded.routes.is_empty(),
            "a missing tombstone cannot revive an old base row"
        );
        assert!(!path.exists(), "malformed sidecar must be quarantined");
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        assert!(stale_sidecar_path(&config.owned_state_path.clone().unwrap()).exists());
        // A shared sidecar is refused and never becomes authority.
        let added = route(8, "192.0.2.8");
        std::fs::write(
            &path,
            serde_json::to_vec(&ReceiptRef {
                version: DELTA_VERSION,
                base_generation: "x",
                entries: EntriesRef(&BTreeMap::new()),
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert!(!loaded.routes.contains_key(&added.key));
        assert!(loaded.routes.is_empty());
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        // Journal stage fails closed on an unreadable sidecar.
        std::fs::write(
            &path,
            serde_json::to_vec(&ReceiptRef {
                version: DELTA_VERSION,
                base_generation: "x",
                entries: EntriesRef(&BTreeMap::new()),
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        journal
            .stage(&config, &base, &[FibOp::Add(added)])
            .unwrap_err();
    }

    #[test]
    fn removal_still_shadows_base_after_offline_edit_and_revert() {
        let dir = tempfile::tempdir().unwrap();
        let (mut config, mut journal) = base_and_journal(dir.path());
        let row = route(1, "192.0.2.1");
        let base = owned_with(std::slice::from_ref(&row));
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let ops = [FibOp::Remove(row)];
        journal.stage(&config, &base, &ops).unwrap();
        journal
            .settled(&config, &FibOwnedState::default(), &ops)
            .unwrap();
        config.tables[0].metric += 1;
        assert!(super::super::load_owned_state(&config).routes.is_empty());
        assert!(
            Journal::default()
                .stage(
                    &config,
                    &FibOwnedState::default(),
                    &[FibOp::Add(route(2, "192.0.2.2"))]
                )
                .is_err()
        );
        config.tables[0].metric -= 1;
        assert!(super::super::load_owned_state(&config).routes.is_empty());
    }

    #[test]
    fn blocked_base_quarantine_does_not_expose_obsolete_rows_on_next_boot() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = base_and_journal(dir.path());
        let path = config.owned_state_path.as_deref().unwrap();
        let base = owned_with(&[route(1, "192.0.2.1")]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        std::fs::create_dir(super::super::stale_owned_state_path(path)).unwrap();
        std::fs::write(sidecar_path(path), b"{").unwrap();
        for _ in 0..2 {
            assert!(super::super::load_owned_state(&config).routes.is_empty());
        }
    }

    #[test]
    fn malformed_base_retires_live_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let base = owned_with(&[route(1, "192.0.2.1")]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let added = route(10, "192.0.2.10");
        journal
            .stage(&config, &base, &[FibOp::Add(added.clone())])
            .unwrap();
        std::fs::write(config.owned_state_path.as_deref().unwrap(), b"{").unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert!(loaded.routes.is_empty());
        assert!(!sidecar_path(&config.owned_state_path.clone().unwrap()).exists());
    }

    /// A base with two rows, one settled batch, then a staged and a settled
    /// batch. Returns the file lengths before, between and after the last two.
    fn journal_with_two_batches(config: &FibRuntimeConfig) -> ([usize; 3], [FibOwnedState; 3]) {
        let sidecar = sidecar_path(config.owned_state_path.as_deref().unwrap());
        let mut owned = owned_with(&[route(1, "192.0.2.1"), route(2, "192.0.2.2")]);
        super::super::persist_owned_state(config, &owned, &BgpMetrics::new()).unwrap();
        let mut journal = Journal::default();
        let first = [FibOp::Remove(route(2, "192.0.2.2"))];
        journal.stage(config, &owned, &first).unwrap();
        owned.routes.remove(&route(2, "192.0.2.2").key);
        journal.settled(config, &owned, &first).unwrap();
        let second = [
            FibOp::Replace {
                previous: route(1, "192.0.2.1"),
                desired: route(1, "192.0.2.9"),
            },
            FibOp::Add(route(3, "192.0.2.3")),
        ];
        let observe = || {
            let length = std::fs::metadata(&sidecar).unwrap().len();
            (
                usize::try_from(length).unwrap(),
                super::super::load_owned_state(config),
            )
        };
        let before = observe();
        journal.stage(config, &owned, &second).unwrap();
        let staged = observe();
        for row in [route(1, "192.0.2.9"), route(3, "192.0.2.3")] {
            owned.routes.insert(row.key, row);
        }
        journal.settled(config, &owned, &second).unwrap();
        let settled = observe();
        assert!(staged.1.in_flight.contains_key(&route(1, "192.0.2.9").key));
        assert_eq!(settled.1.routes, owned.routes);
        (
            [before.0, staged.0, settled.0],
            [before.1, staged.1, settled.1],
        )
    }

    #[test]
    fn crash_at_any_byte_of_a_batch_keeps_the_last_complete_line() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = base_and_journal(dir.path());
        let sidecar = sidecar_path(config.owned_state_path.as_deref().unwrap());
        let (lengths, states) = journal_with_two_batches(&config);
        let whole = std::fs::read(&sidecar).unwrap();
        let cuts = (lengths[0]..lengths[2])
            .step_by(11)
            .chain(lengths.iter().flat_map(|&end| [end - 1, end]))
            .filter(|cut| *cut >= lengths[0]);
        for cut in cuts {
            let complete = lengths.iter().rposition(|end| *end <= cut).unwrap();
            let line_end = *lengths.get(complete + 1).unwrap_or(&lengths[2]);
            // The size can reach the disk before the data does.
            let mut unwritten = whole[..line_end].to_vec();
            unwritten[cut..].fill(0);
            let mut hole = whole[..line_end].to_vec();
            if cut + 1 < line_end {
                hole[cut] = 0;
            }
            for torn in [whole[..cut].to_vec(), unwritten, hole] {
                std::fs::write(&sidecar, &torn).unwrap();
                let expected = &states[if torn == whole[..line_end] {
                    lengths.iter().position(|end| *end == line_end).unwrap()
                } else {
                    complete
                }];
                let loaded = super::super::load_owned_state(&config);
                assert_eq!(loaded.routes, expected.routes, "cut at {cut}");
                assert_eq!(loaded.in_flight, expected.in_flight, "cut at {cut}");
                // The next daemon appends after the cut, not after the damage.
                let added = route(9, "192.0.2.9");
                Journal::default()
                    .stage(&config, &loaded, &[FibOp::Add(added.clone())])
                    .unwrap();
                let mut with_added = expected.routes.clone();
                with_added.insert(added.key, added);
                let loaded = super::super::load_owned_state(&config);
                assert_eq!(loaded.routes, with_added, "append after cut at {cut}");
                assert_eq!(loaded.in_flight, expected.in_flight);
            }
        }
    }

    #[test]
    fn damage_before_the_last_line_owns_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = base_and_journal(dir.path());
        let path = config.owned_state_path.as_deref().unwrap();
        let (lengths, _) = journal_with_two_batches(&config);
        let mut bytes = std::fs::read(sidecar_path(path)).unwrap();
        bytes[lengths[0] + 40] ^= 1;
        std::fs::write(sidecar_path(path), bytes).unwrap();
        assert!(super::super::load_owned_state(&config).routes.is_empty());
        assert!(!path.exists() && stale_sidecar_path(path).exists());
    }

    #[test]
    fn a_damaged_line_end_before_the_last_line_owns_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = base_and_journal(dir.path());
        let path = config.owned_state_path.as_deref().unwrap();
        let (lengths, _) = journal_with_two_batches(&config);
        let mut bytes = std::fs::read(sidecar_path(path)).unwrap();
        bytes[lengths[1] - 1] ^= 1;
        std::fs::write(sidecar_path(path), bytes).unwrap();
        assert!(super::super::load_owned_state(&config).routes.is_empty());
        assert!(!path.exists() && stale_sidecar_path(path).exists());
    }

    #[test]
    fn full_disk_in_an_append_leaves_the_previous_line_last() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let sidecar = sidecar_path(config.owned_state_path.as_deref().unwrap());
        let (_, states) = journal_with_two_batches(&config);
        let owned = &states[2];
        let ops = [FibOp::Remove(route(3, "192.0.2.3"))];
        for short in [0, 40, usize::MAX] {
            let before = std::fs::read(&sidecar).unwrap();
            SHORT_APPEND.set(Some(short));
            let error = journal.stage(&config, owned, &ops).unwrap_err();
            assert!(error.contains("No space left"), "{error}");
            assert_eq!(std::fs::read(&sidecar).unwrap(), before);
            journal = Journal::default();
        }
        // A failed `settled` keeps the staged line.
        let add = [FibOp::Add(route(4, "192.0.2.4"))];
        journal.stage(&config, owned, &add).unwrap();
        SHORT_APPEND.set(Some(40));
        journal.settled(&config, owned, &add).unwrap_err();
        let loaded = super::super::load_owned_state(&config);
        assert!(loaded.routes.contains_key(&route(4, "192.0.2.4").key));
    }

    /// Without a boot ID the next start cannot tell that the host restarted,
    /// so the lines have to survive that restart.
    #[test]
    fn lines_over_a_record_without_a_boot_id_survive_a_host_crash() {
        const BOOT: &str = "00000000-0000-4000-8000-000000000001";
        let removed = route(2, "192.0.2.2");
        for unknown in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (config, _) = base_and_journal(dir.path());
            let sidecar = sidecar_path(config.owned_state_path.as_deref().unwrap());
            super::super::BOOT_ID.set(Some(if unknown { "" } else { BOOT }));
            SYNCED.set(0);
            let (lengths, states) = journal_with_two_batches(&config);
            let file = std::fs::OpenOptions::new().write(true).open(&sidecar);
            let synced = usize::try_from(SYNCED.get()).unwrap();
            assert_eq!(synced, if unknown { lengths[2] } else { 0 });
            if unknown {
                // What was not synced is lost.
                file.unwrap().set_len(SYNCED.get()).unwrap();
                let loaded = super::super::load_owned_state(&config);
                assert_eq!(loaded.routes, states[2].routes);
                assert!(!loaded.routes.contains_key(&removed.key));
                // The boot ID can be read again: only a full record names it.
                super::super::BOOT_ID.set(Some(BOOT));
                let ops = [FibOp::Remove(route(3, "192.0.2.3"))];
                let error = Journal::default()
                    .stage(&config, &loaded, &ops)
                    .unwrap_err();
                assert!(error.contains("boot ID"), "{error}");
                super::super::persist_owned_state(&config, &loaded, &BgpMetrics::new()).unwrap();
                Journal::default().stage(&config, &loaded, &ops).unwrap();
            }
        }
        super::super::BOOT_ID.set(None);
    }

    #[test]
    fn full_record_supersedes_appended_lines_before_and_after_the_unlink() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let path = config.owned_state_path.as_deref().unwrap();
        let (_, states) = journal_with_two_batches(&config);
        let ops = [FibOp::Add(route(4, "192.0.2.4"))];
        journal.stage(&config, &states[2], &ops).unwrap();
        let old = dir.path().join("old");
        let length = std::fs::copy(sidecar_path(path), &old).unwrap();
        super::super::persist_owned_state(&config, &states[0], &BgpMetrics::new()).unwrap();
        // The unlinked file takes no more lines.
        journal.settled(&config, &states[2], &ops).unwrap_err();
        assert!(!sidecar_path(path).exists());
        // A crash before the unlink leaves the old lines, even torn ones.
        let file = std::fs::OpenOptions::new().write(true).open(&old).unwrap();
        file.set_len(length - 5).unwrap();
        std::fs::rename(&old, sidecar_path(path)).unwrap();
        let loaded = super::super::load_owned_state(&config);
        assert_eq!(loaded.routes, states[0].routes);
        assert!(path.exists() && !sidecar_path(path).exists());
    }

    #[test]
    fn full_disk_and_a_removed_table_keep_the_unchanged_table() {
        let dir = tempfile::tempdir().unwrap();
        let (mut config, mut journal) = base_and_journal(dir.path());
        config
            .tables
            .push(fib_table("second", 2000, 200, &["ipv4_unicast"]));
        let mut gone = route(1, "192.0.2.1");
        gone.key.table_id = 2000;
        gone.table_name = "second".into();
        let base = owned_with(&[route(1, "192.0.2.1"), gone.clone()]);
        super::super::persist_owned_state(&config, &base, &BgpMetrics::new()).unwrap();
        let ops = [FibOp::Add(route(2, "192.0.2.2")), FibOp::Add(gone)];
        journal.stage(&config, &base, &ops).unwrap();
        config.tables.pop();
        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.set(true);
        let loaded = super::super::load_owned_state(&config);
        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.set(false);
        let kept = owned_with(&[route(1, "192.0.2.1"), route(2, "192.0.2.2")]);
        assert_eq!(loaded.routes.len(), 2);
        assert!(loaded.routes.keys().eq(kept.routes.keys()));
        assert!(loaded.receipt_pending, "a full record is owed");
        assert!(config.owned_state_path.as_deref().unwrap().exists());
    }

    #[test]
    fn a_batch_writes_only_its_own_entries_until_compaction() {
        let dir = tempfile::tempdir().unwrap();
        let (config, mut journal) = base_and_journal(dir.path());
        let path = config.owned_state_path.as_deref().unwrap();
        let rows: Vec<_> = (0..=200).map(|last| route(last, "192.0.2.1")).collect();
        let owned = owned_with(&rows);
        super::super::persist_owned_state(&config, &owned, &BgpMetrics::new()).unwrap();
        let all: Vec<_> = rows.into_iter().map(FibOp::Add).collect();
        journal.stage(&config, &owned, &all).unwrap();
        let inode = |path: &Path| std::fs::metadata(path).unwrap().ino();
        let (file, before) = (
            inode(&sidecar_path(path)),
            journal.log.as_ref().unwrap().length,
        );
        journal.stage(&config, &owned, &all[..1]).unwrap();
        journal.settled(&config, &owned, &all[..1]).unwrap();
        let log = journal.log.as_mut().unwrap();
        assert_eq!(inode(&sidecar_path(path)), file, "the file was rewritten");
        assert!(log.length - before < 2_000, "{}", log.length - before);
        log.compact_at = log.length;
        journal.settled(&config, &owned, &all[1..]).unwrap();
        assert_ne!(inode(&sidecar_path(path)), file);
        let text = std::fs::read_to_string(sidecar_path(path)).unwrap();
        assert_eq!(text.lines().count(), 1);
        let loaded = super::super::load_owned_state(&config);
        assert_eq!(loaded.routes, owned.routes);
        assert!(loaded.in_flight.is_empty());
        journal.stage(&config, &owned, &all[..1]).unwrap();
        assert_eq!(super::super::load_owned_state(&config).routes, owned.routes);
    }
}
