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
//! On load, entries for tables whose persisted signature no longer matches
//! the current config are ignored by the same rules that filter base rows.
//! Excluded entries remain as tombstones so base rows cannot revive. Unreadable, malformed, oversized, or
//! stale-generation files fail closed and are quarantined aside.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use super::{
    FibRuntimeConfig, PersistedFibRoute, open_owned_state_file, owned_state_shape_mismatch,
    prefix_from_addr_len,
};
use crate::confirm_journal::{write_state_at_with, write_state_atomic_with};
use crate::fib::{FibOp, FibOwnedState, FibRoute, FibRouteKey, FibTableKey, interface_scope};

/// Version of the delta sidecar envelope.
const DELTA_VERSION: u32 = 1;
/// Most distinct dirty keys the sidecar may hold.
pub(crate) const DELTA_CAPACITY: usize = 16_384;
/// Read ceiling for a private sidecar; a valid file is far smaller.
const DELTA_MAX_BYTES: u64 = 64 * 1024 * 1024;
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

struct EntriesRef<'a>(&'a BTreeMap<FibRouteKey, Entry>);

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

fn decode_entries(raw: Vec<PersistedEntry>) -> Result<BTreeMap<FibRouteKey, Entry>, String> {
    if raw.len() > DELTA_CAPACITY {
        return Err(format!(
            "delta receipt has {} dirty keys, over capacity {DELTA_CAPACITY}",
            raw.len()
        ));
    }
    let mut entries = BTreeMap::new();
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
        if entries
            .insert(
                key,
                Entry {
                    previous,
                    attempted,
                },
            )
            .is_some()
        {
            return Err("delta receipt has duplicate dirty key".to_string());
        }
    }
    Ok(entries)
}

fn parse_receipt(file: &mut File) -> Result<PersistedReceipt, String> {
    let length = file.metadata().map_err(|e| e.to_string())?.len();
    if length > DELTA_MAX_BYTES {
        return Err(format!(
            "delta receipt is {length} bytes, over limit {DELTA_MAX_BYTES}"
        ));
    }
    let mut reader =
        io::BufReader::with_capacity(DELTA_READ_BUFFER_BYTES, file.take(DELTA_MAX_BYTES + 1));
    let receipt: PersistedReceipt = serde_json::from_reader(&mut reader)
        .map_err(|e| format!("failed to parse delta receipt: {e}"))?;
    if receipt.version != DELTA_VERSION {
        return Err(format!(
            "unsupported delta receipt version {} (expected {DELTA_VERSION})",
            receipt.version
        ));
    }
    if receipt.base_generation.is_empty() {
        return Err("delta receipt has no base generation".to_string());
    }
    Ok(receipt)
}

fn open_sidecar(config: &FibRuntimeConfig) -> Result<Option<File>, String> {
    let Some(base) = &config.owned_state_path else {
        return Ok(None);
    };
    let path = sidecar_path(base);
    let directory = config.owned_state_directory.as_ref().map(|dir| &dir.file);
    match open_owned_state_file(&path, directory) {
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

fn publish_sidecar(
    config: &FibRuntimeConfig,
    base_generation: &str,
    entries: &BTreeMap<FibRouteKey, Entry>,
) -> Result<(), String> {
    let Some(base) = &config.owned_state_path else {
        return Ok(());
    };
    let path = sidecar_path(base);
    if config.owned_state_directory.is_none()
        && let Some(parent) = path.parent()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create delta receipt directory: {e}"))?;
    }
    let write = |file: &mut File| -> io::Result<()> {
        let receipt = ReceiptRef {
            version: DELTA_VERSION,
            base_generation,
            entries: EntriesRef(entries),
        };
        let mut writer = io::BufWriter::with_capacity(DELTA_WRITE_BUFFER_BYTES, file);
        serde_json::to_writer(&mut writer, &receipt)
            .map_err(|e| io::Error::other(format!("serialize delta receipt: {e}")))?;
        writer.flush()?;
        if writer.get_ref().metadata()?.len() > DELTA_MAX_BYTES {
            return Err(io::Error::other(
                "FIB delta receipt exceeds recovery byte limit",
            ));
        }
        Ok(())
    };
    let result = if let Some(directory) = &config.owned_state_directory {
        write_state_at_with(&directory.file, &path, true, write)
    } else {
        write_state_atomic_with(&path, write)
    };
    result.map_err(|e| format!("persist delta receipt {}: {e}", path.display()))
}

/// Read only the canonical header. A no-op startup pass need not rewrite a
/// base that pre-dates a table edit. Never stage against that base: recovery
/// would discard the new row because its signature is missing. A legacy or
/// reordered header simply requires one full write first.
fn read_base_generation(config: &FibRuntimeConfig) -> Result<String, String> {
    let path = config
        .owned_state_path
        .as_deref()
        .expect("persisted journal");
    let directory = config.owned_state_directory.as_ref().map(|dir| &dir.file);
    let mut file = open_owned_state_file(path, directory).map_err(|error| error.to_string())?;
    // A table may already be back on BGP while a previous custom route
    // still requires v6. The reverse is not safe: a v5 reader would assume
    // BGP for a custom installation recorded only in the sidecar.
    let header = |version| format!("{{\"version\":{version},\"base_generation\":\"");
    let start = header(super::PROTOCOL_STATE_VERSION);
    let tables = serde_json::to_string(&super::table_signatures(&config.tables))
        .map_err(|error| error.to_string())?;
    let end = format!("\",\"tables\":{tables},\"routes\":[");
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
        .ok_or_else(|| "general FIB base receipt needs current table signatures".to_string())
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
    let mut file = match open_sidecar(config) {
        Ok(Some(file)) => file,
        Ok(None) => return,
        Err(error) => {
            warn!(error = %error, "failed to read general FIB delta receipt");
            super::quarantine_owned_state_file(config, "delta_read_error");
            *owned = FibOwnedState::default();
            return;
        }
    };
    let receipt = match parse_receipt(&mut file) {
        Ok(receipt) => receipt,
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
    if receipt.base_generation != base_generation {
        quarantine_sidecar(config, "base_generation_mismatch");
        return;
    }
    let entries = match decode_entries(receipt.entries) {
        Ok(entries) => entries,
        Err(error) => {
            warn!(
                path = %sidecar_path(base).display(),
                error = %error,
                "ignoring invalid general FIB delta receipt"
            );
            super::quarantine_owned_state_file(config, "delta_invalid_entries");
            *owned = FibOwnedState::default();
            return;
        }
    };
    // Excluded keys must still shadow their base rows. Deleting just the
    // overlay would resurrect a confirmed removal on an offline config revert.
    let mut kept = entries;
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
        super::quarantine_owned_state_file(config, "delta_purge_failed");
        *owned = FibOwnedState::default();
        return;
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

/// Cumulative atomic sidecar for delta writes. Keep one per actor lifetime
/// and drop it after a successful full base receipt compaction.
#[derive(Default)]
pub(crate) struct Journal {
    initialized: bool,
    base_generation: String,
    entries: BTreeMap<FibRouteKey, Entry>,
}

impl Journal {
    fn load_existing(
        &mut self,
        config: &FibRuntimeConfig,
        base_generation: String,
    ) -> Result<(), String> {
        self.initialized = false;
        self.entries.clear();
        self.base_generation = base_generation;
        if let Some(mut file) = open_sidecar(config)? {
            let receipt = parse_receipt(&mut file)?;
            if receipt.base_generation == self.base_generation {
                self.entries = decode_entries(receipt.entries)?;
            }
        }
        self.initialized = true;
        Ok(())
    }

    fn ensure_ready(&mut self, config: &FibRuntimeConfig) -> Result<(), String> {
        if !self.initialized {
            self.load_existing(config, read_base_generation(config)?)?;
        }
        Ok(())
    }

    /// The actor discards this journal on *any* error. No undo log is
    /// necessary: a failed publish leaves the previous file or the whole
    /// new generation, and a full pass settles the in-memory ownership.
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
        for op in ops {
            let key = op_key(op);
            self.entries.insert(
                key,
                Entry {
                    previous: owned.routes.get(&key).cloned(),
                    attempted: op_attempt(op),
                },
            );
        }
        publish_sidecar(config, &self.base_generation, &self.entries)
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
        for op in ops {
            let key = op_key(op);
            self.entries.insert(
                key,
                Entry {
                    previous: owned.routes.get(&key).cloned(),
                    attempted: owned.in_flight.get(&key).cloned(),
                },
            );
        }
        publish_sidecar(config, &self.base_generation, &self.entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fib::FibRouteTarget;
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
}
