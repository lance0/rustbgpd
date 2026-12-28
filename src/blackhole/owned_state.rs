use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use nix::errno::Errno;
use nix::fcntl::{OFlag, openat, renameat};
use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{UnlinkatFlags, geteuid, unlinkat};
use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::PinnedRuntimeStateDirectory;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;

const FILE_NAME: &str = "blackhole-owned.json";
const TEMP_PREFIX: &str = ".blackhole-owned.json.tmp";
const SCHEMA: &str = "rustbgpd.blackhole-owned/v1";
const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Most prefixes one receipt can hold.
pub(super) const MAX_PREFIXES: usize = 1_000_000;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: String,
    prefixes: Vec<String>,
}

/// Descriptor-relative authority for exact daemon-owned BLACKHOLE prefixes.
pub(crate) struct OwnedStateStore {
    directory: Arc<PinnedRuntimeStateDirectory>,
    pub(super) fault: FaultPoint,
    /// Publication attempts, so tests can count receipt writes per pass.
    #[cfg(test)]
    pub(super) writes: AtomicU64,
}

/// The actor's BLACKHOLE ownership: the prefixes this daemon may have
/// installed. `prefixes` changes in memory and `flush` publishes it as
/// one receipt write, so a reconcile pass costs O(1) writes however many
/// prefixes it touches.
///
/// Invariant: the receipt is a superset of the kernel rows the actor owns.
/// Installs are written ahead (receipt, then kernel); removals are written
/// behind (kernel, then receipt). A crash at any point leaves every owned
/// row receipted. A restart adopts receipted marker rows, and forgets a
/// receipted prefix only after several dumps in a row show no marker row.
#[derive(Default)]
pub(super) struct OwnershipState {
    pub(super) store: Option<OwnedStateStore>,
    pub(super) prefixes: BTreeSet<Prefix>,
    /// The set the receipt holds, as last written or read back.
    persisted: BTreeSet<Prefix>,
    /// A failed publication of this set: the receipt holds either it or
    /// `persisted`, and the next `flush` retries.
    attempted: Option<BTreeSet<Prefix>>,
    /// False once receipt authority is lost (unreadable, or changed
    /// outside the actor). Kernel mutations stay disabled until restart.
    pub(super) available: bool,
}

impl OwnershipState {
    pub(super) fn load(directory: Option<Arc<PinnedRuntimeStateDirectory>>) -> Self {
        let Some(directory) = directory else {
            warn!("BLACKHOLE ownership receipt unavailable: runtime-state authority unavailable");
            return Self::default();
        };
        match OwnedStateStore::load(directory) {
            Ok((store, prefixes)) => Self {
                store: Some(store),
                persisted: prefixes.clone(),
                prefixes,
                attempted: None,
                available: true,
            },
            Err(error) => {
                warn!(
                    %error,
                    "BLACKHOLE ownership receipt unavailable; kernel mutations disabled until the receipt is repaired and the daemon restarted"
                );
                Self::default()
            }
        }
    }

    #[cfg(test)]
    pub(super) fn ephemeral(prefixes: impl IntoIterator<Item = Prefix>) -> Self {
        let prefixes: BTreeSet<Prefix> = prefixes.into_iter().collect();
        Self {
            store: None,
            persisted: prefixes.clone(),
            prefixes,
            attempted: None,
            available: true,
        }
    }

    /// Drop `prefix` in memory. False, and ownership disabled, when it
    /// was not owned.
    pub(super) fn remove(&mut self, prefix: Prefix) -> bool {
        if !self.prefixes.remove(&prefix) {
            self.available = false;
            return false;
        }
        true
    }

    /// Publish `prefixes` if the receipt does not already hold it. An I/O
    /// failure keeps ownership in memory and is retried by the next call;
    /// a receipt that holds neither the last durable nor the last
    /// attempted set was changed outside the actor and disables ownership.
    pub(super) fn flush(&mut self) -> bool {
        self.publish(false)
    }

    /// [`Self::flush`] for the write ahead of kernel installs: the receipt
    /// is read back and checked even when it needs no write, so an install
    /// never relies on a receipt that was deleted or changed outside the
    /// actor.
    pub(super) fn flush_verified(&mut self) -> bool {
        self.publish(true)
    }

    /// Verify the durable receipt still holds the last accepted or attempted
    /// set before a destructive kernel batch. A missing, unreadable, or
    /// externally changed receipt disables ownership without attempting a
    /// publication; a recoverable write failure leaves the intact receipt
    /// usable for cleanup.
    pub(super) fn verify_authority(&mut self) -> bool {
        if !self.available {
            return false;
        }
        let Some(store) = &self.store else {
            return true;
        };
        let on_disk = match store.read() {
            Ok(on_disk) => on_disk.unwrap_or_default(),
            Err(error) => {
                warn!(
                    %error,
                    "BLACKHOLE ownership receipt unreadable; kernel mutations disabled until the receipt is repaired and the daemon restarted"
                );
                self.available = false;
                return false;
            }
        };
        if on_disk != self.persisted && self.attempted.as_ref() != Some(&on_disk) {
            warn!(
                "BLACKHOLE ownership receipt changed outside the actor; kernel mutations disabled"
            );
            self.available = false;
            return false;
        }
        self.persisted = on_disk;
        true
    }

    fn publish(&mut self, verify: bool) -> bool {
        if !self.available {
            return false;
        }
        let Some(store) = &self.store else {
            self.persisted.clone_from(&self.prefixes);
            return true;
        };
        let unchanged = self.attempted.is_none() && self.prefixes == self.persisted;
        if unchanged && !verify {
            return true;
        }
        let on_disk = match store.read() {
            Ok(on_disk) => on_disk.unwrap_or_default(),
            Err(error) => {
                warn!(
                    %error,
                    "BLACKHOLE ownership receipt unreadable; kernel mutations disabled until the receipt is repaired and the daemon restarted"
                );
                self.available = false;
                return false;
            }
        };
        if on_disk != self.persisted && self.attempted.as_ref() != Some(&on_disk) {
            warn!(
                "BLACKHOLE ownership receipt changed outside the actor; kernel mutations disabled"
            );
            self.available = false;
            return false;
        }
        self.persisted = on_disk;
        if unchanged {
            return true;
        }
        match store.replace(&self.persisted, &self.prefixes) {
            Ok(()) => {
                self.persisted.clone_from(&self.prefixes);
                self.attempted = None;
                true
            }
            Err(error) => {
                // A failed publication leaves the receipt holding either the
                // set it held or the set being written. Anything else, or an
                // unreadable receipt, means it changed outside the actor
                // during publication: ownership can no longer be proven.
                let intact = store.read().is_ok_and(|on_disk| {
                    let on_disk = on_disk.unwrap_or_default();
                    on_disk == self.persisted || on_disk == self.prefixes
                });
                if !intact {
                    warn!(
                        %error,
                        "BLACKHOLE ownership receipt changed during publication; kernel mutations disabled"
                    );
                    self.available = false;
                    return false;
                }
                warn!(
                    %error,
                    "BLACKHOLE ownership receipt write failed; retrying next pass (check the runtime-state directory and free space)"
                );
                self.attempted = Some(self.prefixes.clone());
                false
            }
        }
    }
}

impl OwnedStateStore {
    pub(crate) fn load(
        directory: Arc<PinnedRuntimeStateDirectory>,
    ) -> Result<(Self, BTreeSet<Prefix>), String> {
        let store = Self {
            directory,
            fault: FaultPoint::None,
            #[cfg(test)]
            writes: AtomicU64::new(0),
        };
        let prefixes = store.read()?.unwrap_or_default();
        Ok((store, prefixes))
    }

    pub(super) fn replace(
        &self,
        current: &BTreeSet<Prefix>,
        next: &BTreeSet<Prefix>,
    ) -> Result<(), String> {
        self.replace_inner(current, next, self.fault)
            .map_err(|error| {
                if error.contains(FILE_NAME) {
                    error
                } else {
                    format!("{FILE_NAME}: {error}")
                }
            })
    }

    pub(super) fn replace_inner(
        &self,
        current: &BTreeSet<Prefix>,
        next: &BTreeSet<Prefix>,
        fault: FaultPoint,
    ) -> Result<(), String> {
        let temp_name = format!(
            "{TEMP_PREFIX}.{}.{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        self.replace_at(current, next, fault, &temp_name)
    }

    fn replace_at(
        &self,
        current: &BTreeSet<Prefix>,
        next: &BTreeSet<Prefix>,
        fault: FaultPoint,
        temp_name: &str,
    ) -> Result<(), String> {
        #[cfg(test)]
        self.writes.fetch_add(1, Ordering::Relaxed);
        let on_disk = self.read()?;
        if on_disk.as_ref().is_none_or(BTreeSet::is_empty) && current.is_empty() {
            // Missing is empty authority only before anything has been owned.
        } else if on_disk.as_ref() != Some(current) {
            return Err("BLACKHOLE ownership receipt changed outside the actor".to_string());
        }
        if next.is_empty() {
            fault.fail(FaultPoint::Unlink)?;
            match unlinkat(&self.directory.file, FILE_NAME, UnlinkatFlags::NoRemoveDir) {
                Ok(()) => {}
                Err(Errno::ENOENT) if current.is_empty() => {}
                Err(error) => return Err(io_error(error)),
            }
            fault.fail(FaultPoint::DirectorySync)?;
            return self
                .directory
                .file
                .sync_all()
                .map_err(|error| error.to_string());
        }

        let encoded = encode(next)?;
        let mut temp_created = false;
        let mut renamed = false;
        let result = (|| -> Result<(), String> {
            fault.fail(FaultPoint::Write)?;
            let fd = openat(
                &self.directory.file,
                temp_name,
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_CLOEXEC
                    | OFlag::O_NOFOLLOW,
                Mode::from_bits_truncate(0o600),
            )
            .map_err(io_error)?;
            let mut temp = File::from(fd);
            temp_created = true;
            fchmod(&temp, Mode::from_bits_truncate(0o600)).map_err(io_error)?;
            validate_metadata(&temp, "temporary BLACKHOLE ownership receipt")?;
            temp.write_all(&encoded)
                .map_err(|error| error.to_string())?;
            fault.fail(FaultPoint::FileSync)?;
            temp.sync_all().map_err(|error| error.to_string())?;
            drop(temp);
            #[cfg(test)]
            if fault == FaultPoint::Tamper {
                let _ = unlinkat(&self.directory.file, FILE_NAME, UnlinkatFlags::NoRemoveDir);
            }
            if self.read()? != on_disk {
                return Err("BLACKHOLE ownership receipt changed during publication".to_string());
            }
            fault.fail(FaultPoint::Rename)?;
            renameat(
                &self.directory.file,
                temp_name,
                &self.directory.file,
                FILE_NAME,
            )
            .map_err(io_error)?;
            renamed = true;
            fault.fail(FaultPoint::DirectorySync)?;
            self.directory
                .file
                .sync_all()
                .map_err(|error| error.to_string())
        })();
        if result.is_err() && temp_created && !renamed {
            let _ = unlinkat(&self.directory.file, temp_name, UnlinkatFlags::NoRemoveDir);
        }
        result.map_err(|error| {
            if renamed {
                format!("BLACKHOLE ownership publication visibility is ambiguous: {error}")
            } else {
                error
            }
        })
    }

    pub(crate) fn read(&self) -> Result<Option<BTreeSet<Prefix>>, String> {
        let fd = match openat(
            &self.directory.file,
            FILE_NAME,
            OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::ENOENT) => return Ok(None),
            Err(error) => return Err(format!("cannot open {FILE_NAME}: {}", io_error(error))),
        };
        let file = File::from(fd);
        validate_metadata(&file, FILE_NAME)?;
        if file.metadata().map_err(|error| error.to_string())?.len() > MAX_BYTES {
            return Err(format!("{FILE_NAME} exceeds {MAX_BYTES} bytes"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read {FILE_NAME}: {error}"))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(format!("{FILE_NAME} exceeds {MAX_BYTES} bytes"));
        }
        decode(&bytes)
            .map_err(|error| format!("{FILE_NAME}: {error}"))
            .map(Some)
    }
}

fn validate_metadata(file: &File, label: &str) -> Result<(), String> {
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(format!("{label} has unsafe identity"));
    }
    Ok(())
}

pub(crate) fn encode(prefixes: &BTreeSet<Prefix>) -> Result<Vec<u8>, String> {
    if prefixes.len() > MAX_PREFIXES {
        return Err(format!("ownership receipt exceeds {MAX_PREFIXES} prefixes"));
    }
    serde_json::to_vec(&Receipt {
        schema: SCHEMA.to_string(),
        prefixes: prefixes.iter().map(ToString::to_string).collect(),
    })
    .map_err(|error| error.to_string())
}

pub(crate) fn decode(bytes: &[u8]) -> Result<BTreeSet<Prefix>, String> {
    let receipt: Receipt = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if receipt.schema != SCHEMA {
        return Err("unsupported BLACKHOLE ownership receipt schema".to_string());
    }
    if receipt.prefixes.len() > MAX_PREFIXES {
        return Err(format!("ownership receipt exceeds {MAX_PREFIXES} prefixes"));
    }
    let mut prefixes = BTreeSet::new();
    let mut previous = None;
    for raw in receipt.prefixes {
        let prefix = parse_prefix(&raw)?;
        if previous.is_some_and(|value| value >= prefix) || !prefixes.insert(prefix) {
            return Err("BLACKHOLE ownership prefixes are not sorted and unique".to_string());
        }
        previous = Some(prefix);
    }
    Ok(prefixes)
}

fn parse_prefix(raw: &str) -> Result<Prefix, String> {
    let (address, length) = raw
        .rsplit_once('/')
        .filter(|(address, length)| !address.contains('/') && !length.is_empty())
        .ok_or_else(|| "invalid BLACKHOLE ownership prefix".to_string())?;
    let length = length
        .parse::<u8>()
        .map_err(|_| "invalid BLACKHOLE ownership prefix length".to_string())?;
    let prefix = match address
        .parse::<IpAddr>()
        .map_err(|_| "invalid BLACKHOLE ownership address".to_string())?
    {
        IpAddr::V4(address) if length <= 32 => Prefix::V4(Ipv4Prefix::new(address, length)),
        IpAddr::V6(address) if length <= 128 => Prefix::V6(Ipv6Prefix::new(address, length)),
        _ => return Err("invalid BLACKHOLE ownership family length".to_string()),
    };
    if prefix.to_string() != raw {
        return Err("noncanonical BLACKHOLE ownership prefix".to_string());
    }
    Ok(prefix)
}

fn io_error(error: Errno) -> String {
    std::io::Error::from_raw_os_error(error as i32).to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FaultPoint {
    None,
    Write,
    FileSync,
    Rename,
    Unlink,
    DirectorySync,
    /// Another writer deletes the receipt while this one publishes.
    #[cfg(test)]
    Tamper,
}

impl FaultPoint {
    fn fail(self, at: Self) -> Result<(), String> {
        (self != at)
            .then_some(())
            .ok_or_else(|| "injected ownership persistence failure".to_string())
    }
}

#[cfg(test)]
pub(super) fn test_store() -> (tempfile::TempDir, OwnedStateStore, BTreeSet<Prefix>) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let pinned = Arc::new(PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap());
    let (store, empty) = OwnedStateStore::load(pinned).unwrap();
    assert!(empty.is_empty());
    let prefixes = [
        parse_prefix("192.0.2.0/24").unwrap(),
        parse_prefix("2001:db8::/32").unwrap(),
    ]
    .into();
    (dir, store, prefixes)
}
#[cfg(test)]
#[test]
fn receipt_identity_and_durability_are_strict() {
    use FaultPoint::{DirectorySync, FileSync, Rename, Unlink, Write};

    let (dir, store, expected) = test_store();
    let final_path = dir.path().join(FILE_NAME);
    store.replace(&BTreeSet::new(), &expected).unwrap();
    assert_eq!(store.read().unwrap(), Some(expected.clone()));
    store.replace(&expected, &BTreeSet::new()).unwrap();
    assert_eq!(store.read().unwrap(), None);
    std::os::unix::fs::symlink("target", &final_path).unwrap();
    assert!(store.replace(&expected, &BTreeSet::new()).is_err());
    std::fs::remove_file(&final_path).unwrap();
    let stale = dir.path().join(TEMP_PREFIX);
    std::os::unix::fs::symlink("stale", &stale).unwrap();
    store.replace(&BTreeSet::new(), &expected).unwrap();
    assert_eq!(std::fs::read_link(&stale).unwrap().to_str(), Some("stale"));
    store.replace(&expected, &BTreeSet::new()).unwrap();
    let planted_name = format!("{TEMP_PREFIX}.planted");
    let planted = dir.path().join(&planted_name);
    std::os::unix::fs::symlink("sentinel", &planted).unwrap();
    let refused = store.replace_at(&BTreeSet::new(), &expected, FaultPoint::None, &planted_name);
    assert!(refused.is_err());
    let target = std::fs::read_link(&planted).unwrap();
    assert_eq!(target.to_str(), Some("sentinel"));
    let oversized = std::fs::File::create(&final_path).unwrap();
    oversized
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .unwrap();
    oversized.set_len(MAX_BYTES + 1).unwrap();
    assert!(store.read().is_err());
    std::fs::remove_file(&final_path).unwrap();
    store.replace(&BTreeSet::new(), &expected).unwrap();
    let link = dir.path().join("hardlink");
    std::fs::hard_link(&final_path, &link).unwrap();
    assert!(store.read().is_err());
    std::fs::remove_file(link).unwrap();
    std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(store.read().is_err());
    std::fs::remove_file(&final_path).unwrap();
    std::fs::create_dir(&final_path).unwrap();
    assert!(store.read().is_err());
    let fails = |fault, removing| {
        let (_dir, store, prefixes) = test_store();
        if removing {
            store.replace(&BTreeSet::new(), &prefixes).unwrap();
        }
        let empty = BTreeSet::new();
        let (current, next) = if removing {
            (&prefixes, &empty)
        } else {
            (&empty, &prefixes)
        };
        assert!(store.replace_inner(current, next, fault).is_err());
    };
    for fault in [Write, FileSync, Rename, DirectorySync] {
        fails(fault, false);
    }
    for fault in [Unlink, DirectorySync] {
        fails(fault, true);
    }
}
/// The v0.75.0 release wrote this receipt for one installed discard route.
/// The current reader must adopt it; the same bytes under the next schema
/// must disable kernel mutations and stay untouched.
#[cfg(test)]
#[test]
fn released_v075_receipt_loads_and_future_schema_is_refused() {
    let released = include_bytes!("../../tests/fixtures/state/v0.75.0/blackhole-owned.json");
    let future = String::from_utf8(released.to_vec()).unwrap().replacen(
        "rustbgpd.blackhole-owned/v1",
        "rustbgpd.blackhole-owned/v2",
        1,
    );
    for (bytes, accepted) in [(released.as_slice(), true), (future.as_bytes(), false)] {
        let (dir, store, _) = test_store();
        let path = dir.path().join(FILE_NAME);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let state = OwnershipState::load(Some(store.directory));
        assert_eq!(state.available, accepted);
        let expected = accepted.then(|| parse_prefix("203.0.113.1/32").unwrap());
        assert_eq!(state.prefixes, expected.into_iter().collect());
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}
#[cfg(test)]
#[test]
fn released_v087_v089_v090_receipts_load_and_future_schema_is_refused() {
    for version in ["0.87.0", "0.89.1", "0.90.4"] {
        let released = std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            format!("tests/fixtures/state/v{version}/blackhole-owned.json"),
        ))
        .unwrap();
        let future = String::from_utf8(released.clone()).unwrap().replacen(
            "rustbgpd.blackhole-owned/v1",
            "rustbgpd.blackhole-owned/v2",
            1,
        );
        for (bytes, accepted) in [(released.as_slice(), true), (future.as_bytes(), false)] {
            let (dir, store, _) = test_store();
            let path = dir.path().join(FILE_NAME);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let state = OwnershipState::load(Some(store.directory));
            assert_eq!(state.available, accepted, "{version}");
            let expected = accepted.then(|| parse_prefix("203.0.113.66/32").unwrap());
            assert_eq!(state.prefixes, expected.into_iter().collect(), "{version}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes, "{version}");
        }
    }
}

#[cfg(test)]
#[test]
fn strict_receipt_data_is_refused() {
    for bytes in [
        br#"{"schema":"new","prefixes":[]}"#.as_slice(),
        b"{",
        b"",
        br#"{"schema":"rustbgpd.blackhole-owned/v1"}"#,
        br#"{"prefixes":[]}"#,
        br#"{"schema":"rustbgpd.blackhole-owned/v2","prefixes":[]}"#,
    ] {
        let (dir, store, expected) = test_store();
        let path = dir.path().join(FILE_NAME);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut state = OwnershipState::load(Some(store.directory));
        state.prefixes.insert(*expected.first().unwrap());
        assert!(!state.available && !state.flush());
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
    for bytes in [
        br#"{"schema":"rustbgpd.blackhole-owned/v1","prefixes":[],"extra":1}"#.as_slice(),
        br#"{"schema":"rustbgpd.blackhole-owned/v1","prefixes":["192.0.2.0/24","192.0.2.0/24"]}"#,
        br#"{"schema":"rustbgpd.blackhole-owned/v1","prefixes":["2001:db8::/32","192.0.2.0/24"]}"#,
    ] {
        assert!(decode(bytes).is_err());
    }
    for raw in [
        "192.0.2.1/24",
        "192.0.2.0/024",
        "192.0.2.0/33",
        "2001:DB8::/32",
    ] {
        assert!(parse_prefix(raw).is_err());
    }
    let too_many = Receipt {
        schema: SCHEMA.to_string(),
        prefixes: vec!["0.0.0.0/0".to_string(); MAX_PREFIXES + 1],
    };
    assert!(decode(&serde_json::to_vec(&too_many).unwrap()).is_err());
}
#[cfg(all(test, unix))]
#[test]
fn named_pipe_receipt_is_refused_without_blocking() {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join(FILE_NAME);
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let inode = std::fs::symlink_metadata(&path).unwrap().ino();
    let root = dir.path().to_path_buf();
    let result =
        crate::test_support::wait_for_pipe_refusal(&path, "BLACKHOLE receipt", move || {
            let pinned = Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&root).unwrap());
            OwnedStateStore::load(pinned).map(|_| ())
        });
    let error = result.expect_err("named pipe accepted as a BLACKHOLE receipt");
    assert!(error.contains(FILE_NAME), "{error}");
    assert!(error.contains("unsafe identity"), "{error}");
    let metadata = std::fs::symlink_metadata(&path).unwrap();
    assert!(metadata.file_type().is_fifo());
    assert_eq!(metadata.ino(), inode);
    assert_eq!(metadata.mode() & 0o7777, 0o600);
}

#[cfg(test)]
#[test]
fn receipt_write_refuses_read_only_directory_without_partial_state() {
    if nix::unistd::geteuid().as_raw() == 0 {
        return;
    }
    let (dir, store, expected) = test_store();
    store.replace(&BTreeSet::new(), &expected).unwrap();
    let path = dir.path().join(FILE_NAME);
    let before = std::fs::read(&path).unwrap();
    let before_entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    let next: BTreeSet<Prefix> = [*expected.first().unwrap()].into();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let write_result = store.replace(&expected, &next);
    let unlink_result = store.replace(&expected, &BTreeSet::new());
    let after_entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        write_result.as_ref().unwrap_err().contains(FILE_NAME),
        "{write_result:?}"
    );
    assert!(
        unlink_result.as_ref().unwrap_err().contains(FILE_NAME),
        "{unlink_result:?}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        after_entries, before_entries,
        "a refused write left residue"
    );
    store.replace(&expected, &BTreeSet::new()).unwrap();
    assert_eq!(store.read().unwrap(), None);
}

#[test]
fn umask_is_overridden() {
    if std::env::var_os("RUSTBGPD_BLACKHOLE_UMASK_CHILD").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "blackhole::owned_state::umask_is_overridden"])
            .env("RUSTBGPD_BLACKHOLE_UMASK_CHILD", "1")
            .status()
            .unwrap();
        let source = include_str!("owned_state.rs");
        assert!(status.success() && source.contains("temp_created = true;\n            fchmod"));
        return;
    }
    let (dir, store, expected) = test_store();
    let previous = nix::sys::stat::umask(Mode::from_bits_truncate(0o777));
    let published = store.replace(&BTreeSet::new(), &expected);
    nix::sys::stat::umask(previous);
    published.unwrap();
    let mode = std::fs::metadata(dir.path().join(FILE_NAME))
        .unwrap()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}
