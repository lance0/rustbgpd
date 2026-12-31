//! ADR-0140 decision 6: the write-ahead ownership receipt for links the
//! core-isolation hold took administratively down.
//!
//! Admin state has no kernel owner marker, so ownership is an
//! exact-value receipt in `runtime_state_dir` (the ADR-0079 pattern used
//! by the BLACKHOLE and FIB receipts):
//!
//! - every update is published atomically: temporary file, fsync,
//!   rename over the receipt, fsync of the directory; an empty receipt
//!   is unlinked;
//! - mutual exclusion uses a separate lock file that is created once and
//!   never renamed or removed, because a rename replaces the receipt's
//!   inode. The daemon holds an exclusive `flock` on it for its lifetime;
//!   the release helper takes it without blocking.
//!
//! Each entry records the incarnation identity the safe rule compares:
//! boot ID, network namespace, binding, ifindex, name, permanent and
//! assigned MACs, and the master bond.

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag, open, openat, renameat};
use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{UnlinkatFlags, geteuid, unlinkat};
use rustbgpd_evpn_linux::{AdminLinkState, AdminLinks};
use serde::{Deserialize, Serialize};

/// Receipt file name inside `runtime_state_dir`.
pub(crate) const RECEIPT_FILE: &str = "evpn-core-isolation-owned.json";
/// Stable lock file beside the receipt.
pub(crate) const LOCK_FILE: &str = "evpn-core-isolation-owned.json.lock";
const TEMP_PREFIX: &str = ".evpn-core-isolation-owned.json.tmp";
const SCHEMA: &str = "rustbgpd.evpn-core-isolation-owned/v1";
const MAX_BYTES: u64 = 4 * 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Network namespace identity: the device and inode of
/// `/proc/self/ns/net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetnsId {
    pub dev: u64,
    pub ino: u64,
}

/// The incarnation context a receipt entry is valid in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostIdentity {
    pub boot_id: String,
    pub netns: NetnsId,
}

impl HostIdentity {
    /// Read the kernel boot ID and this process's network namespace.
    pub(crate) fn current() -> Result<Self, String> {
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|error| format!("cannot read the kernel boot ID: {error}"))?
            .trim()
            .to_string();
        let netns = std::fs::metadata("/proc/self/ns/net")
            .map_err(|error| format!("cannot identify the network namespace: {error}"))?;
        Ok(Self {
            boot_id,
            netns: NetnsId {
                dev: netns.dev(),
                ino: netns.ino(),
            },
        })
    }
}

/// The master bond of an owned member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MasterIdentity {
    pub ifindex: u32,
    pub name: String,
}

/// Everything netlink exposes that tells one link incarnation from
/// another. Absent attributes are recorded as absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinkIdentity {
    pub ifindex: u32,
    pub name: String,
    /// `IFLA_PERM_ADDRESS`.
    pub perm_address: Option<String>,
    /// `IFLA_BOND_SLAVE_PERM_HWADDR`.
    pub bond_perm_hwaddr: Option<String>,
    /// `IFLA_ADDRESS`.
    pub address: Option<String>,
    pub master: Option<MasterIdentity>,
}

impl LinkIdentity {
    /// Identity of `link`, whose `IFLA_MASTER` resolves to `master`. A
    /// master index that does not resolve keeps the index with an empty
    /// name, so it can never match a recorded master.
    pub(crate) fn of(link: &AdminLinkState, master: Option<&AdminLinkState>) -> Self {
        Self {
            ifindex: link.ifindex,
            name: link.name.clone(),
            perm_address: link.perm_address.as_deref().map(mac_text),
            bond_perm_hwaddr: link.bond_perm_hwaddr.as_deref().map(mac_text),
            address: link.address.as_deref().map(mac_text),
            master: link.master.map(|ifindex| MasterIdentity {
                ifindex,
                name: master
                    .filter(|m| m.ifindex == ifindex)
                    .map(|m| m.name.clone())
                    .unwrap_or_default(),
            }),
        }
    }

    /// Identity of `link` with its master resolved from `links`.
    pub(crate) fn in_dump(link: &AdminLinkState, links: &[AdminLinkState]) -> Self {
        let master = link
            .master
            .and_then(|index| links.iter().find(|l| l.ifindex == index));
        Self::of(link, master)
    }
}

/// One owned link: intent to hold it down, recorded before the write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnedLink {
    pub boot_id: String,
    pub netns: NetnsId,
    /// The binding's configured `esi` text.
    pub esi: String,
    /// The bound interface name.
    pub binding: String,
    pub link: LinkIdentity,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: String,
    links: Vec<OwnedLink>,
}

/// How a receipt entry relates to current kernel state (the safe rule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Guard {
    /// Another boot: the entry is stale and discarded untouched.
    ForeignBoot,
    /// Exactly one link matches every recorded field.
    Matched { ifindex: u32, admin_up: bool },
    /// Anything else: the link is never raised and the entry is kept.
    Ambiguous(String),
}

/// Apply the safe rule to `entry` against a full link dump.
pub(crate) fn classify(entry: &OwnedLink, host: &HostIdentity, links: &[AdminLinkState]) -> Guard {
    if entry.boot_id != host.boot_id {
        return Guard::ForeignBoot;
    }
    if entry.netns != host.netns {
        return Guard::Ambiguous("recorded in another network namespace".to_string());
    }
    let candidates: Vec<&AdminLinkState> = links
        .iter()
        .filter(|l| l.ifindex == entry.link.ifindex || l.name == entry.link.name)
        .collect();
    match candidates.as_slice() {
        [] => Guard::Ambiguous("link is missing".to_string()),
        [link] => {
            let current = LinkIdentity::in_dump(link, links);
            if current == entry.link {
                Guard::Matched {
                    ifindex: link.ifindex,
                    admin_up: link.admin_up,
                }
            } else {
                Guard::Ambiguous(describe_mismatch(&entry.link, &current))
            }
        }
        _ => Guard::Ambiguous("more than one link matches its name or ifindex".to_string()),
    }
}

/// Whether an ambiguous entry no longer owns anything: no link carries
/// its recorded ifindex or name, or every such link is admin-up (the
/// operator raised it). Dropping such an entry raises nothing. An entry
/// whose link still exists and is admin-down is kept.
///
/// A list can leave out a live link, and dropping the entry is final: see
/// [`link_is_gone_or_up`].
pub(crate) fn ambiguous_entry_is_stale(entry: &OwnedLink, links: &[AdminLinkState]) -> bool {
    links
        .iter()
        .filter(|l| l.ifindex == entry.link.ifindex || l.name == entry.link.name)
        .all(|l| l.admin_up)
}

/// Ask the kernel for the recorded link alone. Without its entry, a link
/// that is still down would stay down for good.
pub(crate) async fn link_is_gone_or_up(
    entry: &OwnedLink,
    links: &AdminLinks,
) -> Result<bool, String> {
    let link = links.get(entry.link.ifindex).await;
    Ok(link.map_err(|e| e.to_string())?.is_none_or(|l| l.admin_up))
}

fn describe_mismatch(recorded: &LinkIdentity, current: &LinkIdentity) -> String {
    let mut fields = Vec::new();
    if recorded.ifindex != current.ifindex {
        fields.push("ifindex");
    }
    if recorded.name != current.name {
        fields.push("name");
    }
    if recorded.perm_address != current.perm_address
        || recorded.bond_perm_hwaddr != current.bond_perm_hwaddr
    {
        fields.push("permanent MAC");
    }
    if recorded.address != current.address {
        fields.push("assigned MAC");
    }
    if recorded.master != current.master {
        fields.push("master");
    }
    format!("identity changed: {}", fields.join(", "))
}

fn mac_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Why the store could not be opened.
#[derive(Debug)]
pub(crate) enum OpenError {
    /// Another process (a live daemon or a running helper) holds the lock.
    Locked,
    Other(String),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Locked => f.write_str("another rustbgpd process holds the core-isolation lock"),
            Self::Other(message) => f.write_str(message),
        }
    }
}

/// The receipt directory with the lock held. Dropping it releases the
/// lock.
pub(crate) struct ReceiptStore {
    directory: File,
    _lock: Flock<File>,
}

impl ReceiptStore {
    /// Open an existing runtime-state directory by path, without creating
    /// it, and take the lock without blocking.
    pub(crate) fn open_path(path: &Path) -> Result<Self, OpenError> {
        let fd = open(
            path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|error| {
            OpenError::Other(format!(
                "cannot open runtime-state directory {}: {}",
                path.display(),
                io_error(error)
            ))
        })?;
        let directory = File::from(fd);
        let metadata = directory
            .metadata()
            .map_err(|error| OpenError::Other(error.to_string()))?;
        if !metadata.is_dir()
            || metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o022 != 0
        {
            return Err(OpenError::Other(format!(
                "runtime-state directory {} has an unsafe owner or mode",
                path.display()
            )));
        }
        Self::lock(directory)
    }

    /// Take the lock on an already pinned directory.
    pub(crate) fn lock(directory: File) -> Result<Self, OpenError> {
        let fd = openat(
            &directory,
            LOCK_FILE,
            OFlag::O_RDWR
                | OFlag::O_CREAT
                | OFlag::O_CLOEXEC
                | OFlag::O_NOFOLLOW
                | OFlag::O_NONBLOCK,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|error| {
            OpenError::Other(format!("cannot open {LOCK_FILE}: {}", io_error(error)))
        })?;
        let lock_file = File::from(fd);
        let metadata = lock_file
            .metadata()
            .map_err(|error| OpenError::Other(format!("cannot inspect {LOCK_FILE}: {error}")))?;
        if !metadata.is_file() {
            return Err(OpenError::Other(format!(
                "{LOCK_FILE} is not a regular file"
            )));
        }
        let lock =
            Flock::lock(lock_file, FlockArg::LockExclusiveNonblock).map_err(|(_, error)| {
                match error {
                    Errno::EWOULDBLOCK => OpenError::Locked,
                    other => {
                        OpenError::Other(format!("cannot lock {LOCK_FILE}: {}", io_error(other)))
                    }
                }
            })?;
        Ok(Self {
            directory,
            _lock: lock,
        })
    }

    /// Whether a receipt file exists in `directory`, without the lock.
    pub(crate) fn receipt_exists(directory: &File) -> bool {
        nix::sys::stat::fstatat(
            directory,
            RECEIPT_FILE,
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .is_ok()
    }

    /// Read the receipt; `Ok(None)` when it does not exist.
    pub(crate) fn read(&self) -> Result<Option<Vec<OwnedLink>>, String> {
        let fd = match openat(
            &self.directory,
            RECEIPT_FILE,
            OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::ENOENT) => return Ok(None),
            Err(error) => return Err(format!("cannot open {RECEIPT_FILE}: {}", io_error(error))),
        };
        let file = File::from(fd);
        validate_metadata(&file)?;
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read {RECEIPT_FILE}: {error}"))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(format!("{RECEIPT_FILE} exceeds {MAX_BYTES} bytes"));
        }
        let receipt: Receipt = serde_json::from_slice(&bytes)
            .map_err(|error| format!("cannot parse {RECEIPT_FILE}: {error}"))?;
        if receipt.schema != SCHEMA {
            return Err(format!(
                "{RECEIPT_FILE} has unsupported schema {:?}",
                receipt.schema
            ));
        }
        Ok(Some(receipt.links))
    }

    /// Atomically publish `links` as the whole receipt; an empty set
    /// removes it. Durable when this returns `Ok`.
    pub(crate) fn publish(&self, links: &[OwnedLink]) -> Result<(), String> {
        if links.is_empty() {
            match unlinkat(&self.directory, RECEIPT_FILE, UnlinkatFlags::NoRemoveDir) {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(error) => {
                    return Err(format!("cannot remove {RECEIPT_FILE}: {}", io_error(error)));
                }
            }
            return self.directory.sync_all().map_err(|error| {
                format!(
                    "cannot sync the runtime-state directory after removing {RECEIPT_FILE}: {error}"
                )
            });
        }
        let encoded = serde_json::to_vec_pretty(&Receipt {
            schema: SCHEMA.to_string(),
            links: links.to_vec(),
        })
        .map_err(|error| error.to_string())?;
        if encoded.len() as u64 > MAX_BYTES {
            return Err(format!("{RECEIPT_FILE} exceeds {MAX_BYTES} bytes"));
        }
        let temp_name = format!(
            "{TEMP_PREFIX}.{}.{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let mut renamed = false;
        let result = (|| -> Result<(), String> {
            let fd = openat(
                &self.directory,
                temp_name.as_str(),
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_CLOEXEC
                    | OFlag::O_NOFOLLOW,
                Mode::from_bits_truncate(0o600),
            )
            .map_err(|error| {
                format!(
                    "cannot create a temporary receipt for {RECEIPT_FILE}: {}",
                    io_error(error)
                )
            })?;
            let mut temp = File::from(fd);
            fchmod(&temp, Mode::from_bits_truncate(0o600)).map_err(|error| {
                format!(
                    "cannot make a temporary receipt for {RECEIPT_FILE} private: {}",
                    io_error(error)
                )
            })?;
            temp.write_all(&encoded).map_err(|error| {
                format!("cannot write a temporary receipt for {RECEIPT_FILE}: {error}")
            })?;
            temp.sync_all().map_err(|error| {
                format!("cannot sync a temporary receipt for {RECEIPT_FILE}: {error}")
            })?;
            drop(temp);
            renameat(
                &self.directory,
                temp_name.as_str(),
                &self.directory,
                RECEIPT_FILE,
            )
            .map_err(|error| format!("cannot publish {RECEIPT_FILE}: {}", io_error(error)))?;
            renamed = true;
            self.directory.sync_all().map_err(|error| {
                format!("cannot sync the runtime-state directory after publishing {RECEIPT_FILE}: {error}")
            })
        })();
        if result.is_err() && !renamed {
            let _ = unlinkat(
                &self.directory,
                temp_name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            );
        }
        result
    }
}

fn validate_metadata(file: &File) -> Result<(), String> {
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(format!(
            "{RECEIPT_FILE} has an unsafe type, owner, mode or link count"
        ));
    }
    Ok(())
}

fn io_error(error: Errno) -> String {
    std::io::Error::from_raw_os_error(error as i32).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostIdentity {
        HostIdentity {
            boot_id: "boot-a".into(),
            netns: NetnsId {
                dev: 4,
                ino: 4_026_531_840,
            },
        }
    }

    fn link(ifindex: u32, name: &str, master: Option<u32>) -> AdminLinkState {
        AdminLinkState {
            ifindex,
            name: name.into(),
            admin_up: false,
            carrier: false,
            is_bond: master.is_none() && name.starts_with("bond"),
            master,
            lower: None,
            address: Some(vec![2, 0, 0, 0, 0, 1]),
            perm_address: None,
            bond_perm_hwaddr: master.map(|_| vec![2, 0, 0, 0, 0, u8::try_from(ifindex).unwrap()]),
        }
    }

    fn receipt_entry() -> OwnedLink {
        let links = vec![link(3, "bond0", None), link(7, "m0", Some(3))];
        entry(&links[1], &links)
    }

    fn entries(dir: &Path) -> Vec<(String, String, Vec<u8>)> {
        use std::os::unix::fs::MetadataExt as _;

        let mut rows = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let path = entry.path();
                let metadata = std::fs::symlink_metadata(&path).unwrap();
                let kind = if metadata.file_type().is_symlink() {
                    format!("symlink:{}", std::fs::read_link(&path).unwrap().display())
                } else if metadata.is_dir() {
                    "dir".to_string()
                } else if metadata.is_file() {
                    format!(
                        "file:{:o}:nlink{}:len{}",
                        metadata.mode() & 0o7777,
                        metadata.nlink(),
                        metadata.len()
                    )
                } else {
                    "special".to_string()
                };
                let bytes = if metadata.is_file() && metadata.len() <= 1024 * 1024 {
                    std::fs::read(&path).unwrap()
                } else {
                    Vec::new()
                };
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    kind,
                    bytes,
                )
            })
            .collect::<Vec<_>>();
        rows.sort();
        rows
    }

    fn remove_entry(path: &Path) {
        if std::fs::symlink_metadata(path).unwrap().is_dir() {
            std::fs::remove_dir(path).unwrap();
        } else {
            std::fs::remove_file(path).unwrap();
        }
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn entry(member: &AdminLinkState, links: &[AdminLinkState]) -> OwnedLink {
        OwnedLink {
            boot_id: "boot-a".into(),
            netns: host().netns,
            esi: "auto-lacp".into(),
            binding: "bond0".into(),
            link: LinkIdentity::in_dump(member, links),
        }
    }

    #[test]
    fn safe_rule_raises_only_an_exact_unique_match() {
        let links = vec![link(3, "bond0", None), link(7, "m0", Some(3))];
        let owned = entry(&links[1], &links);
        assert_eq!(
            classify(&owned, &host(), &links),
            Guard::Matched {
                ifindex: 7,
                admin_up: false
            }
        );

        let mut foreign = owned.clone();
        foreign.boot_id = "boot-b".into();
        assert_eq!(classify(&foreign, &host(), &links), Guard::ForeignBoot);

        let mut other_ns = owned.clone();
        other_ns.netns.ino += 1;
        assert!(matches!(
            classify(&other_ns, &host(), &links),
            Guard::Ambiguous(_)
        ));

        // Renamed: same ifindex, new name.
        let renamed = vec![links[0].clone(), link(7, "m0-new", Some(3))];
        assert!(matches!(
            classify(&owned, &host(), &renamed),
            Guard::Ambiguous(_)
        ));
        // Recreated: same name, new ifindex.
        let recreated = vec![links[0].clone(), link(9, "m0", Some(3))];
        assert!(matches!(
            classify(&owned, &host(), &recreated),
            Guard::Ambiguous(_)
        ));
        // Left the bond.
        let released = vec![links[0].clone(), link(7, "m0", None)];
        assert!(matches!(
            classify(&owned, &host(), &released),
            Guard::Ambiguous(_)
        ));
        // Missing, and two candidates.
        assert!(matches!(
            classify(&owned, &host(), &links[..1]),
            Guard::Ambiguous(_)
        ));
        let two = vec![
            links[0].clone(),
            link(7, "x", Some(3)),
            link(8, "m0", Some(3)),
        ];
        assert!(matches!(
            classify(&owned, &host(), &two),
            Guard::Ambiguous(_)
        ));
    }

    #[test]
    fn publication_is_atomic_and_lock_is_exclusive_across_receipt_updates() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let store = ReceiptStore::open_path(dir.path()).unwrap();
        assert_eq!(store.read().unwrap(), None);
        let links = vec![link(3, "bond0", None), link(7, "m0", Some(3))];
        store.publish(&[entry(&links[1], &links)]).unwrap();
        assert_eq!(store.read().unwrap().unwrap().len(), 1);
        let previous = store.read().unwrap();
        let oversized = vec![entry(&links[1], &links); 16_384];
        assert!(store.publish(&oversized).is_err());
        assert_eq!(store.read().unwrap(), previous);
        // The receipt's inode changed; the lock file did not, so a second
        // opener is still refused.
        store
            .publish(&[entry(&links[1], &links), entry(&links[0], &links)])
            .unwrap();
        assert!(matches!(
            ReceiptStore::open_path(dir.path()),
            Err(OpenError::Locked)
        ));
        store.publish(&[]).unwrap();
        assert!(!dir.path().join(RECEIPT_FILE).exists());
        assert!(dir.path().join(LOCK_FILE).exists(), "the lock file stays");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().starts_with(TEMP_PREFIX))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        drop(store);
        assert!(ReceiptStore::open_path(dir.path()).is_ok());
    }

    #[test]
    fn damaged_receipt_shapes_are_refused_untouched() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let valid = br#"{"schema":"rustbgpd.evpn-core-isolation-owned/v1","links":[]}"#;
        for case in [
            "missing",
            "empty",
            "truncated",
            "missing field",
            "unknown field",
            "future schema",
            "wrong mode",
            "hardlink",
            "symlink",
            "directory",
            "oversized",
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let receipt = dir.path().join(RECEIPT_FILE);
            let other = dir.path().join("replacement-target");
            write_private(&other, valid);
            match case {
                "missing" => {}
                "empty" => write_private(&receipt, b""),
                "truncated" => write_private(&receipt, &valid[..valid.len() / 2]),
                "missing field" => write_private(
                    &receipt,
                    br#"{"schema":"rustbgpd.evpn-core-isolation-owned/v1"}"#,
                ),
                "unknown field" => write_private(
                    &receipt,
                    br#"{"schema":"rustbgpd.evpn-core-isolation-owned/v1","links":[],"extra":true}"#,
                ),
                "future schema" => write_private(
                    &receipt,
                    br#"{"schema":"rustbgpd.evpn-core-isolation-owned/v2","links":[]}"#,
                ),
                "wrong mode" => {
                    write_private(&receipt, valid);
                    std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o644))
                        .unwrap();
                }
                "hardlink" => {
                    write_private(&receipt, valid);
                    std::fs::hard_link(&receipt, dir.path().join("second-link")).unwrap();
                }
                "symlink" => symlink(&other, &receipt).unwrap(),
                "directory" => std::fs::create_dir(&receipt).unwrap(),
                "oversized" => {
                    use std::os::unix::fs::OpenOptionsExt as _;

                    let file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&receipt)
                        .unwrap();
                    file.set_len(MAX_BYTES + 1).unwrap();
                }
                _ => unreachable!(),
            }
            let store = ReceiptStore::open_path(dir.path()).unwrap();
            let before = entries(dir.path());
            if case == "missing" {
                assert_eq!(store.read().unwrap(), None);
            } else {
                let error = store.read().expect_err(case);
                assert!(error.contains(RECEIPT_FILE), "{case}: {error}");
                assert_eq!(
                    entries(dir.path()),
                    before,
                    "{case}: read changed the directory"
                );
            }
            match case {
                "missing" => {}
                "hardlink" => {
                    std::fs::remove_file(&receipt).unwrap();
                    std::fs::remove_file(dir.path().join("second-link")).unwrap();
                }
                "directory" => std::fs::remove_dir(&receipt).unwrap(),
                _ => std::fs::remove_file(&receipt).unwrap(),
            }
            assert_eq!(store.read().unwrap(), None, "{case}");
            store.publish(&[receipt_entry()]).unwrap();
            assert_eq!(store.read().unwrap().unwrap().len(), 1, "{case}");
        }
    }

    #[test]
    fn damaged_lock_shapes_are_refused_untouched() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let valid = br#"{"schema":"rustbgpd.evpn-core-isolation-owned/v1","links":[]}"#;
        for case in ["symlink", "directory"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            write_private(&dir.path().join(RECEIPT_FILE), valid);
            let target = dir.path().join("lock-target");
            std::fs::write(&target, b"untouched lock target").unwrap();
            let lock = dir.path().join(LOCK_FILE);
            match case {
                "symlink" => symlink(&target, &lock).unwrap(),
                "directory" => std::fs::create_dir(&lock).unwrap(),
                _ => unreachable!(),
            }
            let before = entries(dir.path());
            let Err(error) = ReceiptStore::open_path(dir.path()) else {
                panic!("{case} lock was accepted");
            };
            assert!(matches!(&error, OpenError::Other(_)), "{case}: {error}");
            assert!(error.to_string().contains(LOCK_FILE), "{case}: {error}");
            assert_eq!(entries(dir.path()), before, "{case}: changed state");
            assert_eq!(std::fs::read(&target).unwrap(), b"untouched lock target");

            remove_entry(&lock);
            let store = ReceiptStore::open_path(dir.path()).unwrap();
            let metadata = std::fs::symlink_metadata(&lock).unwrap();
            assert_eq!(metadata.mode() & 0o7777, 0o600);
            assert_eq!(store.read().unwrap(), Some(Vec::new()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn named_pipe_receipt_is_refused_without_blocking() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let receipt = dir.path().join(RECEIPT_FILE);
        nix::unistd::mkfifo(&receipt, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inode = std::fs::symlink_metadata(&receipt).unwrap().ino();
        let root = dir.path().to_path_buf();
        let result =
            crate::test_support::wait_for_pipe_refusal(&receipt, "EVPN receipt", move || {
                let store = ReceiptStore::open_path(&root).map_err(|error| error.to_string())?;
                store.read()
            });
        let error = result.expect_err("named pipe accepted as an EVPN receipt");
        assert!(error.contains(RECEIPT_FILE), "{error}");
        let metadata = std::fs::symlink_metadata(&receipt).unwrap();
        assert!(metadata.file_type().is_fifo());
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.mode() & 0o7777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn named_pipe_lock_is_refused_without_blocking() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = dir.path().join(LOCK_FILE);
        nix::unistd::mkfifo(&lock, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inode = std::fs::symlink_metadata(&lock).unwrap().ino();
        let root = dir.path().to_path_buf();
        let result = crate::test_support::wait_for_pipe_refusal(&lock, "EVPN lock", move || {
            ReceiptStore::open_path(&root)
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
        let error = result.expect_err("named pipe accepted as an EVPN lock");
        assert!(error.contains(LOCK_FILE), "{error}");
        let metadata = std::fs::symlink_metadata(&lock).unwrap();
        assert!(metadata.file_type().is_fifo());
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.mode() & 0o7777, 0o600);
    }

    #[test]
    fn read_only_directory_refuses_publish_and_lock_creation_untouched() {
        use std::os::unix::fs::PermissionsExt as _;

        if geteuid().as_raw() == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let receipt = dir.path().join(RECEIPT_FILE);
        let store = ReceiptStore::open_path(dir.path()).unwrap();
        store.publish(&[receipt_entry()]).unwrap();
        let bytes_before = std::fs::read(&receipt).unwrap();
        let entries_before = entries(dir.path());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let remove_error = store.publish(&[]).unwrap_err();
        let publish_error = store.publish(&[receipt_entry()]).unwrap_err();
        let entries_after = entries(dir.path());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(remove_error.contains(RECEIPT_FILE), "{remove_error}");
        assert!(publish_error.contains(RECEIPT_FILE), "{publish_error}");
        assert_eq!(std::fs::read(&receipt).unwrap(), bytes_before);
        assert_eq!(entries_after, entries_before);
        store.publish(&[]).unwrap();
        assert_eq!(store.read().unwrap(), None);

        let lock_dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(lock_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock_receipt = lock_dir.path().join(RECEIPT_FILE);
        write_private(
            &lock_receipt,
            br#"{"schema":"rustbgpd.evpn-core-isolation-owned/v1","links":[]}"#,
        );
        let before = entries(lock_dir.path());
        std::fs::set_permissions(lock_dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let Err(error) = ReceiptStore::open_path(lock_dir.path()) else {
            panic!("lock was created in a read-only directory");
        };
        let after = entries(lock_dir.path());
        std::fs::set_permissions(lock_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(error.to_string().contains(LOCK_FILE), "{error}");
        assert_eq!(
            std::fs::read(&lock_receipt).unwrap(),
            b"{\"schema\":\"rustbgpd.evpn-core-isolation-owned/v1\",\"links\":[]}"
        );
        assert_eq!(after, before);
        let store = ReceiptStore::open_path(lock_dir.path()).unwrap();
        assert_eq!(store.read().unwrap(), Some(Vec::new()));
    }
}
