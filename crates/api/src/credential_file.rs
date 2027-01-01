//! Admission rules for management-plane credential files.
//!
//! One judgement shared by config load, credential staging and reload,
//! `rustbgpd --check`, and `rbgp doctor`, so they cannot disagree. The CLI
//! compiles this file directly instead of depending on the API crate, so it
//! uses only `std` and `nix`.
//!
//! Every credential file must be a regular file once symlinks are followed:
//! a directory or FIFO is refused, and opening never blocks on one. A credential
//! file that any local user can write is refused. A token or
//! key readable beyond the daemon is accepted with a warning: owned by
//! someone other than the daemon user or root, readable by every user, or
//! accessible to a group other than the daemon's. Mode `0600` owned by the
//! daemon user and `0640 root:<daemon group>` (the packaged config pattern)
//! pass silently. Certificates, CA bundles and CRLs are public.
//!
//! On Linux, a root-owned mode `0440` credential whose `system.posix_acl_access`
//! entry grants read only to the daemon's uid (systemd `LoadCredential=` under
//! `DynamicUser=`) is accepted silently: the apparent group read bit is that
//! ACL's mask, not a grant to the owning group.
//!
//! The runtime state directory rule lives here too, for the same reason: the
//! daemon refuses to start on a directory, or a parent of one, that fails it,
//! and `rbgp doctor` applies it as `state_dir.writable`.
//!
//! Messages quote the path: a token can stand where its path belongs, and the
//! recorded load error hides quoted text.

use std::fs::{File, Metadata, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};

/// What a credential file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    /// A bearer token or private key: only the daemon may read it.
    Secret,
    /// A certificate, CA bundle, or CRL.
    Public,
}

/// Why bearer token file text cannot be used as an authorization value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BearerTokenTextError {
    /// Nothing remains after trailing whitespace is trimmed.
    Empty,
    /// The text is not UTF-8, or has a byte an HTTP header value cannot carry
    /// as ASCII (visible ASCII or tab).
    NotCarryable,
}

impl std::fmt::Display for BearerTokenTextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("token file is empty"),
            Self::NotCarryable => f.write_str("the token must be one line of printable ASCII"),
        }
    }
}

/// Validate bearer token file bytes under the rule listeners, `rbgp` and the
/// MCP server share: trim trailing whitespace, require non-empty text, and
/// require every remaining byte to be one an HTTP header value can carry as
/// ASCII (visible ASCII or tab). Error values never contain the token text.
///
/// # Errors
/// Returns [`BearerTokenTextError::Empty`] or
/// [`BearerTokenTextError::NotCarryable`].
pub fn bearer_token_text(bytes: &[u8]) -> Result<&str, BearerTokenTextError> {
    let raw = std::str::from_utf8(bytes).map_err(|_| BearerTokenTextError::NotCarryable)?;
    let token = raw.trim_end();
    if token.is_empty() {
        return Err(BearerTokenTextError::Empty);
    }
    if !token
        .bytes()
        .all(|byte| (0x20..=0x7e).contains(&byte) || byte == b'\t')
    {
        return Err(BearerTokenTextError::NotCarryable);
    }
    Ok(token)
}

/// The user and group the daemon runs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaemonIdentity {
    pub uid: u32,
    pub gid: u32,
}

impl DaemonIdentity {
    /// The calling process's effective user and group.
    #[must_use]
    pub fn current() -> Self {
        Self {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
        }
    }
}

/// The spelling of a runtime state directory path the rule judges, or `None`
/// for one ending in `..` (or empty), which cannot be judged at all. `dir/`
/// and `dir/.` name the same entry as `dir`, but reading their metadata
/// without following symlinks judges the final `.` and follows a symlink at
/// `dir`; this spelling drops them, so a symlinked directory is refused
/// however it is written.
#[must_use]
pub fn runtime_state_dir_path(path: &Path) -> Option<PathBuf> {
    let normalized: PathBuf = path.components().collect();
    (!matches!(
        normalized.components().next_back(),
        None | Some(Component::ParentDir)
    ))
    .then_some(normalized)
}

/// Whether a daemon running as `uid` accepts `metadata`, read without
/// following a final symlink, as its runtime state directory: a directory
/// owned by `uid` that neither its group nor other users can write.
#[must_use]
pub fn runtime_state_dir_accepted(metadata: &Metadata, uid: u32) -> bool {
    metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o022 == 0
}

/// Rule for one directory above the runtime state directory. The daemon
/// refuses a directory owned by anyone other than root or the daemon user,
/// or writable by another user (world, or a group other than the daemon's)
/// without the sticky bit. A group-writable directory needs the daemon's
/// group to judge; when it is unknown the rule returns
/// [`RuntimeStateAncestorVerdict::GroupWriteUnknown`] instead of guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeStateAncestorVerdict {
    Accepted,
    ForeignOwner,
    SharedWritable,
    GroupWriteUnknown,
}

/// Judge one ancestor directory with the daemon's runtime-state rule.
#[must_use]
pub fn judge_runtime_state_ancestor(
    metadata: &Metadata,
    daemon_user: u32,
    daemon_group: Option<u32>,
) -> RuntimeStateAncestorVerdict {
    let mode = metadata.mode();
    if metadata.uid() != 0 && metadata.uid() != daemon_user {
        return RuntimeStateAncestorVerdict::ForeignOwner;
    }
    if mode & 0o1000 != 0 {
        return RuntimeStateAncestorVerdict::Accepted;
    }
    if mode & 0o002 != 0 {
        return RuntimeStateAncestorVerdict::SharedWritable;
    }
    if mode & 0o020 != 0 {
        return match daemon_group {
            Some(gid) if metadata.gid() == gid => RuntimeStateAncestorVerdict::Accepted,
            Some(_) => RuntimeStateAncestorVerdict::SharedWritable,
            None => RuntimeStateAncestorVerdict::GroupWriteUnknown,
        };
    }
    RuntimeStateAncestorVerdict::Accepted
}

/// The judgement on one credential file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// Accepted; the message names the file, its mode and owner, and the fix.
    Warn(String),
    /// Refused; the message names the file and the reason.
    Refuse(String),
}

/// Judge a credential file from `metadata` taken from `inspect_path`, the
/// daemon's view, while naming `path` in messages. With no `daemon` identity
/// (an offline doctor run) only the mode is judged.
#[must_use]
pub fn assess(
    path: &Path,
    inspect_path: &Path,
    label: &str,
    kind: CredentialKind,
    metadata: &Metadata,
    daemon: Option<DaemonIdentity>,
) -> Verdict {
    assess_inner(path, inspect_path, label, kind, metadata, daemon, None)
}

fn assess_inner(
    path: &Path,
    inspect_path: &Path,
    label: &str,
    kind: CredentialKind,
    metadata: &Metadata,
    daemon: Option<DaemonIdentity>,
    file: Option<&File>,
) -> Verdict {
    let name = path.to_string_lossy();
    if !metadata.is_file() {
        return Verdict::Refuse(format!(
            "{label} file {name:?} is not a regular file (after following symlinks)"
        ));
    }
    if metadata.len() > MAX_CREDENTIAL_FILE_BYTES {
        return Verdict::Refuse(format!(
            "{label} file {name:?} is larger than {MAX_CREDENTIAL_FILE_BYTES} bytes"
        ));
    }
    let mode = metadata.mode() & 0o7777;
    let (uid, gid) = (metadata.uid(), metadata.gid());
    if mode & 0o002 != 0 {
        return Verdict::Refuse(format!(
            "{label} file {name:?} is world-writable (mode {mode:04o}); any local user could replace it"
        ));
    }
    if kind == CredentialKind::Public {
        return Verdict::Accept;
    }
    let mut problems = Vec::new();
    if mode & 0o004 != 0 {
        problems.push("readable by every local user".to_string());
    }
    if let Some(daemon) = daemon {
        if uid != daemon.uid && uid != 0 {
            problems.push(format!(
                "owned by uid {uid}, not the daemon user (uid {}) or root",
                daemon.uid
            ));
        }
        if mode & 0o060 != 0 && gid != daemon.gid {
            problems.push(format!(
                "accessible to group gid {gid}, not the daemon's group (gid {})",
                daemon.gid
            ));
        }
        if problems.is_empty() {
            return Verdict::Accept;
        }
        #[cfg(target_os = "linux")]
        if is_service_credential(file, inspect_path, metadata, daemon) {
            return Verdict::Accept;
        }
    }
    if problems.is_empty() {
        return Verdict::Accept;
    }
    // An offline check may run as root, not the eventual service account.
    Verdict::Warn(format!(
        "{label} file {name:?} (mode {mode:04o}, owner {uid}:{gid}) is {}; restrict it with \
         `chmod 600` owned by the daemon user, or mode 0640 owned by root with the daemon's primary group",
        problems.join(" and ")
    ))
}

#[cfg(target_os = "linux")]
fn service_credential_permissions(
    owner: u32,
    mode: u32,
    regular: bool,
    acl: &[u8],
    uid: u32,
) -> bool {
    let mut expected = [
        2, 0, 0, 0, // POSIX ACL version 2
        1, 0, 4, 0, 255, 255, 255, 255, // owner: read
        2, 0, 4, 0, 0, 0, 0, 0, // named service user: read
        4, 0, 0, 0, 255, 255, 255, 255, // owning group: none
        16, 0, 4, 0, 255, 255, 255, 255, // mask: read
        32, 0, 0, 0, 255, 255, 255, 255, // other: none
    ];
    expected[16..20].copy_from_slice(&uid.to_le_bytes());
    owner == 0 && mode & 0o7777 == 0o440 && regular && acl == expected
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static SERVICE_CREDENTIAL_PATHS: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// TEST ONLY: a root-owned 0440 ACL cannot be created below root; tests
/// nominate the resolved path whose service-credential ACL should be read.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn set_service_credential_paths_for_test(paths: Vec<PathBuf>) {
    SERVICE_CREDENTIAL_PATHS.with(|slot| *slot.borrow_mut() = paths);
}

#[cfg(target_os = "linux")]
fn is_service_credential(
    file: Option<&File>,
    path: &Path,
    metadata: &Metadata,
    daemon: DaemonIdentity,
) -> bool {
    #[cfg(test)]
    if SERVICE_CREDENTIAL_PATHS.with(|slot| slot.borrow().iter().any(|candidate| candidate == path))
    {
        return true;
    }
    let mut acl = [0u8; 44];
    let read = match file {
        Some(file) => rustix::fs::fgetxattr(file, c"system.posix_acl_access", &mut acl),
        None => rustix::fs::getxattr(path, c"system.posix_acl_access", &mut acl),
    };
    read.is_ok_and(|len| {
        len == acl.len()
            && service_credential_permissions(
                metadata.uid(),
                metadata.mode(),
                metadata.is_file(),
                &acl,
                daemon.uid,
            )
    })
}

/// Open a credential file for reading after judging what the opened handle
/// refers to, so the judged file is the file read. Returns the handle and any
/// warning.
///
/// # Errors
/// Returns the open failure or the refusal reason.
pub fn open_credential(
    path: &Path,
    label: &str,
    kind: CredentialKind,
    daemon: DaemonIdentity,
) -> Result<(File, Option<String>), String> {
    let name = path.to_string_lossy();
    // Non-blocking, so a FIFO planted at the path cannot stall the open;
    // regular-file reads ignore the flag.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
        .open(path)
        .map_err(|e| format!("failed to read {label} file {name:?}: {e}"))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("failed to inspect {label} file {name:?}: {e}"))?;
    match assess_inner(
        path,
        path,
        label,
        kind,
        &metadata,
        Some(daemon),
        Some(&file),
    ) {
        Verdict::Accept => Ok((file, None)),
        Verdict::Warn(warning) => Ok((file, Some(warning))),
        Verdict::Refuse(reason) => Err(reason),
    }
}

/// Maximum size of any management credential file.
pub const MAX_CREDENTIAL_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Read into the caller-owned buffer from the judged descriptor, including
/// a one-byte oversize probe. Secret callers keep the buffer zeroizing even
/// when admission or reading fails.
///
/// # Errors
/// Returns the admission or bounded read failure.
pub fn read_credential(
    path: &Path,
    label: &str,
    kind: CredentialKind,
    daemon: DaemonIdentity,
    bytes: &mut Vec<u8>,
) -> Result<Option<String>, String> {
    let (file, warning) = open_credential(path, label, kind, daemon)?;
    let name = path.to_string_lossy();
    let len = file
        .metadata()
        .map_err(|e| format!("failed to inspect {label} file {name:?}: {e}"))?
        .len();
    read_reserved(file, len, bytes)
        .map_err(|error| format!("failed to read {label} file {name:?}: {error}"))?;
    Ok(warning)
}

/// Read a file whose descriptor reported `len` bytes into one allocation of
/// `min(len, cap) + 1` bytes, never more: growing the buffer would free an
/// unscrubbed partial copy of a secret. A file that grew after the length
/// was taken is refused rather than read past the reservation.
fn read_reserved(reader: impl std::io::Read, len: u64, bytes: &mut Vec<u8>) -> std::io::Result<()> {
    let limit = len.min(MAX_CREDENTIAL_FILE_BYTES) + 1;
    bytes.reserve_exact(usize::try_from(limit).unwrap_or(usize::MAX));
    let start = bytes.len();
    // Once the `Take` is exhausted it reads 0 bytes, so `read_to_end`
    // stops at the reservation instead of probing for more room.
    reader.take(limit).read_to_end(bytes)?;
    let read = (bytes.len() - start) as u64;
    if read > MAX_CREDENTIAL_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("larger than {MAX_CREDENTIAL_FILE_BYTES} bytes"),
        ));
    }
    if read > len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "credential file changed while it was read; retry",
        ));
    }
    Ok(())
}

/// Read at most `max_bytes + 1` bytes from an already admitted file.
///
/// # Errors
/// Returns a read failure or an oversize error.
pub fn read_bounded(
    reader: impl std::io::Read,
    max_bytes: u64,
    bytes: &mut Vec<u8>,
) -> std::io::Result<()> {
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("larger than {max_bytes} bytes"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn runtime_state_dir_rule_needs_owner_directory_without_shared_write() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("state");
        std::fs::create_dir(&dir).unwrap();
        let uid = nix::unistd::geteuid().as_raw();
        let judge = |mode: u32| {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            runtime_state_dir_accepted(&std::fs::symlink_metadata(&dir).unwrap(), uid)
        };
        assert!(judge(0o700));
        assert!(judge(0o755));
        assert!(!judge(0o770), "group-writable");
        assert!(!judge(0o707), "world-writable");
        judge(0o700);
        let metadata = std::fs::symlink_metadata(&dir).unwrap();
        assert!(!runtime_state_dir_accepted(&metadata, uid.wrapping_add(1)));
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(!runtime_state_dir_accepted(
            &std::fs::symlink_metadata(&link).unwrap(),
            uid
        ));
        let file = root.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(!runtime_state_dir_accepted(
            &std::fs::symlink_metadata(&file).unwrap(),
            uid
        ));
        // A trailing `/` or `/.` must not let the symlink through.
        for spelling in ["link/", "link/.", "link/./"] {
            let path = runtime_state_dir_path(&root.path().join(spelling)).unwrap();
            assert_eq!(path, link, "{spelling}");
            assert!(!runtime_state_dir_accepted(
                &std::fs::symlink_metadata(&path).unwrap(),
                uid
            ));
        }
        assert_eq!(runtime_state_dir_path(Path::new("state/..")), None);
        assert_eq!(runtime_state_dir_path(Path::new("")), None);
    }

    #[test]
    fn runtime_state_ancestor_rule_matches_the_daemon_owner_group_and_sticky_rule() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("ancestor");
        std::fs::create_dir(&dir).unwrap();
        let me = nix::unistd::geteuid().as_raw();
        let my_gid = nix::unistd::getegid().as_raw();
        let judge = |mode: u32, uid: u32, gid: Option<u32>| {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            let metadata = std::fs::symlink_metadata(&dir).unwrap();
            judge_runtime_state_ancestor(&metadata, uid, gid)
        };
        assert_eq!(
            judge(0o700, me, Some(my_gid)),
            RuntimeStateAncestorVerdict::Accepted
        );
        assert_eq!(
            judge(0o755, me, None),
            RuntimeStateAncestorVerdict::Accepted
        );
        assert_eq!(
            judge(0o770, me, Some(my_gid)),
            RuntimeStateAncestorVerdict::Accepted,
            "the daemon's own group may write"
        );
        assert_eq!(
            judge(0o770, me, Some(my_gid.wrapping_add(1))),
            RuntimeStateAncestorVerdict::SharedWritable
        );
        assert_eq!(
            judge(0o770, me, None),
            RuntimeStateAncestorVerdict::GroupWriteUnknown
        );
        assert_eq!(
            judge(0o777, me, Some(my_gid)),
            RuntimeStateAncestorVerdict::SharedWritable
        );
        assert_eq!(
            judge(0o1777, me, None),
            RuntimeStateAncestorVerdict::Accepted,
            "the sticky bit protects a shared directory"
        );
        // A root-owned parent is trusted even when the daemon runs as someone else.
        let expected = if me == 0 {
            RuntimeStateAncestorVerdict::Accepted
        } else {
            RuntimeStateAncestorVerdict::ForeignOwner
        };
        for mode in [0o700, 0o1700] {
            assert_eq!(judge(mode, me.wrapping_add(1), Some(my_gid)), expected);
        }
    }

    #[test]
    fn bounded_reader_limits_each_read_and_total_bytes() {
        struct Growing {
            calls: usize,
            bytes: usize,
            largest_request: usize,
        }
        impl std::io::Read for Growing {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                self.calls += 1;
                if self.bytes == 128 {
                    return Ok(0);
                }
                self.largest_request = self.largest_request.max(out.len());
                let count = out.len().min(1);
                out[..count].fill(b'x');
                self.bytes += count;
                Ok(count)
            }
        }
        let mut reader = Growing {
            calls: 0,
            bytes: 0,
            largest_request: 0,
        };
        let mut bytes = Vec::new();
        assert_eq!(
            read_bounded(&mut reader, 32, &mut bytes)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::FileTooLarge
        );
        assert_eq!(reader.bytes, 33);
        assert_eq!(reader.calls, 33);
        assert!(reader.largest_request <= 33);
        bytes.clear();
        read_bounded(&b"abc"[..], 3, &mut bytes).unwrap();
        assert_eq!(bytes, b"abc");
    }

    /// A credential is read into one allocation sized from the file, so no
    /// reallocation leaves a partial copy behind.
    #[test]
    fn credential_read_does_not_grow_its_buffer() {
        let file = file_with_mode(0o600);
        std::fs::write(file.path(), vec![b'k'; 5000]).unwrap();
        let mut bytes = Vec::new();
        read_credential(file.path(), "key", CredentialKind::Secret, me(), &mut bytes).unwrap();
        assert_eq!(bytes.len(), 5000);
        assert_eq!(bytes.capacity(), 5001);
    }

    /// A file that grows after its length is taken is refused, and the read
    /// stops at the reservation instead of reallocating.
    #[test]
    fn credential_growing_during_read_is_refused_within_reservation() {
        let grown = vec![b'k'; 9000];
        let mut bytes = Vec::new();
        let error = read_reserved(&grown[..], 5000, &mut bytes).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
        assert!(error.to_string().contains("changed while it was read"));
        assert_eq!(bytes.capacity(), 5001);
        assert_eq!(bytes.len(), 5001);
    }

    /// A file that grows past the credential ceiling after its metadata was
    /// read is refused with the size limit rather than read or reallocated.
    #[test]
    fn credential_growing_past_the_size_ceiling_is_file_too_large() {
        let large = usize::try_from(MAX_CREDENTIAL_FILE_BYTES).unwrap() + 1;
        let grown = vec![b'k'; large];
        let mut bytes = Vec::new();
        let error = read_reserved(&grown[..], MAX_CREDENTIAL_FILE_BYTES, &mut bytes).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::FileTooLarge, "{error}");
        assert!(error.to_string().contains("larger than"));
        assert_eq!(bytes.capacity(), large);
        assert_eq!(bytes.len(), large);
    }

    /// On Linux the descriptor's POSIX ACL is consulted before warning about
    /// a world-readable secret; a non-service ACL still warns.
    #[cfg(target_os = "linux")]
    #[test]
    fn service_acl_is_inspected_on_the_open_credential_descriptor() {
        let file = file_with_mode(0o644);
        let uid = me().uid;
        let mut acl = vec![2, 0, 0, 0];
        for (tag, perm, id) in [
            (1_u16, 4_u16, u32::MAX),
            (2, 4, uid),
            (4, 4, u32::MAX),
            (16, 4, u32::MAX),
            (32, 4, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        rustix::fs::setxattr(
            file.path(),
            c"system.posix_acl_access",
            &acl,
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        let Verdict::Warn(message) = verdict(file.path(), CredentialKind::Secret, me()) else {
            panic!("a world-readable secret must still draw a warning");
        };
        assert!(
            message.contains("readable by every local user"),
            "{message}"
        );
    }

    fn me() -> DaemonIdentity {
        DaemonIdentity::current()
    }

    #[test]
    fn bearer_token_text_matches_what_a_listener_can_receive() {
        assert_eq!(bearer_token_text(b"secret\r\n"), Ok("secret"));
        assert_eq!(bearer_token_text(b"two\twords\n"), Ok("two\twords"));
        for text in [
            &b""[..],
            b" \n",
            "sécret\n".as_bytes(),
            b"two\nlines\n",
            b"trail\rer\n",
            b"control\x07\n",
            b"del\x7f\n",
            b"secret\xff\n",
        ] {
            assert!(
                matches!(
                    bearer_token_text(text),
                    Err(BearerTokenTextError::Empty | BearerTokenTextError::NotCarryable)
                ),
                "{text:?}"
            );
        }
        let error = bearer_token_text("sécret\n".as_bytes()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the token must be one line of printable ASCII"
        );
    }

    fn file_with_mode(mode: u32) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"secret\n").unwrap();
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        file
    }

    fn verdict(path: &Path, kind: CredentialKind, daemon: DaemonIdentity) -> Verdict {
        match open_credential(path, "token", kind, daemon) {
            Ok((_, None)) => Verdict::Accept,
            Ok((_, Some(warning))) => Verdict::Warn(warning),
            Err(reason) => Verdict::Refuse(reason),
        }
    }

    /// Load-bearing mode boundaries: owner-only passes, the daemon group may
    /// read, any other group or every user draws a warning, and a
    /// world-writable secret is refused.
    #[test]
    fn secret_mode_boundaries() {
        let daemon = me();
        let other_group = DaemonIdentity {
            gid: daemon.gid.wrapping_add(1),
            ..daemon
        };
        for (mode, expected_self_group, expected_other_group) in [
            (0o600, "accept", "accept"),
            (0o400, "accept", "accept"),
            (0o640, "accept", "warn"),
            (0o660, "accept", "warn"),
            (0o644, "warn", "warn"),
            (0o604, "warn", "warn"),
            (0o602, "refuse", "refuse"),
            (0o666, "refuse", "refuse"),
        ] {
            let file = file_with_mode(mode);
            for (identity, expected) in [
                (daemon, expected_self_group),
                (other_group, expected_other_group),
            ] {
                let got = verdict(file.path(), CredentialKind::Secret, identity);
                let class = match &got {
                    Verdict::Accept => "accept",
                    Verdict::Warn(_) => "warn",
                    Verdict::Refuse(_) => "refuse",
                };
                assert_eq!(class, expected, "mode {mode:04o}: {got:?}");
                if let Verdict::Warn(message) = got {
                    assert!(message.contains(&format!("mode {mode:04o}")), "{message}");
                    assert!(message.contains(&file.path().display().to_string()));
                    assert!(message.contains("chmod 600"), "{message}");
                }
            }
        }
    }

    /// Public material may be shared for reading, but not for writing.
    #[test]
    fn public_material_ignores_mode() {
        let file = file_with_mode(0o644);
        assert_eq!(
            verdict(file.path(), CredentialKind::Public, me()),
            Verdict::Accept
        );
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            matches!(verdict(file.path(), CredentialKind::Public, me()), Verdict::Refuse(message) if message.contains("world-writable"))
        );
    }

    /// A foreign owner draws a warning; root ownership does not.
    #[test]
    fn foreign_owner_warns() {
        let file = file_with_mode(0o600);
        let elsewhere = DaemonIdentity {
            uid: me().uid.wrapping_add(1),
            gid: me().gid,
        };
        let got = verdict(file.path(), CredentialKind::Secret, elsewhere);
        if me().uid == 0 {
            assert_eq!(got, Verdict::Accept, "root ownership is trusted");
        } else {
            assert!(
                matches!(&got, Verdict::Warn(m) if m.contains("not the daemon user")),
                "{got:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_read_only_acl_is_accepted_but_wider_acl_is_not() {
        let acl = [
            2, 0, 0, 0, 1, 0, 4, 0, 255, 255, 255, 255, 2, 0, 4, 0, 232, 3, 0, 0, 4, 0, 0, 0, 255,
            255, 255, 255, 16, 0, 4, 0, 255, 255, 255, 255, 32, 0, 0, 0, 255, 255, 255, 255,
        ];
        assert!(service_credential_permissions(
            0, 0o100_440, true, &acl, 1000
        ));
        // An extra user or group entry, or any other ACL change, is wider.
        let mut extra_user = acl.to_vec();
        extra_user.extend_from_slice(&[2, 0, 4, 0, 233, 3, 0, 0]);
        let mut extra_group = acl.to_vec();
        extra_group.extend_from_slice(&[8, 0, 4, 0, 1, 0, 0, 0]);
        let mut write_entry = acl;
        write_entry[6] = 6;
        let mut wrong_owner = acl;
        wrong_owner[16..20].copy_from_slice(&1001u32.to_le_bytes());
        for (owner, mode, regular, candidate, uid) in [
            (1000, 0o440, true, &acl[..], 1000),
            (0, 0o640, true, &acl[..], 1000),
            (0, 0o444, true, &acl[..], 1000),
            (0, 0o460, true, &acl[..], 1000),
            (0, 0o440, false, &acl[..], 1000),
            (0, 0o440, true, &extra_user[..], 1000),
            (0, 0o440, true, &extra_group[..], 1000),
            (0, 0o440, true, &write_entry[..], 1000),
            (0, 0o440, true, &wrong_owner[..], 1000),
            (0, 0o440, true, &acl[..], 1001),
            (0, 0o440, true, &[][..], 1000),
        ] {
            assert!(
                !service_credential_permissions(owner, mode, regular, candidate, uid),
                "owner {owner} mode {mode:04o} regular {regular} uid {uid}"
            );
        }
    }

    /// The service-credential ACL is read from the inspection path, while the
    /// configured path is only named in the warning.
    #[cfg(target_os = "linux")]
    #[test]
    fn service_acl_is_read_from_the_inspection_path() {
        let configured = file_with_mode(0o644);
        let inspect = file_with_mode(0o644);
        let metadata = std::fs::metadata(inspect.path()).unwrap();
        let daemon = me();
        let judge = || {
            assess(
                configured.path(),
                inspect.path(),
                "token",
                CredentialKind::Secret,
                &metadata,
                Some(daemon),
            )
        };

        set_service_credential_paths_for_test(vec![inspect.path().to_path_buf()]);
        assert_eq!(judge(), Verdict::Accept);

        set_service_credential_paths_for_test(vec![configured.path().to_path_buf()]);
        let Verdict::Warn(message) = judge() else {
            panic!("configured path's ACL must not be read");
        };
        assert!(
            message.contains(&configured.path().display().to_string()),
            "{message}"
        );
        set_service_credential_paths_for_test(Vec::new());
    }

    /// Load-bearing: following the symlink judges its target, and a
    /// directory or FIFO is refused without blocking.
    #[test]
    fn symlinks_are_judged_by_target_and_non_regular_files_refused() {
        let dir = tempfile::tempdir().unwrap();
        let private = file_with_mode(0o600);
        let shared = file_with_mode(0o644);
        let link = dir.path().join("private-link");
        std::os::unix::fs::symlink(private.path(), &link).unwrap();
        assert_eq!(
            verdict(&link, CredentialKind::Secret, me()),
            Verdict::Accept
        );
        let link = dir.path().join("shared-link");
        std::os::unix::fs::symlink(shared.path(), &link).unwrap();
        assert!(matches!(
            verdict(&link, CredentialKind::Secret, me()),
            Verdict::Warn(_)
        ));

        for kind in [CredentialKind::Secret, CredentialKind::Public] {
            assert!(matches!(
                verdict(dir.path(), kind, me()),
                Verdict::Refuse(m) if m.contains("not a regular file")
            ));
        }
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        assert!(matches!(
            verdict(&fifo, CredentialKind::Public, me()),
            Verdict::Refuse(m) if m.contains("not a regular file")
        ));
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("absent"), &dangling).unwrap();
        assert!(matches!(
            verdict(&dangling, CredentialKind::Secret, me()),
            Verdict::Refuse(m) if m.contains("failed to read")
        ));
    }
}
