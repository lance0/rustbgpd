//! Durable writes, v3 commit-confirm authority, and retired-authority refusal.

#![deny(unsafe_code)]

pub(crate) mod v3;

use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// Modification time of an open config file. Read from the open file and not
/// from its path, which an editor may have replaced since.
pub(crate) fn file_mtime(file: &File) -> Option<std::time::Duration> {
    file.metadata()
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
}

/// Exact publication boundary for an atomic write.
///
/// The variants are selected by control flow around `rename(2)`, never by
/// errno or error text. Before rename the target is provably unchanged; after
/// rename the candidate is visible but its crash durability is not proved.
#[derive(Debug)]
pub(crate) enum AtomicPublishError {
    NotPublished(io::Error),
    PublicationAmbiguous(io::Error),
}

impl std::fmt::Display for AtomicPublishError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPublished(error) | Self::PublicationAmbiguous(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for AtomicPublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotPublished(error) | Self::PublicationAmbiguous(error) => Some(error),
        }
    }
}

/// Journal file name under `runtime_state_dir`.
pub const JOURNAL_FILE_NAME: &str = "commit-confirm-journal.json";

/// The operator-facing facts of a boot revert (for the banner, log, metric).
///
/// A v3 boot revert is produced only after durable locator removal; later
/// pending-residue cleanup failures are warning-only.
#[derive(Debug, Clone)]
pub struct BootRevertNotice {
    pub confirm_id: String,
    /// Where the unconfirmed candidate was saved aside.
    pub backup_path: PathBuf,
    /// What the candidate's file name gained when it was saved beside its
    /// recorded target, for the redacted v3 notice. `None` if an undo had
    /// already replaced the candidate before the daemon stopped.
    pub backup_suffix: Option<String>,
    /// The journal recorded a failed live rollback of this transaction: the
    /// state the daemon was in before this restart is uncertain (the banner
    /// says so), even though the boot revert itself succeeded.
    pub rollback_failed: bool,
    /// V3 locator-carried target paths are sensitive and must not be rendered
    /// by ordinary startup logs or banners.
    pub redact_paths: bool,
    /// V3 pending cleanup follows durable terminal locator removal and is
    /// warning-only.
    pub journal_cleanup_failed: bool,
}

#[must_use]
pub fn journal_path(runtime_state_dir: &Path) -> PathBuf {
    runtime_state_dir.join(JOURNAL_FILE_NAME)
}

/// Refuse a retired locator-free v1/v2 authority without opening, changing, or
/// removing it. Its terminal state cannot be proven by v0.65.0 or any later
/// release, so every one of them refuses boot untouched; finish or recover the
/// transaction before upgrading past v0.64.0.
pub fn refuse_retired_journal(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        // The state directory itself is unusable: a file, or a directory this
        // user cannot search. Whether it holds a journal is unknown, so this
        // refuses too, before anything is read or written there.
        Err(error) => Err(format!(
            "refusing to start: runtime_state_dir {} cannot be used: {error}; it must be a directory that the daemon user (uid {}) owns and can read and search, and every directory above it must be open to that user",
            path.parent().unwrap_or(path).display(),
            nix::unistd::geteuid()
        )),
        Ok(_) => Err(format!(
            "refusing to boot: retired commit-confirm authority exists at {}; recover it with rustbgpd v0.64.0, or delete it only after proving the transaction is terminal and the current config is intended; the artifact was left untouched",
            path.display()
        )),
    }
}

/// A durable atomic write for daemon-owned runtime state. The destination is
/// the directory entry at `path`, never what it resolves to: a symlink planted
/// there is replaced by the new file, and its target is left untouched. The
/// stage beside it is opened `O_NOFOLLOW`. Config-file writes use
/// [`stage_atomic`], which deliberately writes through an operator's symlink.
///
/// The payload is produced directly into the locked, identity-checked stage,
/// so a large state file never needs a matching in-memory buffer. The writer
/// must flush everything it writes before returning `Ok`. The stage is synced
/// and published only after `write` returns `Ok`; a writer error drops the
/// stage and removes the partial temp file.
pub(crate) fn write_state_atomic_with(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), AtomicPublishError> {
    stage_target_with(path.to_path_buf(), write)
        .map_err(|error| AtomicPublishError::NotPublished(name_write_failure(path, &error)))?
        .commit()
}

/// Publish beneath a retained runtime-state directory authority.
pub(crate) fn write_state_at(
    directory: &File,
    path: &Path,
    bytes: &[u8],
    durable: bool,
) -> Result<(), AtomicPublishError> {
    write_state_at_with(directory, path, durable, |file| file.write_all(bytes))
}

/// [`write_state_at`] with a payload writer instead of a byte slice.
pub(crate) fn write_state_at_with(
    directory: &File,
    path: &Path,
    durable: bool,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), AtomicPublishError> {
    let stage = directory
        .try_clone()
        .and_then(|parent| state_target_with(parent, path.to_path_buf(), durable, write))
        .map_err(AtomicPublishError::NotPublished)?;
    if durable {
        stage.commit()
    } else {
        let mut stage = stage;
        stage.publish_with(|_| Ok(()))
    }
}

/// [`write_state_atomic_with`] without durability, for a hint whose loss after a
/// crash is harmless. It is just as symlink-safe: the stage is opened
/// `O_NOFOLLOW` and identity-checked, and the rename replaces a symlink at
/// `path` rather than writing through it. It never fsyncs the file or the
/// directory, so a slow disk cannot hold up the caller (the daemon writes the
/// config last-persist marker on its boot path).
#[cfg(test)]
pub(crate) fn write_state_hint(path: &Path, bytes: &[u8]) -> Result<(), AtomicPublishError> {
    let parent = parent_dir(path)
        .and_then(File::open)
        .map_err(|error| AtomicPublishError::NotPublished(name_write_failure(path, &error)))?;
    stage_target_at(parent, path.to_path_buf(), bytes, false)
        .map_err(|error| AtomicPublishError::NotPublished(name_write_failure(path, &error)))?
        .publish_with(|_| Ok(()))
}

/// Write temp file + fsync + rename + fsync dir, with no stale-source fence.
/// The config persister stages through [`stage_atomic`] and publishes with
/// [`StagedWrite::commit_if`]; this unfenced form remains for the tests that
/// pin the primitive.
///
/// Failures name the destination path: a bare io error ("No such file or
/// directory (os error 2)") is useless to an operator who doesn't know
/// which file the daemon was writing.
#[cfg(test)]
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AtomicPublishError> {
    stage_atomic(path, bytes)
        .map_err(AtomicPublishError::NotPublished)?
        .commit()
}

/// A durable write that has been fully written and fsynced next to its
/// destination but not yet published. Every failure mode an operator hits in
/// practice — an unwritable directory, a read-only mount, a full filesystem —
/// is consumed by [`stage_atomic`], so a staged write can be committed with
/// only a `rename(2)` left to do, or discarded with no trace.
///
/// This is what lets runtime config mutations reserve their on-disk write
/// *before* touching a live BGP session: a staging failure has changed
/// nothing anywhere, and discarding costs nothing.
#[derive(Debug)]
pub(crate) struct StagedWrite {
    tmp: PathBuf,
    target: PathBuf,
    file: File,
    parent: File,
    tmp_dev: u64,
    tmp_ino: u64,
}

impl StagedWrite {
    /// Filesystem path of the unpublished, fsynced payload.
    pub(crate) fn path(&self) -> &Path {
        &self.tmp
    }

    /// Retain the exact staged inode before publication can consume the stage.
    pub(crate) fn retained_file(&self) -> io::Result<File> {
        self.file.try_clone()
    }

    /// Apply migration-only ownership and mode after payload validation.
    pub(crate) fn preserve_metadata(&mut self, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
        #[cfg(debug_assertions)]
        if std::env::var("RUSTBGPD_TEST_MIGRATION_METADATA_FAILURE").as_deref() == Ok("chown") {
            return Err(io::Error::other("injected metadata preservation failure"));
        }
        std::os::unix::fs::fchown(&self.file, Some(uid), Some(gid))?;
        #[cfg(debug_assertions)]
        if std::env::var("RUSTBGPD_TEST_MIGRATION_METADATA_FAILURE").as_deref() == Ok("chmod") {
            return Err(io::Error::other("injected metadata preservation failure"));
        }
        self.file
            .set_permissions(fs::Permissions::from_mode(mode & 0o7777))?;
        #[cfg(debug_assertions)]
        if std::env::var("RUSTBGPD_TEST_MIGRATION_METADATA_FAILURE").as_deref() == Ok("fsync") {
            return Err(io::Error::other("injected metadata preservation failure"));
        }
        self.file.sync_all()
    }

    /// Publish the staged bytes: rename into place and fsync the directory.
    pub(crate) fn commit(mut self) -> Result<(), AtomicPublishError> {
        self.file
            .sync_all()
            .map_err(AtomicPublishError::NotPublished)?;
        self.publish()
    }

    /// Re-run a caller-owned stale-source fence immediately before publish.
    /// The fence gets the retained parent and resolved destination name,
    /// so it checks the same directory entry the rename replaces.
    ///
    /// The fence and the rename are separate steps. A write to the
    /// destination after the fence reads it is still replaced; without a
    /// lock every writer takes, no check-then-rename closes that window.
    pub(crate) fn commit_if(
        mut self,
        fence: impl FnOnce(&File, &Path) -> io::Result<()>,
    ) -> Result<(), AtomicPublishError> {
        self.file
            .sync_all()
            .map_err(AtomicPublishError::NotPublished)?;
        let resolved_parent =
            fs::metadata(parent_dir(&self.target).map_err(AtomicPublishError::NotPublished)?)
                .map_err(AtomicPublishError::NotPublished)?;
        let retained_parent = self
            .parent
            .metadata()
            .map_err(AtomicPublishError::NotPublished)?;
        if (resolved_parent.dev(), resolved_parent.ino())
            != (retained_parent.dev(), retained_parent.ino())
        {
            return Err(AtomicPublishError::NotPublished(io::Error::other(
                "config parent directory changed while the write was staged",
            )));
        }
        fence(&self.parent, &self.target)
            .map_err(|error| name_write_failure(&self.target, &error))
            .map_err(AtomicPublishError::NotPublished)?;
        self.publish()
    }

    fn publish(&mut self) -> Result<(), AtomicPublishError> {
        self.publish_with(sync_directory)
    }

    fn publish_with(
        &mut self,
        sync_directory: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<(), AtomicPublishError> {
        self.verify_owned_temp()
            .map_err(AtomicPublishError::NotPublished)?;
        #[cfg(debug_assertions)]
        if std::env::var("RUSTBGPD_TEST_CONFIG_PUBLISH_FAILURE").as_deref() == Ok("not_published") {
            return Err(AtomicPublishError::NotPublished(io::Error::other(
                "injected pre-rename config publication failure",
            )));
        }
        nix::fcntl::renameat(
            &self.parent,
            self.tmp.file_name().expect("stage name"),
            &self.parent,
            self.target.file_name().expect("target name"),
        )
        .map_err(io::Error::from)
        .map_err(|error| name_write_failure(&self.target, &error))
        .map_err(AtomicPublishError::NotPublished)?;
        self.tmp = PathBuf::new();
        #[cfg(test)]
        if let Some(after_rename) = AFTER_RENAME.take() {
            after_rename(&self.target);
        }
        #[cfg(debug_assertions)]
        if std::env::var("RUSTBGPD_TEST_CONFIG_PUBLISH_FAILURE").as_deref()
            == Ok("publication_ambiguous")
        {
            return Err(AtomicPublishError::PublicationAmbiguous(io::Error::other(
                "injected post-rename directory fsync failure",
            )));
        }
        sync_directory(&self.parent).map_err(|error| {
            AtomicPublishError::PublicationAmbiguous(io::Error::new(
                error.kind(),
                format!("post-rename directory fsync failed; durability ambiguous: {error}"),
            ))
        })
    }

    #[cfg(test)]
    fn commit_with_dir_fsync(
        mut self,
        sync_directory: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), AtomicPublishError> {
        self.file
            .sync_all()
            .map_err(AtomicPublishError::NotPublished)?;
        let target = self.target.clone();
        self.publish_with(|_| sync_directory(parent_dir(&target)?))
    }

    fn verify_owned_temp(&self) -> io::Result<()> {
        use nix::fcntl::AtFlags;
        use nix::sys::stat::{SFlag, fstatat};
        let metadata = fstatat(
            &self.parent,
            self.tmp
                .file_name()
                .ok_or_else(|| io::Error::other("stage already published"))?,
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(io::Error::from)?;
        if SFlag::from_bits_truncate(metadata.st_mode).intersection(SFlag::S_IFMT) != SFlag::S_IFREG
            || metadata.st_nlink != 1
            || (metadata.st_dev as u64, metadata.st_ino as u64) != (self.tmp_dev, self.tmp_ino)
        {
            return Err(io::Error::other("atomic stage pathname identity changed"));
        }
        Ok(())
    }

    /// Drop the staged bytes without publishing them; [`Drop`] removes the
    /// temp file.
    pub(crate) fn discard(self) {
        drop(self);
    }
}

// Test-only count of temp-file removals `StagedWrite`'s drop performed on
// this thread, so a test can tell which thread cleaned up a stage.
#[cfg(test)]
thread_local! { pub(crate) static STAGED_DROP_REMOVALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

/// Best-effort removal of the temp file on every path that does not publish
/// it — an explicit [`StagedWrite::discard`], a failed [`StagedWrite::commit`]
/// (including an `fsync_dir` failure after the rename, where removing the
/// already-renamed-away temp path is a harmless no-op), or a caller error
/// path dropping the stage. The payload embeds config snapshots that may
/// carry TCP-MD5/TCP-AO secrets, so an unpublished temp file must not
/// outlive its stage.
impl Drop for StagedWrite {
    fn drop(&mut self) {
        if !self.tmp.as_os_str().is_empty() && self.verify_owned_temp().is_ok() {
            #[cfg(test)]
            STAGED_DROP_REMOVALS.with(|count| count.set(count.get() + 1));
            let _ = nix::unistd::unlinkat(
                &self.parent,
                self.tmp.file_name().expect("stage name"),
                nix::unistd::UnlinkatFlags::NoRemoveDir,
            );
        }
    }
}

/// Write temp file + fsync, stopping short of the rename that publishes it.
///
/// Failures name the destination path: a bare io error ("No such file or
/// directory (os error 2)") is useless to an operator who doesn't know
/// which file the daemon was writing.
pub(crate) fn stage_atomic(path: &Path, bytes: &[u8]) -> io::Result<StagedWrite> {
    stage_atomic_inner(path, bytes).map_err(|error| name_write_failure(path, &error))
}

fn name_write_failure(path: &Path, error: &io::Error) -> io::Error {
    let advice = if error.kind() == io::ErrorKind::PermissionDenied {
        directory_advice(
            path,
            nix::unistd::geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        )
    } else {
        String::new()
    };
    io::Error::new(
        error.kind(),
        format!("failed to write {}: {error}{advice}", path.display()),
    )
}

/// The file is replaced by a rename, so its directory must be writable: an
/// owner change of the file alone does not help.
fn directory_advice(path: &Path, uid: u32, gid: u32) -> String {
    // A rename lands next to the real file, not next to a symlink to it.
    let real = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let directory = real.parent().unwrap_or(Path::new("."));
    let owner = fs::metadata(directory).map(|metadata| metadata.uid());
    // Another user's directory can be a shared one (`/usr/local/etc`): only
    // one named after the daemon is safe to give to it.
    let own = directory
        .file_name()
        .is_some_and(|name| name.to_string_lossy().contains("rustbgpd"));
    let fix = match v3::shell_path(directory) {
        Some(exact) if owner.is_ok_and(|owner| owner == uid) => {
            format!("run `sudo chmod u+wx {exact}`")
        }
        Some(exact) if own => format!("run `sudo chown {uid}:{gid} {exact}`"),
        _ => format!("move the file to a directory of its own that uid {uid} owns"),
    };
    format!(
        "; the file is replaced through a rename, so uid {uid} (gid {gid}) must be able to write \
         its directory {}, not only the file: {fix}",
        directory.display()
    )
}

fn stage_atomic_inner(path: &Path, bytes: &[u8]) -> io::Result<StagedWrite> {
    // Resolve symlinks so the write lands on the REAL file: `rename(2)` over
    // a symlink replaces the symlink itself (orphaning its target), and
    // resolving at write time means the rename cannot be redirected by a
    // symlink swapped in underneath us in a world-writable directory. A
    // plain path canonicalizes to itself, so the non-symlink case is
    // unchanged.
    let target = match fs::canonicalize(path) {
        Ok(real) => real,
        // Destination absent (first write) or a dangling symlink: resolve
        // the parent so a symlinked directory still lands on the real one.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let name = path.file_name().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("path {} has no file name", path.display()),
                )
            })?;
            fs::canonicalize(parent_dir(path)?)?.join(name)
        }
        Err(error) => return Err(error),
    };
    #[cfg(target_os = "linux")]
    refuse_mount_point(&target)?;
    stage_target(target, bytes)
}

/// `rename(2)` cannot replace a file that is itself a mount point, which is
/// what a container gets when only the config file is mounted into it. Say so
/// at staging, before the caller has changed anything. A kernel before 5.8
/// does not report the mount point, and the rename still fails there.
#[cfg(target_os = "linux")]
fn refuse_mount_point(target: &Path) -> io::Result<()> {
    use rustix::fs::{AtFlags, CWD, StatxAttributes, StatxFlags, statx};
    let status = statx(CWD, target, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::empty());
    if status.is_ok_and(|status| status.stx_attributes.contains(StatxAttributes::MOUNT_ROOT)) {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "it is a mount point, so it cannot be replaced; mount its directory instead of the \
             file",
        ));
    }
    Ok(())
}

/// Write `bytes` to a locked, identity-checked, fsynced stage beside `target`.
fn stage_target(target: PathBuf, bytes: &[u8]) -> io::Result<StagedWrite> {
    stage_target_with(target, |file| file.write_all(bytes))
}

fn stage_target_with(
    target: PathBuf,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<StagedWrite> {
    let parent = File::open(parent_dir(&target)?)?;
    state_target_with(parent, target, true, write)
}

#[cfg(test)]
fn stage_target_at(
    parent: File,
    target: PathBuf,
    bytes: &[u8],
    durable: bool,
) -> io::Result<StagedWrite> {
    state_target_with(parent, target, durable, |file| file.write_all(bytes))
}

fn state_target_with(
    parent: File,
    target: PathBuf,
    durable: bool,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<StagedWrite> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::Mode;
    let mut tmp = target.clone().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    // Owner-only from the first byte: the payload embeds config snapshots
    // (which may carry secrets such as TCP-MD5 passwords), and a permissive
    // umask must not make them world-readable. The rename below preserves
    // the temp file's mode — it moves the inode.
    let file = File::from(
        openat(
            &parent,
            tmp.file_name()
                .ok_or_else(|| io::Error::other("stage has no name"))?,
            OFlag::O_RDWR
                | OFlag::O_CREAT
                | OFlag::O_NOFOLLOW
                | OFlag::O_NONBLOCK
                | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(io::Error::from)?,
    );
    let target_metadata = nix::sys::stat::fstatat(
        &parent,
        target
            .file_name()
            .ok_or_else(|| io::Error::other("target has no name"))?,
        nix::fcntl::AtFlags::empty(),
    )
    .ok();
    let metadata = file.metadata()?;
    #[allow(
        clippy::unnecessary_cast,
        reason = "stat device and inode field widths differ across Unix targets"
    )]
    let same_as_target = target_metadata.as_ref().is_some_and(|target| {
        (metadata.dev(), metadata.ino()) == (target.st_dev as u64, target.st_ino as u64)
    });
    if !metadata.file_type().is_file() || metadata.nlink() != 1 || same_as_target {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "atomic stage is not an independent regular file",
        ));
    }
    match file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::Error(error)) => return Err(error),
        Err(fs::TryLockError::WouldBlock) => {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "atomic stage is already in use",
            ));
        }
    }
    // The locked, identity-checked temp is ours from here: a payload write or
    // fsync failure (ENOSPC, EIO) returns through the stage's `Drop`, which
    // removes the partial file instead of leaving it next to the target.
    let mut stage = StagedWrite {
        tmp,
        target,
        file,
        parent,
        tmp_dev: metadata.dev(),
        tmp_ino: metadata.ino(),
    };
    stage.verify_owned_temp()?;
    stage
        .file
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    stage.file.set_len(0)?;
    write(&mut stage.file)?;
    if durable {
        #[cfg(test)]
        if FAIL_STAGE_PAYLOAD_SYNC.with(std::cell::Cell::get) {
            return Err(io::Error::other("injected staged payload fsync failure"));
        }
        stage.file.sync_all()?;
    }
    Ok(stage)
}

#[cfg(test)]
thread_local! {
    pub(crate) static AFTER_RENAME: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
}

// Test-only fault: fail the staged payload fsync on this thread, after the
// temp file holds a written payload.
#[cfg(test)]
thread_local! { pub(crate) static FAIL_STAGE_PAYLOAD_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

fn parent_dir(path: &Path) -> io::Result<&Path> {
    path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path {} has no parent directory", path.display()),
        )
    })
}

fn sync_directory(directory: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    if std::env::var_os("RUSTBGPD_TEST_MIGRATION_DIR_FSYNC_FAILURE").is_some() {
        return Err(io::Error::other("injected directory fsync failure"));
    }
    directory.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn retired_locator_free_authority_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = journal_path(dir.path());
        let bytes = b"{\"version\":2,\"confirm_id\":\"pending\"}\n";
        fs::write(&path, bytes).unwrap();
        let before = fs::metadata(&path).unwrap();

        let error = refuse_retired_journal(&path).unwrap_err();

        assert!(error.contains("rustbgpd v0.64.0"), "{error}");
        assert!(error.contains("delete it only after proving"), "{error}");
        assert!(error.contains("left untouched"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), bytes);
        let after = fs::metadata(&path).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    }

    #[test]
    fn retired_authority_refusal_covers_non_regular_and_inaccessible_shapes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"target").unwrap();
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(refuse_retired_journal(&link).is_err());
        assert_eq!(fs::read_link(&link).unwrap(), target);

        let directory = dir.path().join("directory");
        fs::create_dir(&directory).unwrap();
        assert!(refuse_retired_journal(&directory).is_err());
        assert!(directory.is_dir());

        assert!(refuse_retired_journal(&dir.path().join("missing")).is_ok());
        assert!(refuse_retired_journal(Path::new(OsStr::from_bytes(b"bad\0path"))).is_err());
    }

    #[test]
    fn a_state_directory_that_is_a_file_is_not_reported_as_a_retired_journal() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("statefile");
        fs::write(&state, b"kept").unwrap();

        let error = refuse_retired_journal(&journal_path(&state)).unwrap_err();

        assert!(
            error.contains(&format!("runtime_state_dir {} ", state.display())),
            "{error}"
        );
        assert!(error.contains("Not a directory"), "{error}");
        assert!(!error.contains("v0.64.0"), "{error}");
        assert_eq!(fs::read(&state).unwrap(), b"kept");
    }

    /// `/proc` stands in for a file that is mounted by itself: a test cannot
    /// mount one, and the kernel reports both the same way.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mount_point_is_refused_at_staging() {
        let error = stage_atomic(Path::new("/proc"), b"candidate").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(
            error.to_string(),
            "failed to write /proc: it is a mount point, so it cannot be replaced; mount its \
             directory instead of the file"
        );
        assert!(!Path::new("/proc.tmp").exists());
    }

    /// Changing the owner of the file alone leaves the rename refused, so the
    /// advice names the directory, and never a shared one.
    #[test]
    fn a_denied_write_names_the_directory_and_its_command() {
        let denied = |path: &Path| {
            name_write_failure(path, &io::Error::from_raw_os_error(libc::EACCES)).to_string()
        };
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap().join("it's rustbgpd");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("config.toml"), "").unwrap();
        let link = dir.path().join("config.toml");
        symlink(real.join("config.toml"), &link).unwrap();
        let exact = real.display().to_string().replace('\'', r"'\''");
        let text = denied(&link);
        assert!(text.starts_with(&format!("failed to write {}: ", link.display())));
        // The directory belongs to this user, so only its mode can be wrong.
        assert!(
            text.ends_with(&format!("run `sudo chmod u+wx '{exact}'`")),
            "{text}"
        );
        let other = nix::unistd::geteuid().as_raw() + 1;
        let foreign = directory_advice(&link, other, 77);
        assert!(
            foreign.ends_with(&format!("run `sudo chown {other}:77 '{exact}'`")),
            "{foreign}"
        );
        let shared = denied(Path::new("/etc/rustbgpd-absent.toml"));
        assert!(!shared.contains("chown"), "{shared}");
        assert!(shared.contains("a directory of its own"), "{shared}");
        let full = name_write_failure(&link, &io::Error::from_raw_os_error(libc::ENOSPC));
        assert!(!full.to_string().contains("directory"), "{full}");
    }

    /// The confirm check already gives no command for a directory of another
    /// user, because it can be a shared one (`unsafe_directory`).
    #[test]
    fn a_denied_write_never_gives_away_a_shared_directory() {
        let bad: Vec<_> = [
            "/usr/local/etc/absent.toml",
            "/var/lib/absent.toml",
            "/usr/lib/absent.toml",
        ]
        .iter()
        .map(|path| directory_advice(Path::new(path), 999, 999))
        .filter(|advice| advice.contains("sudo chown"))
        .collect();
        assert!(bad.is_empty(), "{bad:#?}");
    }

    #[test]
    fn atomic_persistence_preserves_symlinks_secrets_and_actionable_errors() {
        // Load-bearing breaks: renaming over a symlink or retaining a failed
        // stage loses the operator's target or leaks config secrets; unnamed
        // failures leave the operator unable to find the rejected destination.
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");
        write_atomic(&target, b"accepted").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"accepted");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let stage = stage_atomic(&target, b"candidate").unwrap();
        stage.discard();
        assert_eq!(fs::read(&target).unwrap(), b"accepted");
        assert!(!target.with_extension("toml.tmp").exists());

        let link = dir.path().join("config-link.toml");
        symlink(&target, &link).unwrap();
        write_atomic(&link, b"through-link").unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"through-link");

        let blocked = dir.path().join("blocked.toml");
        fs::create_dir(&blocked).unwrap();
        stage_atomic(&blocked, b"secret")
            .unwrap()
            .commit()
            .unwrap_err();
        assert!(!dir.path().join("blocked.toml.tmp").exists());
        assert!(blocked.is_dir());

        let missing = dir.path().join("missing").join("config.toml");
        let error = write_atomic(&missing, b"candidate")
            .unwrap_err()
            .to_string();
        assert!(error.contains(&format!("failed to write {}", missing.display())));
    }

    #[test]
    fn failed_payload_write_removes_the_partial_temp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");
        fs::write(&target, b"accepted").unwrap();
        FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(true));
        let result = write_atomic(&target, b"candidate");
        FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(false));
        assert!(matches!(result, Err(AtomicPublishError::NotPublished(_))));
        assert_eq!(fs::read(&target).unwrap(), b"accepted");
        assert!(!target.with_extension("toml.tmp").exists());
    }

    #[test]
    fn streaming_state_write_commits_or_removes_a_partial_stage() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("state.json");
        fs::write(&target, b"accepted").unwrap();

        let failed = write_state_atomic_with(&target, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("injected streaming write failure"))
        });
        assert!(matches!(failed, Err(AtomicPublishError::NotPublished(_))));
        assert_eq!(fs::read(&target).unwrap(), b"accepted");
        assert!(!target.with_extension("json.tmp").exists());

        write_state_atomic_with(&target, |file| file.write_all(b"streamed")).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"streamed");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!target.with_extension("json.tmp").exists());
    }

    #[test]
    fn staged_state_commit_and_cleanup_keep_the_original_parent() {
        for commit in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("state");
            let moved = root.path().join("retained");
            fs::create_dir(&path).unwrap();
            let stage = stage_target_at(
                File::open(&path).unwrap(),
                path.join("marker"),
                b"retained",
                true,
            )
            .unwrap();
            fs::rename(&path, &moved).unwrap();
            fs::create_dir(&path).unwrap();
            fs::write(path.join("marker.tmp"), b"unrelated").unwrap();
            if commit {
                stage.commit().unwrap();
            } else {
                stage.discard();
            }
            assert_eq!(fs::read(path.join("marker.tmp")).unwrap(), b"unrelated");
            assert!(!path.join("marker").exists());
            assert!(!moved.join("marker.tmp").exists());
            assert_eq!(moved.join("marker").exists(), commit);
            if commit {
                assert_eq!(fs::read(moved.join("marker")).unwrap(), b"retained");
            }
        }
    }

    /// The hint writer never takes the durable path: with the staged payload
    /// fsync faulted (the existing seam), the durable state writer fails and
    /// the hint writer still publishes. Its directory step is a no-op closure
    /// in place of `fsync_dir`.
    #[test]
    fn state_hint_skips_the_payload_fsync() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("marker");
        FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(true));
        let durable = write_state_atomic_with(&target, |file| file.write_all(b"durable\n"));
        let hint = write_state_hint(&target, b"hint\n");
        FAIL_STAGE_PAYLOAD_SYNC.with(|fail| fail.set(false));
        assert!(matches!(durable, Err(AtomicPublishError::NotPublished(_))));
        assert!(hint.is_ok(), "{hint:?}");
        assert_eq!(fs::read(&target).unwrap(), b"hint\n");
        assert!(!dir.path().join("marker.tmp").exists());
    }

    /// The hint writer is as symlink-safe as the durable one: a symlink at
    /// the final name is replaced, and one planted at the stage name is not
    /// written through.
    #[test]
    fn state_hint_never_writes_through_a_planted_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim");
        fs::write(&victim, b"untouched\n").unwrap();
        let target = dir.path().join("marker");

        symlink(&victim, &target).unwrap();
        write_state_hint(&target, b"1\n").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched\n");
        assert!(fs::symlink_metadata(&target).unwrap().is_file());

        symlink(&victim, dir.path().join("marker.tmp")).unwrap();
        assert!(write_state_hint(&target, b"2\n").is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"untouched\n");
        assert_eq!(fs::read(&target).unwrap(), b"1\n");
    }

    #[test]
    fn temp_inode_lock_serializes_same_target_but_not_different_targets() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.toml");
        let second = dir.path().join("second.toml");
        fs::write(&first, b"first").unwrap();
        fs::write(&second, b"second").unwrap();
        let stage = stage_atomic(&first, b"candidate-one").unwrap();
        let stage_path = stage.path().to_path_buf();
        let before = fs::metadata(&stage_path).unwrap();
        let bytes = fs::read(&stage_path).unwrap();
        let collision = stage_atomic(&first, b"must-not-truncate").unwrap_err();
        assert_eq!(collision.kind(), io::ErrorKind::WouldBlock);
        let after = fs::metadata(&stage_path).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        assert_eq!(fs::read(&stage_path).unwrap(), bytes);
        assert_eq!(fs::read(&first).unwrap(), b"first");
        let other = stage_atomic(&second, b"candidate-two").unwrap();
        other.discard();
        stage.discard();
        let retry = stage_atomic(&first, b"retry").unwrap();
        retry.discard();
    }

    #[test]
    fn stale_temp_is_clamped_before_payload_and_path_substitution_is_never_removed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");
        fs::write(&target, b"accepted").unwrap();
        let tmp = target.with_extension("toml.tmp");
        fs::write(&tmp, b"stale").unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).unwrap();
        let stage = stage_atomic(&target, b"candidate").unwrap();
        assert_eq!(
            fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read(&tmp).unwrap(), b"candidate");
        let owned = dir.path().join("owned-aside");
        fs::rename(&tmp, &owned).unwrap();
        fs::write(&tmp, b"replacement").unwrap();
        assert!(stage.commit().is_err());
        assert_eq!(fs::read(&tmp).unwrap(), b"replacement");
        assert_eq!(fs::read(&owned).unwrap(), b"candidate");

        fs::remove_file(&tmp).unwrap();
        fs::remove_file(&owned).unwrap();
        let stage = stage_atomic(&target, b"drop-candidate").unwrap();
        fs::rename(&tmp, &owned).unwrap();
        fs::write(&tmp, b"drop-replacement").unwrap();
        drop(stage);
        assert_eq!(fs::read(&tmp).unwrap(), b"drop-replacement");
    }

    #[test]
    fn post_rename_directory_fsync_failure_cannot_delete_successor_temp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");
        fs::write(&target, b"accepted").unwrap();
        let successor = target.with_extension("toml.tmp");
        let stage = stage_atomic(&target, b"candidate").unwrap();
        let error = stage
            .commit_with_dir_fsync(|_| {
                fs::write(&successor, b"successor")?;
                Err(io::Error::other("injected directory fsync failure"))
            })
            .unwrap_err();
        assert!(matches!(
            &error,
            AtomicPublishError::PublicationAmbiguous(_)
        ));
        let message = error.to_string();
        assert!(message.contains("post-rename directory fsync failed"));
        assert!(message.contains("injected directory fsync failure"));
        assert_eq!(fs::read(&target).unwrap(), b"candidate");
        assert_eq!(fs::read(&successor).unwrap(), b"successor");
    }

    #[test]
    fn failures_before_rename_are_typed_not_published_and_preserve_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");
        fs::write(&target, b"accepted").unwrap();
        let tmp = target.with_extension("toml.tmp");
        let stage = stage_atomic(&target, b"candidate").unwrap();
        let owned = dir.path().join("owned-aside");
        fs::rename(&tmp, &owned).unwrap();
        fs::write(&tmp, b"substitute").unwrap();

        assert!(matches!(
            stage.commit(),
            Err(AtomicPublishError::NotPublished(_))
        ));
        assert_eq!(fs::read(&target).unwrap(), b"accepted");
        assert_eq!(fs::read(&tmp).unwrap(), b"substitute");
        assert_eq!(fs::read(&owned).unwrap(), b"candidate");
    }
    #[test]
    fn retained_stage_file_identifies_durable_and_ambiguous_published_inode() {
        for durable in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("config.toml");
            fs::write(&target, b"accepted").unwrap();
            let stage = stage_atomic(&target, b"candidate").unwrap();
            let retained = stage.retained_file().unwrap();
            let outcome = if durable {
                stage.commit()
            } else {
                stage.commit_with_dir_fsync(|_| Err(io::Error::other("injected fsync failure")))
            };
            if durable {
                outcome.unwrap();
            } else {
                assert!(matches!(
                    outcome,
                    Err(AtomicPublishError::PublicationAmbiguous(_))
                ));
            }
            let alias = dir.path().join("published-alias");
            fs::hard_link(&target, &alias).unwrap();
            let replacement = dir.path().join("replacement");
            fs::write(&replacement, b"benign replacement").unwrap();
            fs::rename(&replacement, &target).unwrap();
            let retained = retained.metadata().unwrap();
            let published = fs::metadata(&alias).unwrap();
            let replaced = fs::metadata(&target).unwrap();
            assert_eq!(
                (retained.dev(), retained.ino()),
                (published.dev(), published.ino())
            );
            assert_ne!(
                (retained.dev(), retained.ino()),
                (replaced.dev(), replaced.ino())
            );
            assert_eq!(fs::read(alias).unwrap(), b"candidate");
        }
    }
}
