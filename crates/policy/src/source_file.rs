//! Descriptor-bound source reads and retained config-backup protection.

#[cfg(unix)]
use std::collections::{HashSet, VecDeque};
use std::fs::{File, Metadata};
use std::io;
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;

#[cfg(test)]
macro_rules! count {
    ($field:ident) => {
        WORK.with(|work| work.borrow_mut().$field += 1);
    };
}
#[cfg(not(test))]
macro_rules! count {
    ($field:ident) => {};
}

/// Maximum total entries inspected in a protected config directory, including dots.
pub const MAX_BACKUP_DIRECTORY_ENTRIES: usize = 4096;
#[cfg(unix)]
const MAX_PATH_COMPONENTS: usize = 4096;
/// Keep the newest eight superseded published config files protected.
#[cfg(unix)]
const MAX_SUPERSEDED_PUBLISHED_FILES: usize = 8;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileIdentity(u64, u64);

/// A recorded source file identity accepted by a candidate-source boundary.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceFileIdentity {
    #[cfg(unix)]
    inner: FileIdentity,
}

impl SourceFileIdentity {
    /// Capture the current file identity at `path`, if it can be inspected.
    #[must_use]
    pub fn capture(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            let metadata = std::fs::metadata(path).ok()?;
            Some(Self {
                inner: FileIdentity::of(&metadata),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }

    #[cfg(unix)]
    fn of_metadata(metadata: &Metadata) -> Self {
        Self {
            inner: FileIdentity::of(metadata),
        }
    }
}

#[cfg(unix)]
impl FileIdentity {
    #[cfg(unix)]
    fn of(metadata: &Metadata) -> Self {
        Self(metadata.dev(), metadata.ino())
    }
}

/// The resolved target and pinned parent belonging to accepted config bytes.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct SourceFileTarget {
    path: PathBuf,
    parent: Arc<File>,
    #[cfg(unix)]
    accepted_file: Arc<Mutex<Option<Arc<File>>>>,
    #[cfg(unix)]
    superseded: Arc<Mutex<VecDeque<Arc<File>>>>,
    #[cfg(unix)]
    identity: FileIdentity,
}

impl PartialEq for SourceFileTarget {
    fn eq(&self, other: &Self) -> bool {
        self.same_authority(other)
    }
}
impl Eq for SourceFileTarget {}

impl SourceFileTarget {
    fn same_authority(&self, other: &Self) -> bool {
        #[cfg(unix)]
        {
            self.path == other.path && self.identity == other.identity
        }
        #[cfg(not(unix))]
        {
            self.path == other.path
        }
    }

    /// Open a regular file and retain the parent authority of the same descriptor.
    ///
    /// # Errors
    /// Returns filesystem failures or a refusal if resolution changed before open.
    pub fn open(path: &Path) -> io::Result<(File, Self)> {
        let canonical = path.canonicalize()?;
        let expected = std::fs::metadata(&canonical)?;
        let (file, parent) = open_canonical(&canonical)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "config target is not a regular file",
            ));
        }
        if !same_file(&expected, &metadata) {
            return Err(denied());
        }
        let target = Self::from_parent(canonical, &parent)?;
        #[cfg(unix)]
        let target = Self {
            accepted_file: Arc::new(Mutex::new(Some(Arc::new(file.try_clone()?)))),
            ..target
        };
        Ok((file, target))
    }

    /// Retain an already pinned target, including a temporarily absent leaf.
    ///
    /// # Errors
    /// Returns filesystem failures or a refusal for a different parent authority.
    pub fn from_parent(path: PathBuf, parent: &File) -> io::Result<Self> {
        let directory = path.parent().ok_or_else(denied)?;
        let current = open_directory(directory)?;
        let metadata = parent.metadata()?;
        if !same_file(&metadata, &current.metadata()?) {
            return Err(denied());
        }
        Ok(Self {
            path,
            parent: Arc::new(parent.try_clone()?),
            #[cfg(unix)]
            accepted_file: Arc::new(Mutex::new(None)),
            #[cfg(unix)]
            superseded: Arc::new(Mutex::new(VecDeque::new())),
            #[cfg(unix)]
            identity: FileIdentity::of(&metadata),
        })
    }

    /// Retain a trusted config target without reading its contents.
    ///
    /// # Errors
    /// Returns filesystem failures or a refusal for an unresolved terminal symlink.
    pub fn resolve(path: &Path) -> io::Result<Self> {
        let target = resolve_or_missing(path)?;
        let parent = open_directory(target.parent().ok_or_else(denied)?)?;
        Self::from_parent(target, &parent)
    }

    /// Fork publication ownership for a newly derived accepted snapshot.
    #[must_use]
    pub fn fork(&self) -> Self {
        Self {
            path: self.path.clone(),
            parent: Arc::clone(&self.parent),
            #[cfg(unix)]
            identity: self.identity,
            #[cfg(unix)]
            accepted_file: Arc::new(Mutex::new(
                self.accepted_file
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            )),
            #[cfg(unix)]
            superseded: Arc::clone(&self.superseded),
        }
    }

    /// Bind this snapshot to the exact descriptor whose bytes were published.
    /// Other generations retain their independently forked authority.
    pub fn record_published_file(&self, file: File) {
        #[cfg(unix)]
        {
            let mut accepted = self
                .accepted_file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(previous) = accepted.as_ref()
                && !same_open_file(previous, &file)
            {
                let mut superseded = self
                    .superseded
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                remember_superseded(&mut superseded, Arc::clone(previous));
            }
            *accepted = Some(Arc::new(file));
        }
        #[cfg(not(unix))]
        let _ = file;
    }

    /// Carry the prior generation's protected history into this accepted
    /// target, adding its accepted file when the reload opened a different one.
    pub fn inherit_superseded_from(&self, prior: &Self) {
        #[cfg(unix)]
        {
            let prior_history: Vec<_> = prior
                .superseded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .cloned()
                .collect();
            let prior_accepted = prior
                .accepted_file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let current = self
                .accepted_file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let mut superseded = self
                .superseded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for file in prior_history {
                remember_superseded(&mut superseded, file);
            }
            if let Some(file) = prior_accepted
                && !current
                    .as_ref()
                    .is_some_and(|current| same_open_file(current, &file))
            {
                remember_superseded(&mut superseded, file);
            }
        }
        #[cfg(not(unix))]
        let _ = prior;
    }

    /// The accepted physical config target.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Check the retained physical target still has its accepted parent authority.
    ///
    /// # Errors
    /// Refuses changed, unlinked, or unsafe authority without exposing target paths.
    pub fn verify_target(&self) -> io::Result<()> {
        // Use the accepted physical target, independent of a retargeted or
        // removed launch symlink. Missing accepted leaves fail closed.
        count!(fixed_stats);
        let actual = std::fs::metadata(&self.path)?;
        if self.path.canonicalize()? != self.path || !actual.is_file() {
            return Err(denied());
        }
        #[cfg(unix)]
        if let Some(file) = &*self
            .accepted_file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            count!(fixed_stats);
            if !same_file(&actual, &file.metadata()?) {
                return Err(denied());
            }
        }
        let current = open_directory(self.path.parent().ok_or_else(denied)?)?;
        if !same_file(&self.parent.metadata()?, &current.metadata()?) {
            return Err(denied());
        }
        Ok(())
    }
}

fn resolve_or_missing(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(target) => Ok(target),
        Err(error) => {
            if error.kind() != io::ErrorKind::NotFound
                || path
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
            {
                return Err(denied());
            }
            Ok(path
                .parent()
                .ok_or_else(denied)?
                .canonicalize()?
                .join(path.file_name().ok_or_else(denied)?))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirectoryStamp {
    #[cfg(unix)]
    identity: FileIdentity,
    #[cfg(unix)]
    times: (i64, i64, i64, i64),
}
impl DirectoryStamp {
    fn of(metadata: &Metadata) -> Self {
        #[cfg(not(unix))]
        let _ = metadata;
        Self {
            #[cfg(unix)]
            identity: FileIdentity::of(metadata),
            #[cfg(unix)]
            times: (
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
        }
    }
}

#[derive(Debug)]
struct BackupSnapshot {
    #[cfg(unix)]
    target: SourceFileTarget,
    directory: Arc<File>,
    stamp: DirectoryStamp,
    #[cfg(unix)]
    accepted_file: Option<Arc<File>>,
    #[cfg(unix)]
    identities: HashSet<FileIdentity>,
    #[cfg(unix)]
    superseded_files: Vec<Arc<File>>,
}
impl BackupSnapshot {
    fn check(&self) -> io::Result<()> {
        count!(directory_checks);
        #[cfg(unix)]
        if self.accepted_file.is_some() {
            self.target.verify_target()?;
        }
        if DirectoryStamp::of(&self.directory.metadata()?) != self.stamp {
            return Err(denied());
        }
        Ok(())
    }
}

/// Files forbidden as policy inputs, including retained config-backup aliases.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct SourceFileProtection {
    pub files: Vec<PathBuf>,
    pub config_file: Option<PathBuf>,
    backups: Option<Arc<BackupSnapshot>>,
    protected_identities: Vec<(PathBuf, SourceFileIdentity)>,
    confined: bool,
}

impl SourceFileProtection {
    /// Set protected files and the resolved config-backup prefix without I/O.
    #[must_use]
    pub fn new(files: Vec<PathBuf>, config_file: Option<PathBuf>) -> Self {
        Self {
            files,
            config_file,
            backups: None,
            protected_identities: Vec::new(),
            confined: false,
        }
    }

    /// Attach identities recorded when protected paths were accepted.
    #[must_use]
    pub fn with_protected_identities(
        mut self,
        identities: Vec<(PathBuf, SourceFileIdentity)>,
    ) -> Self {
        self.protected_identities = identities;
        self
    }

    /// Read every source through the `O_NOFOLLOW` descriptor walk, even with
    /// no protected file: confined callers pass paths they already resolved
    /// and checked, so a symlink swapped in afterwards must be refused.
    #[must_use]
    pub fn confined(self) -> Self {
        Self {
            confined: true,
            ..self
        }
    }

    /// Collect one bounded backup inventory for an entire candidate load.
    ///
    /// # Errors
    /// Refuses overflow, directory mutation, unsafe entries, and unavailable authority.
    pub fn snapshot(self, target: Option<&SourceFileTarget>) -> io::Result<Self> {
        #[cfg(unix)]
        let mut self_ = self;
        #[cfg(unix)]
        if let Some(target) = target {
            count!(directory_checks);
            let stamp = DirectoryStamp::of(&target.parent.metadata()?);
            let snapshot = self_.inventory(target, stamp).map_err(|error| {
                // A refusal concurrent with a directory change is retryable.
                match target.parent.metadata() {
                    Ok(metadata) if DirectoryStamp::of(&metadata) == stamp => error,
                    _ => changed(),
                }
            })?;
            self_.backups = Some(Arc::new(snapshot));
        }
        #[cfg(not(unix))]
        if target.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "protected config authority requires Unix",
            ));
        }
        #[cfg(unix)]
        {
            Ok(self_)
        }
        #[cfg(not(unix))]
        {
            Ok(self)
        }
    }

    #[cfg(unix)]
    fn inventory(
        &self,
        target: &SourceFileTarget,
        stamp: DirectoryStamp,
    ) -> io::Result<BackupSnapshot> {
        use nix::fcntl::OFlag;
        use nix::sys::stat::Mode;
        use std::os::unix::ffi::OsStrExt;
        count!(directory_opens);
        let mut directory = nix::dir::Dir::openat(
            &*target.parent,
            ".",
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(errno)?;
        let mut identities = HashSet::new();
        let mut entries = directory.iter();
        for index in 0..=MAX_BACKUP_DIRECTORY_ENTRIES {
            count!(enumeration_probes);
            let Some(entry) = entries.next() else {
                break;
            };
            let entry = entry.map_err(errno)?;
            count!(entries);
            if index == MAX_BACKUP_DIRECTORY_ENTRIES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "protected config directory exceeds 4096 entries",
                ));
            }
            let name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes());
            let candidate = target.path.parent().ok_or_else(denied)?.join(name);
            if !self.is_backup_path(&candidate) {
                continue;
            }
            // Identity needs no read permission on the backup itself.
            count!(backup_stats);
            let stat = nix::sys::stat::fstatat(
                &*target.parent,
                name,
                nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
            )
            .map_err(errno)?;
            if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(denied());
            }
            #[allow(
                clippy::unnecessary_cast,
                reason = "dev_t and ino_t are narrower than u64 on some Unix targets"
            )]
            let identity = FileIdentity(stat.st_dev as u64, stat.st_ino as u64);
            if identities.insert(identity) {
                count!(retained_identities);
            }
        }
        let snapshot = BackupSnapshot {
            target: target.fork(),
            directory: Arc::clone(&target.parent),
            stamp,
            accepted_file: target
                .accepted_file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            identities,
            superseded_files: target
                .superseded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .cloned()
                .collect(),
        };
        snapshot.check()?;
        Ok(snapshot)
    }

    /// Whether the protected config directory changed after the inventory, which
    /// makes a refusal during the load retryable rather than final.
    #[must_use]
    pub fn inventory_changed(&self) -> bool {
        self.backups.as_ref().is_some_and(|backups| {
            backups.directory.metadata().map_or(true, |metadata| {
                DirectoryStamp::of(&metadata) != backups.stamp
            })
        })
    }

    /// Whether descriptor-level protection is required.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.confined
            || !self.files.is_empty()
            || self.config_file.is_some()
            || self.backups.is_some()
    }

    /// Check fixed names and the accepted config backup prefix.
    #[must_use]
    pub fn protects_path(&self, path: &Path) -> bool {
        self.files.iter().any(|file| file == path) || self.is_backup_path(path)
    }

    fn is_backup_path(&self, path: &Path) -> bool {
        self.config_file.as_ref().is_some_and(|config| {
            config.parent() == path.parent()
                && config
                    .file_name()
                    .zip(path.file_name())
                    .is_some_and(|(config, name)| {
                        let mut prefix = config.as_encoded_bytes().to_vec();
                        prefix.extend_from_slice(b".unconfirmed-");
                        name.as_encoded_bytes().starts_with(&prefix)
                    })
        })
    }

    pub(crate) fn check_opened(&self, path: &Path, metadata: &Metadata) -> io::Result<()> {
        self.check_directory()?;
        if self.protects_path(path) {
            return Err(denied());
        }
        #[cfg(unix)]
        {
            let identity = SourceFileIdentity::of_metadata(metadata);
            if self
                .protected_identities
                .iter()
                .any(|(_, recorded)| *recorded == identity)
            {
                return Err(denied());
            }
            if let Some(backups) = &self.backups {
                if backups.identities.contains(&FileIdentity::of(metadata)) {
                    return Err(denied());
                }
                for file in &backups.superseded_files {
                    count!(fixed_stats);
                    if same_file(metadata, &file.metadata()?) {
                        return Err(denied());
                    }
                }
                if let Some(file) = &backups.accepted_file {
                    count!(fixed_stats);
                    if same_file(metadata, &file.metadata()?) {
                        return Err(denied());
                    }
                }
            }
            for protected in &self.files {
                count!(fixed_stats);
                match std::fs::metadata(protected) {
                    Ok(other) if same_file(metadata, &other) => return Err(denied()),
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error)
                        if (error.kind() == io::ErrorKind::PermissionDenied
                            || error.raw_os_error() == Some(libc::ENOTDIR))
                            && metadata.nlink() == 1
                            && self
                                .protected_identities
                                .iter()
                                .any(|(path, _)| path == protected) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        #[cfg(not(unix))]
        let _ = metadata;
        Ok(())
    }

    pub(crate) fn check_directory(&self) -> io::Result<()> {
        if let Some(backups) = &self.backups {
            backups.check()?;
        }
        Ok(())
    }

    pub(crate) fn open_checked(path: &Path, expected: &Metadata) -> io::Result<(File, Metadata)> {
        #[cfg(unix)]
        let (file, _) = open_canonical(path)?;
        #[cfg(not(unix))]
        let file = File::open(path)?;
        let actual = file.metadata()?;
        count!(source_stats);
        if !same_file(expected, &actual) {
            return Err(denied());
        }
        Ok((file, actual))
    }
}

/// The protected config directory changed during a load; retrying can succeed.
#[cfg(unix)]
fn changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::ResourceBusy,
        "protected config directory changed during the load",
    )
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "is not an admissible policy source",
    )
}

#[cfg(unix)]
fn errno(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

#[cfg(unix)]
fn same_open_file(left: &File, right: &File) -> bool {
    left.metadata()
        .ok()
        .zip(right.metadata().ok())
        .is_some_and(|(left, right)| same_file(&left, &right))
}

#[cfg(unix)]
fn remember_superseded(history: &mut VecDeque<Arc<File>>, file: Arc<File>) {
    if let Some(index) = history
        .iter()
        .position(|existing| same_open_file(existing, &file))
    {
        history.remove(index);
    }
    if history.len() == MAX_SUPERSEDED_PUBLISHED_FILES {
        history.pop_front();
    }
    history.push_back(file);
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    #[cfg(unix)]
    {
        FileIdentity::of(left) == FileIdentity::of(right)
    }
    #[cfg(not(unix))]
    {
        let _ = (left, right);
        true
    }
}

/// Walked directories only serve as `openat` bases and `fstat` targets, which
/// need search permission; `O_PATH` does not also require read permission.
#[cfg(unix)]
fn directory_walk_flags() -> nix::fcntl::OFlag {
    use nix::fcntl::OFlag;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let access = OFlag::O_PATH;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let access = OFlag::O_RDONLY;
    access | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

#[cfg(unix)]
fn open_directory(path: &Path) -> io::Result<File> {
    use nix::fcntl::{open, openat};
    use nix::sys::stat::Mode;
    let components: Vec<_> = path
        .components()
        .take(MAX_PATH_COMPONENTS + 1)
        .inspect(|_| {
            count!(component_inspections);
        })
        .collect();
    if !path.is_absolute() || components.len() > MAX_PATH_COMPONENTS {
        return Err(denied());
    }
    count!(directory_opens);
    let mut directory =
        File::from(open("/", directory_walk_flags(), Mode::empty()).map_err(errno)?);
    for component in components {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                count!(directory_opens);
                directory = File::from(
                    openat(&directory, name, directory_walk_flags(), Mode::empty())
                        .map_err(errno)?,
                );
            }
            _ => return Err(denied()),
        }
    }
    Ok(directory)
}

#[cfg(not(unix))]
fn open_directory(path: &Path) -> io::Result<File> {
    File::open(path)
}

fn open_canonical(path: &Path) -> io::Result<(File, File)> {
    let directory = open_directory(path.parent().ok_or_else(denied)?)?;
    #[cfg(unix)]
    let file = {
        use nix::fcntl::{OFlag, openat};
        use nix::sys::stat::Mode;
        count!(source_opens);
        File::from(
            openat(
                &directory,
                path.file_name().ok_or_else(denied)?,
                OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(errno)?,
        )
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    Ok((file, directory))
}

#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Work {
    pub enumeration_probes: usize,
    pub entries: usize,
    pub backup_stats: usize,
    pub retained_identities: usize,
    pub component_inspections: usize,
    pub directory_opens: usize,
    pub source_opens: usize,
    pub source_stats: usize,
    pub fixed_stats: usize,
    pub directory_checks: usize,
    pub reads: usize,
}
#[cfg(test)]
thread_local! { static WORK: std::cell::RefCell<Work> = std::cell::RefCell::new(Work::default()); }
#[cfg(test)]
pub(crate) fn take_work() -> Work {
    WORK.with(|work| std::mem::take(&mut *work.borrow_mut()))
}
pub(crate) fn mark_read() {
    count!(reads);
}
pub(crate) fn mark_stat() {
    count!(source_stats);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, SourceFileTarget, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().canonicalize().unwrap().join("config.toml");
        std::fs::write(&config, "accepted").unwrap();
        let (_, target) = SourceFileTarget::open(&config).unwrap();
        (dir, target, config)
    }

    #[test]
    fn normal_loader_preserves_static_in_root_symlinks() {
        let (dir, target, config) = fixture();
        let base = dir.path().canonicalize().unwrap();
        let source = base.join("safe.rpol");
        let link = base.join("input.rpol");
        std::fs::write(&source, "policy p { term t { accept } }\n").unwrap();
        std::os::unix::fs::symlink("safe.rpol", &link).unwrap();
        let protection = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        crate::rpol::RpolFile::load_protected(&link, &[base], 1024, &protection).unwrap();
    }

    /// Restores a directory's mode on drop so the tempdir can be removed.
    struct ModeGuard(PathBuf, u32);
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
        }
    }

    fn set_mode(path: &Path, mode: u32) -> ModeGuard {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        ModeGuard(path.to_path_buf(), 0o755)
    }

    #[test]
    fn search_only_config_ancestor_needs_no_read_permission() {
        let dir = tempfile::tempdir().unwrap();
        let ancestor = dir.path().canonicalize().unwrap().join("search-only");
        let parent = ancestor.join("etc");
        std::fs::create_dir_all(&parent).unwrap();
        let config = parent.join("config.toml");
        std::fs::write(&config, "accepted").unwrap();
        let _guard = set_mode(&ancestor, 0o311);
        if std::fs::read_dir(&ancestor).is_ok() {
            eprintln!("skipped: this process bypasses directory read permission");
            return;
        }
        let (_, target) = SourceFileTarget::open(&config).unwrap();
        target.verify_target().unwrap();
        SourceFileTarget::resolve(&config).unwrap();
        SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
    }

    #[test]
    fn backup_inventory_needs_no_read_permission_on_backups() {
        let (dir, target, config) = fixture();
        let backup = dir.path().join("config.toml.unconfirmed-root-only");
        let alias = dir.path().join("alias.rpol");
        std::fs::write(&backup, "secret").unwrap();
        std::fs::hard_link(&backup, &alias).unwrap();
        let _guard = set_mode(&backup, 0o000);
        if File::open(&backup).is_ok() {
            eprintln!("skipped: this process bypasses file read permission");
            return;
        }
        let protection = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        assert!(
            protection
                .check_opened(&alias, &std::fs::metadata(&alias).unwrap())
                .is_err()
        );
    }

    #[test]
    fn inventory_reports_a_later_directory_change() {
        let (dir, target, config) = fixture();
        let protection = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        assert!(!protection.inventory_changed());
        assert!(!SourceFileProtection::default().inventory_changed());
        std::fs::write(dir.path().join("persister-stage"), "x").unwrap();
        assert!(protection.inventory_changed());
    }

    #[cfg(unix)]
    #[test]
    fn renamed_protected_file_is_still_refused_by_identity() {
        let (dir, target, config) = fixture();
        let base = dir.path().canonicalize().unwrap();
        let secrets = base.join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        let credential = secrets.join("credential.key");
        std::fs::write(&credential, "secret").unwrap();
        let identity = SourceFileIdentity::capture(&credential).expect("identity");
        let protection = SourceFileProtection::new(vec![credential.clone()], Some(config))
            .with_protected_identities(vec![(credential.clone(), identity)])
            .snapshot(Some(&target))
            .unwrap();
        let renamed = secrets.join("renamed.key");
        std::fs::rename(&credential, &renamed).unwrap();
        assert!(
            protection
                .check_opened(&renamed, &std::fs::metadata(&renamed).unwrap())
                .is_err(),
            "renaming a protected file must not expose it"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_protected_path_does_not_block_unrelated_reads() {
        let (dir, target, config) = fixture();
        let base = dir.path().canonicalize().unwrap();
        let secrets = base.join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        let credential = secrets.join("credential.key");
        std::fs::write(&credential, "secret").unwrap();
        let source = base.join("safe.rpol");
        std::fs::write(&source, "safe").unwrap();
        let identity = SourceFileIdentity::capture(&credential).expect("identity");
        let protection = SourceFileProtection::new(vec![credential.clone()], Some(config))
            .with_protected_identities(vec![(credential.clone(), identity)])
            .snapshot(Some(&target))
            .unwrap();
        let _guard = set_mode(&secrets, 0o000);
        if std::fs::metadata(&credential).is_ok() {
            eprintln!("skipped: this process bypasses directory search permission");
            return;
        }
        protection
            .check_opened(&source, &std::fs::metadata(&source).unwrap())
            .expect("an unrelated source must stay readable");
    }

    #[cfg(unix)]
    #[test]
    fn renamed_superseded_config_is_refused_by_open_descriptor_without_identity() {
        let (dir, target, config) = fixture();
        let base = dir.path().canonicalize().unwrap();
        let moved = base.join("moved.rpol");
        std::fs::rename(&config, &moved).unwrap();
        std::fs::write(&config, "replacement").unwrap();
        let replacement = std::fs::File::open(&config).unwrap();
        target.record_published_file(replacement);
        let protection = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        assert!(
            protection
                .check_opened(&moved, &std::fs::metadata(&moved).unwrap())
                .is_err(),
            "the open superseded config descriptor must cover the renamed file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_config_path_without_recorded_identity_still_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let target_config = base.join("config.toml");
        std::fs::write(&target_config, "accepted").unwrap();
        let (_, target) = SourceFileTarget::open(&target_config).unwrap();
        let secrets = base.join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        let protected = secrets.join("config.toml");
        std::fs::write(&protected, "protected").unwrap();
        let source = base.join("safe.rpol");
        std::fs::write(&source, "safe").unwrap();
        let protection =
            SourceFileProtection::new(vec![protected.clone()], Some(protected.clone()))
                .snapshot(Some(&target))
                .unwrap();
        let _guard = set_mode(&secrets, 0o000);
        if std::fs::metadata(&protected).is_ok() {
            eprintln!("skipped: this process bypasses directory search permission");
            return;
        }
        assert!(
            protection
                .check_opened(&source, &std::fs::metadata(&source).unwrap())
                .is_err(),
            "an unreadable config path without identity must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_protected_path_refuses_a_hard_link_to_its_replacement() {
        let (dir, target, config) = fixture();
        let base = dir.path().canonicalize().unwrap();
        let secrets = base.join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        let admitted = base.join("admitted");
        std::fs::create_dir(&admitted).unwrap();
        let credential = secrets.join("credential.key");
        std::fs::write(&credential, "old secret").unwrap();
        let source = admitted.join("safe.rpol");
        std::fs::write(&source, "safe").unwrap();
        let identity = SourceFileIdentity::capture(&credential).expect("identity");
        let protection = SourceFileProtection::new(vec![credential.clone()], Some(config))
            .with_protected_identities(vec![(credential.clone(), identity)])
            .snapshot(Some(&target))
            .unwrap();
        let replacement = secrets.join("replacement");
        std::fs::write(&replacement, "replacement secret").unwrap();
        std::fs::rename(&replacement, &credential).unwrap();
        let alias = admitted.join("alias.rpol");
        std::fs::hard_link(&credential, &alias).unwrap();
        let _guard = set_mode(&secrets, 0o000);
        if std::fs::metadata(&credential).is_ok() {
            eprintln!("skipped: this process bypasses directory search permission");
            return;
        }
        assert!(
            protection
                .check_opened(&alias, &std::fs::metadata(&alias).unwrap())
                .is_err(),
            "a hard link to the replacement credential must stay refused"
        );
        protection
            .check_opened(&source, &std::fs::metadata(&source).unwrap())
            .expect("a single-link unrelated source must stay readable");
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_protected_path_without_a_recorded_identity_still_fails_closed() {
        let (dir, target, config) = fixture();
        let base = dir.path().canonicalize().unwrap();
        let secrets = base.join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        let credential = secrets.join("credential.key");
        std::fs::write(&credential, "secret").unwrap();
        let alias = base.join("alias.rpol");
        std::fs::hard_link(&credential, &alias).unwrap();
        let protection = SourceFileProtection::new(vec![credential.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        let _guard = set_mode(&secrets, 0o000);
        if std::fs::metadata(&credential).is_ok() {
            eprintln!("skipped: this process bypasses directory search permission");
            return;
        }
        assert!(
            protection
                .check_opened(&alias, &std::fs::metadata(&alias).unwrap())
                .is_err(),
            "without a recorded identity an unreadable protected path must fail closed"
        );
    }

    #[test]
    fn backup_inventory_refuses_aliases_but_allows_unrelated_hardlinks() {
        let (dir, target, config) = fixture();
        let backup = dir.path().join("config.toml.unconfirmed-old");
        let alias = dir.path().join("alias.rpol");
        let safe = dir.path().join("safe.rpol");
        let safe_alias = dir.path().join("safe-alias.rpol");
        std::fs::write(&backup, "secret").unwrap();
        std::fs::hard_link(&backup, &alias).unwrap();
        std::fs::write(&safe, "safe").unwrap();
        std::fs::hard_link(&safe, &safe_alias).unwrap();
        let protection = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        assert!(
            protection
                .check_opened(&alias, &std::fs::metadata(&alias).unwrap())
                .is_err()
        );
        assert!(
            protection
                .check_opened(&safe_alias, &std::fs::metadata(&safe_alias).unwrap())
                .is_ok()
        );
        assert!(
            SourceFileProtection::default()
                .check_opened(&alias, &std::fs::metadata(&alias).unwrap())
                .is_ok()
        );
    }

    #[test]
    fn published_history_keeps_the_newest_eight_files_open() {
        let (dir, target, config) = fixture();
        let initial = std::fs::metadata(&config).unwrap();
        let mut paths = Vec::new();
        for index in 0..MAX_SUPERSEDED_PUBLISHED_FILES + 2 {
            let path = dir.path().join(format!("published-{index}"));
            std::fs::write(&path, "published").unwrap();
            target.record_published_file(File::open(&path).unwrap());
            paths.push(path);
        }
        let held: Vec<_> = target
            .superseded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|file| file.metadata().unwrap())
            .collect();
        assert_eq!(held.len(), MAX_SUPERSEDED_PUBLISHED_FILES);
        assert!(!held.iter().any(|metadata| same_file(metadata, &initial)));
        let evicted = std::fs::metadata(&paths[0]).unwrap();
        assert!(!held.iter().any(|metadata| same_file(metadata, &evicted)));
        for path in &paths[1..=MAX_SUPERSEDED_PUBLISHED_FILES] {
            let metadata = std::fs::metadata(path).unwrap();
            assert!(
                held.iter().any(|held| same_file(held, &metadata)),
                "{} must stay held",
                path.display()
            );
        }
        let unlinked = paths[1].clone();
        let removed = std::fs::metadata(&unlinked).unwrap();
        std::fs::remove_file(&unlinked).unwrap();
        assert!(
            target
                .superseded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .any(|file| same_file(&file.metadata().unwrap(), &removed)),
            "the history must hold the open file after its path disappears"
        );
    }

    #[test]
    fn returned_file_moves_to_the_latest_history_position() {
        let (dir, target, _config) = fixture();
        let mut paths = Vec::new();
        for index in 0..MAX_SUPERSEDED_PUBLISHED_FILES {
            let path = dir.path().join(format!("published-{index}"));
            std::fs::write(&path, "published").unwrap();
            target.record_published_file(File::open(&path).unwrap());
            paths.push(path);
        }
        let returned = std::fs::metadata(&paths[0]).unwrap();
        target.record_published_file(File::open(&paths[0]).unwrap());
        let next = dir.path().join("next");
        std::fs::write(&next, "next").unwrap();
        target.record_published_file(File::open(&next).unwrap());
        let after_next = dir.path().join("after-next");
        std::fs::write(&after_next, "after-next").unwrap();
        target.record_published_file(File::open(&after_next).unwrap());
        let held: Vec<_> = target
            .superseded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|file| file.metadata().unwrap())
            .collect();
        assert!(
            held.iter().any(|metadata| same_file(metadata, &returned)),
            "a returning file must outlast entries replaced before its return"
        );
    }

    #[test]
    fn accepted_config_inode_survives_unlink() {
        let (dir, target, config) = fixture();
        let alias = dir.path().join("alias.rpol");
        std::fs::hard_link(&config, &alias).unwrap();
        std::fs::remove_file(&config).unwrap();
        assert!(
            SourceFileProtection::new(vec![config.clone()], Some(config))
                .snapshot(Some(&target))
                .is_err()
        );
    }

    #[test]
    fn backup_inventory_rechecks_preinventory_leaf_replacement() {
        let (dir, target, config) = fixture();
        target.verify_target().unwrap();
        let second = dir.path().join("second");
        let alias = dir.path().join("alias.rpol");
        std::fs::write(&second, "new accepted secret").unwrap();
        std::fs::rename(second, &config).unwrap();
        std::fs::hard_link(&config, &alias).unwrap();
        let third = dir.path().join("third");
        std::fs::write(&third, "external replacement").unwrap();
        std::fs::rename(third, &config).unwrap();
        assert!(
            SourceFileProtection::new(vec![config.clone()], Some(config))
                .snapshot(Some(&target))
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(alias).unwrap(),
            "new accepted secret"
        );
    }

    #[test]
    fn backup_inventory_detects_directory_mutation() {
        let (dir, target, config) = fixture();
        let protection = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        std::fs::write(dir.path().join("config.toml.unconfirmed-new"), "secret").unwrap();
        assert!(protection.check_directory().is_err());
    }

    #[test]
    fn protected_read_refuses_replaced_config_ancestor_without_rescanning() {
        let dir = tempfile::tempdir().unwrap();
        let ancestor = dir.path().canonicalize().unwrap().join("live");
        let parent = ancestor.join("nested");
        std::fs::create_dir_all(&parent).unwrap();
        let config = parent.join("config.toml");
        std::fs::write(&config, "accepted secret").unwrap();
        let (_, target) = SourceFileTarget::open(&config).unwrap();
        let replacement = dir.path().join("replacement");
        let next_parent = replacement.join("nested");
        std::fs::create_dir_all(&next_parent).unwrap();
        // Keep the accepted leaf identity unchanged to isolate its parent authority.
        std::fs::hard_link(&config, next_parent.join("config.toml")).unwrap();
        let backup = next_parent.join("config.toml.unconfirmed-copy");
        std::fs::copy(&config, &backup).unwrap();
        std::fs::hard_link(&backup, next_parent.join("alias.rpol")).unwrap();
        let protection = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        let before = DirectoryStamp::of(&target.parent.metadata().unwrap());
        std::fs::rename(&ancestor, dir.path().join("retired")).unwrap();
        std::fs::rename(replacement, &ancestor).unwrap();
        assert_eq!(
            DirectoryStamp::of(&target.parent.metadata().unwrap()),
            before
        );
        let alias = parent.join("alias.rpol");
        assert_eq!(std::fs::read(&alias).unwrap(), b"accepted secret");
        take_work();
        assert!(
            crate::datasets::read_regular_file_bounded_protected(&alias, 1024, &protection)
                .is_err()
        );
        let work = take_work();
        assert_eq!(work.enumeration_probes, 0);
        assert_eq!(work.entries, 0);
        assert_eq!(work.backup_stats, 0);
        assert_eq!(work.retained_identities, 0);
        let components = parent.components().count();
        assert_eq!(work.component_inspections, 2 * components);
        assert_eq!(work.directory_opens, 2 * components);
        assert_eq!(work.source_opens, 1);
        assert_eq!(work.source_stats, 2);
        assert_eq!(work.fixed_stats, 2);
        assert_eq!(work.directory_checks, 1);
        assert_eq!(work.reads, 0);
    }

    #[test]
    fn component_inspection_stops_at_limit_plus_probe() {
        let path = PathBuf::from(format!(
            "/{}",
            "absent-component/".repeat(MAX_PATH_COMPONENTS * 2)
        ));
        take_work();
        assert!(open_directory(&path).is_err());
        let work = take_work();
        assert_eq!(work.component_inspections, MAX_PATH_COMPONENTS + 1);
        assert_eq!(work.directory_opens, 0);
        assert_eq!(work.source_opens, 0);
        assert_eq!(work.source_stats, 0);
        assert_eq!(work.enumeration_probes, 0);
        assert_eq!(work.entries, 0);
        assert_eq!(work.backup_stats, 0);
        assert_eq!(work.retained_identities, 0);
        assert_eq!(work.fixed_stats, 0);
        assert_eq!(work.directory_checks, 0);
        assert_eq!(work.reads, 0);
    }

    #[test]
    fn backup_inventory_bounds_each_work_counter() {
        let (dir, target, config) = fixture();
        // Include the config plus dot entries in the total cap.
        for index in 0..MAX_BACKUP_DIRECTORY_ENTRIES - 3 {
            std::fs::write(
                dir.path().join(format!("config.toml.unconfirmed-{index}")),
                "x",
            )
            .unwrap();
        }
        take_work();
        let protection = SourceFileProtection::new(vec![config.clone()], Some(config.clone()))
            .snapshot(Some(&target))
            .unwrap();
        let work = take_work();
        assert_eq!(work.enumeration_probes, MAX_BACKUP_DIRECTORY_ENTRIES + 1);
        assert_eq!(work.entries, MAX_BACKUP_DIRECTORY_ENTRIES);
        assert_eq!(work.backup_stats, MAX_BACKUP_DIRECTORY_ENTRIES - 3);
        assert_eq!(work.retained_identities, MAX_BACKUP_DIRECTORY_ENTRIES - 3);
        assert_eq!(
            work.component_inspections,
            target.path.parent().unwrap().components().count()
        );
        assert_eq!(
            work.directory_opens,
            1 + target.path.parent().unwrap().components().count()
        );
        assert_eq!(work.source_opens, 0);
        assert_eq!(work.source_stats, 0);
        assert_eq!(work.fixed_stats, 2);
        assert_eq!(work.directory_checks, 2);
        assert_eq!(work.reads, 0);
        drop(protection);
        std::fs::write(dir.path().join("extra"), "x").unwrap();
        assert!(
            SourceFileProtection::new(vec![config.clone()], Some(config))
                .snapshot(Some(&target))
                .is_err()
        );
        let work = take_work();
        assert_eq!(work.enumeration_probes, MAX_BACKUP_DIRECTORY_ENTRIES + 1);
        assert_eq!(work.entries, MAX_BACKUP_DIRECTORY_ENTRIES + 1);
        assert!(work.backup_stats <= MAX_BACKUP_DIRECTORY_ENTRIES - 3);
        assert_eq!(work.retained_identities, work.backup_stats);
        assert_eq!(work.component_inspections, 0);
        assert_eq!(work.directory_opens, 1);
        assert_eq!(work.source_opens, 0);
        assert_eq!(work.source_stats, 0);
        assert_eq!(work.fixed_stats, 0);
        assert_eq!(work.directory_checks, 1);
        assert_eq!(work.reads, 0);
    }

    #[test]
    fn target_equality_and_inherited_history_follow_authority() {
        let (dir, target, config) = fixture();
        assert_eq!(target, target.clone());
        let mut other_path = target.clone();
        other_path.path = dir.path().join("elsewhere");
        assert_ne!(target, other_path);
        let mut other_id = target.clone();
        other_id.identity = FileIdentity(target.identity.0, target.identity.1.wrapping_add(1));
        assert_ne!(target, other_id);
        assert!(target.same_authority(&target.clone()));

        let prior = target.clone();
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, "new").unwrap();
        std::fs::rename(&replacement, &config).unwrap();
        let (_, current) = SourceFileTarget::open(&config).unwrap();
        current.inherit_superseded_from(&prior);
        let history: Vec<_> = current
            .superseded
            .lock()
            .unwrap()
            .iter()
            .map(|file| file.metadata().unwrap())
            .collect();
        let prior_meta = prior
            .accepted_file
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .metadata()
            .unwrap();
        assert!(history.iter().any(|held| same_file(held, &prior_meta)));
        assert!(!history.iter().any(|held| {
            same_file(
                held,
                &current
                    .accepted_file
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .metadata()
                    .unwrap(),
            )
        }));

        let same = current.fork();
        same.inherit_superseded_from(&current);
        let same_history = same.superseded.lock().unwrap();
        assert!(!same_history.iter().any(|held| {
            same_file(
                &held.metadata().unwrap(),
                &current
                    .accepted_file
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .metadata()
                    .unwrap(),
            )
        }));
    }

    #[test]
    fn resolve_or_missing_missing_leaf_and_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let missing = base.join("not-yet-present.toml");
        assert_eq!(resolve_or_missing(&missing).unwrap(), missing);
        let link = base.join("dangling");
        std::os::unix::fs::symlink(base.join("absent-target"), &link).unwrap();
        assert!(resolve_or_missing(&link).is_err());
    }

    #[test]
    fn verify_target_refuses_symlink_leaf_and_directory_leaf() {
        let (dir, mut target, config) = fixture();
        target.accepted_file = Arc::new(Mutex::new(None));
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, "other").unwrap();
        std::fs::remove_file(&config).unwrap();
        std::os::unix::fs::symlink(&replacement, &config).unwrap();
        assert!(target.verify_target().is_err());
        std::fs::remove_file(&config).unwrap();
        std::fs::create_dir(&config).unwrap();
        assert!(target.verify_target().is_err());
    }

    #[test]
    fn protection_activity_and_opened_file_checks_cover_each_branch() {
        let (dir, target, config) = fixture();
        assert!(!SourceFileProtection::default().is_active());
        assert!(
            SourceFileProtection {
                files: vec![config.clone()],
                ..Default::default()
            }
            .is_active()
        );
        assert!(
            SourceFileProtection {
                config_file: Some(config.clone()),
                ..Default::default()
            }
            .is_active()
        );
        assert!(SourceFileProtection::default().confined().is_active());
        let snapshot = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap();
        assert!(snapshot.is_active());

        let protected = dir.path().join("secret");
        std::fs::write(&protected, "secret").unwrap();
        let alias = dir.path().join("alias");
        std::fs::hard_link(&protected, &alias).unwrap();
        let protection = SourceFileProtection::new(vec![protected.clone()], None);
        assert!(
            protection
                .check_opened(&alias, &std::fs::metadata(&alias).unwrap())
                .is_err()
        );

        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "file").unwrap();
        let nested = blocker.join("child");
        let data = dir.path().join("data");
        std::fs::write(&data, "data").unwrap();
        let missing_branch = SourceFileProtection::new(vec![nested.clone()], None)
            .with_protected_identities(vec![(
                nested,
                SourceFileIdentity {
                    inner: FileIdentity(0, 0),
                },
            )]);
        assert!(
            missing_branch
                .check_opened(&data, &std::fs::metadata(&data).unwrap())
                .is_ok()
        );
    }

    #[test]
    fn open_flags_and_directory_component_bound_are_exact() {
        use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let real = base.join("real");
        std::fs::write(&real, "x").unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(open_canonical(&link).is_err());
        let (file, _) = open_canonical(&real).unwrap();
        let fd_flags = FdFlag::from_bits_truncate(fcntl(&file, FcntlArg::F_GETFD).unwrap());
        assert!(fd_flags.contains(FdFlag::FD_CLOEXEC));
        let flags = directory_walk_flags();
        assert!(flags.contains(OFlag::O_DIRECTORY));
        assert!(flags.contains(OFlag::O_NOFOLLOW));
        assert!(flags.contains(OFlag::O_CLOEXEC));

        let boundary = PathBuf::from(format!("/{}", "a/".repeat(MAX_PATH_COMPONENTS - 1)));
        assert_eq!(boundary.components().count(), MAX_PATH_COMPONENTS);
        let error = open_directory(&boundary).unwrap_err();
        assert_ne!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn same_open_file_and_work_markers_and_mode_guard() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, _target, config) = fixture();
        let a = File::open(&config).unwrap();
        let b = File::open(&config).unwrap();
        let other_path = dir.path().join("other");
        std::fs::write(&other_path, "other").unwrap();
        let c = File::open(&other_path).unwrap();
        assert!(same_open_file(&a, &b));
        assert!(!same_open_file(&a, &c));

        take_work();
        mark_read();
        mark_stat();
        let work = take_work();
        assert_eq!(work.reads, 1);
        assert_eq!(work.source_stats, 1);

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let guard = set_mode(dir.path(), 0o711);
        assert_eq!(
            std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o711
        );
        drop(guard);
        assert_eq!(
            std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[test]
    fn snapshot_preserves_inventory_error_kind_when_directory_unchanged() {
        let (dir, target, config) = fixture();
        let second = dir.path().join("second");
        let alias = dir.path().join("alias.rpol");
        std::fs::write(&second, "new accepted").unwrap();
        std::fs::rename(&second, &config).unwrap();
        std::fs::hard_link(&config, &alias).unwrap();
        let third = dir.path().join("third");
        std::fs::write(&third, "external").unwrap();
        std::fs::rename(&third, &config).unwrap();
        let error = SourceFileProtection::new(vec![config.clone()], Some(config))
            .snapshot(Some(&target))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
