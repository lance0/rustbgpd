//! Descriptor-relative runtime-state directory authority shared by the
//! daemon and the bench/fuzz library target.

use std::fs::File;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use rustbgpd_mrt::WarmBundleDirectory;

/// Directory name beneath `runtime_state_dir` holding the warm checkpoint.
pub(crate) const WARM_BUNDLE_DIRECTORY: &str = "warm-bundle-v1";

/// Owner-verified runtime-state directory pinned for the daemon lifetime.
/// Marker and bundle publication are both descriptor-relative beneath this
/// authority, so replacing a pathname or planting a final symlink cannot
/// redirect shutdown state.
#[derive(Debug)]
pub(crate) struct PinnedRuntimeStateDirectory {
    pub(crate) file: File,
    pub(crate) display_path: PathBuf,
    pub(crate) real_path: PathBuf,
}

impl PinnedRuntimeStateDirectory {
    pub(crate) fn prepare(path: &Path) -> Result<Self, String> {
        use nix::fcntl::{OFlag, open};
        use nix::sys::stat::Mode;
        use nix::unistd::geteuid;

        // `dir/` and `dir/.` name the same entry as `dir`, but O_NOFOLLOW
        // would judge their final `.` and follow a symlink at `dir`. Pin the
        // spelling without them, so a symlinked directory is refused however
        // it is written. A final `..` cannot be judged that way at all.
        let Some(normalized) = rustbgpd_api::credential_file::runtime_state_dir_path(path) else {
            return Err(format!(
                "runtime-state directory {} must name a directory, not end in `..`",
                path.display()
            ));
        };
        let path = normalized.as_path();
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder.create(path).map_err(|error| {
                    format!(
                        "failed to create runtime-state directory {}: {error}",
                        path.display()
                    )
                })?;
            }
            Err(error) => {
                return Err(format!(
                    "failed to inspect runtime-state directory {}: {error}",
                    path.display()
                ));
            }
        }
        let fd = open(
            path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|error| {
            format!(
                "failed to pin runtime-state directory {}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(error as i32)
            )
        })?;
        let file = File::from(fd);
        let metadata = file.metadata().map_err(|error| {
            format!(
                "failed to validate runtime-state directory {}: {error}",
                path.display()
            )
        })?;
        if !rustbgpd_api::credential_file::runtime_state_dir_accepted(&metadata, geteuid().as_raw())
        {
            return Err(format!(
                "runtime-state directory {} has unsafe type, owner, or mode (is_dir={}, uid={}, expected_uid={}, mode={:o}); {}",
                path.display(),
                metadata.is_dir(),
                metadata.uid(),
                geteuid().as_raw(),
                metadata.mode() & 0o7777,
                if metadata.is_dir()
                    && metadata.uid() == geteuid().as_raw()
                    && metadata.mode() & 0o1000 == 0
                {
                    "for a private directory, run chmod go-w on it"
                } else {
                    "use a private directory owned by the daemon user"
                }
            ));
        }
        verify_runtime_state_ancestors(
            "runtime-state directory",
            path,
            &file,
            geteuid().as_raw(),
            nix::unistd::getegid().as_raw(),
        )?;
        let real_path = std::fs::canonicalize(path).map_err(|error| error.to_string())?;
        let resolved = std::fs::metadata(&real_path).map_err(|error| error.to_string())?;
        if (metadata.dev(), metadata.ino()) != (resolved.dev(), resolved.ino()) {
            return Err(
                "runtime-state directory changed while resolving its durable identity".to_string(),
            );
        }
        Ok(Self {
            file,
            display_path: path.to_path_buf(),
            real_path,
        })
    }

    pub(crate) fn prepare_warm_bundle(&self) -> Result<WarmBundleDirectory, String> {
        use nix::errno::Errno;
        use nix::sys::stat::{Mode, mkdirat};

        match mkdirat(
            &self.file,
            WARM_BUNDLE_DIRECTORY,
            Mode::from_bits_truncate(0o700),
        ) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(error) => {
                return Err(format!(
                    "failed to create warm checkpoint directory {}: {}",
                    self.display_path.join(WARM_BUNDLE_DIRECTORY).display(),
                    std::io::Error::from_raw_os_error(error as i32)
                ));
            }
        }
        WarmBundleDirectory::open_at(&self.file, &self.display_path, WARM_BUNDLE_DIRECTORY)
            .map_err(|error| error.to_string())
    }
}

/// Open a direct child through its retained parent; final symlinks are refused.
pub(crate) fn open_state_child_directory(
    parent: &File,
    name: &std::ffi::OsStr,
    create: bool,
) -> std::io::Result<File> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::{Mode, mkdirat};
    if create {
        match mkdirat(parent, name, Mode::from_bits_truncate(0o700)) {
            Ok(()) | Err(nix::errno::Errno::EEXIST) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let directory = File::from(
        openat(
            parent,
            name,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.uid() != nix::unistd::geteuid().as_raw() {
        return Err(std::io::Error::other(
            "unsafe runtime-state child directory owner or type",
        ));
    }
    Ok(directory)
}

/// Refuse a runtime-state directory reachable through a directory another
/// user could rewrite. Runtime writers use the retained descriptor; this
/// check also keeps durable recovery paths beneath trusted ancestors.
/// Every directory traversed is checked, sshd `StrictModes` style: those
/// along the path as written, and those physically above `pinned`, the
/// descriptor already opened for it. Walking `..` from the descriptor rather
/// than resolving the path again keeps the proof on the directory actually
/// used, even if a symlink in the path is swapped after the open. Each must
/// be owned by root or the daemon user, and must not be world-writable, or
/// writable by a group other than the daemon's, unless it has the sticky bit
/// (as `/tmp` does). The daemon's own group is trusted as it is for
/// credential files, so a `umask 002` user-private group stays usable.
fn verify_runtime_state_ancestors(
    role: &str,
    path: &Path,
    pinned: &File,
    daemon_user: u32,
    daemon_group: u32,
) -> Result<(), String> {
    use nix::fcntl::{OFlag, openat};
    use nix::sys::stat::Mode;

    let check = |metadata: &std::fs::Metadata, ancestor: &dyn std::fmt::Display| {
        use rustbgpd_api::credential_file::{
            RuntimeStateAncestorVerdict, judge_runtime_state_ancestor,
        };
        let mode = metadata.mode();
        match judge_runtime_state_ancestor(metadata, daemon_user, Some(daemon_group)) {
            RuntimeStateAncestorVerdict::Accepted => Ok(()),
            verdict => Err(format!(
                "{role} {} is reachable through {ancestor} (uid={}, mode={:o}), which a \
                 user other than root or the daemon user could replace; it must be owned by root \
                 or the daemon user and not writable by others unless sticky; {}",
                path.display(),
                metadata.uid(),
                mode & 0o7777,
                if verdict == RuntimeStateAncestorVerdict::ForeignOwner {
                    "correct the owner or choose another directory"
                } else {
                    "for a private directory, run chmod go-w on it"
                }
            )),
        }
    };

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("failed to resolve the current directory: {error}"))?
            .join(path)
    };
    // `ancestors()` of the directory itself start with the directory; skip
    // it, as the caller already holds it to the stricter owner-only rule.
    for ancestor in absolute.ancestors().skip(1) {
        let metadata = std::fs::metadata(ancestor).map_err(|error| {
            format!(
                "failed to inspect {} above {role} {}: {error}",
                ancestor.display(),
                path.display()
            )
        })?;
        check(&metadata, &ancestor.display())?;
    }
    let inspect_error = |error: std::io::Error| {
        format!(
            "failed to inspect the directories above {role} {}: {error}",
            path.display()
        )
    };
    let mut current = pinned.try_clone().map_err(inspect_error)?;
    let mut current_metadata = current.metadata().map_err(inspect_error)?;
    for level in 1_u32.. {
        // O_PATH needs only search permission, as the path walk above does.
        let parent = openat(
            &current,
            "..",
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|errno| inspect_error(errno.into()))?;
        let metadata = parent.metadata().map_err(inspect_error)?;
        // Only the root is its own parent.
        if (metadata.dev(), metadata.ino()) == (current_metadata.dev(), current_metadata.ino()) {
            break;
        }
        check(
            &metadata,
            &format_args!("the directory {level} level(s) above the opened directory"),
        )?;
        current = parent;
        current_metadata = metadata;
    }
    Ok(())
}

/// Hold the MRT output directory's ancestors to the runtime-state rule, so
/// no user other than root or the daemon user can swap the directory that
/// retention deletes from. `pinned` is the descriptor the dump is published
/// and pruned through.
pub(crate) fn verify_mrt_output_dir_ancestors(path: &Path, pinned: &File) -> std::io::Result<()> {
    verify_runtime_state_ancestors(
        "MRT output_dir",
        path,
        pinned,
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getegid().as_raw(),
    )
    .map_err(|error| std::io::Error::new(std::io::ErrorKind::PermissionDenied, error))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another user who owns a parent directory could swap the state directory,
    /// whatever its mode. Checking as another user makes the test's own
    /// directories the foreign ones.
    #[test]
    fn runtime_state_directory_below_another_users_directory_is_refused() {
        let user = nix::unistd::geteuid().as_raw();
        if user == 0 {
            // Root's directories are trusted by every daemon user.
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let state = base.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let pinned = File::open(&state).unwrap();
        let group = nix::unistd::getegid().as_raw();
        let check = |user| verify_runtime_state_ancestors("state", &state, &pinned, user, group);
        check(user).unwrap();
        let error = check(user + 1).unwrap_err();
        assert!(error.contains("correct the owner"), "{error}");
    }
}
