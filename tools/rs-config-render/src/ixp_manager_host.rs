use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub(crate) router_handle: String,
    pub(crate) runtime_state_dir: PathBuf,
    pub(crate) activation_state_dir: PathBuf,
    pub(crate) host_state_dir: PathBuf,
    pub(crate) rbgp_addr: String,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RenderBinding {
    pub(crate) router_handle: String,
    pub(crate) runtime_state_dir: PathBuf,
}
fn valid_handle(handle: &str) -> bool {
    (1..=128).contains(&handle.len())
        && handle
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
fn valid_path(path: &Path) -> bool {
    path.is_absolute()
        && path.to_str().is_some()
        && path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
}
fn valid_render(handle: &str, runtime: &Path) -> bool {
    valid_handle(handle) && valid_path(runtime) && runtime.file_name() == Some(handle.as_ref())
}
impl RenderBinding {
    pub fn new(router_handle: &str, runtime_state_dir: &Path) -> Result<Self, &'static str> {
        let binding = Self {
            router_handle: router_handle.to_owned(),
            runtime_state_dir: runtime_state_dir.to_owned(),
        };
        binding
            .valid()
            .then_some(binding)
            .ok_or("runtime state directory basename must equal valid router handle")
    }
    pub(crate) fn valid(&self) -> bool {
        valid_render(&self.router_handle, &self.runtime_state_dir)
    }
}
impl Binding {
    pub fn new(
        router_handle: &str,
        runtime: &Path,
        activation: &Path,
        host: &Path,
        rbgp_addr: &str,
    ) -> Result<Self, &'static str> {
        let binding = Self {
            router_handle: router_handle.to_owned(),
            runtime_state_dir: runtime.to_owned(),
            activation_state_dir: activation.to_owned(),
            host_state_dir: host.to_owned(),
            rbgp_addr: rbgp_addr.to_owned(),
        };
        binding
            .valid()
            .then_some(binding)
            .ok_or("invalid router host binding")
    }
    pub(crate) fn valid(&self) -> bool {
        valid_render(&self.router_handle, &self.runtime_state_dir)
            && valid_path(&self.activation_state_dir)
            && valid_path(&self.host_state_dir)
            && self.activation_state_dir == self.runtime_state_dir.join("activation")
            && self.rbgp_addr == format!("unix://{}/grpc.sock", self.runtime_state_dir.display())
    }
    pub fn render_binding(&self) -> RenderBinding {
        RenderBinding {
            router_handle: self.router_handle.clone(),
            runtime_state_dir: self.runtime_state_dir.clone(),
        }
    }
    pub fn rbgp_addr(&self) -> &str {
        &self.rbgp_addr
    }
}
#[cfg(unix)]
fn private_dir(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_dir() && metadata.permissions().mode() & 0o777 == 0o700
    })
}
#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Refused(&'static str),
    RecoveryRequired,
}
#[cfg(unix)]
mod unix {
    use super::{Binding, Error};
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;
    const FENCE: &str = "ixp-manager-host-fence.json";

    #[derive(Clone, Copy)]
    pub(crate) struct LockTexts {
        pub(crate) create: &'static str,
        pub(crate) open: &'static str,
        pub(crate) private: &'static str,
        pub(crate) busy: &'static str,
        pub(crate) failed: &'static str,
    }

    /// Open, validate, and exclusively lock one private mode-0600 state lock
    /// without ever creating through an existing path. A new file is created
    /// with `create_new`; an existing path is checked with `symlink_metadata`
    /// (so a symlink is refused and its target is never created), opened
    /// without creation, and the name is checked again against the opened file.
    pub(crate) fn lock_file(path: &Path, texts: &LockTexts) -> Result<File, &'static str> {
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let named = fs::symlink_metadata(path).map_err(|_| texts.private)?;
                if !named.file_type().is_file()
                    || named.nlink() != 1
                    || named.permissions().mode() & 0o777 != 0o600
                {
                    return Err(texts.private);
                }
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path)
                    .map_err(|_| texts.open)?;
                let opened = file.metadata().map_err(|_| texts.private)?;
                // Read the name again: it may have become a link to the same
                // file between the first check and the open.
                let renamed = fs::symlink_metadata(path).map_err(|_| texts.private)?;
                if !renamed.file_type().is_file()
                    || !opened.file_type().is_file()
                    || opened.nlink() != 1
                    || opened.permissions().mode() & 0o777 != 0o600
                    || (named.dev(), named.ino()) != (opened.dev(), opened.ino())
                    || (renamed.dev(), renamed.ino()) != (opened.dev(), opened.ino())
                {
                    return Err(texts.private);
                }
                file
            }
            Err(_) => return Err(texts.create),
        };
        file.try_lock().map_err(|error| match error {
            fs::TryLockError::WouldBlock => texts.busy,
            fs::TryLockError::Error(_) => texts.failed,
        })?;
        Ok(file)
    }

    const HOST_LOCK_PRIVATE: &str = "ixp-manager-host.lock is not a private mode-0600 regular file; fix its mode or remove it while no host command runs";
    const HOST_LOCK_TEXTS: LockTexts = LockTexts {
        create: "cannot create ixp-manager-host.lock; make the host-state directory mode 0700 and writable",
        open: "cannot open ixp-manager-host.lock; make the host-state directory mode 0700 and writable",
        private: HOST_LOCK_PRIVATE,
        busy: "another host command holds ixp-manager-host.lock; wait for it to finish",
        failed: "cannot lock ixp-manager-host.lock; remove it while no host command runs",
    };
    pub struct Guard(#[allow(dead_code)] File, Binding);
    fn sync_dir(path: &Path) -> Result<(), Error> {
        File::open(path)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Error::RecoveryRequired)
    }
    /// The host-state lock every fence write and clear happens under; held
    /// for the returned file's lifetime. Non-blocking: a second holder is
    /// refused.
    pub(crate) fn host_lock(state: &Path) -> Result<File, Error> {
        lock_file(&state.join("ixp-manager-host.lock"), &HOST_LOCK_TEXTS).map_err(Error::Refused)
    }
    /// True unless the fence file is proven absent; an unreadable fence counts
    /// as present so callers fail closed.
    pub(crate) fn fence_present(state: &Path) -> bool {
        !matches!(
            fs::symlink_metadata(state.join(FENCE)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }
    /// The fence's owner binding: `Ok(None)` when no fence exists, `Err` when
    /// one exists but is not a private, well-formed fence.
    pub(crate) fn read_fence(state: &Path) -> Result<Option<Binding>, Error> {
        let path = state.join(FENCE);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::RecoveryRequired),
        };
        if !metadata.file_type().is_file()
            || metadata.nlink() != 1
            || metadata.permissions().mode() & 0o777 != 0o600
            || !(1..=64 * 1024).contains(&metadata.len())
        {
            return Err(Error::RecoveryRequired);
        }
        let bytes =
            crate::activation::read_state_file(&path).map_err(|_| Error::RecoveryRequired)?;
        let binding: Binding =
            serde_json::from_slice(&bytes).map_err(|_| Error::RecoveryRequired)?;
        binding
            .valid()
            .then_some(Some(binding))
            .ok_or(Error::RecoveryRequired)
    }
    fn write_fence(state: &Path, binding: &Binding) -> Result<(), Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(state.join(FENCE))
            .map_err(|_| Error::RecoveryRequired)?;
        serde_json::to_writer_pretty(&mut file, binding).map_err(|_| Error::RecoveryRequired)?;
        file.write_all(b"\n")
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::RecoveryRequired)?;
        sync_dir(state)
    }
    impl Guard {
        pub fn claim_new(binding: &Binding) -> Result<Self, Error> {
            Self::claim(binding, false)
        }
        pub fn claim_existing(binding: &Binding) -> Result<Self, Error> {
            Self::claim(binding, true)
        }
        fn claim(binding: &Binding, existing: bool) -> Result<Self, Error> {
            if !binding.valid()
                || ![
                    &binding.runtime_state_dir,
                    &binding.activation_state_dir,
                    &binding.host_state_dir,
                ]
                .into_iter()
                .all(|path| {
                    super::private_dir(path) && fs::canonicalize(path).ok().as_deref() == Some(path)
                })
            {
                return Err(Error::Refused(
                    "host binding directories must be canonical mode-0700 directories; fix permissions and symlinks",
                ));
            }
            let lock = host_lock(&binding.host_state_dir)?;
            match (existing, read_fence(&binding.host_state_dir)?) {
                (false, None) => write_fence(&binding.host_state_dir, binding)?,
                (false, Some(_)) => return Err(Error::RecoveryRequired),
                (true, Some(owner)) if owner == *binding => {}
                (true, Some(_)) => {
                    return Err(Error::Refused(
                        "ixp-manager-host-fence.json belongs to another handle or host; resolve it under its own binding",
                    ));
                }
                (true, None) => {
                    return Err(Error::Refused("ixp-manager-host-fence.json is absent"));
                }
            }
            Ok(Self(lock, binding.clone()))
        }
        pub fn clear(&self) -> Result<(), Error> {
            let binding = &self.1;
            match read_fence(&binding.host_state_dir)? {
                Some(owner) if owner == *binding => {}
                Some(_) => {
                    return Err(Error::Refused(
                        "ixp-manager-host-fence.json belongs to another binding; cannot clear it",
                    ));
                }
                None => return Err(Error::RecoveryRequired),
            }
            fs::remove_file(binding.host_state_dir.join(FENCE))
                .map_err(|_| Error::RecoveryRequired)?;
            sync_dir(&binding.host_state_dir)
        }
        pub(crate) fn owns(&self, binding: &Binding) -> bool {
            self.1 == *binding
        }
    }
}
#[cfg(unix)]
pub use unix::Guard;
#[cfg(unix)]
pub(crate) use unix::{LockTexts, fence_present, host_lock, lock_file, read_fence};
