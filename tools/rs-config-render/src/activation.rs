use std::ffi::OsString;
use std::fmt;
use std::path::Path;
use std::time::Duration;

use crate::Exit;
use crate::ixp_manager_host::Binding;

#[cfg(unix)]
pub(crate) fn open_state_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state path is not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
pub(crate) fn open_state_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

pub(crate) fn read_state_file(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut file = open_state_file(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[derive(Debug)]
pub struct Options<'a> {
    pub candidate: &'a Path,
    pub state_dir: &'a Path,
    pub checker: &'a Path,
    pub rbgp: &'a Path,
    pub rbgp_addr: &'a str,
    pub settle: Duration,
    pub initial: bool,
    pub activation_command: &'a Path,
    pub activation_args: &'a [OsString],
    pub binding: &'a Binding,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Activated,
    Noop,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Refused(&'static str),
    /// A published `current` generation fails verification; carries the
    /// underlying reason so the operator sees what is wrong.
    CurrentInvalid(&'static str),
    RolledBack,
    RecoveryRequired,
}

impl Error {
    pub const fn exit_code(&self) -> Exit {
        match self {
            Self::Refused(_) | Self::CurrentInvalid(_) => Exit::Refused,
            Self::RolledBack => Exit::RolledBack,
            Self::RecoveryRequired => Exit::ManualRecovery,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(reason) => formatter.write_str(reason),
            Self::CurrentInvalid(reason) => write!(
                formatter,
                "current generation is invalid ({reason}); re-point current or restore the generation under generations/"
            ),
            Self::RolledBack => {
                formatter.write_str("candidate not applied; prior generation restored")
            }
            Self::RecoveryRequired => {
                formatter.write_str("recovery required; inspect private activation state")
            }
        }
    }
}

#[cfg(not(unix))]
pub fn activate(_: &Options<'_>) -> Result<Status, Error> {
    Err(Error::Refused("activation is supported only on Unix"))
}

#[cfg(unix)]
mod unix {
    use super::{Error, Options, Status};
    use crate::ixp_manager_host::{self, Binding, Guard, LockTexts, RenderBinding};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write as _};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
    use std::path::{Component, Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    const RECEIPT: &str = "render-receipt.json";
    const ACTIVATION_RECEIPT: &str = "activation-receipt.json";
    const GENERATED: &str = "generated_files";
    const ROOT_KEYS: &[&str] = &[
        "input",
        "counts",
        "refusals",
        "host",
        GENERATED,
        "strict_check",
    ];
    /// Array-valued keys later renderers add together. Generations rendered
    /// before them stay valid activation, status, and rollback targets.
    const IRRDB_ROOT_KEYS: &[&str] = &["irrdb_disabled_clients", "warnings"];
    const COUNT_KEYS: &[&str] = &["clients", "prefixes", "origins"];
    const SKINS: &str = "route_server_skin_files";
    const MULTI: &str = "multi_address_clients";
    const MAX_DIFF_TOML_BYTES: usize = 4_194_299;
    const REFUSAL_KEYS: &[&str] = &["status", "active_ui_filters", SKINS, MULTI];
    const TREE_UNREADABLE: &str = "candidate tree is unreadable; re-render the candidate";
    const CANDIDATE_UNREADABLE: &str = "candidate file is unreadable; re-render the candidate";
    const POLICY_PATH: &str =
        "policy paths in config.toml must stay inside the generation; re-render the candidate";
    const STATE_PATH_UTF8: &str = "state directory path is not UTF-8; check --state-dir";
    const GEN_CONFIG_INVALID: &str =
        "generation config.toml is invalid; restore or re-render the generation";
    const STAGE_CREATE: &str = "cannot stage a generation under generations; check state directory permissions and free space";
    const STAGE_SYNC: &str =
        "cannot sync a staged generation under generations; check permissions and free space";
    const CURRENT_TEMP: &str = "cannot create the temporary current symlink; check state directory permissions and free space";
    const CURRENT_UNREADABLE: &str =
        "current generation symlink is unreadable; re-point current to a published generation";
    const CURRENT_SYMLINK: &str =
        "current must be a relative generations/<digest> symlink; re-point current";
    const CURRENT_TARGET_INVALID: &str =
        "current generation target is invalid; re-point current to generations/<digest>";
    const COMPARISON_STAGE: &str = "cannot stage a runtime comparison file in the state directory; check permissions and free space";
    const LOCK_PRIVATE: &str = "activation.lock is not a private mode-0600 regular file; fix its mode or remove it while no activation runs";
    const ACTIVATION_LOCK_TEXTS: LockTexts = LockTexts {
        create: "cannot create activation.lock; make the state directory mode 0700 and writable",
        open: LOCK_PRIVATE,
        private: LOCK_PRIVATE,
        busy: "another activation holds activation.lock; wait for it to finish",
        failed: "cannot lock activation.lock; remove it while no activation runs",
    };
    type AResult<T> = Result<T, Error>;

    pub(crate) struct Verified {
        pub(crate) digest: String,
        files: BTreeMap<String, String>,
        directories: Vec<String>,
        pub(crate) checker_version: String,
        pub(crate) config: Vec<u8>,
    }

    pub(crate) fn private(path: &Path, directory: bool, mode: u32) -> bool {
        fs::symlink_metadata(path).is_ok_and(|metadata| {
            let kind = metadata.file_type();
            let exact_kind = kind.is_dir() == directory
                && (directory || (kind.is_file() && metadata.nlink() == 1));
            exact_kind && metadata.permissions().mode() & 0o777 == mode
        })
    }

    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .fold(String::with_capacity(64), |mut output, byte| {
                write!(output, "{byte:02x}").expect("String writes cannot fail");
                output
            })
    }

    pub(crate) fn valid_digest(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    fn exact_keys(value: &Value, expected: &[&str]) -> bool {
        let Some(object) = value.as_object() else {
            return false;
        };
        object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key))
    }

    fn safe_relative(value: &str) -> bool {
        !value.is_empty()
            && Path::new(value)
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
    }

    fn walk(
        root: &Path,
        directory: &Path,
        files: &mut BTreeSet<String>,
        dirs: &mut BTreeSet<String>,
    ) -> AResult<()> {
        for entry in fs::read_dir(directory).map_err(|_| Error::Refused(TREE_UNREADABLE))? {
            let entry = entry.map_err(|_| Error::Refused(TREE_UNREADABLE))?;
            let path = entry.path();
            let relative = path.strip_prefix(root).map_err(|_| {
                Error::Refused(
                    "candidate path escapes the candidate directory; re-render the candidate",
                )
            })?;
            let name = relative
                .to_str()
                .ok_or(Error::Refused(
                    "candidate path is not UTF-8; re-render the candidate",
                ))?
                .replace('\\', "/");
            let metadata =
                fs::symlink_metadata(&path).map_err(|_| Error::Refused(TREE_UNREADABLE))?;
            if metadata.file_type().is_dir() && private(&path, true, 0o700) {
                dirs.insert(name);
                walk(root, &path, files, dirs)?;
            } else if metadata.file_type().is_file() && private(&path, false, 0o600) {
                files.insert(name);
            } else {
                return Err(Error::Refused(
                    "candidate entries must be mode-0600 regular files or mode-0700 directories; re-render the candidate",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn verify_candidate(root: &Path, binding: &Binding) -> AResult<Verified> {
        if !private(root, true, 0o700) || !private(&root.join(RECEIPT), false, 0o600) {
            return Err(Error::Refused(
                "candidate directory and render-receipt.json must be private regular paths; re-render the candidate",
            ));
        }
        let receipt_bytes = super::read_state_file(&root.join(RECEIPT)).map_err(|_| {
            Error::Refused("render-receipt.json is unreadable; re-render the candidate")
        })?;
        if receipt_bytes.len() > 1024 * 1024 {
            return Err(Error::Refused(
                "render-receipt.json is oversized; re-render the candidate",
            ));
        }
        let receipt: Value = serde_json::from_slice(&receipt_bytes).map_err(|_| {
            Error::Refused("render-receipt.json is invalid; re-render the candidate")
        })?;
        let irrdb_keys = receipt.as_object().is_some_and(|object| {
            IRRDB_ROOT_KEYS
                .iter()
                .all(|key| object.get(*key).is_some_and(Value::is_array))
        });
        let extended_root_keys = ROOT_KEYS
            .iter()
            .chain(IRRDB_ROOT_KEYS)
            .copied()
            .collect::<Vec<_>>();
        let root_keys: &[&str] = if irrdb_keys {
            &extended_root_keys
        } else {
            ROOT_KEYS
        };
        let clients = receipt["counts"]["clients"].as_u64();
        // Dataset counts of zero are only consistent when every client has
        // IRR filtering disabled: one entry per distinct VLAN interface.
        let all_irrdb_disabled = irrdb_keys
            && receipt["irrdb_disabled_clients"]
                .as_array()
                .is_some_and(|entries| {
                    entries
                        .iter()
                        .map(|entry| {
                            entry
                                .get("vlan_interface_id")?
                                .as_u64()
                                .filter(|id| *id > 0)
                        })
                        .collect::<Option<BTreeSet<_>>>()
                        .is_some_and(|ids| {
                            ids.len() == entries.len() && u64::try_from(ids.len()).ok() == clients
                        })
                });
        if !exact_keys(&receipt, root_keys)
            || !exact_keys(
                &receipt["input"],
                &["schema", "ixp_manager_version", "router_handle", "sha256"],
            )
            || !exact_keys(&receipt["counts"], COUNT_KEYS)
            || !exact_keys(&receipt["refusals"], REFUSAL_KEYS)
            || !exact_keys(&receipt["strict_check"], &["binary_version", "passed"])
            || !matches!(
                receipt["input"]["schema"].as_str(),
                Some(
                    "rustbgpd.ixp-manager.router-config/v1"
                        | "rustbgpd.ixp-manager.router-config/v2"
                )
            )
            || receipt["input"]["ixp_manager_version"]
                .as_str()
                .is_none_or(|v| !crate::ixp_manager::is_supported_ixp_version(v))
            || receipt["input"]["router_handle"]
                .as_str()
                .is_none_or(str::is_empty)
            || !receipt["input"]["sha256"]
                .as_str()
                .is_some_and(valid_digest)
            || clients.is_none_or(|count| count == 0)
            || COUNT_KEYS[1..].iter().any(|key| {
                receipt["counts"][key]
                    .as_u64()
                    .is_none_or(|count| count == 0 && !all_irrdb_disabled)
            })
            || receipt["refusals"]["status"] != "passed"
            || !REFUSAL_KEYS[1..]
                .iter()
                .all(|key| receipt["refusals"][key] == 0)
            || receipt["strict_check"]["passed"] != true
            || !receipt["strict_check"]["binary_version"]
                .as_str()
                .is_some_and(|value| value.starts_with("rustbgpd "))
        {
            return Err(Error::Refused(
                "render-receipt.json contract does not match; re-render the candidate",
            ));
        }
        let receipt_binding: RenderBinding = serde_json::from_value(receipt["host"].clone())
            .map_err(|_| {
                Error::Refused(
                    "render-receipt.json host binding is invalid; re-render the candidate for this handle",
                )
            })?;
        if receipt_binding != binding.render_binding()
            || receipt["input"]["router_handle"] != binding.router_handle
        {
            return Err(Error::Refused(
                "render-receipt.json host binding does not match; re-render the candidate for this handle",
            ));
        }
        let generated = receipt["generated_files"]
            .as_object()
            .ok_or(Error::Refused(
                "render-receipt.json file map is invalid; re-render the candidate",
            ))?;
        let mut expected_dirs = BTreeSet::new();
        let mut hashes = BTreeMap::new();
        for (name, value) in generated {
            let hash = value
                .as_str()
                .filter(|value| valid_digest(value))
                .ok_or(Error::Refused(
                    "render-receipt.json file hash is invalid; re-render the candidate",
                ))?;
            if !safe_relative(name) || name == RECEIPT {
                return Err(Error::Refused(
                    "render-receipt.json file path is unsafe; re-render the candidate",
                ));
            }
            let mut parent = Path::new(name).parent();
            while let Some(path) = parent.filter(|path| !path.as_os_str().is_empty()) {
                expected_dirs.insert(path.to_string_lossy().replace('\\', "/"));
                parent = path.parent();
            }
            hashes.insert(name.clone(), hash.to_owned());
        }
        if !hashes.contains_key("config.toml") || hashes.is_empty() {
            return Err(Error::Refused(
                "render-receipt.json omits config.toml; re-render the candidate",
            ));
        }
        let mut actual_files = BTreeSet::new();
        let mut actual_dirs = BTreeSet::new();
        walk(root, root, &mut actual_files, &mut actual_dirs)?;
        let mut expected_files = hashes.keys().cloned().collect::<BTreeSet<_>>();
        expected_files.insert(RECEIPT.to_owned());
        if actual_files != expected_files || actual_dirs != expected_dirs {
            return Err(Error::Refused(
                "candidate tree differs from render-receipt.json; re-render the candidate",
            ));
        }
        let mut identity = Sha256::new();
        let mut config = Vec::new();
        for (name, expected) in &hashes {
            let bytes = super::read_state_file(&root.join(name))
                .map_err(|_| Error::Refused(CANDIDATE_UNREADABLE))?;
            if digest(&bytes) != *expected {
                return Err(Error::Refused(
                    "candidate file hash mismatch; re-render the candidate",
                ));
            }
            identity.update(name.as_bytes());
            identity.update([0]);
            identity.update(expected.as_bytes());
            identity.update([0]);
            if name == "config.toml" {
                config = bytes;
            }
        }
        let config_text = std::str::from_utf8(&config)
            .map_err(|_| Error::Refused("config.toml is not UTF-8; re-render the candidate"))?;
        let parsed: toml::Value = toml::from_str(config_text)
            .map_err(|_| Error::Refused("config.toml is invalid TOML; re-render the candidate"))?;
        let global = parsed.get("global").and_then(toml::Value::as_table);
        let runtime = global
            .and_then(|global| global.get("runtime_state_dir"))
            .and_then(toml::Value::as_str);
        let uds = global
            .and_then(|global| global.get("telemetry"))
            .and_then(toml::Value::as_table)
            .and_then(|telemetry| telemetry.get("grpc_uds"))
            .and_then(toml::Value::as_table)
            .and_then(|uds| uds.get("path"))
            .and_then(toml::Value::as_str);
        if runtime != binding.runtime_state_dir.to_str()
            || uds != binding.runtime_state_dir.join("grpc.sock").to_str()
        {
            return Err(Error::Refused(
                "config.toml runtime binding does not match render-receipt.json; re-render the candidate for this handle",
            ));
        }
        let mut directories = actual_dirs.into_iter().collect::<Vec<_>>();
        directories.sort_by_key(|path| std::cmp::Reverse(Path::new(path).components().count()));
        Ok(Verified {
            digest: digest(&identity.finalize()),
            files: hashes,
            directories,
            checker_version: receipt["strict_check"]["binary_version"]
                .as_str()
                .expect("validated above")
                .to_owned(),
            config,
        })
    }

    fn create_private_dir(path: &Path) -> AResult<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|_| {
                Error::Refused(
                    "cannot create private state directory; make the state directory mode 0700 and writable",
                )
            })?;
        private(path, true, 0o700)
            .then_some(())
            .ok_or(Error::Refused(
                "state directories must be mode 0700; fix the state directory permissions",
            ))
    }

    pub(crate) fn state_lock(state: &Path) -> AResult<File> {
        ixp_manager_host::lock_file(&state.join("activation.lock"), &ACTIVATION_LOCK_TEXTS)
            .map_err(Error::Refused)
    }

    fn sync_dir(path: &Path) -> AResult<()> {
        File::open(path)
            .and_then(|file| file.sync_all())
            .map_err(|_| Error::RecoveryRequired)
    }

    struct Staging(Option<PathBuf>);

    impl Drop for Staging {
        fn drop(&mut self) {
            if let Some(path) = self.0.take() {
                let _ = fs::remove_dir_all(path);
            }
        }
    }

    pub(crate) struct Comparison(PathBuf);

    impl AsRef<Path> for Comparison {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Comparison {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    /// Publish the verified candidate as an immutable generation; the flag is
    /// true when this call created it (false when equal content already existed).
    fn copy_generation(
        candidate: &Path,
        state: &Path,
        verified: &Verified,
        binding: &Binding,
    ) -> AResult<(PathBuf, bool)> {
        let generations = state.join("generations");
        create_private_dir(&generations)?;
        let final_path = generations.join(&verified.digest);
        if final_path.exists() {
            let existing = verify_candidate(&final_path, binding)?;
            if existing.digest != verified.digest {
                return Err(Error::Refused(
                    "immutable generation content mismatch; remove the damaged generation directory under generations/",
                ));
            }
            sync_dir(&generations)?;
            return Ok((final_path, false));
        }
        let temporary = generations.join(unique_name(&format!(".{}", verified.digest)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&temporary)
            .map_err(|_| Error::Refused(STAGE_CREATE))?;
        let mut staging = Staging(Some(temporary.clone()));
        for name in verified
            .files
            .keys()
            .map(String::as_str)
            .chain(std::iter::once(RECEIPT))
        {
            let destination = temporary.join(name);
            if let Some(parent) = destination.parent() {
                create_private_dir(parent)?;
            }
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&destination)
                .map_err(|_| Error::Refused(STAGE_CREATE))?;
            output
                .write_all(
                    &super::read_state_file(&candidate.join(name))
                        .map_err(|_| Error::Refused(CANDIDATE_UNREADABLE))?,
                )
                .map_err(|_| Error::Refused(STAGE_CREATE))?;
            output.sync_all().map_err(|_| Error::Refused(STAGE_SYNC))?;
        }
        for directory in &verified.directories {
            sync_dir(&temporary.join(directory)).map_err(|_| Error::Refused(STAGE_SYNC))?;
        }
        sync_dir(&temporary).map_err(|_| Error::Refused(STAGE_SYNC))?;
        let staged = verify_candidate(&temporary, binding)?;
        if staged.digest != verified.digest {
            return Err(Error::Refused(
                "staged generation changed during copy under generations; retry when nothing else writes there",
            ));
        }
        fs::rename(&temporary, &final_path).map_err(|_| {
            Error::Refused(
                "cannot publish a generation under generations; check state directory permissions and free space",
            )
        })?;
        staging.0.take();
        sync_dir(&generations)?;
        Ok((final_path, true))
    }

    pub(crate) fn current_target(state: &Path, binding: &Binding) -> AResult<Option<String>> {
        let current = state.join("current");
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(Error::Refused(CURRENT_UNREADABLE));
            }
        };
        if !metadata.file_type().is_symlink() {
            return Err(Error::Refused(CURRENT_SYMLINK));
        }
        let target = fs::read_link(current).map_err(|_| Error::Refused(CURRENT_UNREADABLE))?;
        let text = target
            .to_str()
            .ok_or(Error::Refused(CURRENT_TARGET_INVALID))?;
        let parts = target.components().collect::<Vec<_>>();
        if parts.len() != 2
            || parts[0] != Component::Normal("generations".as_ref())
            || !matches!(parts[1], Component::Normal(_))
        {
            return Err(Error::Refused(CURRENT_SYMLINK));
        }
        let hash = text
            .strip_prefix("generations/")
            .ok_or(Error::Refused(CURRENT_TARGET_INVALID))?;
        if !valid_digest(hash) {
            return Err(Error::CurrentInvalid("target is not a generation digest"));
        }
        let verified = match verify_candidate(&state.join(&target), binding) {
            Ok(verified) => verified,
            // The part after the semicolon tells how to repair a candidate.
            Err(Error::Refused(reason)) => {
                return Err(Error::CurrentInvalid(
                    reason.split(';').next().unwrap_or(reason),
                ));
            }
            Err(error) => return Err(error),
        };
        if verified.digest != hash {
            return Err(Error::CurrentInvalid("content does not match its digest"));
        }
        Ok(Some(text.to_owned()))
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Publication {
        Durable,
        RenamedUnsynced,
        UnchangedError,
    }

    pub(crate) fn unique_name(prefix: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |value| value.as_nanos());
        format!("{prefix}.{}.{nanos}", std::process::id())
    }

    fn publish_current(state: &Path, target: &str) -> Publication {
        let temporary = state.join(unique_name(".current"));
        if symlink(target, &temporary).is_err() {
            return Publication::UnchangedError;
        }
        if fs::rename(&temporary, state.join("current")).is_err() {
            let _ = fs::remove_file(temporary);
            return Publication::UnchangedError;
        }
        if sync_dir(state).is_ok() {
            Publication::Durable
        } else {
            Publication::RenamedUnsynced
        }
    }

    fn inside_current(current: &Path, path: &toml::Value) -> AResult<toml::Value> {
        let relative = path
            .as_str()
            .filter(|value| safe_relative(value))
            .ok_or(Error::Refused(POLICY_PATH))?;
        Ok(toml::Value::String(
            current
                .join(relative)
                .to_str()
                .ok_or(Error::Refused(STATE_PATH_UTF8))?
                .to_owned(),
        ))
    }

    pub(crate) fn normalized_toml(config: &[u8], state: &Path) -> AResult<Vec<u8>> {
        let current = fs::canonicalize(state)
            .map_err(|_| Error::Refused("state directory path is invalid; check --state-dir"))?
            .join("current");
        current.to_str().ok_or(Error::Refused(STATE_PATH_UTF8))?;
        let input = std::str::from_utf8(config).map_err(|_| Error::Refused(GEN_CONFIG_INVALID))?;
        let mut document: toml::Value =
            toml::from_str(input).map_err(|_| Error::Refused(GEN_CONFIG_INVALID))?;
        if let Some(policy) = document
            .get_mut("policy")
            .and_then(toml::Value::as_table_mut)
        {
            for key in ["rpol_files", "rpol_roots"] {
                if let Some(paths) = policy.get_mut(key).and_then(toml::Value::as_array_mut) {
                    for path in paths {
                        *path = inside_current(&current, path)?;
                    }
                }
            }
            // The daemon loads gRPC candidates without a base directory, so
            // every relative dataset path must be rewritten like `rpol_files`.
            if let Some(datasets) = policy
                .get_mut("datasets")
                .and_then(toml::Value::as_table_mut)
            {
                for (_, dataset) in datasets.iter_mut() {
                    if let Some(path) = dataset.get_mut("path") {
                        *path = inside_current(&current, path)?;
                    }
                }
            }
        }
        let bytes = toml::to_string(&document)
            .map_err(|_| {
                Error::Refused(
                    "cannot normalize config.toml for runtime comparison; restore or re-render the generation",
                )
            })?
            .into_bytes();
        if bytes.len() > MAX_DIFF_TOML_BYTES {
            return Err(Error::Refused(
                "normalized config.toml exceeds rbgp diff request limit; reduce the rendered configuration",
            ));
        }
        Ok(bytes)
    }

    pub(crate) fn comparison_file(bytes: &[u8], state: &Path, label: &str) -> AResult<Comparison> {
        let path = state.join(unique_name(&format!(".compare-{label}")));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| Error::Refused(COMPARISON_STAGE))?;
        let comparison = Comparison(path);
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::Refused(COMPARISON_STAGE))?;
        Ok(comparison)
    }

    /// Output above this is not a page any probe here trusts.
    const MAX_OUTPUT_BYTES: u64 = 64 << 20;

    /// Read `pipe` to EOF (at most one byte past [`MAX_OUTPUT_BYTES`]) on its
    /// own thread, so a full pipe never stalls the child.
    fn drain(pipe: Option<impl Read + Send + 'static>) -> mpsc::Receiver<io::Result<Vec<u8>>> {
        let (sender, receiver) = mpsc::channel();
        match pipe {
            // A reader still blocked at the deadline stays parked
            // until whoever holds the pipe closes it; this process exits first.
            Some(pipe) => {
                thread::spawn(move || {
                    let mut bytes = Vec::new();
                    let read = pipe.take(MAX_OUTPUT_BYTES + 1).read_to_end(&mut bytes);
                    let _ = sender.send(read.map(|_| bytes));
                });
            }
            None => {
                let _ = sender.send(Ok(Vec::new()));
            }
        }
        receiver
    }

    /// The child's output, or `None` unless it exited and both pipes reached
    /// EOF by `deadline` within [`MAX_OUTPUT_BYTES`]. A descendant that
    /// inherited a pipe can hold it open long after the child exits, so EOF is
    /// bounded by the same deadline; a capped read is not EOF, so over-limit
    /// output is refused rather than parsed from its truncated prefix.
    fn wait_output(mut child: Child, deadline: Instant) -> Option<Output> {
        let stdout = drain(child.stdout.take());
        let stderr = drain(child.stderr.take());
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                Ok(None) | Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        };
        let collect = |pipe: mpsc::Receiver<io::Result<Vec<u8>>>| {
            pipe.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .ok()?
                .ok()
                .filter(|bytes| bytes.len() as u64 <= MAX_OUTPUT_BYTES)
        };
        Some(Output {
            status,
            stdout: collect(stdout)?,
            stderr: collect(stderr)?,
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Health {
        Reachable(bool),
        Unreachable,
        Invalid,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum RuntimeDiff {
        Equal,
        Different,
        Unknown,
    }

    pub(crate) fn health_probe(rbgp: &Path, rbgp_addr: &str, deadline: Instant) -> Health {
        let Ok(child) = Command::new(rbgp)
            .args(["--json", "--addr", rbgp_addr, "health"])
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
        else {
            return Health::Invalid;
        };
        let Some(output) = wait_output(child, deadline) else {
            return Health::Invalid;
        };
        if output.status.success() {
            return serde_json::from_slice::<Value>(&output.stdout)
                .ok()
                .and_then(|value| value.get("healthy")?.as_bool())
                .map_or(Health::Invalid, Health::Reachable);
        }
        let error = String::from_utf8_lossy(&output.stderr);
        if output.status.code() == Some(1)
            && (error.contains("cannot reach rustbgpd at ")
                || error.contains("daemon is not running or unreachable"))
        {
            Health::Unreachable
        } else {
            Health::Invalid
        }
    }

    pub(crate) fn runtime_diff(
        rbgp: &Path,
        rbgp_addr: &str,
        comparison: &Path,
        deadline: Instant,
    ) -> RuntimeDiff {
        let Ok(child) = Command::new(rbgp)
            .args(["--addr", rbgp_addr, "config", "diff"])
            .arg(comparison)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return RuntimeDiff::Unknown;
        };
        let Some(output) = wait_output(child, deadline) else {
            return RuntimeDiff::Unknown;
        };
        match output.status.code() {
            // `config diff` follows diff(1): 1 = changes present, 2 = error.
            Some(0) => RuntimeDiff::Equal,
            Some(1) => RuntimeDiff::Different,
            _ => RuntimeDiff::Unknown,
        }
    }

    pub(crate) fn equal_runtime(
        rbgp: &Path,
        rbgp_addr: &str,
        comparison: &Path,
        deadline: Instant,
    ) -> bool {
        runtime_diff(rbgp, rbgp_addr, comparison, deadline) == RuntimeDiff::Equal
    }

    /// The daemon's reload ledger from `rbgp metrics`: process identity, every
    /// `bgp_sighup_reload_outcomes_total` row, the
    /// `bgp_sighup_signals_coalesced_total` count when present, and whether any
    /// runtime-config settlement owner is registered. The daemon counts
    /// SIGHUP notifications it receives during a reload. Several signals can
    /// arrive as one notification. Each settled reload, including a follow-up,
    /// records its own outcome. A fenced reload stays registered. The daemon
    /// reads the candidate files only while registered.
    struct Reloads {
        process_start: f64,
        outcomes: BTreeMap<String, u64>,
        coalesced_signals: Option<u64>,
        settling: bool,
    }

    fn reloads(rbgp: &Path, rbgp_addr: &str, deadline: Instant) -> Option<Reloads> {
        let child = Command::new(rbgp)
            .args(["--addr", rbgp_addr, "metrics"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let output = wait_output(child, deadline)?;
        let bytes = output.stdout;
        if !output.status.success() {
            return None;
        }
        let mut process_start = None;
        let mut outcomes = BTreeMap::new();
        let mut coalesced_signals = None;
        let mut settling = false;
        for line in std::str::from_utf8(&bytes).ok()?.lines() {
            let Some((series, value)) = line.rsplit_once(' ') else {
                continue;
            };
            if series == "process_start_time_seconds" {
                process_start = Some(value.parse().ok()?);
            } else if let Some(outcome) = series
                .strip_prefix("bgp_sighup_reload_outcomes_total{outcome=\"")
                .and_then(|rest| rest.strip_suffix("\"}"))
            {
                outcomes.insert(outcome.to_owned(), value.parse().ok()?);
            } else if series == "bgp_sighup_signals_coalesced_total" {
                coalesced_signals = Some(value.parse().ok()?);
            } else if series.starts_with("bgp_runtime_config_settlement_active{") {
                settling |= value != "0";
            }
        }
        outcomes
            .contains_key("rejected_no_effect")
            .then_some(Reloads {
                process_start: process_start?,
                outcomes,
                coalesced_signals,
                settling,
            })
    }

    /// Whether, since `before`, the same daemon process recorded exactly one
    /// SIGHUP outcome, `rejected_no_effect`, and holds no settlement owner now.
    fn rejected_once_since(
        rbgp: &Path,
        rbgp_addr: &str,
        before: &Reloads,
        deadline: Instant,
    ) -> bool {
        let Some(after) = reloads(rbgp, rbgp_addr, deadline) else {
            return false;
        };
        let mut expected = before.outcomes.clone();
        *expected.entry("rejected_no_effect".to_owned()).or_default() += 1;
        !after.settling
            && after.process_start == before.process_start
            && after.outcomes == expected
            && after.coalesced_signals == before.coalesced_signals
    }

    /// Whether an unsettled attempt provably left the runtime untouched: the
    /// command never started, or the daemon's own terminal no-effect outcome
    /// for the one reload it observed since `before`. Callers ask again after
    /// re-pointing `current`: a reload that registers after that re-point
    /// reads the restored generation, and one registered before it is still
    /// visible.
    fn not_applied(
        attempt: Attempt,
        activation: Activation<'_>,
        before: Option<&Reloads>,
        deadline: Instant,
    ) -> bool {
        !attempt.ran
            || before.is_some_and(|before| {
                rejected_once_since(activation.rbgp, activation.rbgp_addr, before, deadline)
            })
    }

    fn settle(rbgp: &Path, rbgp_addr: &str, comparison: &Path, deadline: Instant) -> bool {
        loop {
            if health_probe(rbgp, rbgp_addr, deadline) == Health::Reachable(true)
                && equal_runtime(rbgp, rbgp_addr, comparison, deadline)
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    #[derive(Clone, Copy, Default)]
    struct Attempt {
        ran: bool,
        health_checked: bool,
        settled: bool,
    }

    /// The activation command, then the settlement test; everything a
    /// re-activation needs besides the generation itself.
    #[derive(Clone, Copy)]
    pub(crate) struct Activation<'a> {
        pub(crate) command: &'a Path,
        pub(crate) args: &'a [OsString],
        pub(crate) rbgp: &'a Path,
        pub(crate) rbgp_addr: &'a str,
        pub(crate) settle: Duration,
    }

    impl<'a> From<&Options<'a>> for Activation<'a> {
        fn from(options: &Options<'a>) -> Self {
            Self {
                command: options.activation_command,
                args: options.activation_args,
                rbgp: options.rbgp,
                rbgp_addr: options.rbgp_addr,
                settle: options.settle,
            }
        }
    }

    fn activate_and_settle(activation: Activation<'_>, comparison: &Path) -> Attempt {
        let deadline = Instant::now() + activation.settle;
        let Ok(child) = Command::new(activation.command)
            .args(activation.args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return Attempt::default();
        };
        if !wait_output(child, deadline).is_some_and(|output| output.status.success()) {
            return Attempt {
                ran: true,
                ..Attempt::default()
            };
        }
        Attempt {
            ran: true,
            health_checked: true,
            settled: settle(activation.rbgp, activation.rbgp_addr, comparison, deadline),
        }
    }

    #[derive(Clone, Copy, Default)]
    struct Phases {
        initial: bool,
        candidate_publication: Option<Publication>,
        rollback_publication: Option<Publication>,
        candidate: Attempt,
        rollback: Attempt,
        runtime_equal: bool,
    }

    struct TemporaryReceipt(Option<PathBuf>);

    impl Drop for TemporaryReceipt {
        fn drop(&mut self) {
            if let Some(path) = self.0.take() {
                let _ = fs::remove_file(path);
            }
        }
    }

    fn replace_receipt_with(
        state: &Path,
        bytes: &[u8],
        write: impl FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
    ) -> AResult<()> {
        let temporary = state.join(unique_name(&format!(".{ACTIVATION_RECEIPT}")));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| Error::RecoveryRequired)?;
        let mut cleanup = TemporaryReceipt(Some(temporary.clone()));
        write(&mut file, bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::RecoveryRequired)?;
        fs::rename(&temporary, state.join(ACTIVATION_RECEIPT))
            .map_err(|_| Error::RecoveryRequired)?;
        cleanup.0.take();
        sync_dir(state)
    }

    fn write_receipt(
        state: &Path,
        status: &str,
        candidate: &str,
        previous: Option<&str>,
        phases: Phases,
        checker_version: &str,
        binding: &Binding,
    ) -> AResult<()> {
        let receipt = json!({
            "schema": "rustbgpd.ixp-manager.activation/v1",
            "status": status,
            "candidate_sha256": candidate,
            "previous_generation": previous,
            "initial": phases.initial,
            "activation_runs": u8::from(phases.candidate.ran) + u8::from(phases.rollback.ran),
            "strict_check": {"passed": true, "binary_version": checker_version},
            "host": binding,
            "phases": {
                "candidate_link": {"published": phases.candidate_publication.is_some(), "durable": phases.candidate_publication == Some(Publication::Durable)},
                "candidate_activation_ran": phases.candidate.ran,
                "initial_unreachable_checked": phases.initial,
                "rollback_link": {"published": phases.rollback_publication.is_some(), "durable": phases.rollback_publication == Some(Publication::Durable)},
                "rollback_activation_ran": phases.rollback.ran,
                "health_checked": !phases.initial || phases.candidate.health_checked || phases.rollback.health_checked,
                "runtime_equal": phases.runtime_equal
            }
        });
        let mut bytes = serde_json::to_vec_pretty(&receipt).expect("receipt serializes");
        bytes.push(b'\n');
        replace_receipt_with(state, &bytes, |file, bytes| file.write_all(bytes))
    }

    fn disjoint(candidate: &Path, state: &Path) -> bool {
        let Ok(candidate) = fs::canonicalize(candidate) else {
            return false;
        };
        let Ok(state) = fs::canonicalize(state) else {
            return false;
        };
        !candidate.starts_with(&state) && !state.starts_with(candidate)
    }

    pub(crate) fn verify_activation(options: &Options<'_>) -> AResult<Verified> {
        if options.settle < Duration::from_secs(1)
            || options.settle > Duration::from_secs(120)
            || options.rbgp_addr != options.binding.rbgp_addr
            || options.state_dir != options.binding.activation_state_dir
        {
            return Err(Error::Refused(
                "activation state and rbgp address must match host binding",
            ));
        }
        if !options.state_dir.is_absolute() || !private(options.state_dir, true, 0o700) {
            return Err(Error::Refused(
                "state directory must be a pre-created absolute mode-0700 directory",
            ));
        }
        verify_candidate(options.candidate, options.binding)
    }

    pub(crate) fn activate_guarded(
        options: &Options<'_>,
        guard: &Guard,
        candidate: &Verified,
    ) -> AResult<Status> {
        if !guard.owns(options.binding) {
            return Err(Error::Refused("host guard does not own activation binding"));
        }
        if !disjoint(options.candidate, options.state_dir) {
            return Err(Error::Refused(
                "candidate and state directory must not overlap; choose a separate candidate directory",
            ));
        }
        let _lock = state_lock(options.state_dir)?;
        let checker_deadline = Instant::now() + options.settle;
        let version_child = Command::new(options.checker)
            .arg("--version")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Error::Refused("strict checker could not run"))?;
        let version_output = wait_output(version_child, checker_deadline)
            .ok_or(Error::Refused("strict checker timed out"))?;
        let mut version_bytes = version_output.stdout;
        version_bytes.extend(version_output.stderr);
        let version_text = std::str::from_utf8(&version_bytes)
            .map_err(|_| Error::Refused("strict checker version is invalid"))?;
        let mut version_words = version_text
            .lines()
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let (Some(name), Some(number)) = (version_words.next(), version_words.next()) else {
            return Err(Error::Refused("strict checker version is invalid"));
        };
        if !version_output.status.success()
            || name != "rustbgpd"
            || !number
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".+-_".contains(&byte))
        {
            return Err(Error::Refused("strict checker version is invalid"));
        }
        let checker_version = format!("rustbgpd {number}");
        if checker_version != candidate.checker_version {
            return Err(Error::Refused("strict checker version changed"));
        }
        let previous = current_target(options.state_dir, options.binding)?;
        match (options.initial, previous.is_some()) {
            (true, true) => {
                return Err(Error::Refused(
                    "--initial requires no existing current generation; omit --initial",
                ));
            }
            (false, false) => {
                return Err(Error::Refused(
                    "no current generation exists; pass --initial only with no current generation and no reachable daemon",
                ));
            }
            _ => {}
        }
        if options.initial
            && health_probe(
                options.rbgp,
                options.rbgp_addr,
                Instant::now() + options.settle,
            ) != Health::Unreachable
        {
            return Err(Error::Refused("--initial requires no reachable daemon"));
        }
        let candidate_runtime = normalized_toml(&candidate.config, options.state_dir)?;
        let prior_runtime = previous
            .as_deref()
            .map(|target| {
                verify_candidate(&options.state_dir.join(target), options.binding)
                    .and_then(|verified| normalized_toml(&verified.config, options.state_dir))
            })
            .transpose()?;
        let mut phases = Phases {
            initial: options.initial,
            ..Phases::default()
        };
        let (generation, created) = copy_generation(
            options.candidate,
            options.state_dir,
            candidate,
            options.binding,
        )?;
        // A refusal from here until `current` is published must leave no trace:
        // a generation this run created and never linked is removed again.
        let mut unpublished = Staging(created.then(|| generation.clone()));
        let check_child = Command::new(options.checker)
            .args(["--check", "--strict"])
            .arg(generation.join("config.toml"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Refused("strict checker could not run"))?;
        let checked = wait_output(check_child, Instant::now() + options.settle)
            .ok_or(Error::Refused("strict checker timed out"))?;
        if !checked.status.success() {
            return Err(Error::Refused("strict candidate check failed"));
        }
        let candidate_target = format!("generations/{}", candidate.digest);
        let candidate_comparison =
            comparison_file(&candidate_runtime, options.state_dir, "candidate")?;
        let finish = |status: &str, phases: Phases| {
            write_receipt(
                options.state_dir,
                status,
                &candidate.digest,
                previous.as_deref(),
                phases,
                &checker_version,
                options.binding,
            )
        };
        if let Some(previous_target) = previous.as_deref() {
            let prior_comparison = comparison_file(
                prior_runtime
                    .as_deref()
                    .expect("present with previous target"),
                options.state_dir,
                "prior",
            )?;
            let known_good_deadline = Instant::now() + options.settle;
            if health_probe(options.rbgp, options.rbgp_addr, known_good_deadline)
                != Health::Reachable(true)
                || !equal_runtime(
                    options.rbgp,
                    options.rbgp_addr,
                    prior_comparison.as_ref(),
                    known_good_deadline,
                )
            {
                return Err(Error::Refused("current runtime is not known-good"));
            }
            if previous_target == candidate_target {
                phases.runtime_equal = true;
                drop(prior_comparison);
                drop(candidate_comparison);
                finish("noop", phases)?;
                return Ok(Status::Noop);
            }
            let publication = publish_current(options.state_dir, &candidate_target);
            if publication == Publication::UnchangedError {
                return Err(Error::Refused(CURRENT_TEMP));
            }
            unpublished.0.take();
            phases.candidate_publication = Some(publication);
            if publication == Publication::Durable {
                let before = reloads(
                    options.rbgp,
                    options.rbgp_addr,
                    Instant::now() + options.settle,
                );
                phases.candidate =
                    activate_and_settle(options.into(), candidate_comparison.as_ref());
                if phases.candidate.settled {
                    phases.runtime_equal = true;
                    drop(prior_comparison);
                    drop(candidate_comparison);
                    finish("activated", phases)?;
                    return Ok(Status::Activated);
                }
                // Roll back only an attempt proven not applied, before and
                // after `current` names the previous generation again.
                let unapplied = |deadline| {
                    not_applied(phases.candidate, options.into(), before.as_ref(), deadline)
                };
                if unapplied(Instant::now() + options.settle) {
                    let rollback = publish_current(options.state_dir, previous_target);
                    if rollback != Publication::UnchangedError {
                        phases.rollback_publication = Some(rollback);
                    }
                    let deadline = Instant::now() + options.settle;
                    if rollback == Publication::Durable
                        && unapplied(deadline)
                        && health_probe(options.rbgp, options.rbgp_addr, deadline)
                            == Health::Reachable(true)
                        && equal_runtime(
                            options.rbgp,
                            options.rbgp_addr,
                            prior_comparison.as_ref(),
                            deadline,
                        )
                    {
                        phases.runtime_equal = true;
                        drop(prior_comparison);
                        drop(candidate_comparison);
                        finish("rolled_back", phases)?;
                        return Err(Error::RolledBack);
                    }
                }
            }
            drop(prior_comparison);
            drop(candidate_comparison);
            finish("recovery_required", phases)?;
            return Err(Error::RecoveryRequired);
        }
        let publication = publish_current(options.state_dir, &candidate_target);
        if publication == Publication::UnchangedError {
            return Err(Error::Refused(CURRENT_TEMP));
        }
        unpublished.0.take();
        phases.candidate_publication = Some(publication);
        if publication == Publication::Durable {
            phases.candidate = activate_and_settle(options.into(), candidate_comparison.as_ref());
            phases.runtime_equal = phases.candidate.settled;
            if phases.candidate.settled {
                drop(candidate_comparison);
                finish("activated", phases)?;
                return Ok(Status::Activated);
            }
        }
        drop(candidate_comparison);
        finish("recovery_required", phases)?;
        Err(Error::RecoveryRequired)
    }

    /// The receipt a `recover keep-current` leaves: the exit-5 candidate stays
    /// live (`kept`), with the probe result as `runtime_equal`.
    pub(crate) fn write_kept_receipt(
        state: &Path,
        candidate: &str,
        previous: Option<&str>,
        runtime_equal: bool,
        checker_version: &str,
        binding: &Binding,
    ) -> AResult<()> {
        let attempt = Attempt {
            ran: true,
            health_checked: true,
            settled: runtime_equal,
        };
        write_receipt(
            state,
            "kept",
            candidate,
            previous,
            Phases {
                candidate_publication: Some(Publication::Durable),
                candidate: attempt,
                runtime_equal,
                ..Phases::default()
            },
            checker_version,
            binding,
        )
    }

    /// What a [`republish`] left behind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Republished {
        /// The daemon settled on the target; receipt `rolled_back`.
        Settled,
        /// Not proven either way; `current` names the target, receipt
        /// `recovery_required`.
        Unsettled,
        /// Provably not applied (`started`: the daemon rejected the reload
        /// without runtime effect; otherwise the command never started), and
        /// `current` restored and re-proven: nothing changed, receipt untouched.
        NotApplied { started: bool },
        /// Proven not applied, but not re-proven after restoring `current`,
        /// which may name either generation; receipt `recovery_required`.
        RestoreUnproven,
    }

    /// Re-point `current` at the already published generation `target` and run
    /// the activation command through the same publish-activate-settle path a
    /// first activation uses, then write the activation receipt for
    /// `candidate` (the generation being rolled away from): `rolled_back` when
    /// the daemon settled on `target`, `recovery_required` otherwise. An
    /// attempt proven [`not_applied`] instead re-points `current` back at
    /// `candidate` and leaves the receipt alone. The caller holds the
    /// activation state lock.
    pub(crate) fn republish(
        state: &Path,
        target: &str,
        candidate: &str,
        activation: Activation<'_>,
        binding: &Binding,
    ) -> AResult<Republished> {
        let verified = verify_candidate(&state.join(target), binding)?;
        let comparison =
            comparison_file(&normalized_toml(&verified.config, state)?, state, "recover")?;
        let mut phases = Phases {
            candidate_publication: Some(Publication::Durable),
            candidate: Attempt {
                ran: true,
                ..Attempt::default()
            },
            ..Phases::default()
        };
        let publication = publish_current(state, target);
        if publication == Publication::UnchangedError {
            return Err(Error::Refused(CURRENT_TEMP));
        }
        phases.rollback_publication = Some(publication);
        let mut outcome = Republished::Unsettled;
        if publication == Publication::Durable {
            let before = reloads(
                activation.rbgp,
                activation.rbgp_addr,
                Instant::now() + activation.settle,
            );
            phases.rollback = activate_and_settle(activation, comparison.as_ref());
            phases.runtime_equal = phases.rollback.settled;
            let unapplied =
                |deadline| not_applied(phases.rollback, activation, before.as_ref(), deadline);
            if phases.runtime_equal {
                outcome = Republished::Settled;
            } else if unapplied(Instant::now() + activation.settle) {
                if publish_current(state, &format!("generations/{candidate}"))
                    == Publication::Durable
                    && unapplied(Instant::now() + activation.settle)
                {
                    return Ok(Republished::NotApplied {
                        started: phases.rollback.ran,
                    });
                }
                outcome = Republished::RestoreUnproven;
            }
        }
        drop(comparison);
        let status = if phases.runtime_equal {
            "rolled_back"
        } else {
            "recovery_required"
        };
        write_receipt(
            state,
            status,
            candidate,
            Some(target),
            phases,
            &verified.checker_version,
            binding,
        )?;
        Ok(outcome)
    }

    fn host_error(error: ixp_manager_host::Error) -> Error {
        match error {
            ixp_manager_host::Error::Refused(reason) => Error::Refused(reason),
            ixp_manager_host::Error::RecoveryRequired => Error::RecoveryRequired,
        }
    }

    pub fn activate(options: &Options<'_>) -> AResult<Status> {
        let guard = Guard::claim_new(options.binding).map_err(host_error)?;
        let result = verify_activation(options)
            .and_then(|candidate| activate_guarded(options, &guard, &candidate));
        if result == Err(Error::RecoveryRequired) {
            return result;
        }
        guard.clear().map_err(host_error)?;
        result
    }

    #[cfg(test)]
    mod normalized_toml_tests {
        use super::*;

        fn current(state: &tempfile::TempDir) -> String {
            fs::canonicalize(state.path())
                .expect("canonical state")
                .join("current")
                .display()
                .to_string()
        }

        #[test]
        fn dataset_paths_are_rewritten_into_current_like_rpol_files() {
            let state = tempfile::tempdir().expect("temporary state");
            let config = b"[policy]\nrpol_files = [\"policy/ixp-hygiene.rpol\", \"policy/client-1.rpol\"]\nrpol_roots = [\"policy\"]\n\n[policy.datasets.client-1-origins]\npath = \"datasets/client-1-origins.list\"\n\n[policy.datasets.client-1-prefixes]\npath = \"datasets/client-1-prefixes.list\"\n";

            let normalized = normalized_toml(config, state.path()).expect("normalized");
            let document: toml::Value =
                toml::from_str(std::str::from_utf8(&normalized).expect("utf-8")).expect("toml");
            let policy = document.get("policy").expect("policy table");
            let current = current(&state);
            let strings = |value: &toml::Value| -> Vec<String> {
                value
                    .as_array()
                    .expect("array")
                    .iter()
                    .map(|entry| entry.as_str().expect("string").to_owned())
                    .collect()
            };

            assert_eq!(
                strings(&policy["rpol_files"]),
                [
                    format!("{current}/policy/ixp-hygiene.rpol"),
                    format!("{current}/policy/client-1.rpol")
                ]
            );
            assert_eq!(
                strings(&policy["rpol_roots"]),
                [format!("{current}/policy")]
            );
            let datasets = policy["datasets"].as_table().expect("datasets table");
            assert_eq!(datasets.len(), 2);
            for name in ["client-1-origins", "client-1-prefixes"] {
                assert_eq!(
                    datasets[name]["path"].as_str(),
                    Some(format!("{current}/datasets/{name}.list").as_str()),
                    "{name}"
                );
            }
        }

        #[test]
        fn dataset_paths_outside_the_generation_are_refused() {
            let state = tempfile::tempdir().expect("temporary state");
            for path in ["/etc/rustbgpd/datasets/a.list", "../datasets/a.list", ""] {
                let config = format!(
                    "[policy]\nrpol_files = [\"policy/a.rpol\"]\n\n[policy.datasets.a]\npath = \"{path}\"\n"
                );
                assert_eq!(
                    normalized_toml(config.as_bytes(), state.path()),
                    Err(Error::Refused(POLICY_PATH)),
                    "{path:?}"
                );
            }
        }

        #[test]
        fn candidates_without_datasets_normalize_rpol_files_only() {
            let state = tempfile::tempdir().expect("temporary state");
            let normalized = normalized_toml(
                b"[policy]\nrpol_files = [\"policy/a.rpol\"]\n",
                state.path(),
            )
            .expect("normalized");
            let document: toml::Value =
                toml::from_str(std::str::from_utf8(&normalized).expect("utf-8")).expect("toml");
            assert_eq!(
                document["policy"]["rpol_files"][0].as_str(),
                Some(format!("{}/policy/a.rpol", current(&state)).as_str())
            );
            assert!(document["policy"].get("datasets").is_none());
        }
    }

    #[cfg(test)]
    mod receipt_tests {
        use super::*;

        #[test]
        fn write_receipt_removes_temporary_file_after_write_failure() {
            let state = tempfile::tempdir().expect("temporary state");
            let final_path = state.path().join(ACTIVATION_RECEIPT);
            fs::write(&final_path, b"existing receipt").expect("seed final receipt");

            let result = replace_receipt_with(state.path(), b"replacement", |file, _| {
                file.write_all(b"partial")?;
                Err(std::io::Error::other("injected write failure"))
            });

            assert_eq!(result, Err(Error::RecoveryRequired));
            assert_eq!(
                fs::read(final_path).expect("read final"),
                b"existing receipt"
            );
            assert!(
                fs::read_dir(state.path())
                    .expect("read state")
                    .all(|entry| !entry
                        .expect("state entry")
                        .file_name()
                        .to_string_lossy()
                        .starts_with(&format!(".{ACTIVATION_RECEIPT}.")))
            );
        }
    }
}

#[cfg(unix)]
pub use unix::activate;
#[cfg(unix)]
pub(crate) use unix::{
    Activation, Comparison, Health, Republished, RuntimeDiff, activate_guarded, comparison_file,
    current_target, health_probe, normalized_toml, private, republish, runtime_diff, state_lock,
    unique_name, valid_digest, verify_activation, verify_candidate, write_kept_receipt,
};
