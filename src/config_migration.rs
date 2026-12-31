//! Explicit, Linux-only, offline RFC 8212 config migrations.

#![deny(unsafe_code)]

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sha2::{Digest as _, Sha256};
use toml_edit::{DocumentMut, Item, TableLike, Value};

use crate::config::{
    Config, ConfigEpoch, MAX_CONFIG_FILE_BYTES, persisted_config_document_bounded,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    PinLegacy,
    PrepareSecure,
}

impl Action {
    const fn name(self) -> &'static str {
        match self {
            Self::PinLegacy => "pin-legacy",
            Self::PrepareSecure => "prepare-secure",
        }
    }
}

struct Request {
    action: Action,
    config_path: PathBuf,
    dry_run: bool,
}

enum Outcome {
    Changed,
    Unchanged,
    WouldChange,
}

enum MigrationFailure {
    Operational(String),
    Internal(&'static str),
}

impl From<String> for MigrationFailure {
    fn from(message: String) -> Self {
        Self::Operational(message)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fingerprint {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
    digest: [u8; 32],
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let request = match parse(args) {
        Ok(request) => request,
        Err(message) => return fail(2, &message),
    };
    match migrate(&request) {
        Ok(outcome) => crate::stdout_exit(crate::write_stdout(|writer| {
            writeln!(
                writer,
                "migration action={} {}",
                request.action.name(),
                match outcome {
                    Outcome::Changed => "result=changed written=true",
                    Outcome::Unchanged => "result=unchanged written=false",
                    Outcome::WouldChange => "result=would-change written=false",
                }
            )
        })),
        Err(MigrationFailure::Operational(message)) => fail(1, &message),
        Err(MigrationFailure::Internal(message)) => fail(70, message),
    }
}

fn fail(code: u8, message: &str) -> ExitCode {
    eprintln!("error: config migration refused: {message}");
    ExitCode::from(code)
}

fn parse(args: &[String]) -> Result<Request, String> {
    let position = args
        .iter()
        .position(|arg| arg == "--migrate-config")
        .ok_or_else(|| "missing --migrate-config".to_string())?;
    if position != 1 {
        return Err("--migrate-config must be the first argument".to_string());
    }
    let action = match args.get(2).map(String::as_str) {
        Some("pin-legacy") => Action::PinLegacy,
        Some("prepare-secure") => Action::PrepareSecure,
        Some(_) => return Err("unknown migration action".to_string()),
        None => return Err("missing migration action".to_string()),
    };
    let mut offline = false;
    let mut dry_run = false;
    let mut config_path = None;
    for arg in &args[3..] {
        match arg.as_str() {
            "--offline" if !offline => offline = true,
            "--dry-run" if !dry_run => dry_run = true,
            option if option.starts_with('-') => {
                return Err("unknown or duplicate migration option".to_string());
            }
            path if config_path.is_none() => config_path = Some(PathBuf::from(path)),
            _ => return Err("multiple config paths are not allowed".to_string()),
        }
    }
    if !offline {
        return Err("--offline is required".to_string());
    }
    let config_path = config_path.ok_or_else(|| "CONFIG_PATH is required".to_string())?;
    Ok(Request {
        action,
        config_path,
        dry_run,
    })
}

fn migrate(request: &Request) -> Result<Outcome, MigrationFailure> {
    let link_before = fingerprint_path(&request.config_path, false)?;
    let resolved = fs::canonicalize(&request.config_path)
        .map_err(|_| "cannot resolve CONFIG_PATH".to_string())?;
    let load_base = load_base_dir(&request.config_path)?;
    let mut source = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(&resolved)
        .map_err(|_| "cannot open CONFIG_PATH for an exclusive migration".to_string())?;
    source
        .lock()
        .map_err(|_| "cannot lock CONFIG_PATH exclusively".to_string())?;
    let source_before = fingerprint_file(&source)?;
    if source_before.mode & libc::S_IFMT != libc::S_IFREG {
        return Err("resolved CONFIG_PATH is not a regular file"
            .to_string()
            .into());
    }
    let mut bytes = Vec::new();
    rustbgpd_api::credential_file::read_bounded(&mut source, MAX_CONFIG_FILE_BYTES, &mut bytes)
        .map_err(|error| format!("cannot read CONFIG_PATH: {error}"))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "CONFIG_PATH is not valid UTF-8 TOML".to_string())?;
    load_captured_config(text, load_base.as_deref(), "migration source")
        .map_err(|diagnostic| format!("migration source validation failed:\n{diagnostic}"))?;
    let mut document = text
        .parse::<DocumentMut>()
        .map_err(|_| "CONFIG_PATH is not valid TOML".to_string())?;
    apply(request.action, &mut document)?;
    let candidate = document.to_string();
    check_config_size(candidate.len() as u64)?;

    if candidate.as_bytes() == bytes {
        verify_source(
            &request.config_path,
            &resolved,
            &source,
            &link_before,
            &source_before,
        )?;
        return Ok(Outcome::Unchanged);
    }
    let mut stage = crate::confirm_journal::stage_atomic(&resolved, candidate.as_bytes())
        .map_err(|_| "cannot stage migrated config".to_string())?;
    let staged_config =
        load_captured_config(&candidate, load_base.as_deref(), "migration candidate")
            .map_err(|_| "staged config failed current validation".to_string())?;
    verify_transform(request.action, &staged_config)?;
    stage
        .preserve_metadata(
            source_before.uid,
            source_before.gid,
            source_before.mode & 0o7777,
        )
        .map_err(|_| "cannot preserve config ownership and mode".to_string())?;
    let staged_before = fingerprint_path(stage.path(), true)?;
    let stage_bytes =
        fs::read(stage.path()).map_err(|_| "cannot reread staged config".to_string())?;
    if stage_bytes != candidate.as_bytes() {
        return Err("staged config changed during validation".to_string().into());
    }
    #[cfg(debug_assertions)]
    hold_stage_for_test()?;
    if request.dry_run {
        verify_fence(
            &request.config_path,
            &resolved,
            &source,
            &link_before,
            &source_before,
            stage.path(),
            &staged_before,
        )?;
        stage.discard();
        return Ok(Outcome::WouldChange);
    }
    let stage_path = stage.path().to_path_buf();
    stage
        .commit_if(|_, _| {
            verify_fence_io(
                &request.config_path,
                &resolved,
                &source,
                &link_before,
                &source_before,
                &stage_path,
                &staged_before,
            )
        })
        .map_err(|error| {
            if matches!(
                error,
                crate::confirm_journal::AtomicPublishError::PublicationAmbiguous(_)
            ) {
                "migration publication durability is ambiguous; inspect CONFIG_PATH before retrying"
                    .to_string()
            } else {
                "atomic config publication failed".to_string()
            }
        })?;
    Ok(Outcome::Changed)
}

#[cfg(debug_assertions)]
fn hold_stage_for_test() -> Result<(), String> {
    if let Some(path) = std::env::var_os("RUSTBGPD_TEST_MIGRATION_STAGE_HOLD") {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let mut hold = UnixStream::connect(path).map_err(|error| error.to_string())?;
        hold.set_read_timeout(Some(Duration::from_secs(30)))
            .and_then(|()| hold.read_exact(&mut [0]))
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn apply(action: Action, document: &mut DocumentMut) -> Result<(), String> {
    match action {
        Action::PinLegacy => {
            let global = global_table(document)?;
            set_value(global, "ebgp_requires_policy", false);
            set_value(document.as_table_mut(), "config_epoch", 1_i64);
        }
        Action::PrepareSecure => {
            let global = global_table(document)?;
            set_value(global, "ebgp_requires_policy", true);
            set_value(document.as_table_mut(), "config_epoch", 2_i64);
        }
    }
    Ok(())
}

fn global_table(document: &mut DocumentMut) -> Result<&mut dyn TableLike, String> {
    document
        .get_mut("global")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| "CONFIG_PATH has no [global] table".to_string())
}

fn set_value(table: &mut dyn TableLike, key: &str, replacement: impl Into<Value>) {
    let mut replacement = replacement.into();
    if let Some(existing) = table.get_mut(key).and_then(Item::as_value_mut) {
        *replacement.decor_mut() = existing.decor().clone();
        *existing = replacement;
    } else {
        table.insert(key, Item::Value(replacement));
    }
}

/// The base directory load and validation resolve relative policy and
/// dataset paths from: the spelled `CONFIG_PATH`'s own directory, as boot
/// resolves them (`absolute_config_path` is lexical and keeps the symlink).
/// The write side stays on the canonical target, so publication lands on the
/// real file and the symlink survives.
fn load_base_dir(spelled: &Path) -> Result<Option<PathBuf>, MigrationFailure> {
    Ok(crate::config::absolute_config_path(spelled)?
        .parent()
        .map(Path::to_path_buf))
}

fn load_captured_config(
    content: &str,
    base_dir: Option<&Path>,
    label: &str,
) -> Result<Config, String> {
    let mut config = Config::load_toml_with_diagnostics_at(content, label, base_dir)?;
    persisted_config_document_bounded(&mut config)
        .map_err(|_| format!("cannot normalize {label} within {MAX_CONFIG_FILE_BYTES} bytes"))?;
    Ok(config)
}

fn check_config_size(len: u64) -> Result<(), String> {
    if len > MAX_CONFIG_FILE_BYTES {
        return Err(format!("config exceeds {MAX_CONFIG_FILE_BYTES} bytes"));
    }
    Ok(())
}

fn verify_transform(action: Action, staged: &Config) -> Result<(), MigrationFailure> {
    #[cfg(debug_assertions)]
    if std::env::var_os("RUSTBGPD_TEST_MIGRATION_INVARIANT_FAILURE").is_some() {
        return Err(MigrationFailure::Internal(
            "staged config violates the selected migration posture",
        ));
    }
    let posture = staged.rfc8212_posture();
    let valid = match action {
        Action::PinLegacy => {
            posture.config_epoch_raw == Some(ConfigEpoch::V1) && posture.policy_raw == Some(false)
        }
        Action::PrepareSecure => {
            posture.config_epoch_raw == Some(ConfigEpoch::V2) && posture.policy_raw == Some(true)
        }
    };
    if !valid {
        return Err(MigrationFailure::Internal(
            "staged config violates the selected migration posture",
        ));
    }
    Ok(())
}

fn fingerprint_path(path: &Path, follow: bool) -> Result<Fingerprint, String> {
    let metadata = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
    .map_err(|_| "cannot fingerprint migration path".to_string())?;
    let digest = if metadata.is_file() {
        check_config_size(metadata.len())?;
        digest_path(path, &metadata)?
    } else {
        [0; 32]
    };
    Ok(fingerprint(&metadata, digest))
}

fn fingerprint_file(file: &File) -> Result<Fingerprint, String> {
    let metadata = file
        .metadata()
        .map_err(|_| "cannot fingerprint CONFIG_PATH".to_string())?;
    check_config_size(metadata.len())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 8 * 1024];
    let mut offset = 0_u64;
    loop {
        let count = file
            .read_at(&mut buffer, offset)
            .map_err(|_| "cannot fingerprint CONFIG_PATH".to_string())?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        offset += count as u64;
    }
    Ok(fingerprint(&metadata, hasher.finalize().into()))
}

fn digest_path(path: &Path, expected: &fs::Metadata) -> Result<[u8; 32], String> {
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "cannot fingerprint migration path".to_string())?;
    let opened = file
        .metadata()
        .map_err(|_| "cannot fingerprint migration path".to_string())?;
    if !opened.file_type().is_file()
        || (opened.dev(), opened.ino()) != (expected.dev(), expected.ino())
    {
        return Err("migration path changed during fingerprinting".to_string());
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0; 8 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|_| "cannot fingerprint migration path".to_string())?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let after = file
        .metadata()
        .map_err(|_| "cannot fingerprint migration path".to_string())?;
    if fingerprint(&after, [0; 32]) != fingerprint(expected, [0; 32]) {
        return Err("migration path changed during fingerprinting".to_string());
    }
    Ok(hasher.finalize().into())
}

fn fingerprint(metadata: &fs::Metadata, digest: [u8; 32]) -> Fingerprint {
    Fingerprint {
        dev: metadata.dev(),
        ino: metadata.ino(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode(),
        len: metadata.len(),
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
        digest,
    }
}

fn verify_fence(
    spelled: &Path,
    resolved: &Path,
    source: &File,
    link_before: &Fingerprint,
    source_before: &Fingerprint,
    stage: &Path,
    staged_before: &Fingerprint,
) -> Result<(), String> {
    if &fingerprint_path(spelled, false)? != link_before
        || fs::canonicalize(spelled).ok().as_deref() != Some(resolved)
        || &fingerprint_file(source)? != source_before
        || &fingerprint_path(resolved, true)? != source_before
        || &fingerprint_path(stage, true)? != staged_before
    {
        return Err("source, symlink, or staged config changed during migration".to_string());
    }
    Ok(())
}

fn verify_source(
    spelled: &Path,
    resolved: &Path,
    source: &File,
    link_before: &Fingerprint,
    source_before: &Fingerprint,
) -> Result<(), String> {
    if &fingerprint_path(spelled, false)? != link_before
        || fs::canonicalize(spelled).ok().as_deref() != Some(resolved)
        || &fingerprint_file(source)? != source_before
        || &fingerprint_path(resolved, true)? != source_before
    {
        return Err("source or symlink changed during migration".to_string());
    }
    Ok(())
}

fn verify_fence_io(
    spelled: &Path,
    resolved: &Path,
    source: &File,
    link_before: &Fingerprint,
    source_before: &Fingerprint,
    stage: &Path,
    staged_before: &Fingerprint,
) -> io::Result<()> {
    verify_fence(
        spelled,
        resolved,
        source,
        link_before,
        source_before,
        stage,
        staged_before,
    )
    .map_err(io::Error::other)
}

#[test]
fn migration_refuses_a_candidate_one_byte_over_the_normalized_limit() {
    let mut source = crate::test_support::tier_authorized_uds_test_config(
        r#"config_epoch = 1
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
ebgp_requires_policy = true
[global.telemetry]
log_format = "json"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
description = ""
"#,
    );
    let normalized_len = |text: &str| {
        let mut config = Config::load_toml_with_diagnostics(text, "fixture").unwrap();
        persisted_config_document_bounded(&mut config)
            .unwrap()
            .len()
    };
    // Pinning true to false adds one byte. Plain ASCII padding survives
    // normalization, unlike comments, so only the staged document overflows.
    let overhead = normalized_len(&source);
    let mut document = source.parse::<DocumentMut>().unwrap();
    apply(Action::PinLegacy, &mut document).unwrap();
    let candidate = document.to_string();
    assert_eq!(normalized_len(&candidate), overhead + 1);
    let limit = usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap();
    let padding = limit - overhead;
    assert!(source.len() + padding <= limit && candidate.len() + padding <= limit);
    let start = source.find("\"\"").unwrap() + 1;
    source.insert_str(start, &"x".repeat(padding));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::write(&path, &source).unwrap();
    let before = fs::metadata(&path).unwrap().ino();
    for dry_run in [true, false] {
        let result = migrate(&Request {
            action: Action::PinLegacy,
            config_path: path.clone(),
            dry_run,
        });
        assert!(
            matches!(&result, Err(MigrationFailure::Operational(message))
                if message == "staged config failed current validation"),
            "expected staged validation failure, dry_run={dry_run}"
        );
        assert_eq!(fs::metadata(&path).unwrap().ino(), before);
        assert!(fs::read(&path).unwrap() == source.as_bytes());
    }
}
