//! Disk-backed v3 commit-confirm authority.
//!
//! A config-adjacent locator is the sole boot authority. It names one fixed
//! metadata object; metadata in turn binds one fixed raw normalized-prior
//! object by length, digest, device, and inode. Every object is opened relative
//! to a pinned directory descriptor and publication is raw, metadata, locator.

#![deny(unsafe_code)]

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _, Seek as _, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(test)]
use std::sync::Condvar;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::config::AcceptedConfigSnapshot;
use crate::config_history;
use crate::config_history::v2::{self as history_v2, LosslessPath, Manifest};

const VERSION: u32 = 3;
// Part of the v3 journal format, deliberately not the live request bound: a
// v3 record must decode the same way in every release that reads v3. It must
// still equal the live bound, or the journal would reject a confirm id the
// transaction accepted; raising the live bound needs a new journal version.
const MAX_CONFIRM_ID_CHARS: usize = 128;
pub(crate) const MAX_RAW_BYTES: usize = 384 * 1024 * 1024;
const MAX_METADATA_BYTES: usize = 34 * 1024 * 1024;
const MAX_LOCATOR_BYTES: usize = 512 * 1024;
const MAX_PATH_BYTES: usize = 64 * 1024;
const LOCATOR_SUFFIX: &str = ".commit-confirm-locator.json";
const RETIRED_V2_LOCATOR: &str = "retired v2 commit-confirm locator";
#[derive(Debug)]
struct BackupNameTaken(String);

impl std::fmt::Display for BackupNameTaken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the boot revert's `{}` backup suffix beside the recorded target is already taken by a different file; move that file away and restart; the unconfirmed candidate, that file and the pending authority were left untouched",
            self.0
        )
    }
}

impl std::error::Error for BackupNameTaken {}
const RETIRED_LOCATOR_FREE_AUTHORITY: &str = "retired locator-free commit-confirm authority exists; recover it with rustbgpd v0.64.0, or delete it only after proving the transaction is terminal and the current config is intended; the artifact was left untouched";
pub(crate) const RAW_FILE_NAME: &str = "commit-confirm-v3-prior.toml";
pub(crate) const METADATA_FILE_NAME: &str = "commit-confirm-v3-metadata.json";
const RAW_TOMBSTONE_NAME: &str = "commit-confirm-v3-prior.cleanup";
const METADATA_TOMBSTONE_NAME: &str = "commit-confirm-v3-metadata.cleanup";

const fn normalized_prior_length_within_limit(length: usize, limit: usize) -> bool {
    length <= limit
}

/// Stable lexical identity captured before the candidate config is opened.
#[derive(Clone, Debug)]
pub(crate) struct LaunchIdentity {
    lexical_config: PathBuf,
    #[cfg(test)]
    fail_publish_step: Option<PublishStep>,
    max_raw_bytes: usize,
    pending_directory: Option<Arc<crate::PinnedRuntimeStateDirectory>>,
}

impl LaunchIdentity {
    pub(crate) fn resolve(path: &Path) -> io::Result<Self> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        reject_ambiguous_terminal_path(&absolute)?;
        let lexical_config = normalize_launch_path(&absolute)?;
        if lexical_config.file_name().is_none() {
            return Err(invalid("launch config path has no final component"));
        }
        Ok(Self {
            lexical_config,
            #[cfg(test)]
            fail_publish_step: None,
            max_raw_bytes: MAX_RAW_BYTES,
            pending_directory: None,
        })
    }

    /// Why this daemon would refuse a confirmed change although it can save a
    /// direct one. A directory that it cannot write at all is a supported
    /// setup without saved changes.
    pub(crate) fn confirmed_change_refusal(&self) -> Option<String> {
        let target = std::fs::canonicalize(&self.lexical_config).ok();
        [Some(&self.lexical_config), target.as_ref()]
            .into_iter()
            .flatten()
            .find_map(|config| {
                let directory = std::fs::canonicalize(config.parent()?).ok()?;
                let metadata = std::fs::metadata(&directory).ok()?;
                rustix::fs::access(&directory, rustix::fs::Access::WRITE_OK).ok()?;
                unsafe_directory(
                    &directory,
                    metadata.mode() & 0o7777,
                    metadata.uid(),
                    nix::unistd::geteuid().as_raw(),
                )
            })
    }

    #[must_use]
    pub(crate) fn with_pending_directory(
        mut self,
        directory: Arc<crate::PinnedRuntimeStateDirectory>,
    ) -> Self {
        self.pending_directory = Some(directory);
        self
    }

    pub(crate) fn normalized_prior_limit_bytes(&self) -> usize {
        self.max_raw_bytes
    }

    pub(crate) fn accepts_normalized_prior_length(&self, length: usize) -> bool {
        normalized_prior_length_within_limit(length, self.normalized_prior_limit_bytes())
    }

    pub(crate) fn locator_path(&self) -> PathBuf {
        let mut bytes = self.lexical_config.as_os_str().as_bytes().to_vec();
        bytes.extend_from_slice(LOCATOR_SUFFIX.as_bytes());
        PathBuf::from(OsString::from_vec(bytes))
    }

    /// Inspect v3 before candidate access. A retired v2 locator is refused
    /// untouched so an N-1 daemon can perform the only supported recovery.
    pub(crate) fn boot_revert_check(&self) -> Result<Option<BootRevert>, String> {
        self.boot_revert_check_io().map_err(|error| {
            let message = error.to_string();
            if message == RETIRED_V2_LOCATOR {
                return "retired v2 commit-confirm authority exists; recover it with rustbgpd v0.64.0, or delete the locator only after proving the transaction is terminal and the current config is intended; the artifact was left untouched".to_string();
            }
            if message == RETIRED_LOCATOR_FREE_AUTHORITY {
                return RETIRED_LOCATOR_FREE_AUTHORITY.to_string();
            }
            if let Some(collision) = error.get_ref().and_then(|error| error.downcast_ref::<BackupNameTaken>()) {
                return collision.to_string();
            }
            format!(
                "v3 commit-confirm boot authority is invalid or unavailable ({:?}); inspect the config-adjacent locator and fixed owner-only pending files: {message}",
                error.kind()
            )
        })
    }

    fn boot_revert_check_io(&self) -> io::Result<Option<BootRevert>> {
        // Without its directory there is no locator either. The config load
        // that follows then names the missing file.
        if let Some(directory) = self.lexical_config.parent()
            && !directory.try_exists()?
        {
            return Ok(None);
        }
        self.boot_revert_check_io_with(|_| Ok(()))
    }

    fn boot_revert_check_io_with(
        &self,
        mut step: impl FnMut(BootStep) -> io::Result<()>,
    ) -> io::Result<Option<BootRevert>> {
        let locator = Entry::pin_for_absence(&self.locator_path())?;
        if !locator.exists()? {
            return Ok(None);
        }
        locator.directory.validate_private()?;
        let (locator_bytes, locator_identity) = locator.read_bounded(MAX_LOCATOR_BYTES)?;
        if locator_bytes.starts_with(b"{\"version\":2,") {
            return Err(invalid(RETIRED_V2_LOCATOR));
        }
        let locator_wire = decode_locator(&locator_bytes)?;

        let metadata_path = path_from_wire(&locator_wire.metadata_path)?;
        if metadata_path.file_name() != Some(OsStr::new(METADATA_FILE_NAME)) {
            return Err(invalid("locator metadata path is not the fixed v3 name"));
        }
        let pending = Directory::pin(
            metadata_path
                .parent()
                .ok_or_else(|| invalid("fixed v3 metadata path has no parent"))?,
        )?;
        let metadata = Entry::fixed(Arc::clone(&pending), METADATA_FILE_NAME);
        let raw = Entry::fixed(Arc::clone(&pending), RAW_FILE_NAME);
        if path_from_wire(&locator_wire.metadata_path)? != metadata.absolute_path() {
            return Err(invalid(
                "locator does not name the fixed v3 metadata object",
            ));
        }
        let (metadata_bytes, metadata_identity) = metadata.read_bounded(MAX_METADATA_BYTES)?;
        let metadata_wire = decode_metadata(&metadata_bytes)?;
        validate_linkage(&locator_wire, &metadata_wire)?;
        let (raw_bytes, raw_identity) = raw.read_exact_bounded(metadata_wire.raw_length)?;
        validate_raw(&raw_bytes, raw_identity, &metadata_wire)?;

        let recorded_target = path_from_wire(&locator_wire.config_target)?;
        verify_launch_target(&self.lexical_config, &recorded_target)?;
        let target = Entry::pin(&recorded_target)?;
        // The undo may have written its config already. The prior can name a
        // file that is gone, so these bytes then take its place.
        let (undo_bytes, undo_file) = metadata_wire
            .undo_sha256
            .as_ref()
            .and_then(|digest| target.read_config_with_digest(digest))
            .unzip();
        let raw_toml =
            std::str::from_utf8(undo_bytes.as_ref().unwrap_or(&raw_bytes)).map_err(invalid)?;
        // `target.replace` below writes exactly `raw_toml`.
        let source_target = rustbgpd_policy::datasets::SourceFileTarget::from_parent(
            recorded_target.clone(),
            &target.directory.file,
        )?;
        let sources = match undo_file {
            Some(_) => "the policy or dataset files of the config that an interrupted undo wrote",
            None => "journaled prior sources",
        };
        let sources_changed =
            |error: String| invalid(format!("{sources} are unavailable or changed: {error}"));
        let accepted =
            AcceptedConfigSnapshot::load_restored(raw_toml, &recorded_target, source_target)
                .map_err(sources_changed)?;
        if undo_file.is_some() {
            config_history::verify_retained_sources(&accepted, &metadata_wire.manifest)
                .map_err(sources_changed)?;
        } else {
            verify_snapshot(&accepted, raw_toml, &metadata_wire)?;
        }

        super::refuse_retired_journal(&super::journal_path(
            &accepted.config_ref().runtime_state_dir(),
        ))
        .map_err(|_| invalid(RETIRED_LOCATOR_FREE_AUTHORITY))?;

        // Nothing above this point may touch the candidate or backup slot.
        let (restored_file, backup_suffix) = if let Some(file) = undo_file {
            // The file is in place, and no candidate is left to save. Moving
            // it aside would lose it if the daemon stopped before the restore.
            target.directory.file.sync_all()?;
            (file, None)
        } else {
            let backup_suffix = backup_suffix(&metadata_bytes);
            save_candidate_aside(&target, &backup_suffix, raw_toml.as_bytes(), &mut step)?;
            step(BootStep::ConfigRestore)?;
            let (_, file) = target.replace_retaining_file(raw_toml.as_bytes())?;
            (file, Some(backup_suffix))
        };
        let accepted = accepted.with_restored_write_mtime(super::file_mtime(&restored_file));
        accepted.record_published_file(restored_file);

        step(BootStep::LocatorUnlink)?;
        locator.remove_matching(locator_identity)?;
        step(BootStep::LocatorDirectorySync)?;
        locator.directory.file.sync_all()?;
        let residue_cleanup_failed = (|| {
            step(BootStep::MetadataUnlink)?;
            metadata.remove_matching(metadata_identity)?;
            step(BootStep::RawUnlink)?;
            raw.remove_matching(raw_identity)?;
            step(BootStep::PendingDirectorySync)?;
            pending.file.sync_all()
        })()
        .is_err();
        Ok(Some(BootRevert {
            accepted,
            notice: BootRevertNotice {
                confirm_id: metadata_wire.confirm_id,
                backup_suffix,
                rollback_failed: metadata_wire.rollback_failed,
                residue_cleanup_failed,
            },
        }))
    }

    pub(crate) fn publish(
        &self,
        pending_dir: &Path,
        confirm_id: &str,
        deadline_unix_seconds: u64,
        prior: &AcceptedConfigSnapshot,
    ) -> Result<PendingFiles, PublishError> {
        self.publish_with(
            pending_dir,
            confirm_id,
            deadline_unix_seconds,
            prior,
            |step| {
                #[cfg(test)]
                if self.fail_publish_step == Some(step) {
                    return Err(io::Error::other("injected v3 publication failure"));
                }
                #[cfg(not(test))]
                let _ = step;
                Ok(())
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn fail_locator_directory_sync_for_test(mut self) -> Self {
        self.fail_publish_step = Some(PublishStep::LocatorDirectorySync);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_max_raw_bytes_for_test(mut self, max_raw_bytes: usize) -> Self {
        self.max_raw_bytes = max_raw_bytes;
        self
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one ordered raw-metadata-locator durability transaction"
    )]
    fn publish_with(
        &self,
        pending_dir: &Path,
        confirm_id: &str,
        deadline_unix_seconds: u64,
        prior: &AcceptedConfigSnapshot,
        mut step: impl FnMut(PublishStep) -> io::Result<()>,
    ) -> Result<PendingFiles, PublishError> {
        let locator = Entry::pin(&self.locator_path()).map_err(PublishError::ordinary)?;
        if locator.exists().map_err(PublishError::ordinary)? {
            return Err(PublishError::ordinary(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "commit-confirm locator is already present",
            )));
        }
        validate_confirm_id(confirm_id).map_err(PublishError::ordinary)?;
        let raw_bytes = prior.normalized_toml().as_bytes();
        if !self.accepts_normalized_prior_length(raw_bytes.len()) {
            return Err(PublishError::ordinary(limit(
                "raw normalized prior",
                self.normalized_prior_limit_bytes(),
            )));
        }
        let raw_sha256: [u8; 32] = Sha256::digest(raw_bytes).into();
        let manifest = config_history::stored_manifest(prior);
        history_v2::validate_manifest(&manifest).map_err(PublishError::ordinary)?;
        if manifest.toml_sha256 != raw_sha256
            || prior.source_sha256() != history_v2::manifest_source_sha256(&manifest)
        {
            return Err(PublishError::ordinary(invalid(
                "accepted prior digest mismatch",
            )));
        }

        let pending = if let Some(directory) = &self.pending_directory {
            Arc::new(Directory {
                file: directory.file.try_clone().map_err(PublishError::ordinary)?,
                real_path: directory.real_path.clone(),
            })
        } else {
            Directory::pin_unchecked(pending_dir).map_err(PublishError::ordinary)?
        };
        pending.validate_private().map_err(PublishError::ordinary)?;
        pending
            .validate_durable_path()
            .map_err(PublishError::ordinary)?;
        let raw = Entry::fixed(Arc::clone(&pending), RAW_FILE_NAME);
        let metadata = Entry::fixed(Arc::clone(&pending), METADATA_FILE_NAME);
        // This syncs the locator directory. An earlier process may have stopped
        // between the unlink of its locator and the sync, and a locator that
        // comes back after a power failure needs its journal.
        locator.cleanup_stage().map_err(PublishError::ordinary)?;
        cleanup_locator_absent_residue_pinned(&pending).map_err(PublishError::ordinary)?;
        raw.cleanup_stage().map_err(PublishError::ordinary)?;
        metadata.cleanup_stage().map_err(PublishError::ordinary)?;

        let raw_identity = raw
            .publish_with(raw_bytes, PublishRole::Raw, &mut step)
            .map_err(|failure| PublishError::ordinary(failure.error))?;
        let metadata_wire = Metadata {
            version: VERSION,
            confirm_id: confirm_id.to_string(),
            deadline_unix_seconds,
            rollback_failed: false,
            undo_sha256: None,
            raw_name: LosslessPath(RAW_FILE_NAME.as_bytes().to_vec()),
            raw_length: raw_bytes.len() as u64,
            raw_sha256,
            raw_source_sha256: prior.source_sha256(),
            raw_device: raw_identity.device,
            raw_inode: raw_identity.inode,
            manifest,
        };
        let metadata_bytes = match encode_metadata(&metadata_wire) {
            Ok(bytes) => bytes,
            Err(error) => {
                cleanup_created(&raw, raw_identity);
                return Err(PublishError::ordinary(error));
            }
        };
        let metadata_identity =
            match metadata.publish_with(&metadata_bytes, PublishRole::Metadata, &mut step) {
                Ok(identity) => identity,
                Err(failure) => {
                    cleanup_created(&raw, raw_identity);
                    return Err(PublishError::ordinary(failure.error));
                }
            };
        let config_target = resolve_launch_target(&self.lexical_config, true)
            .and_then(|path| Entry::pin(&path).map(|entry| entry.absolute_path()))
            .map_err(|error| {
                cleanup_created(&metadata, metadata_identity);
                cleanup_created(&raw, raw_identity);
                PublishError::ordinary(error)
            })?;
        let locator_wire = Locator {
            version: VERSION,
            confirm_id: confirm_id.to_string(),
            metadata_path: path_to_wire(&metadata.absolute_path()).map_err(|error| {
                cleanup_created(&metadata, metadata_identity);
                cleanup_created(&raw, raw_identity);
                PublishError::ordinary(error)
            })?,
            config_target: path_to_wire(&config_target).map_err(|error| {
                cleanup_created(&metadata, metadata_identity);
                cleanup_created(&raw, raw_identity);
                PublishError::ordinary(error)
            })?,
            prior_sha256: raw_sha256,
            prior_source_sha256: prior.source_sha256(),
        };
        let locator_bytes = encode_locator(&locator_wire).map_err(|error| {
            cleanup_created(&metadata, metadata_identity);
            cleanup_created(&raw, raw_identity);
            PublishError::ordinary(error)
        })?;
        let locator_identity =
            match locator.publish_with(&locator_bytes, PublishRole::Locator, &mut step) {
                Ok(identity) => identity,
                Err(failure) if failure.renamed => {
                    return Err(PublishError {
                        error: failure.error,
                        authority_retained: true,
                    });
                }
                Err(failure) => {
                    cleanup_created(&metadata, metadata_identity);
                    cleanup_created(&raw, raw_identity);
                    return Err(PublishError::ordinary(failure.error));
                }
            };
        Ok(PendingFiles {
            locator,
            metadata,
            raw,
            state: Mutex::new(PendingState {
                locator_wire,
                locator_identity,
                metadata_wire,
                metadata_identity,
                metadata_sha256: Sha256::digest(&metadata_bytes).into(),
                raw_identity,
                locator_phase: CleanupPhase::Published,
                #[cfg(test)]
                fail_locator_directory_sync_once: false,
                #[cfg(test)]
                fail_metadata_clone_once: false,
                #[cfg(test)]
                residue_cleanup_stall: None,
            }),
        })
    }
}

#[derive(Debug)]
pub(crate) struct PublishError {
    error: io::Error,
    authority_retained: bool,
}

impl PublishError {
    fn ordinary(error: io::Error) -> Self {
        Self {
            error,
            authority_retained: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn kind(&self) -> io::ErrorKind {
        self.error.kind()
    }

    pub(crate) fn authority_retained(&self) -> bool {
        self.authority_retained
    }
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, formatter)
    }
}

pub(crate) struct BootRevert {
    pub(crate) accepted: Arc<AcceptedConfigSnapshot>,
    pub(crate) notice: BootRevertNotice,
}

#[derive(Clone, Debug)]
pub(crate) struct BootRevertNotice {
    pub(crate) confirm_id: String,
    /// What the unconfirmed candidate's name gained when it was saved
    /// beside the recorded target (`.unconfirmed-<16 hex digits>`). `None` if
    /// an undo had already replaced the candidate.
    pub(crate) backup_suffix: Option<String>,
    pub(crate) rollback_failed: bool,
    pub(crate) residue_cleanup_failed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootStep {
    CandidateSave,
    BackupDirectorySync,
    ConfigRestore,
    LocatorUnlink,
    LocatorDirectorySync,
    MetadataUnlink,
    RawUnlink,
    PendingDirectorySync,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublishRole {
    Raw,
    Metadata,
    Locator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublishStep {
    RawStageSync,
    RawRename,
    RawDirectorySync,
    MetadataStageSync,
    MetadataRename,
    MetadataDirectorySync,
    LocatorStageSync,
    LocatorRename,
    LocatorDirectorySync,
}

impl PublishStep {
    const fn for_role(role: PublishRole, ordinal: u8) -> Self {
        match (role, ordinal) {
            (PublishRole::Raw, 0) => Self::RawStageSync,
            (PublishRole::Raw, 1) => Self::RawRename,
            (PublishRole::Raw, 2) => Self::RawDirectorySync,
            (PublishRole::Metadata, 0) => Self::MetadataStageSync,
            (PublishRole::Metadata, 1) => Self::MetadataRename,
            (PublishRole::Metadata, 2) => Self::MetadataDirectorySync,
            (PublishRole::Locator, 0) => Self::LocatorStageSync,
            (PublishRole::Locator, 1) => Self::LocatorRename,
            (PublishRole::Locator, 2) => Self::LocatorDirectorySync,
            _ => unreachable!(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct PendingFiles {
    locator: Entry,
    metadata: Entry,
    raw: Entry,
    state: Mutex<PendingState>,
}

#[derive(Debug)]
struct PendingState {
    locator_wire: Locator,
    locator_identity: FileIdentity,
    metadata_wire: Metadata,
    metadata_identity: FileIdentity,
    metadata_sha256: [u8; 32],
    raw_identity: FileIdentity,
    locator_phase: CleanupPhase,
    #[cfg(test)]
    fail_locator_directory_sync_once: bool,
    #[cfg(test)]
    fail_metadata_clone_once: bool,
    #[cfg(test)]
    residue_cleanup_stall: Option<ResidueCleanupStall>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CleanupPhase {
    Published,
    Unlinked,
    Synced,
}

impl PendingFiles {
    pub(crate) fn remove_locator_authority(&self) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("pending cleanup state is unavailable"))?;
        if state.locator_phase == CleanupPhase::Published {
            self.locator.verify_locator(&state.locator_wire)?;
            self.locator.remove_matching(state.locator_identity)?;
            state.locator_phase = CleanupPhase::Unlinked;
        }
        if state.locator_phase == CleanupPhase::Unlinked {
            #[cfg(test)]
            if std::mem::take(&mut state.fail_locator_directory_sync_once) {
                return Err(io::Error::other("injected locator-directory sync failure"));
            }
            self.locator.directory.file.sync_all()?;
            state.locator_phase = CleanupPhase::Synced;
        }
        Ok(())
    }

    pub(crate) fn claim_terminal_residue(&self) -> (Option<TerminalResidueCleanup>, bool) {
        let state = match self.state.lock() {
            Ok(state) if state.locator_phase == CleanupPhase::Synced => state,
            _ => return (None, true),
        };
        #[cfg(test)]
        let fail_metadata_clone = state.fail_metadata_clone_once;
        let claim = |source: &Entry, target, identity, cap, sha256| {
            source
                .rename_to(target)
                .and_then(|claimed| {
                    #[cfg(test)]
                    if fail_metadata_clone && target == METADATA_TOMBSTONE_NAME {
                        Err(io::Error::other("injected tombstone clone failure"))
                    } else {
                        claimed.detached_capability()
                    }
                    #[cfg(not(test))]
                    claimed.detached_capability()
                })
                .map(|entry| ClaimedResidue(entry, identity, cap, sha256))
                .ok()
        };
        let m = claim(
            &self.metadata,
            METADATA_TOMBSTONE_NAME,
            state.metadata_identity,
            MAX_METADATA_BYTES,
            state.metadata_sha256,
        );
        let r = claim(
            &self.raw,
            RAW_TOMBSTONE_NAME,
            state.raw_identity,
            MAX_RAW_BYTES,
            state.metadata_wire.raw_sha256,
        );
        let failed = m.is_none() | r.is_none() | self.metadata.directory.file.sync_all().is_err();
        (
            Some(TerminalResidueCleanup {
                residue: [m, r],
                #[cfg(test)]
                stall: state.residue_cleanup_stall.clone(),
            }),
            failed,
        )
    }

    #[cfg(test)]
    pub(crate) fn fail_locator_directory_sync_once_for_test(&self) {
        self.state.lock().unwrap().fail_locator_directory_sync_once = true;
    }

    #[cfg(test)]
    pub(crate) fn fail_metadata_clone_once_for_test(&self) {
        self.state.lock().unwrap().fail_metadata_clone_once = true;
    }

    #[cfg(test)]
    pub(crate) fn stall_residue_cleanup_for_test(&self, stall: ResidueCleanupStall) {
        self.state.lock().unwrap().residue_cleanup_stall = Some(stall);
    }

    pub(crate) fn record_rollback_failed(&self) -> io::Result<()> {
        self.update_metadata(|metadata| metadata.rollback_failed = true)
    }

    /// Record that the undo is about to write `document`, which is not the
    /// raw prior. The next start then accepts exactly this file.
    pub(crate) fn record_undo_document(&self, document: &str) -> io::Result<()> {
        let digest = history_v2::encode_hex(&Sha256::digest(document.as_bytes()));
        self.update_metadata(|metadata| metadata.undo_sha256 = Some(digest))
    }

    /// Replace compact metadata only; locator linkage deliberately excludes
    /// metadata inode and digest, while the raw identity remains exact.
    fn update_metadata(&self, change: impl FnOnce(&mut Metadata)) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("pending metadata state is unavailable"))?;
        if state.locator_phase != CleanupPhase::Published {
            return Err(invalid("pending cleanup has already started"));
        }
        self.locator.verify_locator(&state.locator_wire)?;
        self.metadata
            .verify_metadata(state.metadata_identity, &state.metadata_wire)?;
        self.raw
            .verify_raw(state.raw_identity, &state.metadata_wire)?;
        let mut updated = state.metadata_wire.clone();
        change(&mut updated);
        let bytes = encode_metadata(&updated)?;
        let identity = self.metadata.replace(&bytes)?;
        state.metadata_wire = updated;
        state.metadata_identity = identity;
        state.metadata_sha256 = Sha256::digest(&bytes).into();
        Ok(())
    }
}

struct ClaimedResidue(Entry, FileIdentity, usize, [u8; 32]);

pub(crate) struct TerminalResidueCleanup {
    residue: [Option<ClaimedResidue>; 2],
    #[cfg(test)]
    stall: Option<ResidueCleanupStall>,
}

impl TerminalResidueCleanup {
    pub(crate) fn cleanup(self) -> bool {
        #[cfg(test)]
        if let Some(stall) = &self.stall {
            stall.block();
        }
        let [metadata, raw] = self.residue;
        metadata.is_some_and(ClaimedResidue::cleanup_failed)
            | raw.is_some_and(ClaimedResidue::cleanup_failed)
    }
}

impl ClaimedResidue {
    fn cleanup_failed(self) -> bool {
        let Ok((bytes, identity)) = self.0.read_bounded(self.2) else {
            return true;
        };
        identity != self.1
            || <[u8; 32]>::from(Sha256::digest(&bytes)) != self.3
            || self.0.remove_matching(self.1).is_err()
            || self.0.directory.file.sync_all().is_err()
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct ResidueCleanupStall {
    started: Arc<tokio::sync::Notify>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

#[cfg(test)]
impl ResidueCleanupStall {
    fn block(&self) {
        self.started.notify_one();
        let (lock, ready) = &*self.release;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = ready.wait(released).unwrap();
        }
    }

    /// Resolves once the detached cleanup thread has reached the stall.
    pub(crate) async fn started(&self) {
        self.started.notified().await;
    }

    pub(crate) fn release(&self) {
        let (lock, ready) = &*self.release;
        *lock.lock().unwrap() = true;
        ready.notify_all();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Locator {
    version: u32,
    confirm_id: String,
    metadata_path: LosslessPath,
    config_target: LosslessPath,
    #[serde(with = "history_digest")]
    prior_sha256: [u8; 32],
    #[serde(with = "history_digest")]
    prior_source_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metadata {
    version: u32,
    confirm_id: String,
    deadline_unix_seconds: u64,
    rollback_failed: bool,
    /// Lowercase hex digest of the config that an undo is about to write
    /// instead of the raw prior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    undo_sha256: Option<String>,
    raw_name: LosslessPath,
    raw_length: u64,
    #[serde(with = "history_digest")]
    raw_sha256: [u8; 32],
    #[serde(with = "history_digest")]
    raw_source_sha256: [u8; 32],
    raw_device: u64,
    raw_inode: u64,
    manifest: Manifest,
}

pub(crate) fn encode_locator(value: &Locator) -> io::Result<Vec<u8>> {
    validate_locator(value)?;
    let mut bytes = serde_json::to_vec(value).map_err(invalid)?;
    bytes.push(b'\n');
    enforce_cap("locator", bytes.len(), MAX_LOCATOR_BYTES)?;
    Ok(bytes)
}

pub(crate) fn decode_locator(bytes: &[u8]) -> io::Result<Locator> {
    enforce_cap("locator", bytes.len(), MAX_LOCATOR_BYTES)?;
    if !bytes.starts_with(b"{\"version\":3,") {
        return Err(invalid("locator is not canonical v3"));
    }
    let value: Locator = serde_json::from_slice(bytes).map_err(invalid)?;
    validate_locator(&value)?;
    if encode_locator(&value)? != bytes {
        return Err(invalid("non-canonical v3 locator"));
    }
    Ok(value)
}

fn validate_locator(value: &Locator) -> io::Result<()> {
    if value.version != VERSION {
        return Err(invalid("unsupported locator version"));
    }
    validate_confirm_id(&value.confirm_id)?;
    for path in [&value.metadata_path, &value.config_target] {
        let decoded = path_from_wire(path)?;
        if !decoded.is_absolute() || has_parent_dir(&decoded) {
            return Err(invalid("locator path is not absolute and lexical"));
        }
    }
    Ok(())
}

pub(crate) fn encode_metadata(value: &Metadata) -> io::Result<Vec<u8>> {
    validate_metadata(value)?;
    let mut bytes = serde_json::to_vec(value).map_err(invalid)?;
    bytes.push(b'\n');
    enforce_cap("metadata", bytes.len(), MAX_METADATA_BYTES)?;
    Ok(bytes)
}

pub(crate) fn decode_metadata(bytes: &[u8]) -> io::Result<Metadata> {
    enforce_cap("metadata", bytes.len(), MAX_METADATA_BYTES)?;
    if !bytes.starts_with(b"{\"version\":3,") {
        return Err(invalid("metadata is not canonical v3"));
    }
    let value: Metadata = serde_json::from_slice(bytes).map_err(invalid)?;
    validate_metadata(&value)?;
    if encode_metadata(&value)? != bytes {
        return Err(invalid("non-canonical v3 metadata"));
    }
    Ok(value)
}

fn validate_metadata(value: &Metadata) -> io::Result<()> {
    if value.version != VERSION {
        return Err(invalid("unsupported metadata version"));
    }
    validate_confirm_id(&value.confirm_id)?;
    if value.raw_name.0 != RAW_FILE_NAME.as_bytes() {
        return Err(invalid("metadata does not name the fixed raw object"));
    }
    if value.raw_length > MAX_RAW_BYTES as u64 {
        return Err(limit("raw normalized prior", MAX_RAW_BYTES));
    }
    history_v2::validate_manifest(&value.manifest)?;
    if value.manifest.toml_sha256 != value.raw_sha256
        || history_v2::manifest_source_sha256(&value.manifest) != value.raw_source_sha256
    {
        return Err(invalid("metadata digest linkage mismatch"));
    }
    Ok(())
}

fn validate_linkage(locator: &Locator, metadata: &Metadata) -> io::Result<()> {
    if locator.confirm_id != metadata.confirm_id
        || locator.prior_sha256 != metadata.raw_sha256
        || locator.prior_source_sha256 != metadata.raw_source_sha256
    {
        return Err(invalid("locator and metadata linkage mismatch"));
    }
    Ok(())
}

fn validate_raw(bytes: &[u8], identity: FileIdentity, metadata: &Metadata) -> io::Result<()> {
    if bytes.len() as u64 != metadata.raw_length
        || identity.device != metadata.raw_device
        || identity.inode != metadata.raw_inode
        || <[u8; 32]>::from(Sha256::digest(bytes)) != metadata.raw_sha256
    {
        return Err(invalid("raw normalized-prior identity or digest mismatch"));
    }
    std::str::from_utf8(bytes).map_err(invalid)?;
    Ok(())
}

fn verify_snapshot(
    snapshot: &AcceptedConfigSnapshot,
    normalized_toml: &str,
    metadata: &Metadata,
) -> io::Result<()> {
    config_history::verify_retained_snapshot(
        snapshot,
        normalized_toml,
        &metadata.manifest,
        metadata.raw_source_sha256,
    )
    .map_err(invalid)
}

fn validate_confirm_id(value: &str) -> io::Result<()> {
    if value.trim().is_empty()
        || value.chars().count() > MAX_CONFIRM_ID_CHARS
        || value.chars().any(char::is_control)
    {
        return Err(invalid("invalid confirm id"));
    }
    Ok(())
}

#[derive(Debug)]
struct Directory {
    file: File,
    real_path: PathBuf,
}

impl Directory {
    fn pin(path: &Path) -> io::Result<Arc<Self>> {
        let directory = Self::pin_unchecked(path)?;
        directory.validate_private()?;
        Ok(directory)
    }

    fn pin_unchecked(path: &Path) -> io::Result<Arc<Self>> {
        use nix::fcntl::{OFlag, open};
        use nix::sys::stat::Mode;

        let real_path = std::fs::canonicalize(path)
            .map_err(|error| io::Error::new(error.kind(), "pending parent unavailable"))?;
        let fd = open(
            &real_path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(errno)?;
        Ok(Arc::new(Self {
            file: File::from(fd),
            real_path,
        }))
    }

    /// The locator must still find this authority after a process restart.
    fn validate_durable_path(&self) -> io::Result<()> {
        if std::fs::canonicalize(&self.real_path)? != self.real_path {
            return Err(invalid("pending directory path is no longer canonical"));
        }
        let current = std::fs::metadata(&self.real_path)?;
        let retained = self.file.metadata()?;
        if (current.dev(), current.ino()) != (retained.dev(), retained.ino()) {
            return Err(invalid(
                "pending directory path no longer names its retained authority",
            ));
        }
        Ok(())
    }

    fn validate_private(&self) -> io::Result<()> {
        use nix::unistd::geteuid;

        let metadata = self.file.metadata()?;
        if !metadata.is_dir() {
            return Err(invalid(format!(
                "{} is not a directory",
                self.real_path.display()
            )));
        }
        match unsafe_directory(
            &self.real_path,
            metadata.mode() & 0o7777,
            metadata.uid(),
            geteuid().as_raw(),
        ) {
            Some(reason) => Err(invalid(reason)),
            None => Ok(()),
        }
    }
}

/// The path as one shell word, or `None` when it cannot be printed exactly.
pub(super) fn shell_path(path: &Path) -> Option<String> {
    Some(format!("'{}'", path.to_str()?.replace('\'', r"'\''")))
}

/// Why the directory cannot hold a pending transaction, and what to do.
fn unsafe_directory(path: &Path, mode: u32, owner: u32, daemon: u32) -> Option<String> {
    if owner == daemon && mode & 0o022 == 0 {
        return None;
    }
    // No command for a directory of another user or with the sticky bit: it
    // can be a shared one, such as /tmp. None either for a path that cannot
    // be printed exactly.
    let fix = match shell_path(path) {
        Some(exact) if owner == daemon && mode & 0o1000 == 0 => {
            format!("run `chmod go-w {exact}`")
        }
        _ => format!("use a directory that uid {daemon} owns and no other user writes to"),
    };
    let path = path.display();
    Some(format!(
        "directory {path} has mode {mode:04o} and owner uid {owner}, but it must belong to \
         the daemon (uid {daemon}) and not be group- or world-writable; {fix}"
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

impl FileIdentity {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

#[derive(Debug)]
struct Entry {
    directory: Arc<Directory>,
    name: OsString,
}

struct EntryPublishError {
    error: io::Error,
    renamed: bool,
}

impl Entry {
    fn fixed(directory: Arc<Directory>, name: &str) -> Self {
        Self {
            directory,
            name: OsString::from(name),
        }
    }

    fn pin(path: &Path) -> io::Result<Self> {
        Self::pin_inner(path, true)
    }

    fn pin_for_absence(path: &Path) -> io::Result<Self> {
        Self::pin_inner(path, false)
    }

    fn pin_inner(path: &Path, private: bool) -> io::Result<Self> {
        let absolute = absolute_path(path)?;
        let name = absolute
            .file_name()
            .ok_or_else(|| invalid("pending file has no final component"))?
            .to_os_string();
        let parent = absolute
            .parent()
            .ok_or_else(|| invalid("pending file has no parent"))?;
        let directory = if private {
            Directory::pin(parent)?
        } else {
            Directory::pin_unchecked(parent)?
        };
        Ok(Self { directory, name })
    }

    fn absolute_path(&self) -> PathBuf {
        self.directory.real_path.join(&self.name)
    }

    fn detached_capability(&self) -> io::Result<Self> {
        Ok(Self {
            directory: Arc::new(Directory {
                file: self.directory.file.try_clone()?,
                real_path: PathBuf::new(),
            }),
            name: self.name.clone(),
        })
    }

    fn rename_to(&self, target: &str) -> io::Result<Self> {
        use rustix::fs::{RenameFlags, renameat_with};

        renameat_with(
            &self.directory.file,
            Path::new(&self.name),
            &self.directory.file,
            Path::new(target),
            RenameFlags::NOREPLACE,
        )
        .map_err(io::Error::from)?;
        Ok(Self::fixed(Arc::clone(&self.directory), target))
    }

    fn stage_name(&self) -> io::Result<OsString> {
        append_name(&self.name, b".tmp")
    }

    fn exists(&self) -> io::Result<bool> {
        use nix::fcntl::AtFlags;
        use nix::sys::stat::fstatat;

        match fstatat(
            &self.directory.file,
            Path::new(&self.name),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => Ok(true),
            Err(nix::errno::Errno::ENOENT) => Ok(false),
            Err(error) => Err(errno(error)),
        }
    }

    fn open_nofollow(&self) -> io::Result<File> {
        use nix::fcntl::{OFlag, openat};
        use nix::sys::stat::Mode;

        openat(
            &self.directory.file,
            Path::new(&self.name),
            OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(errno)
    }

    /// The config file, if it has this digest. Its mode does not matter.
    fn read_config_with_digest(&self, sha256_hex: &str) -> Option<(Vec<u8>, File)> {
        let file = self.open_nofollow().ok()?;
        let mut bytes = Vec::new();
        rustbgpd_api::credential_file::read_bounded(
            &file,
            crate::config::MAX_CONFIG_FILE_BYTES,
            &mut bytes,
        )
        .ok()?;
        (history_v2::encode_hex(&Sha256::digest(&bytes)) == sha256_hex).then_some((bytes, file))
    }

    fn read_bounded(&self, cap: usize) -> io::Result<(Vec<u8>, FileIdentity)> {
        let mut file = self.open_nofollow()?;
        let metadata = file.metadata()?;
        validate_file_metadata(&metadata, cap)?;
        let identity = FileIdentity::from_metadata(&metadata);
        Ok((read_opened(&mut file, &metadata, cap)?, identity))
    }

    fn read_exact_bounded(&self, declared: u64) -> io::Result<(Vec<u8>, FileIdentity)> {
        if declared > MAX_RAW_BYTES as u64 {
            return Err(limit("raw normalized prior", MAX_RAW_BYTES));
        }
        let mut file = self.open_nofollow()?;
        let metadata = file.metadata()?;
        validate_file_metadata(&metadata, MAX_RAW_BYTES)?;
        if metadata.len() != declared {
            return Err(invalid("raw normalized-prior declared length mismatch"));
        }
        let identity = FileIdentity::from_metadata(&metadata);
        Ok((read_opened(&mut file, &metadata, MAX_RAW_BYTES)?, identity))
    }

    fn publish_with(
        &self,
        bytes: &[u8],
        role: PublishRole,
        step: &mut impl FnMut(PublishStep) -> io::Result<()>,
    ) -> Result<FileIdentity, EntryPublishError> {
        use nix::fcntl::{OFlag, openat};
        use nix::sys::stat::{Mode, fchmod};
        use rustix::fs::{RenameFlags, renameat_with};

        let stage = self.stage_name().map_err(|error| EntryPublishError {
            error,
            renamed: false,
        })?;
        self.cleanup_stage().map_err(|error| EntryPublishError {
            error,
            renamed: false,
        })?;
        let stage_entry = Self {
            directory: Arc::clone(&self.directory),
            name: stage.clone(),
        };
        let fd = openat(
            &self.directory.file,
            Path::new(&stage),
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|error| EntryPublishError {
            error: errno(error),
            renamed: false,
        })?;
        let mut file = File::from(fd);
        fchmod(&file, Mode::from_bits_truncate(0o600)).map_err(|error| EntryPublishError {
            error: errno(error),
            renamed: false,
        })?;
        let identity =
            FileIdentity::from_metadata(&file.metadata().map_err(|error| EntryPublishError {
                error,
                renamed: false,
            })?);
        let mut renamed = false;
        let result = (|| {
            file.write_all(bytes)?;
            step(PublishStep::for_role(role, 0))?;
            file.sync_all()?;
            drop(file);
            step(PublishStep::for_role(role, 1))?;
            renameat_with(
                &self.directory.file,
                Path::new(&stage),
                &self.directory.file,
                Path::new(&self.name),
                RenameFlags::NOREPLACE,
            )
            .map_err(io::Error::from)?;
            renamed = true;
            step(PublishStep::for_role(role, 2))?;
            self.directory.file.sync_all()
        })();
        if let Err(error) = result {
            let _ = stage_entry.remove_matching(identity);
            if !(role == PublishRole::Locator && renamed) {
                let _ = self.remove_matching(identity);
                let _ = self.directory.file.sync_all();
            }
            return Err(EntryPublishError { error, renamed });
        }
        Ok(identity)
    }

    fn replace(&self, bytes: &[u8]) -> io::Result<FileIdentity> {
        self.replace_retaining_file(bytes)
            .map(|(identity, _)| identity)
    }

    fn replace_retaining_file(&self, bytes: &[u8]) -> io::Result<(FileIdentity, File)> {
        use nix::fcntl::{OFlag, openat, renameat};
        use nix::sys::stat::{Mode, fchmod};

        let stage = self.stage_name()?;
        self.cleanup_stage()?;
        let fd = openat(
            &self.directory.file,
            Path::new(&stage),
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(errno)?;
        let mut file = File::from(fd);
        fchmod(&file, Mode::from_bits_truncate(0o600)).map_err(errno)?;
        let identity = FileIdentity::from_metadata(&file.metadata()?);
        file.write_all(bytes)?;
        file.sync_all()?;
        renameat(
            &self.directory.file,
            Path::new(&stage),
            &self.directory.file,
            Path::new(&self.name),
        )
        .map_err(errno)?;
        self.directory.file.sync_all()?;
        Ok((identity, file))
    }

    fn cleanup_stage(&self) -> io::Result<()> {
        remove_named_safe(&self.directory.file, &self.stage_name()?)?;
        self.directory.file.sync_all()
    }

    fn remove_matching(&self, expected: FileIdentity) -> io::Result<()> {
        use nix::fcntl::AtFlags;
        use nix::sys::stat::{SFlag, fstatat};
        use nix::unistd::{UnlinkatFlags, geteuid, unlinkat};

        let stat = fstatat(
            &self.directory.file,
            Path::new(&self.name),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(errno)?;
        if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG
            || stat.st_uid != geteuid().as_raw()
            || stat.st_mode & 0o7777 != 0o600
            || stat.st_dev as u64 != expected.device
            || stat.st_ino as u64 != expected.inode
        {
            return Err(invalid("pending file identity changed before cleanup"));
        }
        unlinkat(
            &self.directory.file,
            Path::new(&self.name),
            UnlinkatFlags::NoRemoveDir,
        )
        .map_err(errno)
    }

    fn verify_locator(&self, expected: &Locator) -> io::Result<()> {
        let (bytes, _) = self.read_bounded(MAX_LOCATOR_BYTES)?;
        if decode_locator(&bytes)? != *expected {
            return Err(invalid("published locator changed before cleanup"));
        }
        Ok(())
    }

    fn verify_metadata(&self, identity: FileIdentity, expected: &Metadata) -> io::Result<()> {
        let (bytes, actual) = self.read_bounded(MAX_METADATA_BYTES)?;
        if actual != identity || decode_metadata(&bytes)? != *expected {
            return Err(invalid("published metadata changed before cleanup"));
        }
        Ok(())
    }

    fn verify_raw(&self, identity: FileIdentity, metadata: &Metadata) -> io::Result<()> {
        let (bytes, actual) = self.read_exact_bounded(metadata.raw_length)?;
        validate_raw(&bytes, actual, metadata)?;
        if actual != identity {
            return Err(invalid("published raw object changed before cleanup"));
        }
        Ok(())
    }
}

fn cleanup_created(entry: &Entry, identity: FileIdentity) {
    let _ = entry.remove_matching(identity);
    let _ = entry.directory.file.sync_all();
}

fn cleanup_locator_absent_residue_pinned(pending: &Arc<Directory>) -> io::Result<()> {
    remove_named_safe(&pending.file, OsStr::new(METADATA_TOMBSTONE_NAME))?;
    remove_named_safe(&pending.file, OsStr::new(RAW_TOMBSTONE_NAME))?;
    pending.file.sync_all()?;
    let metadata = Entry::fixed(Arc::clone(pending), METADATA_FILE_NAME);
    let raw = Entry::fixed(Arc::clone(pending), RAW_FILE_NAME);
    let metadata_read = metadata.read_bounded(MAX_METADATA_BYTES);
    match metadata_read {
        Ok((bytes, metadata_identity)) => {
            let wire = decode_metadata(&bytes)?;
            let (raw_bytes, raw_identity) = raw.read_exact_bounded(wire.raw_length)?;
            validate_raw(&raw_bytes, raw_identity, &wire)?;
            metadata.remove_matching(metadata_identity)?;
            raw.remove_matching(raw_identity)?;
            pending.file.sync_all()
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Nothing names this prior, and nobody will restore it. The policy
            // files that it lists may be gone, so it is not loaded.
            remove_named_safe(&pending.file, OsStr::new(RAW_FILE_NAME))?;
            pending.file.sync_all()
        }
        Err(error) => Err(error),
    }
}

fn remove_named_safe(directory: &File, name: &OsStr) -> io::Result<()> {
    use nix::fcntl::AtFlags;
    use nix::sys::stat::{SFlag, fstatat};
    use nix::unistd::{UnlinkatFlags, geteuid, unlinkat};

    let stat = match fstatat(directory, Path::new(name), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(nix::errno::Errno::ENOENT) => return Ok(()),
        Err(error) => return Err(errno(error)),
    };
    if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG
        || stat.st_uid != geteuid().as_raw()
        || stat.st_mode & 0o7777 != 0o600
    {
        return Err(invalid("unsafe exact pending residue"));
    }
    // LAN-1020: the detached terminal-residue cleanup thread removes the same
    // tombstone names and can win the unlink between the fstatat above and
    // this unlinkat. The postcondition — name absent — holds either way, so a
    // lost race must not fail the next publication.
    match unlinkat(directory, Path::new(name), UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(nix::errno::Errno::ENOENT) => Ok(()),
        Err(error) => Err(errno(error)),
    }
}

fn validate_file_metadata(metadata: &std::fs::Metadata, cap: usize) -> io::Result<()> {
    use nix::unistd::geteuid;

    validate_file_metadata_values(
        metadata.is_file(),
        metadata.uid(),
        metadata.mode(),
        metadata.len(),
        cap,
        geteuid().as_raw(),
    )
}

fn validate_file_metadata_values(
    regular: bool,
    owner: u32,
    mode: u32,
    length: u64,
    cap: usize,
    expected_owner: u32,
) -> io::Result<()> {
    if !regular || owner != expected_owner || mode & 0o7777 != 0o600 || length > cap as u64 {
        return Err(invalid("unsafe pending file metadata"));
    }
    Ok(())
}

fn read_opened(file: &mut File, metadata: &std::fs::Metadata, cap: usize) -> io::Result<Vec<u8>> {
    file.rewind()?;
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| invalid("pending file length does not fit this platform"))?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() || bytes.len() > cap {
        return Err(invalid("pending file changed while reading"));
    }
    Ok(bytes)
}

/// The suffix the unconfirmed candidate is saved under: `.unconfirmed-` and
/// the first 16 hex digits of the journaled metadata's SHA-256. A re-run of
/// the same interrupted revert derives the same name, so it finds its own
/// earlier save; a later transaction's revert gets a name of its own and
/// never meets an earlier candidate.
fn backup_suffix(metadata_bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let digest = Sha256::digest(metadata_bytes);
    let mut suffix = String::from(".unconfirmed-");
    for byte in &digest[..8] {
        let _ = write!(suffix, "{byte:02x}");
    }
    suffix
}

/// Move the candidate at `target` to `backup_name` without replacing any
/// file. An existing backup is accepted only as this revert's own earlier
/// save: either the same inode is still linked at the target (stopped
/// between link and unlink), or the target already holds the restored
/// `prior` (stopped after the restore). Anything else refuses boot before
/// the candidate or the backup is touched.
fn save_candidate_aside(
    target: &Entry,
    backup_suffix: &str,
    prior: &[u8],
    step: &mut impl FnMut(BootStep) -> io::Result<()>,
) -> io::Result<()> {
    use nix::fcntl::AtFlags;
    use nix::sys::stat::fstatat;
    use nix::unistd::{UnlinkatFlags, linkat, unlinkat};

    let backup_name = append_name(&target.name, backup_suffix.as_bytes())?;
    step(BootStep::CandidateSave)?;
    let mut unlink_target = || {
        // The backup name must survive even if the unlink reaches disk first.
        // A same-inode retry can also follow a stop before this sync.
        step(BootStep::BackupDirectorySync)?;
        target.directory.file.sync_all()?;
        unlinkat(
            &target.directory.file,
            Path::new(&target.name),
            UnlinkatFlags::NoRemoveDir,
        )
        .map_err(errno)?;
        target.directory.file.sync_all()
    };
    match linkat(
        &target.directory.file,
        Path::new(&target.name),
        &target.directory.file,
        Path::new(&backup_name),
        AtFlags::empty(),
    ) {
        Ok(()) => unlink_target(),
        // The target is gone: an earlier run moved it aside already.
        Err(nix::errno::Errno::ENOENT) => Ok(()),
        Err(nix::errno::Errno::EEXIST) => {
            let identity = |name: &OsStr| {
                fstatat(
                    &target.directory.file,
                    Path::new(name),
                    AtFlags::AT_SYMLINK_NOFOLLOW,
                )
                .map(|stat| (stat.st_dev, stat.st_ino))
                .map_err(errno)
            };
            if identity(&target.name)? == identity(&backup_name)? {
                return unlink_target();
            }
            let (current, _) = target.read_bounded(MAX_RAW_BYTES)?;
            if current == prior {
                return Ok(());
            }
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                BackupNameTaken(backup_suffix.to_string()),
            ))
        }
        Err(error) => Err(errno(error)),
    }
}

fn verify_launch_target(launch: &Path, recorded: &Path) -> io::Result<()> {
    match resolve_launch_target(launch, false) {
        Ok(current) if current == recorded => Ok(()),
        Ok(_) => Err(invalid("launch config target changed")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn resolve_launch_target(launch: &Path, require_present: bool) -> io::Result<PathBuf> {
    let parent = launch
        .parent()
        .ok_or_else(|| invalid("launch config has no parent"))?;
    let directory = Directory::pin(parent)?;
    let name = launch
        .file_name()
        .ok_or_else(|| invalid("launch config has no name"))?;
    match std::fs::canonicalize(launch) {
        Ok(target) => normalize_absolute(&target),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            use nix::fcntl::{AtFlags, readlinkat};
            use nix::sys::stat::{SFlag, fstatat};

            match fstatat(
                &directory.file,
                Path::new(name),
                AtFlags::AT_SYMLINK_NOFOLLOW,
            ) {
                Ok(stat)
                    if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT
                        == SFlag::S_IFLNK =>
                {
                    let link = readlinkat(&directory.file, Path::new(name)).map_err(errno)?;
                    let target = if Path::new(&link).is_absolute() {
                        PathBuf::from(link)
                    } else {
                        directory.real_path.join(link)
                    };
                    reject_ambiguous_terminal_path(&target)?;
                    canonicalize_allow_missing(&target)
                }
                Ok(_) => Err(invalid("launch config target is not resolvable")),
                Err(nix::errno::Errno::ENOENT) if !require_present => {
                    Err(io::Error::from(io::ErrorKind::NotFound))
                }
                Err(nix::errno::Errno::ENOENT) => {
                    Err(invalid("launch config is missing before confirmed apply"))
                }
                Err(error) => Err(errno(error)),
            }
        }
        Err(error) => Err(error),
    }
}

fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    reject_ambiguous_terminal_path(&absolute)?;
    normalize_absolute(&absolute)
}

fn canonicalize_allow_missing(path: &Path) -> io::Result<PathBuf> {
    let mut probe = path.to_path_buf();
    let mut missing = Vec::new();
    loop {
        match std::fs::canonicalize(&probe) {
            Ok(mut existing) => {
                for component in missing.iter().rev() {
                    existing.push(component);
                }
                return normalize_absolute(&existing);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(
                    probe
                        .file_name()
                        .ok_or_else(|| invalid("dangling launch target has no ancestor"))?
                        .to_os_string(),
                );
                if !probe.pop() {
                    return Err(invalid("dangling launch target escapes root"));
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn reject_ambiguous_terminal_path(path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.ends_with(b"/") || bytes.ends_with(b"/.") || bytes.ends_with(b"/..") {
        return Err(invalid("pending path has no unambiguous final component"));
    }
    Ok(())
}

fn normalize_launch_path(path: &Path) -> io::Result<PathBuf> {
    if has_parent_dir(path) {
        return Err(invalid("launch config path contains ParentDir"));
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                out.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => unreachable!(),
        }
    }
    Ok(out)
}

fn normalize_absolute(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(invalid("path is not absolute"));
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                out.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return Err(invalid("path escapes root"));
                }
            }
        }
    }
    Ok(out)
}

fn has_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|component| component == Component::ParentDir)
}

fn append_name(name: &OsStr, suffix: &[u8]) -> io::Result<OsString> {
    let mut bytes = name.as_bytes().to_vec();
    bytes.extend_from_slice(suffix);
    if bytes.contains(&0) || bytes.len() > MAX_PATH_BYTES {
        return Err(invalid("pending basename exceeds its bound"));
    }
    Ok(OsString::from_vec(bytes))
}

fn path_to_wire(path: &Path) -> io::Result<LosslessPath> {
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute() || bytes.len() > MAX_PATH_BYTES || bytes.contains(&0) {
        return Err(invalid("pending path is not canonical"));
    }
    Ok(LosslessPath(bytes.to_vec()))
}

fn path_from_wire(path: &LosslessPath) -> io::Result<PathBuf> {
    if path.0.len() > MAX_PATH_BYTES || path.0.contains(&0) {
        return Err(invalid("encoded pending path is invalid"));
    }
    Ok(PathBuf::from(OsString::from_vec(path.0.clone())))
}

fn enforce_cap(name: &str, len: usize, cap: usize) -> io::Result<()> {
    if len > cap {
        return Err(limit(name, cap));
    }
    Ok(())
}

fn errno(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn limit(name: &str, bytes: usize) -> io::Error {
    invalid(format!("{name} exceeds its {bytes}-byte limit"))
}

mod history_digest {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        digest: &[u8; 32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::history_v2::encode_hex(digest))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 32], D::Error> {
        let value = String::deserialize(deserializer)?;
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(serde::de::Error::custom(
                "digest must be 64 lowercase hexadecimal characters",
            ));
        }
        let mut digest = [0u8; 32];
        let (pairs, []) = value.as_bytes().as_chunks::<2>() else {
            unreachable!("digest length was validated")
        };
        for (index, pair) in pairs.iter().enumerate() {
            let digit = |byte| {
                if byte <= b'9' {
                    byte - b'0'
                } else {
                    byte - b'a' + 10
                }
            };
            digest[index] = (digit(pair[0]) << 4) | digit(pair[1]);
        }
        Ok(digest)
    }
}

#[cfg(test)]
mod tests {
    use crate::config::Config;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::test_support::tier_authorized_uds_test_config;

    #[test]
    fn unsafe_directory_suggests_only_a_command_that_is_safe_to_run() {
        let reason = |path: &str, mode, owner| unsafe_directory(Path::new(path), mode, owner, 1000);

        assert_eq!(reason("/etc/rustbgpd", 0o755, 1000), None);
        assert_eq!(
            reason("/srv/it's here", 0o775, 1000).unwrap(),
            "directory /srv/it's here has mode 0775 and owner uid 1000, but it must belong to \
             the daemon (uid 1000) and not be group- or world-writable; \
             run `chmod go-w '/srv/it'\\''s here'`"
        );
        for (mode, owner) in [(0o755, 0), (0o1777, 0), (0o1777, 1000)] {
            let shared = reason("/tmp", mode, owner).unwrap();
            assert!(
                shared
                    .ends_with("; use a directory that uid 1000 owns and no other user writes to"),
                "{shared}"
            );
        }
        // The printed name of this directory would be another directory.
        let inexact = Path::new(OsStr::from_bytes(b"/srv/\xff"));
        let inexact = unsafe_directory(inexact, 0o775, 1000, 1000).unwrap();
        assert!(!inexact.contains("chmod"), "{inexact}");
    }

    #[test]
    fn a_config_directory_open_to_others_is_reported_before_a_change() {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.toml");
        fs::write(&config, "").unwrap();
        let refusal = |mode| {
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(mode)).unwrap();
            let launch = LaunchIdentity::resolve(&config).unwrap();
            launch.confirmed_change_refusal()
        };
        assert_eq!(refusal(0o755), None);
        let reason = refusal(0o775).unwrap();
        assert!(reason.contains("has mode 0775"), "{reason}");
        assert!(reason.contains("run `chmod go-w "), "{reason}");
        // Root can write everywhere, so only other users see it as read-only.
        if !nix::unistd::geteuid().is_root() {
            assert_eq!(refusal(0o555), None);
        }
        refusal(0o755);
    }

    #[test]
    fn v3_confirm_id_bound_matches_the_live_request_bound() {
        assert_eq!(MAX_CONFIRM_ID_CHARS, rustbgpd_api::MAX_CONFIRM_ID_CHARS);
    }

    fn private(path: &Path) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn config_toml(asn: u32, state: &Path) -> String {
        tier_authorized_uds_test_config(&format!(
            r#"
[global]
asn = {asn}
router_id = "192.0.2.1"
listen_port = 0
runtime_state_dir = {state:?}
[global.telemetry]
log_format = "json"
"#,
            state = state.display().to_string(),
        ))
    }

    struct Fixture {
        _root: tempfile::TempDir,
        config: PathBuf,
        state: PathBuf,
        raw: PathBuf,
        metadata: PathBuf,
        launch: LaunchIdentity,
        prior: Arc<AcceptedConfigSnapshot>,
    }

    /// Every saved unconfirmed candidate beside `config`, by name.
    fn unconfirmed_backups(config: &Path) -> Vec<PathBuf> {
        let prefix = format!(
            "{}.unconfirmed",
            config.file_name().unwrap().to_str().unwrap()
        );
        let mut backups: Vec<PathBuf> = fs::read_dir(config.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(&prefix))
            })
            .collect();
        backups.sort();
        backups
    }

    /// Two unconfirmed transactions reverted at two boots: each candidate
    /// survives under its own name, and the config is the prior both times.
    #[test]
    fn a_second_boot_revert_keeps_its_own_candidate() {
        let fixture = fixture();
        for (confirm_id, candidate) in [("first", "candidate-one"), ("second", "candidate-two")] {
            fixture
                .launch
                .publish(&fixture.state, confirm_id, 9, &fixture.prior)
                .unwrap();
            fs::write(&fixture.config, candidate).unwrap();
            assert!(
                fixture.launch.boot_revert_check().unwrap().is_some(),
                "{confirm_id}"
            );
            assert_eq!(
                fs::read_to_string(&fixture.config).unwrap(),
                fixture.prior.normalized_toml(),
                "{confirm_id}"
            );
        }
        let saved: Vec<String> = unconfirmed_backups(&fixture.config)
            .iter()
            .map(|path| fs::read_to_string(path).unwrap())
            .collect();
        assert!(saved.contains(&"candidate-one".to_string()), "{saved:?}");
        assert!(saved.contains(&"candidate-two".to_string()), "{saved:?}");
    }

    /// The reported suffix names the file holding this revert's candidate.
    /// A different file already under that name refuses boot with the
    /// candidate, the occupant and the pending authority untouched.
    #[test]
    fn boot_revert_reports_its_backup_and_refuses_an_occupied_name() {
        let fixture = fixture();
        fixture
            .launch
            .publish(&fixture.state, "reported", 9, &fixture.prior)
            .unwrap();
        fs::write(&fixture.config, "candidate-reported").unwrap();
        let reverted = fixture.launch.boot_revert_check().unwrap().unwrap();
        let mut name = fixture.config.clone().into_os_string();
        name.push(reverted.notice.backup_suffix.unwrap());
        assert_eq!(fs::read_to_string(&name).unwrap(), "candidate-reported");

        fixture
            .launch
            .publish(&fixture.state, "occupied", 9, &fixture.prior)
            .unwrap();
        fs::write(&fixture.config, "candidate-occupied").unwrap();
        let suffix = backup_suffix(&fs::read(&fixture.metadata).unwrap());
        let mut occupied = fixture.config.clone().into_os_string();
        occupied.push(&suffix);
        fs::write(&occupied, "someone else's file").unwrap();
        let Err(error) = fixture.launch.boot_revert_check() else {
            panic!("an occupied backup name must refuse boot");
        };
        assert!(error.contains("already taken"), "{error}");
        assert!(
            error.contains(&suffix),
            "the occupied suffix must be named: {error}"
        );
        assert!(
            !error.contains(&fixture.config.display().to_string())
                && !error.contains(&fixture.state.display().to_string()),
            "locator-carried paths must remain redacted: {error}"
        );
        assert_eq!(
            fs::read_to_string(&fixture.config).unwrap(),
            "candidate-occupied"
        );
        assert_eq!(
            fs::read_to_string(&occupied).unwrap(),
            "someone else's file"
        );
        assert!(fixture.launch.locator_path().exists());
    }

    #[test]
    fn pending_authority_stays_in_the_pinned_directory_after_a_chained_symlink_swap() {
        let fixture = fixture();
        let state = crate::test_support::RuntimeStateRedirect::new();
        let pinned = Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&state.path).unwrap());
        state.redirect();
        let pending = fixture
            .launch
            .clone()
            .with_pending_directory(pinned)
            .publish(&state.path, "pinned-pending", 9, &fixture.prior)
            .unwrap();

        assert!(state.original.join(RAW_FILE_NAME).is_file());
        assert!(state.original.join(METADATA_FILE_NAME).is_file());
        assert_eq!(fs::read_dir(&state.replacement).unwrap().count(), 0);
        let locator = decode_locator(&fs::read(fixture.launch.locator_path()).unwrap()).unwrap();
        assert_eq!(
            path_from_wire(&locator.metadata_path).unwrap(),
            state.original.join(METADATA_FILE_NAME)
        );
        drop(pending);
    }

    #[test]
    fn pinned_pending_publication_rejects_a_directory_made_writable_after_boot() {
        let fixture = fixture();
        let pinned = Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&fixture.state).unwrap());
        let launch = fixture.launch.with_pending_directory(pinned);
        fs::write(&fixture.raw, fixture.prior.normalized_toml()).unwrap();
        fs::set_permissions(&fixture.raw, fs::Permissions::from_mode(0o600)).unwrap();
        let residue_inode = fs::metadata(&fixture.raw).unwrap().ino();
        fs::set_permissions(&fixture.state, fs::Permissions::from_mode(0o777)).unwrap();
        let error = launch
            .publish(&fixture.state, "unsafe-parent", 9, &fixture.prior)
            .unwrap_err();
        assert!(!error.authority_retained());
        assert!(!launch.locator_path().exists());
        assert_eq!(
            fs::read(&fixture.raw).unwrap(),
            fixture.prior.normalized_toml().as_bytes()
        );
        assert_eq!(fs::metadata(&fixture.raw).unwrap().ino(), residue_inode);
        assert!(!fixture.metadata.exists());
    }

    #[test]
    fn pinned_pending_publication_rejects_a_replaced_durable_directory_path() {
        let fixture = fixture();
        let pinned = Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&fixture.state).unwrap());
        let launch = fixture.launch.with_pending_directory(pinned);
        fs::write(&fixture.raw, fixture.prior.normalized_toml()).unwrap();
        fs::set_permissions(&fixture.raw, fs::Permissions::from_mode(0o600)).unwrap();
        let residue_inode = fs::metadata(&fixture.raw).unwrap().ino();
        let retained = fixture.state.with_file_name("retained-state");
        fs::rename(&fixture.state, &retained).unwrap();
        fs::create_dir(&fixture.state).unwrap();
        private(&fixture.state);
        let error = launch
            .publish(&fixture.state, "replaced-parent", 9, &fixture.prior)
            .unwrap_err();
        assert!(!error.authority_retained());
        assert!(!launch.locator_path().exists());
        assert_eq!(fs::read_dir(&fixture.state).unwrap().count(), 0);
        assert_eq!(
            fs::read(retained.join(RAW_FILE_NAME)).unwrap(),
            fixture.prior.normalized_toml().as_bytes()
        );
        assert_eq!(
            fs::metadata(retained.join(RAW_FILE_NAME)).unwrap().ino(),
            residue_inode
        );
        assert!(!retained.join(METADATA_FILE_NAME).exists());
    }

    #[test]
    fn pinned_pending_publication_rejects_a_noncanonical_durable_directory_path() {
        let fixture = fixture();
        let pinned = Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&fixture.state).unwrap());
        let launch = fixture.launch.with_pending_directory(pinned);
        fs::write(&fixture.raw, fixture.prior.normalized_toml()).unwrap();
        fs::set_permissions(&fixture.raw, fs::Permissions::from_mode(0o600)).unwrap();
        let residue_inode = fs::metadata(&fixture.raw).unwrap().ino();
        let retained = fixture.state.with_file_name("retained-state");
        fs::rename(&fixture.state, &retained).unwrap();
        std::os::unix::fs::symlink(&retained, &fixture.state).unwrap();
        let error = launch
            .publish(&fixture.state, "aliased-parent", 9, &fixture.prior)
            .unwrap_err();
        assert!(!error.authority_retained());
        assert!(!launch.locator_path().exists());
        assert_eq!(
            fs::metadata(retained.join(RAW_FILE_NAME)).unwrap().ino(),
            residue_inode
        );
        assert_eq!(
            fs::read(retained.join(RAW_FILE_NAME)).unwrap(),
            fixture.prior.normalized_toml().as_bytes()
        );
        assert!(!retained.join(METADATA_FILE_NAME).exists());
    }

    fn fixture() -> Fixture {
        let root = tempfile::tempdir().unwrap();
        private(root.path());
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        private(&state);
        let config = root.path().join("rustbgpd.toml");
        let parsed =
            Config::load_toml_with_diagnostics(&config_toml(64_512, &state), "prior").unwrap();
        let prior = AcceptedConfigSnapshot::from_config_for_test(parsed);
        fs::write(&config, prior.normalized_toml()).unwrap();
        let launch = LaunchIdentity::resolve(&config).unwrap();
        Fixture {
            raw: state.join(RAW_FILE_NAME),
            metadata: state.join(METADATA_FILE_NAME),
            _root: root,
            config,
            state,
            launch,
            prior,
        }
    }

    #[test]
    fn all_nine_publication_boundaries_precede_candidate_work() {
        // Destructive proof: deleting any hook or reordering a layer makes its
        // named failure unexpectedly succeed or leaves a lower object behind.
        let steps = [
            PublishStep::RawStageSync,
            PublishStep::RawRename,
            PublishStep::RawDirectorySync,
            PublishStep::MetadataStageSync,
            PublishStep::MetadataRename,
            PublishStep::MetadataDirectorySync,
            PublishStep::LocatorStageSync,
            PublishStep::LocatorRename,
            PublishStep::LocatorDirectorySync,
        ];
        for failed in steps {
            let fixture = fixture();
            let before = fs::read(&fixture.config).unwrap();
            let error = fixture
                .launch
                .publish_with(&fixture.state, "deploy-1", 9, &fixture.prior, |step| {
                    if step == failed {
                        Err(io::Error::other("injected publish boundary"))
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
            assert_eq!(fs::read(&fixture.config).unwrap(), before, "{failed:?}");
            if failed == PublishStep::LocatorDirectorySync {
                assert!(error.authority_retained());
                assert!(fixture.launch.locator_path().exists());
                assert!(fixture.raw.exists() && fixture.metadata.exists());
            } else {
                assert!(!error.authority_retained(), "{failed:?}");
                assert!(!fixture.launch.locator_path().exists(), "{failed:?}");
                assert!(!fixture.raw.exists(), "{failed:?}");
                assert!(!fixture.metadata.exists(), "{failed:?}");
            }
        }
    }

    #[test]
    fn publication_cleanup_never_deletes_a_replacement() {
        // Destructive proof: name-only cleanup removes `replacement` here.
        let fixture = fixture();
        let error = fixture
            .launch
            .publish_with(&fixture.state, "deploy-1", 9, &fixture.prior, |step| {
                if step == PublishStep::RawDirectorySync {
                    let displaced = fixture.state.join("displaced");
                    fs::rename(&fixture.raw, &displaced)?;
                    fs::write(&fixture.raw, b"replacement")?;
                    fs::set_permissions(&fixture.raw, fs::Permissions::from_mode(0o600))?;
                    return Err(io::Error::other("inject after replacement"));
                }
                Ok(())
            })
            .unwrap_err();
        assert!(!error.authority_retained());
        assert_eq!(fs::read(&fixture.raw).unwrap(), b"replacement");
    }

    #[test]
    fn locator_durability_precedes_every_residue_claim() {
        let fixture = fixture();
        let files = fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        files.fail_locator_directory_sync_once_for_test();
        assert!(files.remove_locator_authority().is_err());
        assert!(!fixture.launch.locator_path().exists());
        assert!(fixture.metadata.exists() && fixture.raw.exists());
        let premature = files.claim_terminal_residue();
        assert!(premature.1 && premature.0.is_none());
        assert!(!fixture.state.join(METADATA_TOMBSTONE_NAME).exists());
        assert!(!fixture.state.join(RAW_TOMBSTONE_NAME).exists());

        files
            .remove_locator_authority()
            .expect("retry must establish durable terminal authority state");
        let (cleanup, failed) = files.claim_terminal_residue();
        assert!(!failed);
        assert!(!cleanup.unwrap().cleanup());
        assert!(!fixture.metadata.exists() && !fixture.raw.exists());
    }

    /// A process killed after it unlinked the locator leaves an unlink that a
    /// power failure can still undo. The locator would then name a journal
    /// that is gone, and boot would refuse to start.
    #[test]
    fn publication_syncs_the_absent_locator_before_it_removes_residue() {
        let fixture = fixture();
        fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        fs::remove_file(fixture.launch.locator_path()).unwrap();
        // The step that syncs the locator directory fails on this name.
        let mut stage = fixture.launch.locator_path().into_os_string();
        stage.push(".tmp");
        fs::create_dir(&stage).unwrap();

        fixture
            .launch
            .publish(&fixture.state, "deploy-2", 9, &fixture.prior)
            .unwrap_err();
        assert!(fixture.metadata.exists() && fixture.raw.exists());

        fs::remove_dir(&stage).unwrap();
        fixture
            .launch
            .publish(&fixture.state, "deploy-2", 9, &fixture.prior)
            .unwrap();
    }

    #[test]
    fn delayed_terminal_cleanup_cannot_delete_successor_publication() {
        let fixture = fixture();
        let old = fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        old.remove_locator_authority().unwrap();
        let delayed = old.claim_terminal_residue().0.unwrap();
        let successor = fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        let raw_before = fs::read(&fixture.raw).unwrap();
        let metadata_before = fs::read(&fixture.metadata).unwrap();
        let raw_identity = FileIdentity::from_metadata(&fs::metadata(&fixture.raw).unwrap());
        let metadata_identity =
            FileIdentity::from_metadata(&fs::metadata(&fixture.metadata).unwrap());

        assert!(delayed.cleanup());
        assert!(fixture.launch.locator_path().exists());
        assert_eq!(fs::read(&fixture.raw).unwrap(), raw_before);
        assert_eq!(fs::read(&fixture.metadata).unwrap(), metadata_before);
        assert_eq!(
            FileIdentity::from_metadata(&fs::metadata(&fixture.raw).unwrap()),
            raw_identity
        );
        assert_eq!(
            FileIdentity::from_metadata(&fs::metadata(&fixture.metadata).unwrap()),
            metadata_identity
        );

        successor.remove_locator_authority().unwrap();
        assert!(!successor.claim_terminal_residue().0.unwrap().cleanup());
    }

    #[test]
    fn terminal_cleanup_refuses_tombstone_content_change() {
        let fixture = fixture();
        let files = fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        files.remove_locator_authority().unwrap();
        let cleanup = files.claim_terminal_residue().0.unwrap();
        let metadata_tombstone = fixture.state.join(METADATA_TOMBSTONE_NAME);
        let mut changed = fs::read(&metadata_tombstone).unwrap();
        changed[0] ^= 1;
        fs::write(&metadata_tombstone, changed).unwrap();
        let raw_tombstone = fixture.state.join(RAW_TOMBSTONE_NAME);
        let raw = fs::read(&raw_tombstone).unwrap();
        let replacement = fixture.state.join("identity-replacement");
        fs::write(&replacement, raw).unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(replacement, &raw_tombstone).unwrap();
        assert!(cleanup.cleanup());
        assert!(metadata_tombstone.exists());
        assert!(raw_tombstone.exists());
    }

    #[test]
    fn tombstone_collision_is_no_clobber_and_partial_claim_is_bounded() {
        let collision = fixture();
        let files = collision
            .launch
            .publish(&collision.state, "deploy-1", 9, &collision.prior)
            .unwrap();
        files.remove_locator_authority().unwrap();
        let metadata_tombstone = collision.state.join(METADATA_TOMBSTONE_NAME);
        fs::write(&metadata_tombstone, b"collision sentinel").unwrap();
        fs::set_permissions(&metadata_tombstone, fs::Permissions::from_mode(0o600)).unwrap();

        let (cleanup, failed) = files.claim_terminal_residue();
        assert!(failed);
        assert_eq!(
            fs::read(&metadata_tombstone).unwrap(),
            b"collision sentinel"
        );
        assert!(collision.metadata.exists(), "colliding fixed residue moved");
        assert!(
            !collision.raw.exists(),
            "raw half was not atomically claimed"
        );
        assert!(!cleanup.unwrap().cleanup());
        assert!(!collision.state.join(RAW_TOMBSTONE_NAME).exists());

        let clone_failure = fixture();
        let files = clone_failure
            .launch
            .publish(
                &clone_failure.state,
                "clone-failure",
                9,
                &clone_failure.prior,
            )
            .unwrap();
        files.remove_locator_authority().unwrap();
        files.fail_metadata_clone_once_for_test();
        let (cleanup, failed) = files.claim_terminal_residue();
        assert!(failed);
        assert!(clone_failure.state.join(METADATA_TOMBSTONE_NAME).exists());
        assert!(!cleanup.unwrap().cleanup());
        assert!(!clone_failure.state.join(RAW_TOMBSTONE_NAME).exists());
        let successor = clone_failure
            .launch
            .publish(&clone_failure.state, "successor", 10, &clone_failure.prior)
            .unwrap();
        assert!(!clone_failure.state.join(METADATA_TOMBSTONE_NAME).exists());
        successor.remove_locator_authority().unwrap();
        assert!(!successor.claim_terminal_residue().0.unwrap().cleanup());
    }

    #[test]
    fn missing_residue_cannot_block_terminal_locator_retirement() {
        let missing = fixture();
        let files = missing
            .launch
            .publish(&missing.state, "deploy-1", 9, &missing.prior)
            .unwrap();
        fs::remove_file(&missing.metadata).unwrap();
        files.remove_locator_authority().unwrap();
        let (cleanup, failed) = files.claim_terminal_residue();
        assert!(failed);
        assert!(!missing.launch.locator_path().exists());
        assert!(!cleanup.unwrap().cleanup());
        assert!(!missing.raw.exists());

        let tampered = fixture();
        let files = tampered
            .launch
            .publish(&tampered.state, "deploy-2", 10, &tampered.prior)
            .unwrap();
        let mut bytes = fs::read(&tampered.metadata).unwrap();
        bytes[0] ^= 1;
        fs::write(&tampered.metadata, bytes).unwrap();
        files.remove_locator_authority().unwrap();
        let (cleanup, failed) = files.claim_terminal_residue();
        assert!(!failed, "tampering does not impede atomic claim");
        assert!(cleanup.unwrap().cleanup());
        assert!(!tampered.launch.locator_path().exists());
        assert!(tampered.state.join(METADATA_TOMBSTONE_NAME).exists());
    }

    #[test]
    fn file_metadata_and_raw_caps_are_exact() {
        // Destructive proof: changing `>` to `>=`, dropping owner/mode/type,
        // or lifting the raw cap changes one of these exact boundary verdicts
        // without a huge allocation.
        assert!(normalized_prior_length_within_limit(
            MAX_RAW_BYTES,
            MAX_RAW_BYTES
        ));
        assert!(!normalized_prior_length_within_limit(
            MAX_RAW_BYTES + 1,
            MAX_RAW_BYTES
        ));
        let owner = nix::unistd::geteuid().as_raw();
        assert!(
            validate_file_metadata_values(
                true,
                owner,
                0o100_600,
                MAX_RAW_BYTES as u64,
                MAX_RAW_BYTES,
                owner
            )
            .is_ok()
        );
        assert!(
            validate_file_metadata_values(
                true,
                owner,
                0o100_600,
                MAX_RAW_BYTES as u64 + 1,
                MAX_RAW_BYTES,
                owner,
            )
            .is_err()
        );
        assert!(validate_file_metadata_values(false, owner, 0o100_600, 1, 1, owner).is_err());
        assert!(validate_file_metadata_values(true, owner + 1, 0o100_600, 1, 1, owner).is_err());
        assert!(validate_file_metadata_values(true, owner, 0o100_640, 1, 1, owner).is_err());
    }

    #[test]
    fn publisher_enforces_the_shared_prior_limit_at_exact_and_plus_one() {
        // Destructive proof: restoring publish's old direct MAX_RAW_BYTES
        // comparison makes the injected plus-one case publish successfully;
        // changing the shared inclusive predicate makes the exact case fail.
        let exact = fixture();
        let exact_len = exact.prior.normalized_toml().len();
        exact
            .launch
            .clone()
            .with_max_raw_bytes_for_test(exact_len)
            .publish(&exact.state, "exact-limit", 9, &exact.prior)
            .expect("a prior exactly at the injected limit must publish");

        let plus_one = fixture();
        let plus_one_len = plus_one.prior.normalized_toml().len();
        let error = plus_one
            .launch
            .clone()
            .with_max_raw_bytes_for_test(
                plus_one_len
                    .checked_sub(1)
                    .expect("canonical persisted config must not be empty"),
            )
            .publish(&plus_one.state, "plus-one", 9, &plus_one.prior)
            .expect_err("a prior one byte above the injected limit must fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error
                .error
                .to_string()
                .contains("raw normalized prior exceeds")
        );
        assert!(!plus_one.launch.locator_path().exists());
        assert!(!plus_one.raw.exists());
        assert!(!plus_one.metadata.exists());
    }

    #[test]
    fn every_corrupt_or_unsafe_layer_fails_before_candidate_access() {
        // Destructive proof: weakening mode, length, identity, digest, or
        // linkage validation lets the candidate move into `.unconfirmed`.
        for mutation in [
            "raw_mode",
            "raw_truncate",
            "raw_growth",
            "raw_digest",
            "raw_special",
            "metadata_identity",
            "metadata_provenance",
            "metadata_corrupt",
            "locator_linkage",
        ] {
            let fixture = fixture();
            fixture
                .launch
                .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
                .unwrap();
            let candidate = b"unconfirmed candidate";
            fs::write(&fixture.config, candidate).unwrap();
            match mutation {
                "raw_mode" => {
                    fs::set_permissions(&fixture.raw, fs::Permissions::from_mode(0o640)).unwrap();
                }
                "raw_truncate" => {
                    let bytes = fs::read(&fixture.raw).unwrap();
                    fs::write(&fixture.raw, &bytes[..bytes.len() - 1]).unwrap();
                }
                "raw_growth" => fs::OpenOptions::new()
                    .append(true)
                    .open(&fixture.raw)
                    .unwrap()
                    .write_all(b"x")
                    .unwrap(),
                "raw_digest" => {
                    let mut bytes = fs::read(&fixture.raw).unwrap();
                    bytes[0] ^= 1;
                    fs::write(&fixture.raw, bytes).unwrap();
                }
                "raw_special" => {
                    fs::remove_file(&fixture.raw).unwrap();
                    fs::create_dir(&fixture.raw).unwrap();
                }
                "metadata_identity" => {
                    let mut wire = decode_metadata(&fs::read(&fixture.metadata).unwrap()).unwrap();
                    wire.raw_inode = wire.raw_inode.wrapping_add(1);
                    fs::write(&fixture.metadata, encode_metadata(&wire).unwrap()).unwrap();
                }
                "metadata_provenance" => {
                    let mut wire = decode_metadata(&fs::read(&fixture.metadata).unwrap()).unwrap();
                    wire.raw_source_sha256[0] ^= 1;
                    fs::write(&fixture.metadata, serde_json::to_vec(&wire).unwrap()).unwrap();
                }
                "metadata_corrupt" => fs::write(&fixture.metadata, b"{\"version\":3,").unwrap(),
                "locator_linkage" => {
                    let path = fixture.launch.locator_path();
                    let mut wire = decode_locator(&fs::read(&path).unwrap()).unwrap();
                    wire.confirm_id = "other".to_string();
                    fs::write(path, encode_locator(&wire).unwrap()).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(fixture.launch.boot_revert_check().is_err(), "{mutation}");
            assert_eq!(fs::read(&fixture.config).unwrap(), candidate, "{mutation}");
            assert_eq!(unconfirmed_backups(&fixture.config), Vec::<PathBuf>::new());
        }
    }

    #[test]
    fn boot_revert_error_names_the_cause() {
        let fixture = fixture();
        fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        let candidate = b"unconfirmed candidate";
        fs::write(&fixture.config, candidate).unwrap();
        let bad = b"not = [";
        let mut wire = decode_metadata(&fs::read(&fixture.metadata).unwrap()).unwrap();
        wire.raw_length = bad.len() as u64;
        wire.raw_sha256 = Sha256::digest(bad).into();
        wire.manifest.toml_sha256 = wire.raw_sha256;
        wire.raw_source_sha256 = history_v2::manifest_source_sha256(&wire.manifest);
        let path = fixture.launch.locator_path();
        let mut locator = decode_locator(&fs::read(&path).unwrap()).unwrap();
        locator.prior_sha256 = wire.raw_sha256;
        locator.prior_source_sha256 = wire.raw_source_sha256;
        fs::write(&path, encode_locator(&locator).unwrap()).unwrap();
        fs::write(&fixture.metadata, encode_metadata(&wire).unwrap()).unwrap();
        fs::write(&fixture.raw, bad).unwrap();
        let Err(error) = fixture.launch.boot_revert_check() else {
            panic!("invalid prior config must fail boot revert");
        };
        let text = error.clone();
        assert!(
            text.contains(
                "journaled prior sources are unavailable or changed: error: failed to parse config"
            ),
            "{text}"
        );
        assert!(
            !text.contains("password") && !text.contains("secret"),
            "{text}"
        );
        assert_eq!(fs::read(&fixture.config).unwrap(), candidate);
    }

    #[test]
    fn boot_revert_error_redacts_the_secret_line() {
        let fixture = fixture();
        fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        fs::write(&fixture.config, b"unconfirmed candidate").unwrap();
        let bad = b"[[neighbors]]\nmd5_password = \"supersecret\"\nnot = [\n";
        let mut wire = decode_metadata(&fs::read(&fixture.metadata).unwrap()).unwrap();
        wire.raw_length = bad.len() as u64;
        wire.raw_sha256 = Sha256::digest(bad).into();
        wire.manifest.toml_sha256 = wire.raw_sha256;
        wire.raw_source_sha256 = history_v2::manifest_source_sha256(&wire.manifest);
        let path = fixture.launch.locator_path();
        let mut locator = decode_locator(&fs::read(&path).unwrap()).unwrap();
        locator.prior_sha256 = wire.raw_sha256;
        locator.prior_source_sha256 = wire.raw_source_sha256;
        fs::write(&path, encode_locator(&locator).unwrap()).unwrap();
        fs::write(&fixture.metadata, encode_metadata(&wire).unwrap()).unwrap();
        fs::write(&fixture.raw, bad).unwrap();
        let Err(error) = fixture.launch.boot_revert_check() else {
            panic!("invalid prior config must fail boot revert");
        };
        assert!(!error.contains("supersecret"), "{error}");
        assert!(
            error.contains("<line redacted, possibly sensitive>"),
            "{error}"
        );
    }

    #[test]
    fn rollback_failed_replaces_only_metadata_and_boot_restores() {
        // Destructive proof: embedding the bit in raw or binding metadata
        // identity in the locator changes the asserted inode/bytes or fails boot.
        let fixture = fixture();
        let files = fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        let raw_before = fs::read(&fixture.raw).unwrap();
        let raw_identity = FileIdentity::from_metadata(&fs::metadata(&fixture.raw).unwrap());
        let metadata_identity =
            FileIdentity::from_metadata(&fs::metadata(&fixture.metadata).unwrap());
        files.record_rollback_failed().unwrap();
        assert_eq!(fs::read(&fixture.raw).unwrap(), raw_before);
        assert_eq!(
            FileIdentity::from_metadata(&fs::metadata(&fixture.raw).unwrap()),
            raw_identity
        );
        assert_ne!(
            FileIdentity::from_metadata(&fs::metadata(&fixture.metadata).unwrap()),
            metadata_identity
        );
        fs::write(&fixture.config, b"candidate").unwrap();
        let reverted = fixture.launch.boot_revert_check().unwrap().unwrap();
        assert!(reverted.notice.rollback_failed);
        assert_eq!(
            reverted.accepted.normalized_toml(),
            fixture.prior.normalized_toml()
        );
    }

    /// The restored snapshot arms the persister's stale-source fence with
    /// the bytes the revert wrote, so an edit made before the daemon's first
    /// write is not overwritten by it.
    #[test]
    fn boot_revert_arms_the_stale_source_fence_with_the_restored_bytes() {
        let fixture = fixture();
        fixture
            .launch
            .publish(&fixture.state, "deploy-1", 9, &fixture.prior)
            .unwrap();
        fs::write(&fixture.config, b"candidate").unwrap();
        let reverted = fixture.launch.boot_revert_check().unwrap().unwrap();
        let restored: [u8; 32] = Sha256::digest(fs::read(&fixture.config).unwrap()).into();
        assert_eq!(reverted.accepted.read_sha256(), Some(restored));
    }

    #[test]
    fn boot_restored_config_alias_remains_protected_after_replacement() {
        let fixture = fixture();
        fixture
            .launch
            .publish(&fixture.state, "restore-alias", 9, &fixture.prior)
            .unwrap();
        fs::write(&fixture.config, b"candidate").unwrap();
        let reverted = fixture.launch.boot_revert_check().unwrap().unwrap();
        let alias = fixture.config.with_extension("alias");
        fs::hard_link(&fixture.config, &alias).unwrap();
        let replacement = fixture.config.with_extension("replacement");
        fs::write(&replacement, b"new operator config").unwrap();
        fs::rename(replacement, &fixture.config).unwrap();
        let target = reverted
            .accepted
            .config_ref()
            .source_file_target
            .as_ref()
            .unwrap();
        assert!(
            rustbgpd_policy::datasets::SourceFileProtection::new(
                vec![fixture.config.clone()],
                Some(fixture.config.clone()),
            )
            .snapshot(Some(target))
            .is_err()
        );
        assert!(rustbgpd_policy::datasets::read_regular_file_bounded(&alias, 1024 * 1024).is_ok());
    }

    #[test]
    fn failed_backup_sync_keeps_the_candidate_at_both_names_until_retry() {
        let f = fixture();
        f.launch
            .publish(&f.state, "backup-sync", 9, &f.prior)
            .unwrap();
        fs::write(&f.config, b"candidate").unwrap();

        // First attempt creates the link; the second finds the same inode.
        for _ in 0..2 {
            let result = f.launch.boot_revert_check_io_with(|step| {
                if step == BootStep::BackupDirectorySync {
                    return Err(io::Error::other("backup sync failed"));
                }
                Ok(())
            });
            assert!(result.is_err());
            assert!(f.launch.locator_path().exists());
            assert_eq!(fs::read(&f.config).unwrap(), b"candidate");
            let backups = unconfirmed_backups(&f.config);
            assert_eq!(backups.len(), 1);
            assert_eq!(fs::read(&backups[0]).unwrap(), b"candidate");
        }
        assert!(f.launch.boot_revert_check().unwrap().is_some());
        assert_eq!(
            fs::read(&f.config).unwrap(),
            f.prior.normalized_toml().as_bytes()
        );
        assert_eq!(
            fs::read(&unconfirmed_backups(&f.config)[0]).unwrap(),
            b"candidate"
        );
    }

    #[test]
    fn restart_states_are_idempotent_and_locator_absence_never_rearms() {
        // Candidate hard-link/unlink completed, restore not yet started.
        let save_crash = fixture();
        save_crash
            .launch
            .publish(&save_crash.state, "save-crash", 9, &save_crash.prior)
            .unwrap();
        fs::write(&save_crash.config, b"candidate-one").unwrap();
        assert!(
            save_crash
                .launch
                .boot_revert_check_io_with(|step| {
                    if step == BootStep::ConfigRestore {
                        Err(io::Error::other("crash before restore"))
                    } else {
                        Ok(())
                    }
                })
                .is_err()
        );
        assert!(!save_crash.config.exists());
        assert_eq!(unconfirmed_backups(&save_crash.config).len(), 1);
        assert!(save_crash.launch.boot_revert_check().unwrap().is_some());
        assert!(save_crash.launch.boot_revert_check().unwrap().is_none());

        // Restore landed but locator unlink did not: next boot safely repeats.
        let restore_crash = fixture();
        restore_crash
            .launch
            .publish(
                &restore_crash.state,
                "restore-crash",
                9,
                &restore_crash.prior,
            )
            .unwrap();
        fs::write(&restore_crash.config, b"candidate-two").unwrap();
        assert!(
            restore_crash
                .launch
                .boot_revert_check_io_with(|step| {
                    if step == BootStep::LocatorUnlink {
                        Err(io::Error::other("crash before locator unlink"))
                    } else {
                        Ok(())
                    }
                })
                .is_err()
        );
        assert!(restore_crash.launch.locator_path().exists());
        assert!(restore_crash.launch.boot_revert_check().unwrap().is_some());

        // Locator unlink landed but its directory sync did not. Both crash
        // outcomes are safe: if absent, residue is ignored and never re-arms.
        let unlink_crash = fixture();
        unlink_crash
            .launch
            .publish(&unlink_crash.state, "unlink-crash", 9, &unlink_crash.prior)
            .unwrap();
        fs::write(&unlink_crash.config, b"candidate-three").unwrap();
        assert!(
            unlink_crash
                .launch
                .boot_revert_check_io_with(|step| {
                    if step == BootStep::LocatorDirectorySync {
                        Err(io::Error::other("crash after locator unlink"))
                    } else {
                        Ok(())
                    }
                })
                .is_err()
        );
        assert!(!unlink_crash.launch.locator_path().exists());
        assert!(unlink_crash.raw.exists() && unlink_crash.metadata.exists());
        assert!(unlink_crash.launch.boot_revert_check().unwrap().is_none());
        assert!(unlink_crash.raw.exists() && unlink_crash.metadata.exists());
    }

    #[test]
    fn canonical_v2_locator_is_refused_untouched_before_candidate_mutation() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let fixture = fixture();
        let locator = fixture.launch.locator_path();
        let locator_bytes = b"{\"version\":2,\"confirm_id\":\"pending\"}\n";
        fs::write(&locator, locator_bytes).unwrap();
        fs::set_permissions(&locator, fs::Permissions::from_mode(0o600)).unwrap();
        let config_before = fs::read(&fixture.config).unwrap();
        let metadata_before = fs::metadata(&locator).unwrap();

        let Err(error) = fixture.launch.boot_revert_check() else {
            panic!("retired v2 locator must be refused");
        };

        assert!(error.contains("rustbgpd v0.64.0"), "{error}");
        assert!(error.contains("left untouched"), "{error}");
        assert_eq!(fs::read(&locator).unwrap(), locator_bytes);
        assert_eq!(fs::read(&fixture.config).unwrap(), config_before);
        let metadata_after = fs::metadata(&locator).unwrap();
        assert_eq!(
            (metadata_before.dev(), metadata_before.ino()),
            (metadata_after.dev(), metadata_after.ino())
        );
    }

    /// The undo wrote another config than the prior before the daemon stopped.
    /// Boot starts with exactly that file and leaves it in place. If it changed
    /// since, boot restores the prior. A retired journal refuses both.
    #[test]
    fn boot_accepts_only_the_exact_config_that_an_undo_wrote() {
        for (changed, retired) in [(false, false), (true, false), (false, true), (true, true)] {
            let case = format!("changed since the undo: {changed}, retired journal: {retired}");
            let fixture = fixture();
            fixture
                .launch
                .publish(&fixture.state, "undone", 9, &fixture.prior)
                .unwrap()
                .record_undo_document(&config_toml(65_077, &fixture.state))
                .unwrap();
            let on_disk = config_toml(if changed { 65_078 } else { 65_077 }, &fixture.state);
            fs::write(&fixture.config, &on_disk).unwrap();
            let journal = super::super::journal_path(&fixture.state);
            if retired {
                fs::write(&journal, b"retired pending authority\n").unwrap();
            }
            let paths = [
                &fixture.config,
                &fixture.launch.locator_path(),
                &fixture.raw,
                &fixture.metadata,
            ];
            let state = || {
                paths.map(|path| {
                    let inode = fs::metadata(path).ok()?.ino();
                    Some((inode, fs::read(path).unwrap()))
                })
            };
            let before = state();
            let boot = fixture.launch.boot_revert_check();
            let after = state();
            let backups = unconfirmed_backups(&fixture.config);
            if retired {
                assert!(boot.err().unwrap().contains("left untouched"), "{case}");
                assert_eq!(after, before, "{case}");
                assert!(backups.is_empty(), "{case}");
                continue;
            }
            let revert = boot.unwrap().unwrap();
            assert_eq!(after[1..], [None, None, None], "{case}");
            assert!(!revert.notice.residue_cleanup_failed, "{case}");
            let restored: [u8; 32] = Sha256::digest(fs::read(&fixture.config).unwrap()).into();
            assert_eq!(revert.accepted.read_sha256(), Some(restored), "{case}");
            if changed {
                assert_eq!(
                    fs::read_to_string(&fixture.config).unwrap(),
                    fixture.prior.normalized_toml(),
                    "{case}"
                );
                assert_eq!(backups.len(), 1, "{case}");
                assert_eq!(fs::read_to_string(&backups[0]).unwrap(), on_disk, "{case}");
                assert!(revert.notice.backup_suffix.is_some(), "{case}");
            } else {
                assert_eq!(after[0], before[0], "{case}");
                assert_eq!(revert.accepted.global.asn, 65_077, "{case}");
                assert!(backups.is_empty(), "{case}");
                assert!(revert.notice.backup_suffix.is_none(), "{case}");
            }
        }
    }

    /// A prior and a later config whose policy files have different names. The
    /// file that the prior names is gone, as after a rename.
    fn priors_around_a_renamed_policy_file(
        fixture: &Fixture,
    ) -> (AcceptedConfigSnapshot, AcceptedConfigSnapshot) {
        let accept = |name: &str| {
            let rpol = fixture.config.with_file_name(name);
            fs::write(&rpol, "policy members { term all { accept } }\n").unwrap();
            let config = format!(
                "{}\n[policy]\nrpol_files = [{rpol:?}]\n",
                config_toml(64_512, &fixture.state)
            );
            fs::write(&fixture.config, config).unwrap();
            AcceptedConfigSnapshot::load(&fixture.config, None).unwrap()
        };
        let priors = (accept("old.rpol"), accept("new.rpol"));
        fs::remove_file(fixture.config.with_file_name("old.rpol")).unwrap();
        priors
    }

    /// The next start finds nothing to undo, and the next confirmed apply
    /// writes its journal and leaves no other file.
    fn assert_next_apply_works(fixture: &Fixture, prior: &AcceptedConfigSnapshot, case: &str) {
        assert!(
            fixture.launch.boot_revert_check().unwrap().is_none(),
            "{case}"
        );
        if let Err(error) = fixture.launch.publish(&fixture.state, "next", 9, prior) {
            panic!("{case}: {}", error.error);
        }
        let mut names: Vec<_> = fs::read_dir(&fixture.state)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, [METADATA_FILE_NAME, RAW_FILE_NAME], "{case}");
    }

    /// Stop at `at` as a killed process does: nothing is cleaned up.
    fn killed<S: PartialEq>(at: S) -> impl FnMut(S) -> io::Result<()> {
        move |step| {
            assert!(step != at, "killed");
            Ok(())
        }
    }

    #[test]
    fn a_kill_around_each_publication_rename_leaves_the_next_apply_working() {
        for at in [
            PublishStep::RawRename,
            PublishStep::RawDirectorySync,
            PublishStep::MetadataRename,
            PublishStep::MetadataDirectorySync,
            PublishStep::LocatorRename,
        ] {
            let fixture = fixture();
            let (old, new) = priors_around_a_renamed_policy_file(&fixture);
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fixture
                    .launch
                    .publish_with(&fixture.state, "killed", 9, &old, killed(at))
            }))
            .unwrap_err();
            assert_next_apply_works(&fixture, &new, &format!("{at:?}"));
        }
    }

    /// The locator is in place, so the next start restores the prior. It then
    /// removes the journal, and can be killed there too.
    #[test]
    fn a_kill_after_the_locator_rename_and_in_the_boot_restore_leaves_the_next_apply_working() {
        for at in [
            BootStep::LocatorDirectorySync,
            BootStep::MetadataUnlink,
            BootStep::RawUnlink,
            BootStep::PendingDirectorySync,
        ] {
            let fixture = fixture();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fixture.launch.publish_with(
                    &fixture.state,
                    "killed",
                    9,
                    &fixture.prior,
                    killed(PublishStep::LocatorDirectorySync),
                )
            }))
            .unwrap_err();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fixture.launch.boot_revert_check_io_with(killed(at))
            }))
            .map(|_| ())
            .unwrap_err();
            assert_next_apply_works(&fixture, &fixture.prior, &format!("{at:?}"));
        }
    }

    /// A finished transaction renames both files before it removes them.
    #[test]
    fn a_kill_around_each_terminal_rename_leaves_the_next_apply_working() {
        for done in 0..=4 {
            let fixture = fixture();
            let (old, new) = priors_around_a_renamed_policy_file(&fixture);
            let files = fixture
                .launch
                .publish(&fixture.state, "killed", 9, &old)
                .unwrap();
            files.remove_locator_authority().unwrap();
            let steps: [&dyn Fn(); 4] = [
                &|| drop(files.metadata.rename_to(METADATA_TOMBSTONE_NAME).unwrap()),
                &|| drop(files.raw.rename_to(RAW_TOMBSTONE_NAME).unwrap()),
                &|| fs::remove_file(fixture.state.join(METADATA_TOMBSTONE_NAME)).unwrap(),
                &|| fs::remove_file(fixture.state.join(RAW_TOMBSTONE_NAME)).unwrap(),
            ];
            for step in &steps[..done] {
                step();
            }
            assert_next_apply_works(&fixture, &new, &format!("after {done} steps"));
        }
    }

    /// A lone prior goes without being read, so its file checks are all that
    /// protects another file at its name.
    #[test]
    fn a_lone_prior_that_is_not_the_daemons_private_file_blocks_publication() {
        let elsewhere = tempfile::NamedTempFile::new().unwrap();
        for case in ["link", "directory", "fifo", "mode"] {
            let fixture = fixture();
            let raw = fixture.raw.as_path();
            match case {
                "link" => std::os::unix::fs::symlink(elsewhere.path(), raw).unwrap(),
                "directory" => fs::create_dir(raw).unwrap(),
                "fifo" => {
                    let mode = nix::sys::stat::Mode::from_bits_truncate(0o600);
                    nix::unistd::mkfifo(raw, mode).unwrap();
                }
                _ => {
                    fs::write(raw, "secret").unwrap();
                    fs::set_permissions(raw, fs::Permissions::from_mode(0o640)).unwrap();
                }
            }
            let error = fixture
                .launch
                .publish(&fixture.state, "next", 9, &fixture.prior)
                .unwrap_err();
            assert!(!error.authority_retained(), "{case}");
            assert!(fs::symlink_metadata(&fixture.raw).is_ok(), "{case}");
            assert!(!fixture.metadata.exists(), "{case}");
            assert!(!fixture.launch.locator_path().exists(), "{case}");
        }
        assert!(elsewhere.path().exists());
    }

    /// The digest of the config that an undo wrote does not cover its policy
    /// files and datasets, so boot checks them against the journal. A token
    /// file that only the prior names does not matter.
    #[test]
    fn boot_refuses_changed_policy_sources_of_the_config_that_an_undo_wrote() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let mut fixture = fixture();
        let dir = fixture.config.parent().unwrap().to_path_buf();
        let [rpol, dataset, token] =
            ["members.rpol", "customers.list", "token"].map(|name| dir.join(name));
        let policy = "dataset asn-set customers\npolicy members {\n  \
            term known { if route.origin-as in customers { accept } }\n}\n";
        fs::write(&rpol, policy).unwrap();
        fs::write(&dataset, "64601\n").unwrap();
        fs::write(&token, "0123456789abcdef0123456789abcdef\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        let undo = format!(
            "{}\n[policy]\nrpol_files = [{rpol:?}]\n[policy.datasets.customers]\npath = {dataset:?}\n",
            config_toml(64_512, &fixture.state)
        );
        let prior = format!(
            "{undo}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:0\"\n\
             token_file = {token:?}\nprincipal = \"rustbgpd://operator/test-only\"\n"
        );
        fs::write(&fixture.config, prior).unwrap();
        fixture.prior = Arc::new(AcceptedConfigSnapshot::load(&fixture.config, None).unwrap());
        fixture
            .launch
            .publish(&fixture.state, "undone", 9, &fixture.prior)
            .unwrap()
            .record_undo_document(&undo)
            .unwrap();
        fs::write(&fixture.config, &undo).unwrap();
        fs::remove_file(&token).unwrap();

        let paths = [
            &fixture.config,
            &fixture.launch.locator_path(),
            &fixture.raw,
            &fixture.metadata,
        ];
        let state =
            || paths.map(|path| (fs::metadata(path).unwrap().ino(), fs::read(path).unwrap()));
        let before = state();
        for (path, original, changed) in [
            (&rpol, policy, Some(policy.replace("accept", "reject"))),
            (&rpol, policy, None),
            (&dataset, "64601\n", Some("64602\n".to_string())),
            (&dataset, "64601\n", None),
        ] {
            let case = format!("{}: {changed:?}", path.display());
            match changed {
                Some(changed) => fs::write(path, changed).unwrap(),
                None => fs::remove_file(path).unwrap(),
            }
            let error = fixture.launch.boot_revert_check().err().expect(&case);
            assert!(error.contains("interrupted undo wrote"), "{case}: {error}");
            let name = path.file_name().unwrap().to_str().unwrap();
            assert!(error.contains(name), "{case}: {error}");
            assert_eq!(state(), before, "{case}");
            assert!(unconfirmed_backups(&fixture.config).is_empty(), "{case}");
            fs::write(path, original).unwrap();
        }

        let revert = fixture.launch.boot_revert_check().unwrap().unwrap();
        assert!(revert.notice.backup_suffix.is_none());
        assert_eq!(fs::read_to_string(&fixture.config).unwrap(), undo);
        assert!(!fixture.launch.locator_path().exists());
    }

    #[test]
    fn v3_and_locator_free_authority_coexistence_is_refused_untouched() {
        // Red proof: removing the guard consumes v3 despite retired authority.
        let fixture = fixture();
        fixture
            .launch
            .publish(&fixture.state, "v3-pending", 9, &fixture.prior)
            .unwrap();
        let retired = super::super::journal_path(&fixture.state);
        fs::write(&retired, b"retired pending authority\n").unwrap();
        fs::set_permissions(&retired, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&fixture.config, b"unconfirmed candidate\n").unwrap();
        let paths = [
            fixture.config.clone(),
            fixture.launch.locator_path(),
            fixture.raw.clone(),
            fixture.metadata.clone(),
            retired,
        ];
        let before = paths
            .iter()
            .map(|path| fs::read(path).unwrap())
            .collect::<Vec<_>>();

        let Err(error) = fixture.launch.boot_revert_check() else {
            panic!("coexisting retired authority must block v3 recovery");
        };

        assert!(error.contains("rustbgpd v0.64.0"), "{error}");
        assert!(error.contains("left untouched"), "{error}");
        assert!(
            !error.contains(&fixture.state.display().to_string()),
            "{error}"
        );
        assert_eq!(
            paths
                .iter()
                .map(|path| fs::read(path).unwrap())
                .collect::<Vec<_>>(),
            before
        );
        assert_eq!(unconfirmed_backups(&fixture.config), Vec::<PathBuf>::new());
    }

    /// The v0.75.0 release wrote this pending authority for a confirmed apply.
    /// The archived metadata binds the capture host's raw-file inode, so boot
    /// recovery cannot be replayed here; the byte decoders, linkage and digest
    /// checks that boot runs must still accept it, and the same documents
    /// declaring version 4 must be refused.
    #[test]
    fn released_v075_pending_authority_decodes_and_future_version_is_refused() {
        let locator =
            include_bytes!("../../tests/fixtures/state/v0.75.0/commit-confirm/locator.json");
        let metadata = include_bytes!(
            "../../tests/fixtures/state/v0.75.0/commit-confirm/commit-confirm-v3-metadata.json"
        );
        let raw = include_str!(
            "../../tests/fixtures/state/v0.75.0/commit-confirm/commit-confirm-v3-prior.toml"
        );
        let locator_wire = decode_locator(locator).unwrap();
        let metadata_wire = decode_metadata(metadata).unwrap();
        validate_linkage(&locator_wire, &metadata_wire).unwrap();
        let target = path_from_wire(&locator_wire.config_target).unwrap();
        assert_eq!(target, Path::new("/etc/rustbgpd/config.toml"));
        assert_eq!(
            path_from_wire(&locator_wire.metadata_path).unwrap(),
            Path::new("/var/lib/rustbgpd").join(METADATA_FILE_NAME)
        );
        assert_eq!(metadata_wire.confirm_id, "released-state-fixture");
        assert!(!metadata_wire.rollback_failed);
        let recorded = FileIdentity {
            device: metadata_wire.raw_device,
            inode: metadata_wire.raw_inode,
        };
        validate_raw(raw.as_bytes(), recorded, &metadata_wire).unwrap();
        // The retained v0.75.0 prior carries the removed `[event_history]`
        // section, so boot recovery refuses it before touching any file.
        let error = AcceptedConfigSnapshot::load_retained(raw, &target)
            .err()
            .expect("removed [event_history] section must not load");
        assert!(error.contains("event_history"), "{error}");

        let future = |bytes: &[u8]| {
            String::from_utf8(bytes.to_vec()).unwrap().replacen(
                "{\"version\":3,",
                "{\"version\":4,",
                1,
            )
        };
        let error = decode_locator(future(locator).as_bytes()).unwrap_err();
        assert_eq!(error.to_string(), "locator is not canonical v3");
        let error = decode_metadata(future(metadata).as_bytes()).unwrap_err();
        assert_eq!(error.to_string(), "metadata is not canonical v3");
    }

    #[test]
    fn released_v087_v089_v090_pending_authority_decodes_and_prior_config_loads() {
        for version in ["0.87.0", "0.89.1", "0.90.4"] {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/fixtures/state/v{version}/commit-confirm"));
            let locator = fs::read(dir.join("locator.json")).unwrap();
            let metadata = fs::read(dir.join("commit-confirm-v3-metadata.json")).unwrap();
            let raw = fs::read_to_string(dir.join("commit-confirm-v3-prior.toml")).unwrap();
            let locator_wire = decode_locator(&locator).unwrap();
            let metadata_wire = decode_metadata(&metadata).unwrap();
            validate_linkage(&locator_wire, &metadata_wire).unwrap();
            let target = path_from_wire(&locator_wire.config_target).unwrap();
            assert_eq!(target, Path::new("/etc/rustbgpd/config.toml"), "{version}");
            assert_eq!(metadata_wire.confirm_id, "ds-pending", "{version}");
            let recorded = FileIdentity {
                device: metadata_wire.raw_device,
                inode: metadata_wire.raw_inode,
            };
            validate_raw(raw.as_bytes(), recorded, &metadata_wire).unwrap();
            let target_dir = tempfile::tempdir().unwrap();
            let test_target = target_dir.path().join("config.toml");
            fs::write(&test_target, &raw).unwrap();
            let snapshot = AcceptedConfigSnapshot::load_retained(&raw, &test_target).unwrap();
            assert_eq!(snapshot.config_ref().global.asn, 65_001, "{version}");
            assert_eq!(
                snapshot.config_ref().neighbors[0].description.as_deref(),
                Some("test-peer"),
                "{version}"
            );
            let future_locator = String::from_utf8(locator).unwrap().replacen(
                "{\"version\":3,",
                "{\"version\":4,",
                1,
            );
            assert_eq!(
                decode_locator(future_locator.as_bytes())
                    .unwrap_err()
                    .to_string(),
                "locator is not canonical v3",
                "{version}"
            );
            let future_metadata = String::from_utf8(metadata).unwrap().replacen(
                "{\"version\":3,",
                "{\"version\":4,",
                1,
            );
            assert_eq!(
                decode_metadata(future_metadata.as_bytes())
                    .unwrap_err()
                    .to_string(),
                "metadata is not canonical v3",
                "{version}"
            );
        }
    }

    #[test]
    fn future_version_locator_refuses_boot_leaving_artifacts_untouched() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let fixture = fixture();
        let locator = fixture.launch.locator_path();
        let locator_bytes = b"{\"version\":4,\"confirm_id\":\"future-pending\"}\n";
        fs::write(&locator, locator_bytes).unwrap();
        fs::set_permissions(&locator, fs::Permissions::from_mode(0o600)).unwrap();
        let config_before = fs::read(&fixture.config).unwrap();
        let metadata_before = fs::metadata(&locator).unwrap();

        let Err(error) = fixture.launch.boot_revert_check() else {
            panic!("future v4 locator must refuse boot");
        };

        assert!(
            error.contains("version 4") || error.contains("canonical v3"),
            "{error}"
        );
        assert_eq!(fs::read(&locator).unwrap(), locator_bytes);
        assert_eq!(fs::read(&fixture.config).unwrap(), config_before);
        let metadata_after = fs::metadata(&locator).unwrap();
        assert_eq!(
            (metadata_before.dev(), metadata_before.ino()),
            (metadata_after.dev(), metadata_after.ino())
        );
    }

    #[test]
    fn future_version_metadata_refuses_boot_leaving_artifacts_untouched() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let fixture = fixture();
        fixture
            .launch
            .publish(&fixture.state, "future-metadata", 9, &fixture.prior)
            .unwrap();
        fs::write(&fixture.config, b"unconfirmed candidate").unwrap();
        let original = fs::read(&fixture.metadata).unwrap();
        let future = String::from_utf8(original.clone()).unwrap().replacen(
            "{\"version\":3,",
            "{\"version\":4,",
            1,
        );
        assert_ne!(future.as_bytes(), original.as_slice());
        fs::write(&fixture.metadata, future.as_bytes()).unwrap();
        fs::set_permissions(&fixture.metadata, fs::Permissions::from_mode(0o600)).unwrap();

        let paths = [
            &fixture.config,
            &fixture.launch.locator_path(),
            &fixture.raw,
            &fixture.metadata,
        ];
        let state = || {
            paths.map(|path| {
                let metadata = fs::metadata(path).unwrap();
                (metadata.dev(), metadata.ino(), fs::read(path).unwrap())
            })
        };
        let before = state();

        let Err(error) = fixture.launch.boot_revert_check() else {
            panic!("future v4 metadata must refuse boot");
        };

        assert!(error.contains("metadata is not canonical v3"), "{error}");
        assert_eq!(state(), before);
        assert_eq!(fs::read(&fixture.config).unwrap(), b"unconfirmed candidate");
        assert_eq!(unconfirmed_backups(&fixture.config).len(), 0);
    }

    /// One confirmed change can be pending. A second one, or leftovers with
    /// unsafe permissions, must not replace the journal the first relies on.
    #[test]
    fn publication_refuses_to_replace_what_it_does_not_own() {
        let published = fixture();
        published
            .launch
            .publish(&published.state, "first", 9, &published.prior)
            .unwrap();
        let locator_path = published.launch.locator_path();
        let before = [
            fs::read(&locator_path).unwrap(),
            fs::read(&published.raw).unwrap(),
            fs::read(&published.metadata).unwrap(),
        ];
        let error = published
            .launch
            .publish(&published.state, "second", 10, &published.prior)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let after = [
            fs::read(&locator_path).unwrap(),
            fs::read(&published.raw).unwrap(),
            fs::read(&published.metadata).unwrap(),
        ];
        assert_eq!(after, before);

        let residue = fixture();
        fs::write(&residue.metadata, b"stale").unwrap();
        fs::set_permissions(&residue.metadata, fs::Permissions::from_mode(0o640)).unwrap();
        let error = residue
            .launch
            .publish(&residue.state, "residue", 9, &residue.prior)
            .unwrap_err();
        assert!(
            error.to_string().contains("unsafe pending file metadata"),
            "{error}"
        );
        assert_eq!(fs::read(&residue.metadata).unwrap(), b"stale");
        assert!(!residue.raw.exists());
        assert!(!residue.launch.locator_path().exists());
    }

    /// The journal files were edited while the change was pending, so they
    /// no longer describe it. Neither is removed or rewritten.
    #[test]
    fn an_edited_journal_is_neither_removed_nor_rewritten() {
        let fixture = fixture();
        let files = fixture
            .launch
            .publish(&fixture.state, "verify", 9, &fixture.prior)
            .unwrap();
        let locator_path = fixture.launch.locator_path();
        let original = fs::read(&locator_path).unwrap();
        let mut locator = decode_locator(&original).unwrap();
        locator.confirm_id = "changed".to_string();
        fs::write(&locator_path, encode_locator(&locator).unwrap()).unwrap();
        assert_eq!(
            files.remove_locator_authority().unwrap_err().to_string(),
            "published locator changed before cleanup"
        );
        assert!(locator_path.exists());

        fs::write(&locator_path, &original).unwrap();
        let mut metadata = decode_metadata(&fs::read(&fixture.metadata).unwrap()).unwrap();
        metadata.deadline_unix_seconds += 1;
        let edited = encode_metadata(&metadata).unwrap();
        fs::write(&fixture.metadata, &edited).unwrap();
        assert_eq!(
            files.record_rollback_failed().unwrap_err().to_string(),
            "published metadata changed before cleanup"
        );
        assert_eq!(fs::read(&fixture.metadata).unwrap(), edited);
    }

    /// The config path now leads somewhere else than when the change was
    /// applied. Boot must stop: reverting would overwrite another file.
    #[test]
    fn boot_refuses_a_config_path_that_leads_to_another_file() {
        for (target, expected) in [
            ("other.toml", "launch config target changed"),
            (
                "rustbgpd.toml",
                "v3 commit-confirm boot authority is invalid or unavailable",
            ),
        ] {
            let fixture = fixture();
            fixture
                .launch
                .publish(&fixture.state, "retarget", 9, &fixture.prior)
                .unwrap();
            let other = fixture.config.with_file_name("other.toml");
            fs::write(&other, b"other").unwrap();
            fs::remove_file(&fixture.config).unwrap();
            std::os::unix::fs::symlink(target, &fixture.config).unwrap();
            let Err(error) = fixture.launch.boot_revert_check() else {
                panic!("a config path leading to {target} must refuse boot");
            };
            assert!(error.contains(expected), "{error}");
            assert_eq!(fs::read(&other).unwrap(), b"other");
            assert!(fixture.launch.locator_path().exists());
            assert!(fixture.raw.exists() && fixture.metadata.exists());
        }
    }

    /// A locator can only name the metadata file this version writes, by its
    /// own path. Anything else refuses boot and stays for inspection.
    #[test]
    fn boot_refuses_a_locator_that_names_other_metadata() {
        for (name, expected) in [
            (
                "state/other.json",
                "locator metadata path is not the fixed v3 name",
            ),
            (
                "state-alias/",
                "locator does not name the fixed v3 metadata object",
            ),
            ("absent/", "pending parent unavailable"),
        ] {
            let fixture = fixture();
            fixture
                .launch
                .publish(&fixture.state, "locator", 9, &fixture.prior)
                .unwrap();
            std::os::unix::fs::symlink(&fixture.state, fixture.state.with_file_name("state-alias"))
                .unwrap();
            let mut metadata_path = match name.split_once('/').unwrap() {
                ("state", _) => fixture.state.clone(),
                (sibling, _) => fixture.state.with_file_name(sibling),
            };
            metadata_path.push(match name.split_once('/').unwrap().1 {
                "" => METADATA_FILE_NAME,
                file => file,
            });
            let locator_path = fixture.launch.locator_path();
            let mut locator = decode_locator(&fs::read(&locator_path).unwrap()).unwrap();
            locator.metadata_path = path_to_wire(&metadata_path).unwrap();
            fs::write(&locator_path, encode_locator(&locator).unwrap()).unwrap();
            let Err(error) = fixture.launch.boot_revert_check() else {
                panic!("a locator naming {name} must refuse boot");
            };
            assert!(error.contains(expected), "{error}");
            assert!(locator_path.exists());
            assert!(fixture.raw.exists() && fixture.metadata.exists());
        }
    }
}
