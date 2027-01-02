//! Persists config mutations to disk.
//!
//! Runs as a single tokio task, receiving mutations via an mpsc channel.
//! Each mutation is applied to the in-memory config, serialized to TOML,
//! and atomically written (temp file + rename) to the config path.
//! The filesystem work for each mutation, and the discard of a stage still
//! outstanding when the channel closes, runs on the blocking pool, off the
//! runtime workers. Boot prepares directory ownership synchronously, then
//! records history on the blocking pool before releasing mutation admission.
//! Best-effort temp-file removal in `StagedWrite`'s drop stays on the calling
//! thread if this task is aborted mid-stage.

#![deny(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};
use tracing::{error, info, warn};

use crate::config::AcceptedConfigSnapshot;
#[cfg(test)]
use crate::config::{Config, Neighbor};
use rustbgpd_api::peer_types::ConfigPersistCommitOutcome;
use rustbgpd_api::server::RuntimeConfigCoordinatorPermit;

/// File under `runtime_state_dir` recording the config file's mtime as of the
/// daemon's last read or write of it.
///
/// `rbgp doctor`'s config-freshness check reads it to tell the daemon's own
/// canonical rewrite from an operator's editor; without it the check compares
/// against process start and warns forever after the first runtime mutation.
/// The reader is `crates/cli/src/commands/doctor.rs` — keep the name in step.
pub const LAST_PERSIST_FILE: &str = "config-last-persist";

/// Why a write was refused because the config file changed underneath the
/// daemon. RPC errors carry it, so callers and tests can match on it.
pub(crate) const CONFIG_CHANGED_ON_DISK: &str =
    "the config file changed on disk after the daemon last read or wrote it";

/// A mutation to apply to the persisted config.
pub enum ConfigMutation {
    /// Replace the entire config snapshot, persist it to disk, then acknowledge
    /// the result to a caller that must not proceed until the write has settled.
    ReplaceConfigAck(
        Arc<AcceptedConfigSnapshot>,
        oneshot::Sender<ConfigPersistCommitOutcome>,
    ),
    /// Durably stage a replacement snapshot without publishing it, then
    /// acknowledge whether the write can land. Every persistence failure an
    /// operator actually hits (unwritable directory, read-only mount, full
    /// filesystem) surfaces here, before the caller mutates any runtime state.
    ///
    /// Exactly one stage may be outstanding; a second replaces the first.
    StageConfigAck(
        Arc<AcceptedConfigSnapshot>,
        oneshot::Sender<Result<(), String>>,
    ),
    /// Publish the staged snapshot: rename it into place and adopt it.
    CommitStagedConfig(
        oneshot::Sender<ConfigPersistCommitOutcome>,
        Option<Arc<str>>,
    ),
    /// Drop the staged snapshot. The caller's runtime change did not land, so
    /// neither may the write.
    DiscardStagedConfig,
    /// Adopt an operator-authored SIGHUP snapshot without rewriting its file.
    /// The acknowledgement is sent only after the persister and history view
    /// both observe the replacement.
    AdoptReloadSnapshot {
        snapshot: Arc<AcceptedConfigSnapshot>,
        adopted: oneshot::Sender<()>,
    },
    /// Observe the actor-owned snapshot without adding a production mutation
    /// path. Tests use this to prove that acknowledgements and reload adoption
    /// leave the intended snapshot retained after the message is processed.
    #[cfg(test)]
    InspectCurrent(oneshot::Sender<Arc<AcceptedConfigSnapshot>>),
}

/// Listens for config mutations and persists them atomically.
pub struct ConfigPersister {
    rx: mpsc::Receiver<ConfigMutation>,
    config_path: PathBuf,
    current: Arc<AcceptedConfigSnapshot>,
    /// `runtime_state_dir`, the home of the applied-config history
    /// (`config_history`) and the last-persist marker. `None` disables both
    /// (unit tests, embedders without a state dir).
    state_dir: Option<Arc<crate::PinnedRuntimeStateDirectory>>,
    /// SHA-256 of the config file bytes the daemon last read (boot, SIGHUP)
    /// or wrote. Every publish first checks that the file still holds them,
    /// so an edit the daemon has not adopted is never overwritten. Bytes,
    /// not mtime: a same-size save within one timestamp tick still counts.
    /// `None` when unknown (a snapshot not read from the file), which skips
    /// the check until the daemon's next write.
    on_disk: Option<[u8; 32]>,
    /// Durably written but unpublished snapshot, awaiting commit or discard.
    staged: Option<(
        crate::confirm_journal::StagedWrite,
        Arc<AcceptedConfigSnapshot>,
    )>,
}

fn sha256_of(bytes: impl AsRef<[u8]>) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes.as_ref()).into()
}

impl ConfigPersister {
    #[cfg(test)]
    pub fn new_accepted(
        rx: mpsc::Receiver<ConfigMutation>,
        config_path: PathBuf,
        current: Arc<AcceptedConfigSnapshot>,
        state_dir: Option<PathBuf>,
    ) -> Self {
        Self::new_pinned(
            rx,
            config_path,
            current,
            state_dir
                .map(|path| Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&path).unwrap())),
        )
    }

    pub(crate) fn new_pinned(
        rx: mpsc::Receiver<ConfigMutation>,
        config_path: PathBuf,
        current: Arc<AcceptedConfigSnapshot>,
        state_dir: Option<Arc<crate::PinnedRuntimeStateDirectory>>,
    ) -> Self {
        let persister = Self {
            rx,
            config_path,
            on_disk: current.read_sha256(),
            current,
            state_dir,
            staged: None,
        };
        persister.record_last_persist(persister.current.read_mtime());
        // Readers may start before boot recording, but never before the
        // writer has established the directory's ownership and permissions.
        if let Some(dir) = persister.history_dir()
            && let Err(error) = crate::config_history::v2::open_or_create_writer_directory(
                &dir,
                persister
                    .state_dir
                    .as_ref()
                    .map(|directory| &directory.file),
            )
        {
            warn!(
                %error,
                path = %dir.display(),
                "failed to prepare the config history directory; check the runtime-state directory owner and mode"
            );
        }
        persister
    }

    #[cfg(test)]
    pub fn new(
        rx: mpsc::Receiver<ConfigMutation>,
        config_path: PathBuf,
        current: Config,
        state_dir: Option<PathBuf>,
    ) -> Self {
        Self::new_accepted(
            rx,
            config_path,
            AcceptedConfigSnapshot::from_config_for_test(current),
            state_dir,
        )
    }

    pub async fn run(self, boot_permit: RuntimeConfigCoordinatorPermit) {
        // The blocking job owns admission even if its async waiter is dropped.
        // History remains best-effort; the accepted config file is authority.
        let (mut persister, ()) = self
            .off_runtime(move |p| {
                p.record_current_history(p.current.read_mtime(), Some(""));
                drop(boot_permit);
            })
            .await;
        while let Some(mutation) = persister.rx.recv().await {
            match mutation {
                ConfigMutation::ReplaceConfigAck(new_config, ack) => {
                    #[cfg(debug_assertions)]
                    let drop_ack = rustbgpd_api::runtime_config_settlement::settlement_test_control::persister_checkpoint(
                        rustbgpd_api::runtime_config_settlement::settlement_test_control::Checkpoint::ReplaceBeforePublish,
                    )
                    .await;
                    let result;
                    (persister, result) = persister
                        .off_runtime(move |p| p.replace_ack(new_config))
                        .await;
                    #[cfg(not(debug_assertions))]
                    let drop_ack = false;
                    if !drop_ack {
                        let _ = ack.send(result);
                    }
                }
                ConfigMutation::StageConfigAck(new_config, ack) => {
                    #[cfg(debug_assertions)]
                    rustbgpd_api::runtime_config_settlement::settlement_test_control::hold(
                        rustbgpd_api::runtime_config_settlement::settlement_test_control::Checkpoint::StageBeforeAck,
                    )
                    .await;
                    let result;
                    (persister, result) = persister
                        .off_runtime(move |p| p.stage(new_config).map_err(|e| e.to_string()))
                        .await;
                    let _ = ack.send(result);
                }
                ConfigMutation::CommitStagedConfig(ack, principal) => {
                    #[cfg(debug_assertions)]
                    let drop_ack = rustbgpd_api::runtime_config_settlement::settlement_test_control::persister_checkpoint(
                        rustbgpd_api::runtime_config_settlement::settlement_test_control::Checkpoint::StagedCommitBeforePublish,
                    )
                    .await;
                    let result;
                    (persister, result) = persister
                        .off_runtime(move |p| p.commit_staged(principal.as_deref()))
                        .await;
                    #[cfg(not(debug_assertions))]
                    let drop_ack = false;
                    if !drop_ack {
                        let _ = ack.send(result);
                    }
                }
                ConfigMutation::DiscardStagedConfig => {
                    (persister, ()) = persister.off_runtime(Self::discard_staged).await;
                }
                ConfigMutation::AdoptReloadSnapshot { snapshot, adopted } => {
                    (persister, ()) = persister
                        .off_runtime(move |p| {
                            p.discard_staged();
                            info!(
                                "adopting SIGHUP config snapshot without rewriting the operator file"
                            );
                            p.current = snapshot;
                            p.on_disk = p.current.read_sha256();
                            // The mtime of the bytes the reload read, not the
                            // file's mtime now: a save that landed during the
                            // reload is still pending.
                            p.record_current_history(p.current.read_mtime(), Some(""));
                        })
                        .await;
                    let _ = adopted.send(());
                }
                #[cfg(test)]
                ConfigMutation::InspectCurrent(reply) => {
                    let _ = reply.send(Arc::clone(&persister.current));
                }
            }
        }
        // Every sender is gone. Remove a stage nobody will commit here rather
        // than in `StagedWrite`'s drop on this worker.
        let _ = persister.off_runtime(Self::discard_staged).await;
    }

    fn replace_ack(
        &mut self,
        new_config: Arc<AcceptedConfigSnapshot>,
    ) -> ConfigPersistCommitOutcome {
        self.discard_staged();
        info!("replacing persister config snapshot and persisting it");
        let result = self.persist(new_config);
        if let ConfigPersistCommitOutcome::NotPublished(error) = &result {
            error!(
                path = %self.config_path.display(),
                error = %error,
                "config was not published — persister snapshot rolled back to previous state"
            );
        } else if let ConfigPersistCommitOutcome::PublicationAmbiguous(error) = &result {
            error!(path = %self.config_path.display(), error = %error,
                "config is visible but crash durability is unproved");
        }
        result
    }

    /// Run boot recording or mutation filesystem work on the blocking pool,
    /// so a slow or hung config filesystem stalls this
    /// actor rather than a runtime worker thread.
    ///
    /// The persister moves into the closure and back, so mutations stay
    /// strictly ordered and the state never forks. If this task is dropped
    /// mid-wait (runtime shutdown), the started work still runs to
    /// completion with the state it owns; every file operation it performs
    /// is individually atomic, as it was on the worker thread.
    ///
    /// Not covered: if this task is aborted or dropped between mutations, or
    /// its job is cancelled at shutdown, with a stage outstanding,
    /// `StagedWrite`'s drop removes the temp file best-effort on whichever
    /// thread drops it.
    async fn off_runtime<R: Send + 'static>(
        self,
        work: impl FnOnce(&mut Self) -> R + Send + 'static,
    ) -> (Self, R) {
        match tokio::task::spawn_blocking(move || {
            let mut persister = self;
            let result = work(&mut persister);
            (persister, result)
        })
        .await
        {
            Ok(settled) => settled,
            // Preserve the pre-existing behaviour of a panic in this work:
            // it ends the persister task.
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            // Nothing holds this job's handle to abort it, so tokio cancels it
            // only when the blocking pool shuts down before the job ran: it was
            // queued at shutdown, or spawned after shutdown began. The work
            // never ran, and the persister state went down with the closure.
            // Park rather than panic: `into_panic` would panic on a
            // cancellation and write a spurious crash report mid-shutdown.
            // Parking reports no outcome; the runtime drops this task, and the
            // caller sees a lost acknowledgement, never a success.
            Err(_cancelled) => std::future::pending().await,
        }
    }

    /// Durably write a candidate next to the config file without publishing
    /// it. A failure here is the whole point of the two-phase handshake: the
    /// caller learns the write cannot land while its runtime state is still
    /// untouched.
    fn stage(&mut self, new_config: Arc<AcceptedConfigSnapshot>) -> std::io::Result<()> {
        // A superseded stage is discarded, never published: its caller either
        // failed its apply or is gone.
        self.discard_staged();
        // Refuse while the caller can still back out with no effect; the
        // commit checks again for an edit made during its runtime apply.
        self.verify_on_disk(&self.config_path, None)?;
        let staged = crate::confirm_journal::stage_atomic(
            &self.config_path,
            new_config.normalized_toml().as_bytes(),
        )?;
        info!(
            path = %self.config_path.display(),
            "staged config write, awaiting commit"
        );
        self.staged = Some((staged, new_config));
        Ok(())
    }

    /// Publish the staged candidate and adopt it as the persister snapshot.
    fn commit_staged(&mut self, principal: Option<&str>) -> ConfigPersistCommitOutcome {
        let Some((staged, config)) = self.staged.take() else {
            return ConfigPersistCommitOutcome::NotPublished(
                "no staged config write to commit".to_string(),
            );
        };
        let retained_file = match staged.retained_file() {
            Ok(file) => file,
            Err(error) => {
                return ConfigPersistCommitOutcome::NotPublished(format!(
                    "failed to retain staged config file: {error}"
                ));
            }
        };
        let written = sha256_of(config.normalized_toml());
        let mtime = self.staged_mtime(&retained_file);
        match staged.commit_if(|directory, target| self.verify_on_disk(target, Some(directory))) {
            Ok(()) => {
                config.record_published_file(retained_file);
                self.current = config;
                self.on_disk = Some(written);
                self.record_current_history(mtime, principal);
                ConfigPersistCommitOutcome::PublishedDurable
            }
            Err(crate::confirm_journal::AtomicPublishError::NotPublished(error)) => {
                error!(
                    path = %self.config_path.display(),
                    error = %error,
                    "staged config was not published"
                );
                ConfigPersistCommitOutcome::NotPublished(error.to_string())
            }
            Err(crate::confirm_journal::AtomicPublishError::PublicationAmbiguous(error)) => {
                config.record_published_file(retained_file);
                self.current = config;
                self.on_disk = Some(written);
                error!(
                    path = %self.config_path.display(),
                    error = %error,
                    "staged config is visible but crash durability is unproved"
                );
                ConfigPersistCommitOutcome::PublicationAmbiguous(error.to_string())
            }
        }
    }

    fn discard_staged(&mut self) {
        if let Some((staged, ..)) = self.staged.take() {
            info!(
                path = %self.config_path.display(),
                "discarding the staged config write"
            );
            staged.discard();
        }
    }

    fn persist(&mut self, new_config: Arc<AcceptedConfigSnapshot>) -> ConfigPersistCommitOutcome {
        // Durable atomic write: temp file → fsync → rename → fsync parent dir.
        // Reuses the commit-confirm journal's proven primitive so a crash in the
        // settle window can never leave a torn/zero-length config (LAN-206).
        // Every durable config write funnels through this method, so recording
        // here gives the applied-config history exactly one choke point:
        // transaction commits, gRPC CRUD mutations, and boot all land in it.
        if let Err(error) = self.verify_on_disk(&self.config_path, None) {
            return ConfigPersistCommitOutcome::NotPublished(error.to_string());
        }
        let staged = match crate::confirm_journal::stage_atomic(
            &self.config_path,
            new_config.normalized_toml().as_bytes(),
        ) {
            Ok(staged) => staged,
            Err(error) => return ConfigPersistCommitOutcome::NotPublished(error.to_string()),
        };
        let retained_file = match staged.retained_file() {
            Ok(file) => file,
            Err(error) => {
                return ConfigPersistCommitOutcome::NotPublished(format!(
                    "failed to retain staged config file: {error}"
                ));
            }
        };
        let written = sha256_of(new_config.normalized_toml());
        let mtime = self.staged_mtime(&retained_file);
        match staged.commit_if(|directory, target| self.verify_on_disk(target, Some(directory))) {
            Ok(()) => {
                new_config.record_published_file(retained_file);
                self.current = new_config;
                self.on_disk = Some(written);
                self.record_current_history(mtime, None);
                ConfigPersistCommitOutcome::PublishedDurable
            }
            Err(crate::confirm_journal::AtomicPublishError::NotPublished(error)) => {
                ConfigPersistCommitOutcome::NotPublished(error.to_string())
            }
            Err(crate::confirm_journal::AtomicPublishError::PublicationAmbiguous(error)) => {
                new_config.record_published_file(retained_file);
                self.current = new_config;
                self.on_disk = Some(written);
                ConfigPersistCommitOutcome::PublicationAmbiguous(error.to_string())
            }
        }
    }

    /// The stale-source fence: `path`, the config file or the destination a
    /// stage resolved it to, must still resolve to the accepted target (when
    /// one is pinned) and hold the version the daemon last read or wrote. An
    /// operator edit or retargeted launch symlink not yet adopted by SIGHUP
    /// fails the write before anything is published, and the files stay
    /// untouched on disk. A save in the moment between the commit's check and
    /// its rename is not caught; see
    /// [`crate::confirm_journal::StagedWrite::commit_if`].
    fn verify_on_disk(
        &self,
        path: &std::path::Path,
        directory: Option<&std::fs::File>,
    ) -> std::io::Result<()> {
        let accepted_target = self
            .current
            .config_ref()
            .source_file_target
            .as_ref()
            .map(rustbgpd_policy::datasets::SourceFileTarget::path);
        if accepted_target.is_some() || (directory.is_some() && self.on_disk.is_some()) {
            match std::fs::canonicalize(&self.config_path) {
                Ok(resolved) => {
                    if let Some(accepted) = accepted_target
                        && resolved != accepted
                    {
                        return Err(self.config_changed_on_disk());
                    }
                    if directory.is_some() && resolved != path {
                        return Err(self.config_changed_on_disk());
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(self.config_changed_on_disk());
                }
                Err(error) => return Err(error),
            }
        }
        let Some(expected) = self.on_disk else {
            return Ok(());
        };
        let bytes = if let Some(directory) = directory {
            (|| {
                let file = std::fs::File::from(
                    nix::fcntl::openat(
                        directory,
                        path.file_name()
                            .ok_or_else(|| std::io::Error::other("config target has no name"))?,
                        nix::fcntl::OFlag::O_RDONLY
                            | nix::fcntl::OFlag::O_CLOEXEC
                            | nix::fcntl::OFlag::O_NOFOLLOW
                            | nix::fcntl::OFlag::O_NONBLOCK,
                        nix::sys::stat::Mode::empty(),
                    )
                    .map_err(std::io::Error::from)?,
                );
                if !file.metadata()?.is_file() {
                    return Err(std::io::Error::other("config target is not a regular file"));
                }
                let mut bytes = Vec::new();
                rustbgpd_api::credential_file::read_bounded(
                    file,
                    crate::config::MAX_CONFIG_FILE_BYTES,
                    &mut bytes,
                )?;
                Ok(bytes)
            })()
        } else {
            rustbgpd_policy::datasets::read_regular_file_bounded(
                path,
                crate::config::MAX_CONFIG_FILE_BYTES,
            )
        };
        let current = match bytes {
            Ok(bytes) => Some(sha256_of(&bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if current == Some(expected) {
            return Ok(());
        }
        Err(self.config_changed_on_disk())
    }

    fn config_changed_on_disk(&self) -> std::io::Error {
        warn!(path = %self.config_path.display(), "refusing to overwrite a config file edit the daemon has not adopted");
        let copy = self.history_dir().map_or_else(
            || "the daemon keeps no copy, so an undo needs your own".to_string(),
            |dir| {
                format!(
                    "to undo it, verify that the newest file in {} contains a config matching \
                     the running config, or use your own copy (see \"Undo an edit of the config \
                     file\" in docs/reference/configuration.md)",
                    dir.display()
                )
            },
        );
        std::io::Error::other(format!(
            "{CONFIG_CHANGED_ON_DISK}; the edit was left in place — adopt it with `rbgp reload` \
             (SIGHUP) or undo it, then retry; {copy}"
        ))
    }

    // Capture the finished payload before rename. By the time the directory
    // sync returns, an editor may have replaced or modified the file.
    fn staged_mtime(&self, file: &std::fs::File) -> Option<std::time::Duration> {
        self.state_dir.as_ref()?;
        crate::confirm_journal::file_mtime(file)
    }

    /// Best-effort recording of an applied config: the rollback history entry
    /// and the last-persist marker.
    ///
    /// Both are best-effort by design. A failure here must never fail the
    /// persist that already succeeded — the config on disk is authoritative;
    /// history is the rollback convenience layer and the marker is a hint for
    /// `rbgp doctor`.
    ///
    /// Every point at which the daemon's view of the config file becomes
    /// current — boot, every durable write, and a SIGHUP snapshot refresh —
    /// already funnels here, which is why the marker is recorded here too
    /// rather than at each call site.
    fn record_current_history(&self, mtime: Option<std::time::Duration>, principal: Option<&str>) {
        self.record_last_persist(mtime);
        if let Some(dir) = self.history_dir() {
            match crate::config_history::record_accepted_at(
                &dir,
                self.state_dir.as_ref().map(|directory| &directory.file),
                &self.current,
                principal,
            ) {
                Ok(
                    crate::config_history::RecordOutcome::Recorded { evicted }
                    | crate::config_history::RecordOutcome::Deduplicated { evicted },
                ) => {
                    if evicted > 0 {
                        tracing::info!(evicted, "config history evicted oldest retained rows");
                    }
                }
                Err(error) => warn!(
                    error = %error,
                    path = %dir.display(),
                    "failed to record applied config in the config history; check the runtime-state directory and free space"
                ),
            }
        }
    }

    fn history_dir(&self) -> Option<PathBuf> {
        self.state_dir
            .as_deref()
            .map(|directory| crate::config_history::history_dir(&directory.display_path))
    }

    /// Record the config file's mtime as the daemon's own last-persist stamp.
    ///
    /// The value is the file's mtime rather than wall-clock now, so it
    /// compares byte-for-byte against the mtime `rbgp doctor` reads from the
    /// same file — no clock skew or rounding in between. Use only the time
    /// captured from the file read at boot or reload, or staged for publication.
    /// Without it, leave the marker alone rather than trusting the current path.
    ///
    /// The marker is `<seconds>.<nanoseconds>`: at whole seconds an external
    /// edit in the same second as the daemon's read or write would look
    /// current.
    fn record_last_persist(&self, mtime: Option<std::time::Duration>) {
        let (Some(dir), Some(mtime)) = (&self.state_dir, mtime) else {
            return;
        };
        let path = dir.display_path.join(LAST_PERSIST_FILE);
        // A torn or missing marker only degrades the freshness check to
        // comparing against process start, so the write is not durable: it
        // runs on the boot path, where an fsync on a slow disk holds up the
        // gRPC bind. The state writer still matters: it replaces a planted
        // symlink rather than writing through it.
        if let Err(error) = crate::confirm_journal::write_state_at(
            &dir.file,
            &path,
            format!("{}.{:09}\n", mtime.as_secs(), mtime.subsec_nanos()).as_bytes(),
            false,
        ) {
            warn!(
                path = %path.display(),
                error = %error,
                "failed to record the config last-persist marker — `rbgp doctor` may report the daemon's own config write as an external edit"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::persisted_config_document;
    use std::os::unix::fs::PermissionsExt as _;

    fn boot_permit() -> RuntimeConfigCoordinatorPermit {
        rustbgpd_api::server::RuntimeConfigCoordinator::new()
            .try_acquire()
            .unwrap()
    }

    #[test]
    fn boot_history_precedes_mutations_without_blocking_readers() {
        boot_history_admission(false);
    }

    #[test]
    fn cancelled_boot_waiter_retains_admission_until_history_finishes() {
        boot_history_admission(true);
    }

    fn boot_history_admission(cancel_waiter: bool) {
        use std::future::Future as _;
        use std::task::Poll;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = dir.path().join("config.toml");
            let config = minimal_config();
            std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();
            let original = std::fs::read(&path).unwrap();
            let history = crate::config_history::history_dir(dir.path());
            let (tx, rx) = mpsc::channel(1);
            let persister = ConfigPersister::new(
                rx,
                path.clone(),
                config.clone(),
                Some(dir.path().to_path_buf()),
            );
            assert!(
                crate::config_history::list_mixed(&history)
                    .unwrap()
                    .is_empty()
            );

            // Occupy the only blocking worker, so the real boot writer queues.
            let (started, start) = oneshot::channel();
            let (release, held) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = held.recv();
            });
            start.await.unwrap();
            let coordinator = rustbgpd_api::server::RuntimeConfigCoordinator::new();
            let mut run = Box::pin(persister.run(coordinator.try_acquire().unwrap()));
            let poll = std::future::poll_fn(|cx| Poll::Ready(run.as_mut().poll(cx))).await;
            assert!(poll.is_pending());
            assert!(coordinator.try_acquire().is_none());
            assert!(
                crate::config_history::list_mixed(&history)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(std::fs::read(&path).unwrap(), original);

            if cancel_waiter {
                drop(run);
                assert!(coordinator.try_acquire().is_none());
                release.send(()).unwrap();
                let _permit = coordinator.acquire().await.unwrap();
                assert_eq!(
                    crate::config_history::list_mixed(&history).unwrap().len(),
                    1
                );
                assert_eq!(std::fs::read(&path).unwrap(), original);
            } else {
                let mut replacement = config;
                replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
                let (ack, mut acked) = oneshot::channel();
                tx.try_send(ConfigMutation::ReplaceConfigAck(
                    AcceptedConfigSnapshot::from_config_for_test(replacement),
                    ack,
                ))
                .unwrap();
                assert_eq!(acked.try_recv(), Err(oneshot::error::TryRecvError::Empty));
                drop(tx);
                release.send(()).unwrap();
                run.await;
                assert!(matches!(
                    acked.await.unwrap(),
                    ConfigPersistCommitOutcome::PublishedDurable
                ));
                assert!(coordinator.try_acquire().is_some());
                let rows = crate::config_history::list_mixed(&history).unwrap();
                assert_eq!(rows.len(), 2);
            }
            blocker.await.unwrap();
        });
    }

    fn minimal_config() -> Config {
        let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#;
        toml::from_str(toml_str).unwrap()
    }

    fn test_neighbor(address: &str, asn: u32) -> Neighbor {
        Neighbor {
            admin_down: None,
            admin_down_reason: None,
            tcp_mss: None,
            min_hold_time: None,
            address: address.to_string(),
            interface: None,
            vrf: None,
            remote_asn: asn.into(),
            description: None,
            peer_group: None,
            hold_time: None,
            send_hold_time: None,
            slow_peer_threshold_pct: None,
            slow_peer_duration: None,
            slow_peer_isolation: None,
            fast_external_failover: None,
            max_prefixes: None,
            max_prefixes_ipv4_unicast: None,
            max_prefixes_ipv6_unicast: None,
            max_prefixes_received_ipv4_unicast: None,
            max_prefixes_received_ipv6_unicast: None,
            max_prefixes_l3vpn_ipv4_unicast: None,
            max_prefixes_l3vpn_ipv6_unicast: None,
            max_prefixes_ipv4_labeled_unicast: None,
            max_prefixes_ipv6_labeled_unicast: None,
            max_prefixes_l2vpn_evpn: None,
            max_prefixes_ipv4_flowspec: None,
            max_prefixes_ipv6_flowspec: None,
            max_prefixes_rtc: None,
            max_prefixes_linkstate: None,
            max_prefixes_linkstate_vpn: None,
            max_prefix_action: None,
            max_prefix_warning_percent: None,
            max_prefixes_out_ipv4_unicast: None,
            max_prefixes_out_ipv6_unicast: None,
            max_prefix_restart_seconds: None,
            md5_password: None,
            tcp_ao: None,
            bfd: None,
            ttl_security: Some(false),
            ttl_security_hops: None,
            families: Vec::new(),
            required_families: Vec::new(),
            graceful_restart: None,
            gr_restart_time: None,
            gr_peer_restart_time_max: None,
            gr_stale_routes_time: None,
            gr_eor_grace_time: None,
            llgr_stale_time: None,
            local_address: None,
            local_asn: None,
            local_asn_mode: None,
            allow_own_as: None,
            as_override: None,
            remote_port: None,
            passive: None,
            connect_retry_time: None,
            local_ipv6_nexthop: None,
            route_reflector_client: Some(false),
            orr_vantage: None,
            route_server_client: Some(false),
            send_non_transitive_extended_communities: Some(false),
            per_client_best: Some(false),
            next_hop_ownership: None,
            interpret_rfc1997: None,
            accept_origin_validation_state: None,
            retain_pre_policy: None,
            rs_control_communities: None,
            role: None,
            strict_role: None,
            prefix_orf_receive: None,
            disable_ipv4_unicast: None,
            link_local_next_hop: None,
            remove_private_as: None,
            discard_path_attributes: None,
            add_path: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
            import_policy_chain: Vec::new(),
            export_policy_chain: Vec::new(),
            conditional_advertisements: Vec::new(),
            route_flap_dampening: None,
            log_level: None,
        }
    }

    async fn inspect_current(tx: &mpsc::Sender<ConfigMutation>) -> Arc<AcceptedConfigSnapshot> {
        let (reply, observed) = oneshot::channel();
        tx.send(ConfigMutation::InspectCurrent(reply))
            .await
            .unwrap();
        observed.await.expect("persister retained-snapshot reply")
    }

    async fn persist_replacement(
        tx: &mpsc::Sender<ConfigMutation>,
        snapshot: Arc<AcceptedConfigSnapshot>,
    ) {
        let (ack, acknowledged) = oneshot::channel();
        tx.send(ConfigMutation::ReplaceConfigAck(snapshot, ack))
            .await
            .unwrap();
        assert_eq!(
            acknowledged.await.unwrap(),
            ConfigPersistCommitOutcome::PublishedDurable
        );
    }

    #[tokio::test]
    async fn persist_is_durable_atomic_write_no_temp_left() {
        // LAN-206: persist() must go through the fsync'd atomic-write primitive
        // and never leave a temp file lingering.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();

        let (tx, rx) = mpsc::channel(16);
        let persister = ConfigPersister::new(rx, path.clone(), config, None);
        let handle = tokio::spawn(persister.run(boot_permit()));
        let mut replacement = minimal_config();
        replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
        persist_replacement(
            &tx,
            AcceptedConfigSnapshot::from_config_for_test(replacement),
        )
        .await;
        drop(tx);
        handle.await.unwrap();

        // write_atomic renames `<config>.tmp` into place — it must not survive.
        let mut temp = path.clone().into_os_string();
        temp.push(".tmp");
        assert!(
            !std::path::Path::new(&temp).exists(),
            "atomic write must not leave a temp file behind"
        );
        let reloaded: Config = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(reloaded.neighbors.len(), 1);
        assert_eq!(reloaded.neighbors[0].address, "10.0.0.2");
    }

    #[tokio::test]
    async fn runtime_state_records_stay_in_the_pinned_directory_after_a_chained_symlink_swap() {
        let state = crate::test_support::RuntimeStateRedirect::new();
        let pinned = Arc::new(crate::PinnedRuntimeStateDirectory::prepare(&state.path).unwrap());
        let path = state.original.parent().unwrap().join("config.toml");
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();
        std::fs::File::open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .unwrap();
        let (tx, rx) = mpsc::channel(4);
        let persister = ConfigPersister::new_pinned(
            rx,
            path.clone(),
            AcceptedConfigSnapshot::from_config_for_test(config.clone()),
            Some(Arc::clone(&pinned)),
        );
        state.redirect();

        let running = tokio::spawn(persister.run(boot_permit()));
        let mut replacement = config;
        replacement
            .neighbors
            .push(test_neighbor("192.0.2.2", 65002));
        persist_replacement(
            &tx,
            AcceptedConfigSnapshot::from_config_for_test(replacement),
        )
        .await;
        drop(tx);
        running.await.unwrap();

        assert_eq!(
            std::fs::read_dir(&state.replacement).unwrap().count(),
            0,
            "a redirected pathname must receive neither the marker nor config history"
        );
        let mtime = std::fs::metadata(&path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        assert_eq!(read_marker(&state.original), mtime);
        let rows = crate::config_history::list_mixed_at(
            &crate::config_history::history_dir(&state.path),
            Some(&pinned.file),
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        let crate::config_history::RollbackPayload::V2 {
            normalized_toml, ..
        } = crate::config_history::read_mixed_rollback_at(
            &crate::config_history::history_dir(&state.path),
            Some(&pinned.file),
            &rows[0],
        )
        .unwrap();
        assert!(normalized_toml.contains("192.0.2.2"));
        assert_eq!(
            crate::config_history::list_mixed(&crate::config_history::history_dir(&state.original))
                .unwrap()
                .len(),
            2,
            "both accepted snapshots belong to the pinned directory"
        );
    }

    /// Red proof: removing boot recording, routing persistence back to
    /// the legacy writer, or removing exact v2 dedupe changes the asserted
    /// two-row roster or its byte-identical payloads after restart.
    #[tokio::test]
    async fn persister_records_history_at_boot_and_on_every_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let state_dir = dir.path().to_path_buf();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let history = crate::config_history::history_dir(&state_dir);
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();

        let (tx, rx) = mpsc::channel(16);
        let persister =
            ConfigPersister::new(rx, path.clone(), config.clone(), Some(state_dir.clone()));
        let handle = tokio::spawn(persister.run(boot_permit()));
        let mut replacement = config.clone();
        replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
        persist_replacement(
            &tx,
            AcceptedConfigSnapshot::from_config_for_test(replacement),
        )
        .await;
        drop(tx);
        handle.await.unwrap();

        // Boot config + mutated config = two entries, newest first, and the
        // newest entry is byte-for-byte the config the persister wrote.
        let entries = crate::config_history::v2::scan_mixed(&history).unwrap();
        assert_eq!(entries.len(), 2);
        let read_v2 = |row: &crate::config_history::v2::StoredRow| {
            let crate::config_history::v2::StoredPayload::V2(envelope) =
                crate::config_history::v2::read_mixed(&history, row).unwrap()
            else {
                panic!("expected v2 history")
            };
            envelope.normalized_toml
        };
        assert_eq!(
            read_v2(&entries[0]),
            std::fs::read_to_string(&path).unwrap()
        );
        assert_eq!(
            read_v2(&entries[1]),
            persisted_config_document(&config).unwrap()
        );

        // "Restart": a fresh persister over the same state boot-records the
        // unchanged config — dedup keeps history from growing.
        let restarted: Config = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let (tx, rx) = mpsc::channel(16);
        let persister = ConfigPersister::new(rx, path.clone(), restarted, Some(state_dir.clone()));
        let handle = tokio::spawn(persister.run(boot_permit()));
        drop(tx);
        handle.await.unwrap();
        assert_eq!(
            crate::config_history::list_mixed(&history).unwrap().len(),
            2
        );
    }

    #[tokio::test]
    async fn adopt_reload_snapshot_acks_before_following_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();

        let mut refreshed_config = config.clone();
        refreshed_config
            .neighbors
            .push(test_neighbor("10.0.0.2", 65002));
        let refreshed = AcceptedConfigSnapshot::from_config_for_test(refreshed_config);

        let (tx, rx) = mpsc::channel(16);
        let state = dir.path().to_path_buf();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let persister = ConfigPersister::new(rx, path.clone(), config, Some(state.clone()));
        let handle = tokio::spawn(persister.run(boot_permit()));

        let (adopted, adopted_rx) = oneshot::channel();
        tx.send(ConfigMutation::AdoptReloadSnapshot {
            snapshot: Arc::clone(&refreshed),
            adopted,
        })
        .await
        .unwrap();
        adopted_rx
            .await
            .expect("persister adoption acknowledgement");
        let observed = inspect_current(&tx).await;
        assert!(
            Arc::ptr_eq(&observed, &refreshed),
            "the adoption acknowledgement must follow retention of the exact accepted snapshot"
        );
        let mut following = observed.config();
        following.neighbors.push(test_neighbor("10.0.0.3", 65003));
        persist_replacement(&tx, observed.derive_config(following).unwrap()).await;
        drop(tx);
        handle.await.unwrap();

        let reloaded: Config = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            reloaded.neighbors.len(),
            2,
            "later persisted mutation must build on the refreshed desired snapshot"
        );
        assert_eq!(reloaded.neighbors[0].address, "10.0.0.2");
        assert_eq!(reloaded.neighbors[1].address, "10.0.0.3");
        let history =
            crate::config_history::list_mixed(&crate::config_history::history_dir(&state)).unwrap();
        assert_eq!(history[0].principal, None, "non-transaction write");
        assert_eq!(history[1].principal.as_deref(), Some(""), "SIGHUP");
        assert_eq!(history[2].principal.as_deref(), Some(""), "boot");
    }

    /// The first runtime mutation rewrites the operator's file canonically:
    /// their comments, their key order, and any posture banner they wrote are
    /// gone. The file has to say so itself — and say it exactly once, however
    /// many times it is rewritten.
    #[tokio::test]
    async fn persisted_config_carries_exactly_one_maintenance_header() {
        use crate::config::PERSISTED_CONFIG_HEADER;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();

        let (tx, rx) = mpsc::channel(16);
        let persister = ConfigPersister::new(rx, path.clone(), config, None);
        let handle = tokio::spawn(persister.run(boot_permit()));
        // Two durable writes, so a second header would have somewhere to land.
        let mut first = minimal_config();
        first.neighbors.push(test_neighbor("10.0.0.2", 65002));
        persist_replacement(
            &tx,
            AcceptedConfigSnapshot::from_config_for_test(first.clone()),
        )
        .await;
        first.neighbors.push(test_neighbor("10.0.0.3", 65003));
        persist_replacement(&tx, AcceptedConfigSnapshot::from_config_for_test(first)).await;
        drop(tx);
        handle.await.unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.starts_with(PERSISTED_CONFIG_HEADER),
            "the header must be the first lines of the file, got:\n{written}"
        );
        assert_eq!(
            written.matches(PERSISTED_CONFIG_HEADER).count(),
            1,
            "persisting twice must leave exactly one header, got:\n{written}"
        );
    }

    /// A persisted file is a file the daemon must be able to boot from: it
    /// loads through the same gate `rustbgpd --check` uses, and persisting it
    /// again is byte-identical — the header does not accumulate and the body
    /// does not drift.
    #[tokio::test]
    async fn persisted_config_round_trips_through_load_and_persist() {
        use crate::config::PERSISTED_CONFIG_HEADER;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        // A config the daemon would really boot from: full validation, not
        // bare deserialization, so the reload below exercises the same gate
        // `rustbgpd --check` runs.
        std::fs::write(
            &path,
            crate::test_support::tier_authorized_uds_test_config(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
"#,
            ),
        )
        .unwrap();
        let config = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();

        let (tx, rx) = mpsc::channel(16);
        let persister = ConfigPersister::new(rx, path.clone(), config.clone(), None);
        let handle = tokio::spawn(persister.run(boot_permit()));
        let mut replacement = config;
        replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
        persist_replacement(
            &tx,
            AcceptedConfigSnapshot::from_config_for_test(replacement),
        )
        .await;
        drop(tx);
        handle.await.unwrap();
        let first = std::fs::read_to_string(&path).unwrap();

        // `--check` and daemon boot both start here; a header that broke
        // parsing would fail this line.
        let reloaded = Config::load_with_diagnostics(path.to_str().unwrap())
            .expect("a persisted config must load through the daemon's own gate");

        // Restart over the persisted file and persist it again unchanged.
        let (tx, rx) = mpsc::channel(16);
        let persister = ConfigPersister::new(rx, path.clone(), reloaded.clone(), None);
        let handle = tokio::spawn(persister.run(boot_permit()));
        persist_replacement(&tx, AcceptedConfigSnapshot::from_config_for_test(reloaded)).await;
        drop(tx);
        handle.await.unwrap();
        let second = std::fs::read_to_string(&path).unwrap();

        assert_eq!(
            first, second,
            "load → persist must not drift the persisted document"
        );
        assert_eq!(second.matches(PERSISTED_CONFIG_HEADER).count(), 1);
    }

    /// `rbgp doctor` needs to tell the daemon's own canonical rewrite from an
    /// operator's editor. The marker is that evidence: after a daemon write it
    /// holds the config file's own mtime, so the freshness check reads equal
    /// (clean) rather than greater (a pending external edit).
    #[tokio::test]
    async fn last_persist_marker_records_the_config_file_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let state_dir = dir.path().join("state");
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();

        let (tx, rx) = mpsc::channel(16);
        let persister = ConfigPersister::new(rx, path.clone(), config, Some(state_dir.clone()));
        let handle = tokio::spawn(persister.run(boot_permit()));
        let mut replacement = minimal_config();
        replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
        persist_replacement(
            &tx,
            AcceptedConfigSnapshot::from_config_for_test(replacement),
        )
        .await;
        drop(tx);
        handle.await.unwrap();

        let recorded = read_marker(&state_dir);
        let mtime = std::fs::metadata(&path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        assert_eq!(
            recorded, mtime,
            "the marker must hold the mtime of the file the daemon just wrote, \
             or doctor reads the daemon's own write as an external edit"
        );
    }

    #[test]
    fn doctor_marker_keeps_the_daemon_mtime_when_an_editor_wins_after_rename() {
        use std::time::{Duration, UNIX_EPOCH};

        fn replace_before_sync(path: &std::path::Path) {
            let editor = path.with_extension("editor");
            let written = std::fs::metadata(path).unwrap().modified().unwrap();
            std::fs::hard_link(path, path.with_extension("published")).unwrap();
            std::fs::write(&editor, b"# external edit\n").unwrap();
            std::fs::File::open(&editor)
                .unwrap()
                .set_modified(written + Duration::from_secs(60))
                .unwrap();
            std::fs::rename(editor, path).unwrap();
        }

        for staged in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let state = dir.path().join("state");
            let (_tx, rx) = mpsc::channel(1);
            let mut persister =
                ConfigPersister::new(rx, path.clone(), minimal_config(), Some(state.clone()));
            let mut replacement = minimal_config();
            replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
            let snapshot = AcceptedConfigSnapshot::from_config_for_test(replacement);
            crate::confirm_journal::AFTER_RENAME.set(Some(replace_before_sync));
            let outcome = if staged {
                persister.stage(snapshot).unwrap();
                persister.commit_staged(None)
            } else {
                persister.persist(snapshot)
            };
            assert_eq!(outcome, ConfigPersistCommitOutcome::PublishedDurable);
            let mtime = |path: &std::path::Path| {
                std::fs::metadata(path)
                    .unwrap()
                    .modified()
                    .unwrap()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
            };
            let marker = read_marker(&state);
            assert_eq!(marker, mtime(&path.with_extension("published")));
            assert!(
                mtime(&path) > marker,
                "doctor must warn about the pending edit"
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"# external edit\n");
        }
    }

    #[test]
    fn unavailable_staged_mtime_leaves_the_previous_marker_intact() {
        use std::time::{Duration, UNIX_EPOCH};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let state = dir.path().join("state");
        let (_tx, rx) = mpsc::channel(1);
        let mut persister = ConfigPersister::new(rx, path, minimal_config(), Some(state.clone()));
        let prior = Duration::from_secs(42);
        persister.record_last_persist(Some(prior));
        persister
            .stage(AcceptedConfigSnapshot::from_config_for_test(
                minimal_config(),
            ))
            .unwrap();
        let (candidate, _) = persister.staged.as_ref().unwrap();
        candidate
            .retained_file()
            .unwrap()
            .set_modified(UNIX_EPOCH - Duration::from_secs(1))
            .unwrap();
        crate::confirm_journal::AFTER_RENAME.set(Some(|path| {
            std::fs::write(path, b"# later edit\n").unwrap();
        }));
        assert_eq!(
            persister.commit_staged(None),
            ConfigPersistCommitOutcome::PublishedDurable
        );
        assert_eq!(read_marker(&state), prior);
    }

    /// Load-bearing: writing the marker through a symlink planted in the state
    /// directory truncates the link's target.
    #[tokio::test]
    async fn last_persist_marker_replaces_a_planted_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let state_dir = dir.path().join("state");
        let victim = outside.path().join("victim");
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&victim, b"untouched\n").unwrap();
        std::os::unix::fs::symlink(&victim, state_dir.join(LAST_PERSIST_FILE)).unwrap();
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();

        let (tx, rx) = mpsc::channel(16);
        let persister = ConfigPersister::new(rx, path.clone(), config, Some(state_dir.clone()));
        let handle = tokio::spawn(persister.run(boot_permit()));
        let mut replacement = minimal_config();
        replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
        persist_replacement(
            &tx,
            AcceptedConfigSnapshot::from_config_for_test(replacement),
        )
        .await;
        drop(tx);
        handle.await.unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched\n");
        let marker = state_dir.join(LAST_PERSIST_FILE);
        assert!(std::fs::symlink_metadata(&marker).unwrap().is_file());
        let _ = read_marker(&state_dir);
    }

    /// The marker's `<seconds>.<nanoseconds>` value, which `rbgp doctor`
    /// compares against the config file's full-resolution mtime.
    fn read_marker(state_dir: &std::path::Path) -> std::time::Duration {
        let text = std::fs::read_to_string(state_dir.join(LAST_PERSIST_FILE))
            .expect("a durable write must record the last-persist marker");
        let (seconds, nanos) = text
            .trim()
            .split_once('.')
            .expect("the marker holds seconds and nanoseconds");
        assert_eq!(nanos.len(), 9, "{text:?}");
        std::time::Duration::new(seconds.parse().unwrap(), nanos.parse().unwrap())
    }

    /// A SIGHUP reload adopts the bytes it read, which may be minutes older
    /// than the file by the time the reload lands. If the operator saves again
    /// in that window, the marker must keep the mtime of the bytes the reload
    /// read, so `rbgp doctor` (which warns when the file's mtime is newer than
    /// the marker) still reports the second save as pending.
    ///
    /// Paused time keeps the bounds below off the wall clock: adoption fsyncs
    /// the history store on the blocking pool, which can take seconds on a
    /// loaded host, and tokio does not auto-advance a paused clock while a
    /// blocking task is in flight. The bounds still catch a persister that
    /// idles without acknowledging.
    #[tokio::test(start_paused = true)]
    async fn reload_adoption_records_the_mtime_read_at_load_not_at_adoption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let state_dir = dir.path().join("state");
        std::fs::write(
            &path,
            crate::test_support::tier_authorized_uds_test_config(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
                 [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n",
            ),
        )
        .unwrap();
        let set_mtime = |secs: u64| {
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
                .unwrap();
        };
        let read_at: u64 = 1_700_000_000;
        set_mtime(read_at);
        let loaded = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());

        let (tx, rx) = mpsc::channel(16);
        let persister =
            ConfigPersister::new(rx, path.clone(), minimal_config(), Some(state_dir.clone()));
        let handle = tokio::spawn(persister.run(boot_permit()));

        // The operator saves again while the reload is still applying.
        let saved_again = read_at + 60;
        set_mtime(saved_again);

        let (adopted, adopted_rx) = oneshot::channel();
        tx.send(ConfigMutation::AdoptReloadSnapshot {
            snapshot: loaded,
            adopted,
        })
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), adopted_rx)
            .await
            .expect("adoption acknowledged in time")
            .expect("persister adoption acknowledgement");
        drop(tx);
        tokio::time::timeout(std::time::Duration::from_secs(10), handle)
            .await
            .expect("persister exits in time")
            .unwrap();

        let recorded = read_marker(&state_dir);
        assert_eq!(
            recorded,
            std::time::Duration::from_secs(read_at),
            "the marker must hold the mtime of the bytes the reload read, not the \
             mtime of a save that landed during the reload"
        );
        assert!(
            std::time::Duration::from_secs(saved_again) > recorded,
            "doctor must still see the second save as newer than the marker"
        );
    }

    /// The marker filename is agreed on across two crates by name alone: the
    /// daemon writes it, `rbgp doctor` reads it, and `crates/cli` cannot share
    /// a constant with the daemon without an unnatural dependency.
    ///
    /// Nothing else holds the halves together. If either side is renamed,
    /// doctor's read misses, the check falls back to comparing against process
    /// start, and the permanent-warn defect returns — with both crates' own
    /// tests still green, because each exercises only its own literal. So the
    /// agreement is fenced here, the way the gRPC authz inventory fences its
    /// own cross-artifact agreement.
    #[test]
    fn doctor_reads_the_marker_filename_the_persister_writes() {
        const DOCTOR_SOURCE: &str = include_str!("../crates/cli/src/commands/doctor.rs");

        // Extract the literal doctor actually assigns — never search the
        // source for the current value. A containment check would still pass
        // after the daemon's constant alone changed, which is precisely the
        // drift that breaks the agreement.
        let declared = DOCTOR_SOURCE
            .lines()
            .find_map(|line| {
                line.trim_start()
                    .strip_prefix("const LAST_PERSIST_FILE: &str = ")
            })
            .and_then(|rest| rest.trim_end().strip_suffix(';'))
            .and_then(|literal| literal.strip_prefix('"'))
            .and_then(|literal| literal.strip_suffix('"'));

        // Its own step: a reformatted declaration must fail loudly here rather
        // than leave the comparison below matching against nothing.
        let declared = declared.expect(
            "could not find `const LAST_PERSIST_FILE: &str = \"…\";` in \
             crates/cli/src/commands/doctor.rs — if the declaration was \
             reformatted, update this extraction; do not delete the check",
        );

        assert_eq!(
            declared, LAST_PERSIST_FILE,
            "`rbgp doctor` reads a different marker filename than the persister \
             writes — the config-freshness check will silently fall back to \
             process start and warn forever after the first runtime mutation"
        );
    }

    #[cfg(unix)]
    /// Directory permissions precede readers; recording precedes mutation
    /// admission. The reader must never tighten permissions itself.
    #[tokio::test]
    async fn constructor_tightens_history_directory_and_retains_ignored_toml() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let history = crate::config_history::history_dir(&state_dir);
        std::fs::create_dir_all(&history).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&history, std::fs::Permissions::from_mode(0o755)).unwrap();
        let retired = history.join(format!("0000000001-1-{}.toml", "0".repeat(64)));
        let retired_bytes = b"retired history bytes";
        std::fs::write(&retired, retired_bytes).unwrap();
        assert!(
            crate::config_history::list_mixed(&history).is_err(),
            "the reader must not chmod a legacy directory"
        );
        assert_eq!(std::fs::metadata(&history).unwrap().mode() & 0o777, 0o755);

        let snapshot = AcceptedConfigSnapshot::from_config_for_test(minimal_config());
        let exact = snapshot.normalized_toml().as_bytes().to_vec();
        let (tx, rx) = mpsc::channel(1);
        let persister = ConfigPersister::new_accepted(
            rx,
            dir.path().join("config.toml"),
            Arc::clone(&snapshot),
            Some(state_dir),
        );

        assert_eq!(std::fs::metadata(&history).unwrap().mode() & 0o777, 0o700);
        assert!(
            crate::config_history::list_mixed(&history)
                .unwrap()
                .is_empty()
        );
        drop(tx);
        persister.run(boot_permit()).await;
        let rows = crate::config_history::v2::scan_mixed(&history).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(std::fs::read(retired).unwrap(), retired_bytes);
        let recorded = &rows[0];
        assert_eq!(
            recorded.status,
            crate::config_history::v2::StoredStatus::Recorded
        );
        let crate::config_history::v2::StoredPayload::V2(envelope) =
            crate::config_history::v2::read_mixed(&history, recorded).unwrap()
        else {
            panic!("expected v2 history")
        };
        assert_eq!(envelope.normalized_toml.as_bytes(), exact);
    }

    /// A history row from a newer rustbgpd makes this build skip recording
    /// with a warning, leaving the history directory byte-for-byte unchanged.
    #[test]
    fn newer_history_row_skips_recording_with_a_warning() {
        use std::io::Write;
        use std::sync::Mutex;

        #[derive(Clone)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let history = crate::config_history::history_dir(&state_dir);
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let boot = AcceptedConfigSnapshot::from_config_for_test(minimal_config());
        crate::config_history::record_accepted(&history, &boot).unwrap();
        let newer = history.join(format!("v6-{:020}-5-{}.json", 9, "4".repeat(64)));
        std::fs::write(&newer, b"future format").unwrap();
        let contents = || {
            let mut entries = std::fs::read_dir(&history)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    (entry.file_name(), std::fs::read(entry.path()).unwrap())
                })
                .collect::<Vec<_>>();
            entries.sort();
            entries
        };
        let before = contents();

        let mut changed = minimal_config();
        changed.neighbors.push(test_neighbor("10.0.0.2", 65002));
        let changed = boot.derive_config(changed).unwrap();
        let sink = Sink(Arc::new(Mutex::new(Vec::new())));
        let writer_sink = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer_sink.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let construct = || {
                let (_tx, rx) = mpsc::channel(1);
                let persister = ConfigPersister::new_accepted(
                    rx,
                    dir.path().join("config.toml"),
                    Arc::clone(&changed),
                    Some(state_dir.clone()),
                );
                persister.record_current_history(persister.current.read_mtime(), Some(""));
            };
            // A sibling test can cache this callsite's interest as never;
            // warm it, rebuild the cache, then observe a clean run.
            construct();
            tracing::callsite::rebuild_interest_cache();
            sink.0.lock().unwrap().clear();
            construct();
        });

        let output = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        let warning = output
            .lines()
            .find(|line| line.contains("failed to record applied config in the config history"))
            .unwrap_or_else(|| panic!("expected a history warning; captured: {output}"));
        assert!(warning.contains("WARN"), "{warning}");
        assert!(warning.contains("written by a newer rustbgpd"), "{warning}");
        assert!(warning.contains("config-history"), "{warning}");
        assert_eq!(contents(), before, "history must be untouched");
    }

    /// Red proof: propagating either the boot-time or post-persist
    /// best-effort history failure rejects the acknowledgement; adopting any
    /// snapshot other than the exact accepted Arc breaks pointer or disk-byte
    /// identity.
    #[tokio::test]
    async fn history_failure_preserves_durable_mutation_ack_and_accepted_state() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        std::fs::create_dir(&state_dir).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(
            crate::config_history::history_dir(&state_dir),
            "not a directory",
        )
        .unwrap();
        let snapshot = AcceptedConfigSnapshot::from_config_for_test(minimal_config());
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, snapshot.normalized_toml()).unwrap();
        let (tx, rx) = mpsc::channel(1);

        let persister = ConfigPersister::new_accepted(
            rx,
            config_path.clone(),
            Arc::clone(&snapshot),
            Some(state_dir),
        );
        assert!(Arc::ptr_eq(&persister.current, &snapshot));

        let mut changed = minimal_config();
        changed.neighbors.push(test_neighbor("10.0.0.2", 65002));
        let changed = snapshot.derive_config(changed).unwrap();
        let (ack_tx, ack_rx) = oneshot::channel();
        let handle = tokio::spawn(persister.run(boot_permit()));
        tx.send(ConfigMutation::ReplaceConfigAck(
            Arc::clone(&changed),
            ack_tx,
        ))
        .await
        .unwrap();
        assert_eq!(
            ack_rx.await.unwrap(),
            ConfigPersistCommitOutcome::PublishedDurable
        );

        let observed = inspect_current(&tx).await;
        assert!(
            Arc::ptr_eq(&observed, &changed),
            "the durable acknowledgement must retain the exact accepted snapshot despite the history failure"
        );

        // A following mutation builds from the actor-owned replacement rather
        // than a snapshot assembled independently by the test.
        let mut following = observed.config();
        following.neighbors.push(test_neighbor("10.0.0.3", 65003));
        persist_replacement(&tx, observed.derive_config(following).unwrap()).await;
        drop(tx);
        handle.await.unwrap();
        let disk_config: Config =
            toml::from_str(&std::fs::read_to_string(config_path).unwrap()).unwrap();
        assert_eq!(
            disk_config
                .neighbors
                .iter()
                .map(|neighbor| neighbor.address.clone())
                .collect::<Vec<_>>(),
            ["10.0.0.2".to_string(), "10.0.0.3".to_string()]
        );
    }

    /// A stage still outstanding when every sender is gone is discarded on
    /// the blocking pool before `run` returns, so its secret-bearing temp
    /// file never outlives the persister.
    ///
    /// Red proof: without the exit discard, the persister's final drop on
    /// this current-thread runtime removes the temp file on the test thread
    /// and the thread-local removal count becomes 1.
    #[tokio::test(flavor = "current_thread")]
    async fn closing_the_channel_discards_an_outstanding_stage() {
        use crate::confirm_journal::STAGED_DROP_REMOVALS;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();
        let original = std::fs::read(&path).unwrap();

        let (tx, rx) = mpsc::channel(1);
        let handle =
            tokio::spawn(ConfigPersister::new(rx, path.clone(), config, None).run(boot_permit()));
        let mut replacement = minimal_config();
        replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
        let (ack, staged) = oneshot::channel();
        tx.send(ConfigMutation::StageConfigAck(
            AcceptedConfigSnapshot::from_config_for_test(replacement),
            ack,
        ))
        .await
        .unwrap();
        staged.await.unwrap().unwrap();
        let mut temp = path.clone().into_os_string();
        temp.push(".tmp");
        assert!(
            std::path::Path::new(&temp).exists(),
            "stage wrote its temp file"
        );

        STAGED_DROP_REMOVALS.with(|count| count.set(0));
        drop(tx);
        handle.await.unwrap();
        assert!(
            !std::path::Path::new(&temp).exists(),
            "an uncommitted stage must not outlive the persister"
        );
        assert_eq!(
            STAGED_DROP_REMOVALS.with(std::cell::Cell::get),
            0,
            "the exit discard must remove the stage off the runtime thread"
        );
        assert_eq!(std::fs::read(&path).unwrap(), original, "nothing published");
    }

    #[test]
    fn staged_commit_fences_the_retained_parent_after_a_path_replacement() {
        for edit_retained in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let parent = root.path().join("config");
            let retained = root.path().join("retained");
            std::fs::create_dir(&parent).unwrap();
            let path = parent.join("config.toml");
            let original = toml::to_string_pretty(&minimal_config()).unwrap();
            std::fs::write(&path, &original).unwrap();
            let accepted = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());
            let mut candidate = accepted.config();
            candidate.neighbors.push(test_neighbor("192.0.2.2", 65002));
            let (_tx, rx) = mpsc::channel(1);
            let mut persister =
                ConfigPersister::new_pinned(rx, path.clone(), Arc::clone(&accepted), None);
            persister
                .stage(accepted.derive_config(candidate).unwrap())
                .unwrap();
            std::fs::rename(&parent, &retained).unwrap();
            std::fs::create_dir(&parent).unwrap();
            let edited = format!("{original}\n# unadopted operator edit\n");
            let (retained_bytes, replacement_bytes) = if edit_retained {
                (&edited, &original)
            } else {
                (&original, &edited)
            };
            std::fs::write(&path, replacement_bytes).unwrap();
            std::fs::write(retained.join("config.toml"), retained_bytes).unwrap();
            assert!(matches!(
                persister.commit_staged(None),
                ConfigPersistCommitOutcome::NotPublished(_)
            ));
            assert_eq!(
                std::fs::read_to_string(retained.join("config.toml")).unwrap(),
                *retained_bytes
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), *replacement_bytes);
            assert!(!retained.join("config.toml.tmp").exists());
        }
    }

    #[tokio::test]
    async fn fifo_config_fence_refuses_without_wedging_persister() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            crate::test_support::tier_authorized_uds_test_config(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nlog_format = \"json\"\n",
            ),
        )
        .unwrap();
        let booted = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());
        let (tx, rx) = mpsc::channel(4);
        let handle = tokio::spawn(
            ConfigPersister::new_accepted(rx, path.clone(), Arc::clone(&booted), None)
                .run(boot_permit()),
        );
        std::fs::remove_file(&path).unwrap();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let fifo = path.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let watchdog = std::thread::spawn(move || {
            if done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .is_err()
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                let _writer = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
                    .open(fifo);
            }
        });
        assert!(
            Config::load_with_diagnostics(path.to_str().unwrap())
                .unwrap_err()
                .contains("not a regular file")
        );
        assert!(
            AcceptedConfigSnapshot::load(&path, None)
                .err()
                .unwrap()
                .contains("not a regular file")
        );
        let started = std::time::Instant::now();
        let (ack, staged) = oneshot::channel();
        tx.send(ConfigMutation::StageConfigAck(Arc::clone(&booted), ack))
            .await
            .unwrap();
        let error = staged.await.unwrap().unwrap_err();
        let elapsed = started.elapsed();
        let _ = done_tx.send(());
        watchdog.join().unwrap();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "fence stalled {elapsed:?}"
        );
        assert!(error.contains("not a regular file"), "{error}");
        assert_eq!(
            inspect_current(&tx).await.normalized_toml(),
            booted.normalized_toml()
        );
        drop(tx);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn a_refusal_over_an_edit_does_not_promise_a_history_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            crate::test_support::tier_authorized_uds_test_config(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
                 [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n",
            ),
        )
        .unwrap();
        let booted = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());
        let state = dir.path().join("state");
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(&state)
            .unwrap();
        let (_tx, rx) = mpsc::channel(1);
        let history = state.join("config-history");
        std::fs::write(&history, "not a directory").unwrap();
        let mut persister =
            ConfigPersister::new_accepted(rx, path.clone(), booted.clone(), Some(state));
        persister.record_current_history(None, None);
        std::fs::write(&path, "# unadopted edit").unwrap();
        let error = persister.stage(booted).unwrap_err().to_string();
        assert!(
            error.contains("verify") && error.contains("your own copy"),
            "{error}"
        );
        assert!(error.contains(CONFIG_CHANGED_ON_DISK), "{error}");
        assert!(error.contains("`rbgp reload`"), "{error}");
        assert!(
            error.contains(&format!("newest file in {}", history.display())),
            "{error}"
        );
        // The section that the message names exists.
        assert!(
            include_str!("../docs/reference/configuration.md")
                .contains("\n### Undo an edit of the config file\n")
        );
    }

    /// Runs the documented undo command with stub programs. When a step fails,
    /// the edit is still in the file, so the reload must not run and load it.
    #[test]
    fn the_documented_undo_never_loads_the_edit_when_a_step_fails() {
        use std::os::unix::fs::PermissionsExt as _;
        let block = include_str!("../docs/reference/configuration.md")
            .split_once("\n### Undo an edit of the config file\n")
            .and_then(|(_, rest)| rest.split_once("```bash\n"))
            .and_then(|(_, rest)| rest.split_once("```"))
            .unwrap()
            .0;
        let accepted = "printf 'accepted\\n'";
        for (jq, check, diff, reloads) in [
            (accepted, 0, 0, true),
            ("exit 127", 0, 0, false),
            // The newest entry has no payload.
            ("echo null; exit 1", 0, 0, false),
            (accepted, 1, 0, false),
            // The entry is not the running config.
            (accepted, 0, 1, false),
        ] {
            let root = tempfile::tempdir().unwrap();
            let at = |name: &str| root.path().join(name);
            for dir in ["bin", "etc", "history"] {
                std::fs::create_dir(at(dir)).unwrap();
            }
            for (name, body) in [
                ("sudo", "exec \"$@\"".to_string()),
                ("jq", jq.to_string()),
                ("rustbgpd", format!("exit {check}")),
                (
                    "rbgp",
                    format!(
                        "[ \"$1\" = config ] && exit {diff}\ntouch {}",
                        at("reloaded").display()
                    ),
                ),
            ] {
                let path = at("bin").join(name);
                std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            std::fs::write(at("history").join("v2-1-1-a.json"), "{}").unwrap();
            std::fs::write(at("etc").join("config.toml"), "edit\n").unwrap();
            let script = block
                .replace("/etc/rustbgpd", at("etc").to_str().unwrap())
                .replace(
                    "/var/lib/rustbgpd/config-history",
                    at("history").to_str().unwrap(),
                );
            let path = format!("{}:/usr/bin:/bin", at("bin").display());
            let status = std::process::Command::new("bash")
                .args(["-c", &script])
                .env("PATH", path)
                .status()
                .unwrap();
            assert_eq!(status.success(), reloads, "jq: {jq}");
            // After a failed step the restored copy stays for the operator.
            let copy = at("etc").join("config.toml.undo");
            assert_eq!(copy.exists(), !reloads, "jq: {jq}");
            let file = std::fs::read_to_string(at("etc").join("config.toml")).unwrap();
            assert_eq!(file, if reloads { "accepted\n" } else { "edit\n" });
            assert_eq!(at("reloaded").exists(), reloads, "jq: {jq}");
        }
    }

    /// A persister over a config file, and a candidate that changes the ASN.
    fn persister_and_candidate(
        path: &std::path::Path,
        state: Option<PathBuf>,
    ) -> (ConfigPersister, Arc<AcceptedConfigSnapshot>) {
        std::fs::write(path, toml::to_string_pretty(&minimal_config()).unwrap()).unwrap();
        let accepted = Arc::new(AcceptedConfigSnapshot::load(path, None).unwrap());
        let mut config = accepted.config();
        config.global.asn = 65002;
        let candidate = accepted.derive_config(config).unwrap();
        let (_tx, rx) = mpsc::channel(1);
        let persister = ConfigPersister::new_accepted(rx, path.to_path_buf(), accepted, state);
        (persister, candidate)
    }

    /// Whatever replaces the config file between stage and commit is left
    /// alone, and the refused stage cannot be committed later.
    #[test]
    fn staged_commit_refuses_a_replaced_target_and_drops_the_stage() {
        type Replace = fn(&std::path::Path) -> std::io::Result<()>;
        let eloop = format!("(os error {})", libc::ELOOP);
        let cases: [(&str, Replace, &str); 3] = [
            ("removed", |_| Ok(()), CONFIG_CHANGED_ON_DISK),
            (
                "directory",
                |path| std::fs::create_dir(path),
                "not a regular file",
            ),
            (
                "symlink loop",
                |path| std::os::unix::fs::symlink("config.toml", path),
                eloop.as_str(),
            ),
        ];
        for (case, replace, expected) in cases {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("config.toml");
            let (mut persister, candidate) = persister_and_candidate(&path, None);
            let accepted = Arc::clone(&persister.current);
            persister.stage(candidate).unwrap();
            std::fs::remove_file(&path).unwrap();
            replace(&path).unwrap();
            let kind = || std::fs::symlink_metadata(&path).ok().map(|m| m.file_type());
            let replaced = kind();

            let outcome = persister.commit_staged(None);
            assert!(
                matches!(&outcome, ConfigPersistCommitOutcome::NotPublished(reason)
                    if reason.contains(expected)),
                "{case}: {outcome:?}"
            );
            assert_eq!(kind(), replaced, "{case}");
            assert!(!root.path().join("config.toml.tmp").exists(), "{case}");
            assert!(Arc::ptr_eq(&accepted, &persister.current), "{case}");
            assert_eq!(
                persister.commit_staged(None),
                ConfigPersistCommitOutcome::NotPublished("no staged config write to commit".into()),
                "{case}"
            );
        }
    }

    /// A write that fails before its rename leaves the old file and the old
    /// accepted config, so the next write still passes the on-disk check.
    #[test]
    fn a_failed_config_write_keeps_the_accepted_config_and_can_be_retried() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        let (mut persister, candidate) = persister_and_candidate(&path, None);
        let original = std::fs::read(&path).unwrap();

        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.set(true);
        let outcome = persister.replace_ack(Arc::clone(&candidate));
        crate::confirm_journal::FAIL_STAGE_PAYLOAD_SYNC.set(false);
        assert!(
            matches!(&outcome, ConfigPersistCommitOutcome::NotPublished(reason)
                if reason.contains("injected staged payload fsync failure")),
            "{outcome:?}"
        );
        assert_eq!(persister.current.config_ref().global.asn, 65001);
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);

        assert_eq!(
            persister.replace_ack(Arc::clone(&candidate)),
            ConfigPersistCommitOutcome::PublishedDurable
        );
        assert!(Arc::ptr_eq(&candidate, &persister.current));
    }

    /// The last-persist marker only helps `rbgp doctor`; a failure to write it
    /// must not turn a published config into a failed one.
    #[test]
    fn a_config_write_succeeds_without_its_last_persist_marker() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(state.join(LAST_PERSIST_FILE)).unwrap();
        let (mut persister, candidate) = persister_and_candidate(&path, Some(state.clone()));
        assert_eq!(
            persister.replace_ack(Arc::clone(&candidate)),
            ConfigPersistCommitOutcome::PublishedDurable
        );
        assert!(state.join(LAST_PERSIST_FILE).is_dir());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            candidate.normalized_toml()
        );
        assert!(Arc::ptr_eq(&candidate, &persister.current));
    }

    #[tokio::test]
    async fn staged_commit_refuses_to_overwrite_an_unadopted_edit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            crate::test_support::tier_authorized_uds_test_config(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
                 [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n",
            ),
        )
        .unwrap();
        let booted = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());
        let candidate = |asn: u32| {
            let mut config = booted.config();
            config.neighbors.push(test_neighbor("10.0.0.2", asn));
            booted.derive_config(config).unwrap()
        };
        let (tx, rx) = mpsc::channel(4);
        let handle = tokio::spawn(
            ConfigPersister::new_accepted(rx, path.clone(), Arc::clone(&booted), None)
                .run(boot_permit()),
        );
        let stage = |snapshot| {
            let tx = tx.clone();
            async move {
                let (ack, staged) = oneshot::channel();
                tx.send(ConfigMutation::StageConfigAck(snapshot, ack))
                    .await
                    .unwrap();
                staged.await.unwrap()
            }
        };
        let commit = || {
            let tx = tx.clone();
            async move {
                let (ack, outcome) = oneshot::channel();
                tx.send(ConfigMutation::CommitStagedConfig(ack, None))
                    .await
                    .unwrap();
                outcome.await.unwrap()
            }
        };

        stage(candidate(65002))
            .await
            .expect("stage before any edit");
        let edited = format!(
            "{}\n# operator edit made during the mutation\n",
            std::fs::read_to_string(&path).unwrap()
        );
        std::fs::write(&path, &edited).unwrap();
        let outcome = commit().await;
        let ConfigPersistCommitOutcome::NotPublished(error) = &outcome else {
            panic!("the commit must not publish over the edit: {outcome:?}");
        };
        assert!(error.contains(CONFIG_CHANGED_ON_DISK), "{error}");
        assert!(error.contains("keeps no copy"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
        let mut temp = path.clone().into_os_string();
        temp.push(".tmp");
        assert!(
            !std::path::Path::new(&temp).exists(),
            "no stage left behind"
        );

        // The next mutation is refused at stage, before it can apply.
        let error = stage(candidate(65003)).await.unwrap_err();
        assert!(error.contains(CONFIG_CHANGED_ON_DISK), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);

        // SIGHUP adopts the edit; writes land again.
        let (adopted, adopted_rx) = oneshot::channel();
        tx.send(ConfigMutation::AdoptReloadSnapshot {
            snapshot: Arc::new(AcceptedConfigSnapshot::load(&path, Some(&booted)).unwrap()),
            adopted,
        })
        .await
        .unwrap();
        adopted_rx.await.unwrap();
        stage(candidate(65004)).await.expect("stage after adoption");
        assert_eq!(commit().await, ConfigPersistCommitOutcome::PublishedDurable);
        assert!(std::fs::read_to_string(&path).unwrap().contains("65004"));
        // And the daemon's own write is the new reference.
        stage(candidate(65005))
            .await
            .expect("stage after own write");
        assert_eq!(commit().await, ConfigPersistCommitOutcome::PublishedDurable);

        drop(tx);
        handle.await.unwrap();
    }

    /// The commit checks the file its rename replaces, the symlink target the
    /// stage resolved, not what the configured path resolves to by then. An
    /// operator who edits that target and repoints the symlink at a copy of
    /// the accepted bytes keeps the edit.
    #[tokio::test]
    async fn staged_commit_checks_the_staged_target_through_a_repointed_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.toml");
        let link = dir.path().join("config.toml");
        std::fs::write(
            &real,
            crate::test_support::tier_authorized_uds_test_config(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
                 [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n",
            ),
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let booted = Arc::new(AcceptedConfigSnapshot::load(&link, None).unwrap());
        let mut config = booted.config();
        config.neighbors.push(test_neighbor("10.0.0.2", 65002));
        let candidate = booted.derive_config(config).unwrap();
        let (tx, rx) = mpsc::channel(4);
        let handle = tokio::spawn(
            ConfigPersister::new_accepted(rx, link.clone(), Arc::clone(&booted), None)
                .run(boot_permit()),
        );
        let (ack, staged) = oneshot::channel();
        tx.send(ConfigMutation::StageConfigAck(candidate, ack))
            .await
            .unwrap();
        staged.await.unwrap().expect("stage before any edit");

        let accepted = std::fs::read_to_string(&real).unwrap();
        let edited = format!("{accepted}\n# operator edit\n");
        std::fs::write(&real, &edited).unwrap();
        let copy = dir.path().join("copy.toml");
        std::fs::write(&copy, &accepted).unwrap();
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&copy, &link).unwrap();

        let (ack, outcome) = oneshot::channel();
        tx.send(ConfigMutation::CommitStagedConfig(ack, None))
            .await
            .unwrap();
        let outcome = outcome.await.unwrap();
        let ConfigPersistCommitOutcome::NotPublished(error) = &outcome else {
            panic!("the commit must not publish over the edit: {outcome:?}");
        };
        assert!(error.contains(CONFIG_CHANGED_ON_DISK), "{error}");
        assert_eq!(std::fs::read_to_string(&real).unwrap(), edited);
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), accepted);
        drop(tx);
        handle.await.unwrap();
    }

    /// A mutation whose blocking job the runtime cancels during shutdown
    /// neither panics (a panic writes a spurious second crash report during a
    /// failure-driven shutdown) nor acknowledges an outcome for work that
    /// never ran.
    ///
    /// Shutting the runtime down first makes the cancellation deterministic:
    /// tokio refuses a `spawn_blocking` after its blocking pool has begun
    /// shutting down, and the returned handle resolves to
    /// `JoinError::Cancelled`, the same error a job still queued at shutdown
    /// gets.
    ///
    /// Red proof: resuming the unwind for every `JoinError` panics on the
    /// first poll with "`JoinError` reason is not a panic".
    #[test]
    fn persist_job_cancelled_by_runtime_shutdown_parks_without_panicking_or_acking() {
        use std::future::Future as _;
        use std::task::{Context, Poll, Waker};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = minimal_config();
        std::fs::write(&path, toml::to_string_pretty(&config).unwrap()).unwrap();
        let original = std::fs::read(&path).unwrap();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let (tx, rx) = mpsc::channel(1);
        let mut run =
            Box::pin(ConfigPersister::new(rx, path.clone(), config, None).run(boot_permit()));
        let (inspected, inspection) = oneshot::channel();
        tx.try_send(ConfigMutation::InspectCurrent(inspected))
            .unwrap();
        runtime.block_on(async {
            tokio::select! {
                () = &mut run => panic!("persister exited before boot finished"),
                result = inspection => { result.unwrap(); }
            }
        });
        let handle = runtime.handle().clone();
        runtime.shutdown_background();
        let _entered = handle.enter();

        let mut replacement = minimal_config();
        replacement.neighbors.push(test_neighbor("10.0.0.2", 65002));
        let (ack, mut acked) = oneshot::channel();
        tx.try_send(ConfigMutation::ReplaceConfigAck(
            AcceptedConfigSnapshot::from_config_for_test(replacement),
            ack,
        ))
        .unwrap();
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run.as_mut().poll(&mut Context::from_waker(Waker::noop()))
        }));
        assert!(
            matches!(polled, Ok(Poll::Pending)),
            "a cancelled blocking job must park the persister, not panic or finish"
        );
        assert_eq!(
            acked.try_recv(),
            Err(oneshot::error::TryRecvError::Empty),
            "no outcome may be acknowledged for a write that never ran"
        );

        // The runtime drops the parked task; the caller then observes a lost
        // acknowledgement, never a success.
        drop(run);
        assert_eq!(acked.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        assert_eq!(std::fs::read(&path).unwrap(), original, "nothing published");
    }
    #[test]
    fn persisted_replacement_retains_published_inode_without_mutating_prior_snapshot() {
        use rustbgpd_policy::datasets::{
            SourceFileProtection, read_regular_file_bounded_protected,
        };
        for staged in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().canonicalize().unwrap();
            let path = base.join("config.toml");
            let raw = crate::test_support::tier_authorized_uds_test_config(
                "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n",
            );
            std::fs::write(&path, raw).unwrap();
            let prior = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());
            let old_alias = base.join("old-alias.rpol");
            std::fs::hard_link(&path, &old_alias).unwrap();
            let allowed = base.join("allowed.rpol");
            std::fs::write(&allowed, "allowed").unwrap();
            let protection = |snapshot: &Arc<AcceptedConfigSnapshot>| {
                SourceFileProtection::new(vec![path.clone()], Some(path.clone()))
                    .snapshot(snapshot.config_ref().source_file_target.as_ref())
            };
            let initial = protection(&prior).unwrap();
            assert!(
                read_regular_file_bounded_protected(&old_alias, 1024 * 1024, &initial).is_err()
            );
            assert_eq!(
                read_regular_file_bounded_protected(&allowed, 1024, &initial).unwrap(),
                b"allowed"
            );
            let mut changed = prior.config();
            changed.global.asn = 65002;
            let candidate = prior.derive_config(changed).unwrap();
            let observer = Arc::clone(&candidate);
            let (_tx, rx) = mpsc::channel(1);
            let mut persister =
                ConfigPersister::new_accepted(rx, path.clone(), Arc::clone(&prior), None);
            let outcome = if staged {
                persister.stage(candidate).unwrap();
                persister.commit_staged(None)
            } else {
                persister.replace_ack(candidate)
            };
            assert_eq!(outcome, ConfigPersistCommitOutcome::PublishedDurable);
            let published_alias = base.join("published-alias.rpol");
            std::fs::hard_link(&path, &published_alias).unwrap();
            assert_eq!(
                std::fs::read(&published_alias).unwrap(),
                observer.normalized_toml().as_bytes()
            );
            // Candidate Arc clones see the exact published FD; old Arc clones
            // retain their own FD and fail closed on the changed target.
            assert!(protection(&prior).is_err());
            let published = protection(&observer).unwrap();
            assert_eq!(
                read_regular_file_bounded_protected(&allowed, 1024, &published).unwrap(),
                b"allowed"
            );
            assert!(
                read_regular_file_bounded_protected(&published_alias, 1024 * 1024, &published)
                    .is_err()
            );
            assert!(
                read_regular_file_bounded_protected(&old_alias, 1024 * 1024, &published).is_err(),
                "a hardlink to the superseded published inode must stay protected"
            );
            let replacement = base.join("replacement");
            std::fs::write(&replacement, "benign replacement").unwrap();
            std::fs::rename(&replacement, &path).unwrap();
            assert!(protection(&observer).is_err());
            assert!(protection(&prior).is_err());
            assert!(
                read_regular_file_bounded_protected(&published_alias, 1024 * 1024, &initial)
                    .is_err()
            );
            assert!(
                read_regular_file_bounded_protected(&published_alias, 1024 * 1024, &published)
                    .is_err()
            );
        }
    }

    #[test]
    fn sighup_carries_superseded_files_and_rejected_reload_keeps_protection() {
        use rustbgpd_policy::datasets::{
            SourceFileProtection, read_regular_file_bounded_protected,
        };
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let path = base.join("config.toml");
        let raw = crate::test_support::tier_authorized_uds_test_config(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n[global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n",
        );
        std::fs::write(&path, raw).unwrap();
        let prior = Arc::new(AcceptedConfigSnapshot::load(&path, None).unwrap());
        let protection = |snapshot: &Arc<AcceptedConfigSnapshot>| {
            SourceFileProtection::new(vec![path.clone()], Some(path.clone()))
                .snapshot(snapshot.config_ref().source_file_target.as_ref())
        };
        let old_alias = base.join("old-a.rpol");
        std::fs::hard_link(&path, &old_alias).unwrap();
        assert!(
            read_regular_file_bounded_protected(
                &old_alias,
                1024 * 1024,
                &protection(&prior).unwrap()
            )
            .is_err()
        );

        let mut changed = prior.config();
        changed.global.asn = 65002;
        let candidate = prior.derive_config(changed).unwrap();
        let published_b = Arc::clone(&candidate);
        let (_tx, rx) = mpsc::channel(1);
        let mut persister =
            ConfigPersister::new_accepted(rx, path.clone(), Arc::clone(&prior), None);
        assert_eq!(
            persister.replace_ack(candidate),
            ConfigPersistCommitOutcome::PublishedDurable
        );
        let published_b_alias = base.join("old-b.rpol");
        std::fs::hard_link(&path, &published_b_alias).unwrap();
        let live_bindings = published_b.config_ref().policy.dataset_bindings.clone();

        let mut aliases = vec![old_alias, published_b_alias];
        let mut running = published_b;
        for (index, asn) in [65003_u32, 65004, 65005, 65006, 65007, 65008, 65009]
            .into_iter()
            .enumerate()
        {
            let mut changed = prior.config();
            changed.global.asn = asn;
            let generated = prior.derive_config(changed).unwrap();
            let staged = base.join(format!("config-next-{index}.toml"));
            std::fs::write(&staged, generated.normalized_toml().as_bytes()).unwrap();
            std::fs::rename(&staged, &path).unwrap();
            running = Arc::new(
                AcceptedConfigSnapshot::load_for_reload(&path, &running, &live_bindings).unwrap(),
            );
            let alias = base.join(format!("old-{index}.rpol"));
            std::fs::hard_link(&path, &alias).unwrap();
            aliases.push(alias);
        }

        let full_protection = protection(&running).unwrap();
        for alias in &aliases {
            assert!(
                read_regular_file_bounded_protected(alias, 1024 * 1024, &full_protection).is_err(),
                "{} must stay refused with a full history",
                alias.display()
            );
        }

        let restore = base.join("restore-current.rpol");
        std::fs::hard_link(&path, &restore).unwrap();
        let invalid = base.join("invalid.toml");
        std::fs::write(&invalid, b"not valid toml = [").unwrap();
        std::fs::rename(&invalid, &path).unwrap();
        assert!(AcceptedConfigSnapshot::load_for_reload(&path, &running, &live_bindings).is_err());
        std::fs::rename(&restore, &path).unwrap();
        let after_rejection = protection(&running).unwrap();
        for alias in &aliases[..8] {
            assert!(
                read_regular_file_bounded_protected(alias, 1024 * 1024, &after_rejection).is_err(),
                "{} must survive a rejected reload",
                alias.display()
            );
        }
    }

    /// Retargeting the launch config symlink to a byte-identical file the
    /// daemon never accepted must refuse persistence across both `replace_ack`
    /// and `stage`/`commit_staged` until SIGHUP adopts the new target.
    #[test]
    fn retargeted_launch_symlink_to_identical_file_refuses_persist_until_reload() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let active = base.join("active.toml");
        let other_dir = base.join("other");
        std::fs::create_dir(&other_dir).unwrap();
        let other = other_dir.join("other.toml");
        let link = base.join("config.toml");
        let raw = crate::test_support::tier_authorized_uds_test_config(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n\
             [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n",
        );
        std::fs::write(&active, &raw).unwrap();
        std::fs::write(&other, &raw).unwrap();
        std::os::unix::fs::symlink(&active, &link).unwrap();

        let prior = Arc::new(AcceptedConfigSnapshot::load(&link, None).unwrap());
        let mut changed = prior.config();
        changed.global.asn = 65002;
        let candidate = prior.derive_config(changed).unwrap();

        // Retarget the launch symlink to an unaccepted byte-identical file.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();

        // 1) `replace_ack` must refuse publication and leave both files untouched.
        let (_tx, rx) = mpsc::channel(1);
        let mut persister =
            ConfigPersister::new_accepted(rx, link.clone(), Arc::clone(&prior), None);
        let outcome = persister.replace_ack(Arc::clone(&candidate));
        let ConfigPersistCommitOutcome::NotPublished(error) = &outcome else {
            panic!("replace_ack must refuse retargeted symlink target: {outcome:?}");
        };
        assert!(error.contains(CONFIG_CHANGED_ON_DISK), "{error}");
        assert_eq!(std::fs::read_to_string(&active).unwrap(), raw);
        assert_eq!(std::fs::read_to_string(&other).unwrap(), raw);
        assert!(!other_dir.join("other.toml.tmp").exists());
        assert!(
            persister
                .current
                .config_ref()
                .source_file_target
                .as_ref()
                .unwrap()
                .verify_target()
                .is_ok(),
            "prior accepted snapshot authority must remain intact after refusal"
        );

        // 2) `stage` must refuse before creating a stage beside the unaccepted target,
        //    and the commit-time `verify_on_disk` branch must also refuse if reached.
        let stage_error = persister
            .stage(Arc::clone(&candidate))
            .expect_err("stage must refuse retargeted symlink target");
        assert!(
            stage_error.to_string().contains(CONFIG_CHANGED_ON_DISK),
            "{stage_error}"
        );
        assert_eq!(std::fs::read_to_string(&other).unwrap(), raw);
        assert!(!other_dir.join("other.toml.tmp").exists());

        let other_parent = std::fs::File::open(&other_dir).unwrap();
        let commit_check_error = persister
            .verify_on_disk(&other, Some(&other_parent))
            .expect_err("commit-time verify_on_disk must refuse unaccepted target");
        assert!(
            commit_check_error
                .to_string()
                .contains(CONFIG_CHANGED_ON_DISK),
            "{commit_check_error}"
        );

        // Even if a stage was somehow created against the unaccepted target
        // (e.g., race), `commit_staged` must return NotPublished and leave it untouched.
        let staged_other =
            crate::confirm_journal::stage_atomic(&link, candidate.normalized_toml().as_bytes())
                .unwrap();
        persister.staged = Some((staged_other, Arc::clone(&candidate)));
        let staged_outcome = persister.commit_staged(None);
        let ConfigPersistCommitOutcome::NotPublished(error) = &staged_outcome else {
            panic!("commit_staged must refuse retargeted symlink target: {staged_outcome:?}");
        };
        assert!(error.contains(CONFIG_CHANGED_ON_DISK), "{error}");
        assert_eq!(std::fs::read_to_string(&active).unwrap(), raw);
        assert_eq!(std::fs::read_to_string(&other).unwrap(), raw);
        assert!(!other_dir.join("other.toml.tmp").exists());

        // 3) After SIGHUP adopts the retargeted file, both paths publish to `other`
        //    and the published snapshot's target verification stays healthy.
        let reloaded = Arc::new(AcceptedConfigSnapshot::load(&link, Some(&prior)).unwrap());
        persister.current = Arc::clone(&reloaded);
        persister.on_disk = reloaded.read_sha256();
        let mut after_reload = reloaded.config();
        after_reload.global.asn = 65003;
        let post_reload_candidate = reloaded.derive_config(after_reload).unwrap();
        persister.stage(Arc::clone(&post_reload_candidate)).unwrap();
        assert_eq!(
            persister.commit_staged(None),
            ConfigPersistCommitOutcome::PublishedDurable
        );
        assert_eq!(std::fs::read_to_string(&active).unwrap(), raw);
        assert!(std::fs::read_to_string(&other).unwrap().contains("65003"));
        assert!(
            post_reload_candidate
                .config_ref()
                .source_file_target
                .as_ref()
                .unwrap()
                .verify_target()
                .is_ok()
        );
    }

    fn boot_revert_base() -> (
        tempfile::TempDir,
        PathBuf,
        PathBuf,
        crate::confirm_journal::v3::LaunchIdentity,
        Arc<AcceptedConfigSnapshot>,
    ) {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.path().join("rustbgpd.toml");
        let content = crate::test_support::tier_authorized_uds_test_config(&format!(
            r#"
[global]
asn = 65001
router_id = "192.0.2.1"
listen_port = 0
runtime_state_dir = {state:?}
[global.telemetry]
log_format = "json"
"#,
            state = state.display().to_string(),
        ));
        let parsed = Config::load_toml_with_diagnostics(&content, "prior").unwrap();
        let prior = AcceptedConfigSnapshot::from_config_for_test(parsed);
        std::fs::write(&config, prior.normalized_toml()).unwrap();
        let launch = crate::confirm_journal::v3::LaunchIdentity::resolve(&config).unwrap();
        (root, config, state, launch, prior)
    }

    fn boot_revert_fixture() -> (
        tempfile::TempDir,
        PathBuf,
        PathBuf,
        crate::confirm_journal::v3::LaunchIdentity,
        Arc<AcceptedConfigSnapshot>,
    ) {
        let (root, config, state, launch, prior) = boot_revert_base();
        launch.publish(&state, "revert-marker", 9, &prior).unwrap();
        std::fs::write(&config, b"unconfirmed candidate").unwrap();
        (root, config, state, launch, prior)
    }

    #[test]
    fn boot_revert_marker_records_the_restored_file_mtime() {
        let (_root, config, state, launch, prior) = boot_revert_fixture();
        let reverted = launch
            .boot_revert_check()
            .unwrap()
            .expect("pending transaction must boot-revert");
        assert_eq!(reverted.accepted.normalized_toml(), prior.normalized_toml());
        let restored_mtime = std::fs::metadata(&config)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let (_tx, rx) = mpsc::channel(1);
        let _persister = ConfigPersister::new_accepted(
            rx,
            config.clone(),
            Arc::clone(&reverted.accepted),
            Some(state.clone()),
        );
        assert_eq!(read_marker(&state), restored_mtime);
    }

    #[test]
    fn boot_revert_marker_records_an_undo_already_in_place() {
        let (_root, config, state, launch, prior) = boot_revert_base();
        launch
            .publish(&state, "undo-marker", 9, &prior)
            .unwrap()
            .record_undo_document(prior.normalized_toml())
            .unwrap();
        let reverted = launch
            .boot_revert_check()
            .unwrap()
            .expect("pending undo already in place must boot-revert");
        assert!(reverted.notice.backup_suffix.is_none());
        assert_eq!(reverted.accepted.normalized_toml(), prior.normalized_toml());
        let restored_mtime = std::fs::metadata(&config)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let (_tx, rx) = mpsc::channel(1);
        let _persister = ConfigPersister::new_accepted(
            rx,
            config.clone(),
            Arc::clone(&reverted.accepted),
            Some(state.clone()),
        );
        assert_eq!(read_marker(&state), restored_mtime);
    }

    #[test]
    fn boot_revert_marker_reports_an_edit_after_the_revert() {
        let (_root, config, state, launch, _prior) = boot_revert_fixture();
        let reverted = launch
            .boot_revert_check()
            .unwrap()
            .expect("pending transaction must boot-revert");
        let (_tx, rx) = mpsc::channel(1);
        let _persister = ConfigPersister::new_accepted(
            rx,
            config.clone(),
            reverted.accepted,
            Some(state.clone()),
        );
        let written = read_marker(&state);
        std::fs::write(&config, b"# operator edit after revert\n").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&config)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + written + std::time::Duration::from_secs(60))
            .unwrap();
        let current = std::fs::metadata(&config)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        assert_eq!(read_marker(&state), written);
        assert!(current > written, "doctor must report the pending edit");
    }

    #[test]
    fn failed_boot_revert_records_nothing_new() {
        let (_root, config, state, launch, _prior) = boot_revert_fixture();
        let marker = state.join(LAST_PERSIST_FILE);
        std::fs::write(&marker, b"42.000000000\n").unwrap();
        std::fs::remove_file(state.join("commit-confirm-v3-prior.toml")).unwrap();
        let candidate = std::fs::read(&config).unwrap();
        assert!(launch.boot_revert_check().is_err());
        assert_eq!(std::fs::read(&marker).unwrap(), b"42.000000000\n");
        assert_eq!(std::fs::read(&config).unwrap(), candidate);
        assert!(!state.join("commit-confirm-v3-prior.toml").exists());
    }
}
