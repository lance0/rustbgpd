//! Process-independent settlement watchdog for owned runtime-config mutations.
//!
//! This module supplies the fail-stop ownership kernel. Call sites arm it only
//! after acquiring [`RuntimeConfigCoordinatorPermit`].

use arc_swap::ArcSwapOption;
use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::{CounterVec, GaugeVec, Opts};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::health_probe::{DaemonGate, DaemonNotReady};
use crate::server::{RuntimeConfigCoordinator, RuntimeConfigCoordinatorPermit};

/// Debug-only, filesystem-mediated control for deterministic settlement tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod settlement_test_control {
    use nix::unistd::Uid;
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    const CONTROL_ENV: &str = "RUSTBGPD_TEST_SETTLEMENT_CONTROL_DIR";
    const CONTROL_VERSION: &str = "settlement-control-v1";
    const SETTINGS: &str = "settings.v1";
    const ARM: &str = "arm.v1";
    const CLAIMED: &str = "claimed.v1";
    const RECEIPT: &str = "receipt.v1";
    const RELEASE: &str = "release.v1";
    const MIN_BUDGET_MS: u64 = 250;
    // Wide enough that a test can grant its un-armed setup mutations a
    // budget its own harness timeouts always undercut, while the armed
    // settlement keeps a tight one (see `registration_budget`).
    const MAX_BUDGET_MS: u64 = 60_000;
    const MIN_GRACE_MS: u64 = 100;
    const MAX_GRACE_MS: u64 = 5_000;
    const MAX_CONTROL_FILE_BYTES: usize = 1_024;
    const MAX_CONTROL_FILE_BYTES_U64: u64 = 1_024;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Checkpoint {
        TransactionAfterBeginMutation,
        CatalogActorCommandAccepted,
        ReplaceBeforePublish,
        StagedCommitBeforePublish,
        StageBeforeAck,
    }

    impl Checkpoint {
        const fn as_str(self) -> &'static str {
            match self {
                Self::TransactionAfterBeginMutation => "transaction_after_begin_mutation",
                Self::CatalogActorCommandAccepted => "catalog_actor_command_accepted",
                Self::ReplaceBeforePublish => "replace_before_publish",
                Self::StagedCommitBeforePublish => "staged_commit_before_publish",
                Self::StageBeforeAck => "stage_before_ack",
            }
        }

        fn parse(value: &str) -> Result<Self, String> {
            match value {
                "transaction_after_begin_mutation" => Ok(Self::TransactionAfterBeginMutation),
                "catalog_actor_command_accepted" => Ok(Self::CatalogActorCommandAccepted),
                "replace_before_publish" => Ok(Self::ReplaceBeforePublish),
                "staged_commit_before_publish" => Ok(Self::StagedCommitBeforePublish),
                "stage_before_ack" => Ok(Self::StageBeforeAck),
                _ => Err(format!("unknown checkpoint {value:?}")),
            }
        }

        const fn allows_drop_ack(self) -> bool {
            matches!(
                self,
                Self::ReplaceBeforePublish | Self::StagedCommitBeforePublish
            )
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Action {
        Hold,
        DropAck,
    }

    impl Action {
        const fn as_str(self) -> &'static str {
            match self {
                Self::Hold => "hold",
                Self::DropAck => "drop_ack",
            }
        }

        fn parse(value: &str) -> Result<Self, String> {
            match value {
                "hold" => Ok(Self::Hold),
                "drop_ack" => Ok(Self::DropAck),
                _ => Err(format!("unknown action {value:?}")),
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Settings {
        budget: Duration,
        grace: Duration,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Command {
        nonce: String,
        checkpoint: Checkpoint,
        action: Action,
    }

    struct ControlDirectory {
        path: PathBuf,
        settings: Settings,
    }

    impl ControlDirectory {
        fn from_environment(setup: bool) -> Result<Option<Self>, String> {
            let Some(value) = std::env::var_os(CONTROL_ENV) else {
                return Ok(None);
            };
            let path = PathBuf::from(value);
            let control = Self::open(path)?;
            if setup {
                for name in [ARM, CLAIMED, RECEIPT, RELEASE] {
                    if read_optional(&control.path, name)?.is_some() {
                        return Err(format!(
                            "settlement control {name} must be absent during setup"
                        ));
                    }
                }
            }
            Ok(Some(control))
        }

        fn open(path: PathBuf) -> Result<Self, String> {
            if !path.is_absolute() {
                return Err("settlement control directory must be absolute".to_string());
            }
            let metadata = fs::symlink_metadata(&path)
                .map_err(|error| format!("cannot inspect settlement control directory: {error}"))?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err("settlement control directory must be a non-symlink directory".into());
            }
            let canonical = fs::canonicalize(&path).map_err(|error| {
                format!("cannot canonicalize settlement control directory: {error}")
            })?;
            if canonical != path {
                return Err("settlement control directory must be canonical".into());
            }
            if metadata.permissions().mode() & 0o777 != 0o700 {
                return Err("settlement control directory mode must be 0700".into());
            }
            if metadata.uid() != Uid::effective().as_raw() {
                return Err("settlement control directory must belong to the current uid".into());
            }
            let settings = parse_settings(&read_required(&path, SETTINGS)?)?;
            Ok(Self { path, settings })
        }

        fn read_arm(&self) -> Result<Option<Command>, String> {
            read_optional(&self.path, ARM)?
                .map(|contents| parse_command(&contents))
                .transpose()
        }

        fn claim(&self, expected: Checkpoint) -> Result<Option<Command>, String> {
            let Some(command) = self.read_arm()? else {
                return Ok(None);
            };
            if read_optional(&self.path, CLAIMED)?.is_some()
                || read_optional(&self.path, RECEIPT)?.is_some()
            {
                return Err("duplicate settlement control claim".into());
            }
            if command.checkpoint != expected {
                return Ok(None);
            }
            if command.action == Action::DropAck && !expected.allows_drop_ack() {
                return Err(format!(
                    "drop_ack is not valid at checkpoint {}",
                    expected.as_str()
                ));
            }
            match fs::rename(self.path.join(ARM), self.path.join(CLAIMED)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(format!("cannot claim settlement control arm: {error}")),
            }
            let receipt = format!(
                "version={CONTROL_VERSION}\nnonce={}\ncheckpoint={}\naction={}\npid={}\n",
                command.nonce,
                command.checkpoint.as_str(),
                command.action.as_str(),
                std::process::id()
            );
            atomic_write(&self.path, RECEIPT, receipt.as_bytes())?;
            Ok(Some(command))
        }

        async fn wait_for_release(&self, command: &Command) -> Result<(), String> {
            let deadline = tokio::time::Instant::now()
                + self.settings.budget
                + self.settings.grace
                + Duration::from_secs(5);
            loop {
                if let Some(contents) = read_optional(&self.path, RELEASE)?
                    && parse_command(&contents)? == *command
                {
                    return Ok(());
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err("settlement control hold timed out".into());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    #[must_use]
    pub fn duration_override() -> Option<(Duration, Duration)> {
        ControlDirectory::from_environment(true)
            .unwrap_or_else(|error| panic!("settlement_test_control setup error: {error}"))
            .map(|control| (control.settings.budget, control.settings.grace))
    }

    /// Budget for a settlement registered right now, re-read from the
    /// control directory. Tests rewrite `settings.v1` between their setup
    /// mutations and the armed checkpoint so that only the armed settlement
    /// runs under the tight budget; a loaded box therefore cannot fail-stop
    /// an un-held setup mutation. Grace is intentionally not re-read: it
    /// stays fixed at watchdog start.
    #[must_use]
    pub fn registration_budget() -> Option<Duration> {
        ControlDirectory::from_environment(false)
            .unwrap_or_else(|error| panic!("settlement_test_control error: {error}"))
            .map(|control| control.settings.budget)
    }

    /// Log how late an owner observed its expired pre-effect deadline.
    ///
    /// Two wall clocks bound a stalled pre-effect wait: the owner's timer
    /// at the pre-effect deadline, and the watchdog at the budget. A host
    /// stall across both lets the watchdog fence first, which is correct.
    /// Observed lateness of at least the pre-effect margin proves the budget
    /// had expired before the owner could act. Without it, a fence means the
    /// pre-effect deadline was not honoured.
    pub fn pre_effect_deadline_observed(late: Duration) {
        if ControlDirectory::from_environment(false)
            .unwrap_or_else(|error| panic!("settlement_test_control error: {error}"))
            .is_some()
        {
            tracing::info!(
                late_ms = u64::try_from(late.as_millis()).unwrap_or(u64::MAX),
                "settlement test control: pre-effect deadline observed"
            );
        }
    }

    pub async fn hold(checkpoint: Checkpoint) {
        let Some(control) = ControlDirectory::from_environment(false)
            .unwrap_or_else(|error| panic!("settlement_test_control error: {error}"))
        else {
            return;
        };
        let Some(command) = control
            .claim(checkpoint)
            .unwrap_or_else(|error| panic!("settlement_test_control claim error: {error}"))
        else {
            return;
        };
        control
            .wait_for_release(&command)
            .await
            .unwrap_or_else(|error| panic!("settlement_test_control release error: {error}"));
    }

    pub async fn persister_checkpoint(checkpoint: Checkpoint) -> bool {
        let Some(control) = ControlDirectory::from_environment(false)
            .unwrap_or_else(|error| panic!("settlement_test_control error: {error}"))
        else {
            return false;
        };
        let Some(command) = control
            .claim(checkpoint)
            .unwrap_or_else(|error| panic!("settlement_test_control claim error: {error}"))
        else {
            return false;
        };
        match command.action {
            Action::Hold => {
                control
                    .wait_for_release(&command)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("settlement_test_control release error: {error}")
                    });
                false
            }
            Action::DropAck => true,
        }
    }

    #[cfg(not(test))]
    static GRACE_STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

    /// Let the process test observe 503 before starting the real grace clock.
    #[cfg(not(test))]
    pub(super) fn before_fence_grace() -> std::io::Result<()> {
        fail_stop_hold(0, Duration::ZERO)?;
        let _ = GRACE_STARTED.set(std::time::Instant::now());
        Ok(())
    }

    /// Hold the real exit and report grace elapsed before reaching this hold.
    #[cfg(not(test))]
    pub(super) fn before_fail_stop() -> std::io::Result<()> {
        let elapsed = GRACE_STARTED
            .get()
            .map_or(Duration::ZERO, std::time::Instant::elapsed);
        fail_stop_hold(1, elapsed)
    }

    #[cfg(not(test))]
    fn fail_stop_hold(marker: u8, elapsed: Duration) -> std::io::Result<()> {
        let Some(path) = std::env::var_os("RUSTBGPD_TEST_FAIL_STOP_HOLD") else {
            return Ok(());
        };
        let mut stream = std::os::unix::net::UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.write_all(&[marker])?;
        stream.write_all(&elapsed.as_nanos().to_le_bytes())?;
        let mut release = [0];
        stream.read_exact(&mut release)?;
        if release != [1] {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    fn read_required(directory: &Path, name: &str) -> Result<String, String> {
        read_optional(directory, name)?
            .ok_or_else(|| format!("settlement control {name} is missing"))
    }

    fn read_optional(directory: &Path, name: &str) -> Result<Option<String>, String> {
        let path = directory.join(name);
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("cannot open settlement control {name}: {error}")),
        };
        let metadata = file
            .metadata()
            .map_err(|error| format!("cannot inspect settlement control {name}: {error}"))?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(format!(
                "settlement control {name} must be a regular mode-0600 file"
            ));
        }
        if metadata.uid() != Uid::effective().as_raw() {
            return Err(format!("settlement control {name} has the wrong owner"));
        }
        if metadata.len() > MAX_CONTROL_FILE_BYTES_U64 {
            return Err(format!("settlement control {name} exceeds the size limit"));
        }
        let mut bytes = Vec::with_capacity(MAX_CONTROL_FILE_BYTES + 1);
        std::io::Read::by_ref(&mut file)
            .take(MAX_CONTROL_FILE_BYTES_U64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read settlement control {name}: {error}"))?;
        if bytes.len() > MAX_CONTROL_FILE_BYTES {
            return Err(format!(
                "settlement control {name} changed beyond the size limit"
            ));
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| format!("settlement control {name} must be UTF-8"))
    }

    fn parse_fields(contents: &str, expected: &[&str]) -> Result<BTreeMap<String, String>, String> {
        let mut fields = BTreeMap::new();
        for line in contents.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("malformed settlement control line {line:?}"))?;
            if key.is_empty()
                || value.is_empty()
                || fields.insert(key.into(), value.into()).is_some()
            {
                return Err(format!(
                    "malformed or duplicate settlement control field {key:?}"
                ));
            }
        }
        if fields.len() != expected.len() || expected.iter().any(|key| !fields.contains_key(*key)) {
            return Err("settlement control fields do not match the closed schema".into());
        }
        Ok(fields)
    }

    fn parse_settings(contents: &str) -> Result<Settings, String> {
        let fields = parse_fields(contents, &["version", "budget_ms", "grace_ms"])?;
        require_version(&fields)?;
        let budget_ms = parse_bounded(&fields, "budget_ms", MIN_BUDGET_MS, MAX_BUDGET_MS)?;
        let grace_ms = parse_bounded(&fields, "grace_ms", MIN_GRACE_MS, MAX_GRACE_MS)?;
        Ok(Settings {
            budget: Duration::from_millis(budget_ms),
            grace: Duration::from_millis(grace_ms),
        })
    }

    fn parse_command(contents: &str) -> Result<Command, String> {
        let fields = parse_fields(contents, &["version", "nonce", "checkpoint", "action"])?;
        require_version(&fields)?;
        let nonce = fields["nonce"].clone();
        if nonce.len() != 32
            || !nonce
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("settlement control nonce must be 32 lowercase hex characters".into());
        }
        Ok(Command {
            nonce,
            checkpoint: Checkpoint::parse(&fields["checkpoint"])?,
            action: Action::parse(&fields["action"])?,
        })
    }

    fn require_version(fields: &BTreeMap<String, String>) -> Result<(), String> {
        if fields["version"] == CONTROL_VERSION {
            Ok(())
        } else {
            Err("unsupported settlement control version".into())
        }
    }

    fn parse_bounded(
        fields: &BTreeMap<String, String>,
        name: &str,
        minimum: u64,
        maximum: u64,
    ) -> Result<u64, String> {
        let value = fields[name]
            .parse::<u64>()
            .map_err(|_| format!("settlement control {name} must be an integer"))?;
        if (minimum..=maximum).contains(&value) {
            Ok(value)
        } else {
            Err(format!(
                "settlement control {name} is outside {minimum}..={maximum}"
            ))
        }
    }

    /// Publish a control file by rename, so a reader never sees it partial.
    ///
    /// No fsync: the files are same-host IPC between live processes, and
    /// `rename` makes the complete contents visible without it. An fsync
    /// here held the armed checkpoint for seconds on a loaded disk.
    fn atomic_write(directory: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
        let temporary = directory.join(format!(".{name}.{}.tmp", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| format!("cannot create settlement control {name}: {error}"))?;
        file.write_all(bytes)
            .map_err(|error| format!("cannot write settlement control {name}: {error}"))?;
        fs::rename(&temporary, directory.join(name))
            .map_err(|error| format!("cannot publish settlement control {name}: {error}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const NONCE: &str = "0123456789abcdef0123456789abcdef";

        fn control_directory() -> (tempfile::TempDir, ControlDirectory) {
            let directory = tempfile::tempdir().unwrap();
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(
                directory.path().join(SETTINGS),
                format!("version={CONTROL_VERSION}\nbudget_ms=250\ngrace_ms=100\n"),
            )
            .unwrap();
            fs::set_permissions(
                directory.path().join(SETTINGS),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let control = ControlDirectory::open(directory.path().to_path_buf()).unwrap();
            (directory, control)
        }

        fn command(checkpoint: Checkpoint, action: Action, nonce: &str) -> String {
            format!(
                "version={CONTROL_VERSION}\nnonce={nonce}\ncheckpoint={}\naction={}\n",
                checkpoint.as_str(),
                action.as_str()
            )
        }

        #[test]
        fn parsers_enforce_closed_version_bounds_nonce_checkpoints_and_actions() {
            assert!(!Checkpoint::TransactionAfterBeginMutation.allows_drop_ack());
            assert!(!Checkpoint::CatalogActorCommandAccepted.allows_drop_ack());
            assert!(Checkpoint::ReplaceBeforePublish.allows_drop_ack());
            assert!(Checkpoint::StagedCommitBeforePublish.allows_drop_ack());
            assert!(!Checkpoint::StageBeforeAck.allows_drop_ack());
            let settings = parse_settings(&format!(
                "version={CONTROL_VERSION}\nbudget_ms=10000\ngrace_ms=5000\n"
            ))
            .unwrap();
            assert_eq!(settings.budget, Duration::from_secs(10));
            assert_eq!(settings.grace, Duration::from_secs(5));
            for invalid in [
                "version=wrong\nbudget_ms=250\ngrace_ms=100\n",
                &format!("version={CONTROL_VERSION}\nbudget_ms=249\ngrace_ms=100\n"),
                &format!("version={CONTROL_VERSION}\nbudget_ms=60001\ngrace_ms=100\n"),
                &format!("version={CONTROL_VERSION}\nbudget_ms=250\ngrace_ms=5001\n"),
                &format!("version={CONTROL_VERSION}\nbudget_ms=250\nbudget_ms=251\ngrace_ms=100\n"),
            ] {
                assert!(parse_settings(invalid).is_err(), "accepted {invalid:?}");
            }
            for checkpoint in [
                Checkpoint::TransactionAfterBeginMutation,
                Checkpoint::CatalogActorCommandAccepted,
                Checkpoint::ReplaceBeforePublish,
                Checkpoint::StagedCommitBeforePublish,
                Checkpoint::StageBeforeAck,
            ] {
                for action in [Action::Hold, Action::DropAck] {
                    assert_eq!(
                        parse_command(&command(checkpoint, action, NONCE)).unwrap(),
                        Command {
                            nonce: NONCE.into(),
                            checkpoint,
                            action
                        }
                    );
                }
            }
            for invalid in [
                command(Checkpoint::ReplaceBeforePublish, Action::Hold, "ABC"),
                format!(
                    "version={CONTROL_VERSION}\nnonce={NONCE}\ncheckpoint=other\naction=hold\n"
                ),
                format!(
                    "version={CONTROL_VERSION}\nnonce={NONCE}\ncheckpoint=replace_before_publish\naction=other\n"
                ),
            ] {
                assert!(parse_command(&invalid).is_err(), "accepted {invalid:?}");
            }
        }

        #[test]
        fn directory_must_be_absolute_canonical_private_owned_and_not_symlinked() {
            assert!(ControlDirectory::open(PathBuf::from("relative")).is_err());
            let (directory, _) = control_directory();
            let settings = directory.path().join(SETTINGS);
            fs::set_permissions(&settings, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(ControlDirectory::open(directory.path().to_path_buf()).is_err());
            fs::set_permissions(settings, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
            assert!(ControlDirectory::open(directory.path().to_path_buf()).is_err());
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let link = directory.path().with_extension("settlement-control-link");
            std::os::unix::fs::symlink(directory.path(), &link).unwrap();
            assert!(ControlDirectory::open(link.clone()).is_err());
            fs::remove_file(link).unwrap();
            fs::write(directory.path().join(SETTINGS), vec![b'x'; 1_025]).unwrap();
            assert!(ControlDirectory::open(directory.path().to_path_buf()).is_err());
        }

        // Paused time: the release is written by a task on this runtime after
        // a virtual 30 ms, so a slow file write stalls the clock with it and
        // the hold deadline cannot expire first.
        #[tokio::test(start_paused = true)]
        async fn mismatch_is_not_consumed_and_claim_receipt_release_are_exact_and_one_shot() {
            let (directory, control) = control_directory();
            let armed = command(Checkpoint::ReplaceBeforePublish, Action::Hold, NONCE);
            atomic_write(directory.path(), ARM, armed.as_bytes()).unwrap();
            assert_eq!(
                control
                    .claim(Checkpoint::CatalogActorCommandAccepted)
                    .unwrap(),
                None
            );
            assert_eq!(
                fs::read_to_string(directory.path().join(ARM)).unwrap(),
                armed
            );
            let claimed = control
                .claim(Checkpoint::ReplaceBeforePublish)
                .unwrap()
                .unwrap();
            assert!(!directory.path().join(ARM).exists());
            assert_eq!(
                fs::read_to_string(directory.path().join(CLAIMED)).unwrap(),
                armed
            );
            let receipt = fs::read_to_string(directory.path().join(RECEIPT)).unwrap();
            assert!(receipt.contains(&format!("version={CONTROL_VERSION}\n")));
            assert!(receipt.contains(&format!("nonce={NONCE}\n")));
            assert!(receipt.contains("checkpoint=replace_before_publish\naction=hold\n"));
            assert!(receipt.contains(&format!("pid={}\n", std::process::id())));

            let mismatch = command(
                Checkpoint::ReplaceBeforePublish,
                Action::Hold,
                "ffffffffffffffffffffffffffffffff",
            );
            atomic_write(directory.path(), RELEASE, mismatch.as_bytes()).unwrap();
            let path = directory.path().to_path_buf();
            let release = armed.clone();
            let started = tokio::time::Instant::now();
            let writer = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                atomic_write(&path, RELEASE, release.as_bytes()).unwrap();
            });
            control.wait_for_release(&claimed).await.unwrap();
            assert!(
                started.elapsed() >= Duration::from_millis(30),
                "the mismatched release was accepted"
            );
            writer.await.unwrap();

            atomic_write(directory.path(), ARM, armed.as_bytes()).unwrap();
            assert!(control.claim(Checkpoint::ReplaceBeforePublish).is_err());

            let (drop_directory, drop_control) = control_directory();
            let drop_ack = command(
                Checkpoint::StagedCommitBeforePublish,
                Action::DropAck,
                NONCE,
            );
            atomic_write(drop_directory.path(), ARM, drop_ack.as_bytes()).unwrap();
            assert_eq!(
                drop_control
                    .claim(Checkpoint::StagedCommitBeforePublish)
                    .unwrap()
                    .unwrap()
                    .action,
                Action::DropAck
            );

            let (forbidden_directory, forbidden_control) = control_directory();
            let forbidden = command(
                Checkpoint::CatalogActorCommandAccepted,
                Action::DropAck,
                NONCE,
            );
            atomic_write(forbidden_directory.path(), ARM, forbidden.as_bytes()).unwrap();
            assert!(
                forbidden_control
                    .claim(Checkpoint::CatalogActorCommandAccepted)
                    .is_err()
            );
            assert!(forbidden_directory.path().join(ARM).exists());
        }
    }
}

pub const OWNED_SETTLEMENT_BUDGET: Duration = Duration::from_mins(30);
pub const AMBIGUITY_FENCE_GRACE: Duration = Duration::from_secs(5);
pub const AMBIGUOUS_CONFIG_EXIT_STATUS: i32 = 70;
/// Upper bound on the margin reserved between the pre-effect deadline and
/// the settlement deadline.
const PRE_EFFECT_MARGIN_CAP: Duration = Duration::from_secs(30);

fn pre_effect_deadline(registered_at: Instant, deadline: Instant) -> tokio::time::Instant {
    let budget = deadline.saturating_duration_since(registered_at);
    let margin = PRE_EFFECT_MARGIN_CAP.min(budget / 10);
    tokio::time::Instant::from_std(deadline.checked_sub(margin).unwrap_or(registered_at))
}

/// Await `wait`, which precedes any runtime effect, until `deadline`.
///
/// Returns `None` once the deadline passes; dropping the wait at that point
/// must leave no effect behind, so only waits that provably precede the
/// first runtime effect belong here. A `None` deadline means no settlement
/// owner, and so no budget to protect: the wait is unbounded.
pub async fn before_pre_effect_deadline<F: std::future::Future>(
    deadline: Option<tokio::time::Instant>,
    wait: F,
) -> Option<F::Output> {
    match deadline {
        Some(deadline) => {
            let result = tokio::time::timeout_at(deadline, wait).await.ok();
            #[cfg(debug_assertions)]
            if result.is_none() {
                settlement_test_control::pre_effect_deadline_observed(
                    tokio::time::Instant::now().saturating_duration_since(deadline),
                );
            }
            result
        }
        None => Some(wait.await),
    }
}

/// Closed roster of runtime-config operations wired into settlement ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeConfigOperationKind {
    Sighup,
    Apply,
    GnmiSet,
    Confirm,
    Abort,
    Rollback,
    AutoRevert,
    NeighborAdd,
    NeighborDelete,
    NeighborEnable,
    DampeningCapacityDisable,
    DynamicNeighborAdd,
    DynamicNeighborDelete,
    FibSet,
    FibDelete,
    PeerGroupSet,
    PeerGroupDelete,
    NeighborPeerGroupSet,
    NeighborPeerGroupClear,
    PolicySet,
    PolicyDelete,
    NeighborSetSet,
    NeighborSetDelete,
    GlobalImportChainSet,
    GlobalExportChainSet,
    GlobalImportChainClear,
    GlobalExportChainClear,
    NeighborImportChainSet,
    NeighborExportChainSet,
    NeighborImportChainClear,
    NeighborExportChainClear,
}

impl RuntimeConfigOperationKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Sighup => "sighup",
            Self::Apply => "apply",
            Self::GnmiSet => "gnmi_set",
            Self::Confirm => "confirm",
            Self::Abort => "abort",
            Self::Rollback => "rollback",
            Self::AutoRevert => "auto_revert",
            Self::NeighborAdd => "neighbor_add",
            Self::NeighborDelete => "neighbor_delete",
            Self::NeighborEnable => "neighbor_enable",
            Self::DampeningCapacityDisable => "dampening_capacity_disable",
            Self::DynamicNeighborAdd => "dynamic_neighbor_add",
            Self::DynamicNeighborDelete => "dynamic_neighbor_delete",
            Self::FibSet => "fib_set",
            Self::FibDelete => "fib_delete",
            Self::PeerGroupSet => "peer_group_set",
            Self::PeerGroupDelete => "peer_group_delete",
            Self::NeighborPeerGroupSet => "neighbor_peer_group_set",
            Self::NeighborPeerGroupClear => "neighbor_peer_group_clear",
            Self::PolicySet => "policy_set",
            Self::PolicyDelete => "policy_delete",
            Self::NeighborSetSet => "neighbor_set_set",
            Self::NeighborSetDelete => "neighbor_set_delete",
            Self::GlobalImportChainSet => "global_import_chain_set",
            Self::GlobalExportChainSet => "global_export_chain_set",
            Self::GlobalImportChainClear => "global_import_chain_clear",
            Self::GlobalExportChainClear => "global_export_chain_clear",
            Self::NeighborImportChainSet => "neighbor_import_chain_set",
            Self::NeighborExportChainSet => "neighbor_export_chain_set",
            Self::NeighborImportChainClear => "neighbor_import_chain_clear",
            Self::NeighborExportChainClear => "neighbor_export_chain_clear",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RuntimeConfigSettlementPhase {
    OwnedPreflight,
    Mutating,
    SettlingRollback,
}

impl RuntimeConfigSettlementPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::OwnedPreflight => "owned_preflight",
            Self::Mutating => "mutating",
            Self::SettlingRollback => "settling_rollback",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeConfigSettlementTerminal {
    Owned,
    Settled,
    RecoveryFenced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeConfigFenceReason {
    BudgetExpired,
    ExecutorLost,
    KnownDivergence,
    PublicationAmbiguous,
    AcknowledgementLost,
    /// A further termination signal during coordinated shutdown forced the
    /// active owner to the fail-stop path before its budget expired.
    OperatorForced,
}

/// Closed, secret-free failure classification for settlement-owned policy
/// mutations. These codes may cross the SIGHUP/catalog actor boundary; raw
/// session, RIB, policy, path, or configuration error text must not. A reply
/// may follow the code with a bounded list of the neighbors that a prefix
/// limit stopped during the change, so do not match the whole message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeConfigPolicyFailureCode {
    PreflightRejected,
    SessionApplyRejected,
    RibApplyRejected,
    RouteRefreshRejected,
    StateNonEstablished,
    StateSessionGone,
    StateRetryExhausted,
    StateRibQueryFailed,
    ConvergenceDebt,
    RollbackPeerGone,
    RollbackSessionRejected,
    RollbackBatchDuplicate,
    RollbackBatchUnavailable,
    RollbackBatchTimeout,
    RollbackBatchReplyLost,
    RollbackBatchRejected,
    RollbackReceiptNotFound,
    RollbackPendingDebt,
}

impl RuntimeConfigPolicyFailureCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreflightRejected => "policy_preflight_rejected",
            Self::SessionApplyRejected => "policy_session_apply_rejected",
            Self::RibApplyRejected => "policy_rib_apply_rejected",
            Self::RouteRefreshRejected => "policy_route_refresh_rejected",
            Self::StateNonEstablished => "policy_state_non_established",
            Self::StateSessionGone => "policy_state_session_gone",
            Self::StateRetryExhausted => "policy_state_retry_exhausted",
            Self::StateRibQueryFailed => "policy_state_rib_query_failed",
            Self::ConvergenceDebt => "policy_convergence_debt",
            Self::RollbackPeerGone => "policy_rollback_peer_gone",
            Self::RollbackSessionRejected => "policy_rollback_session_rejected",
            Self::RollbackBatchDuplicate => "policy_rollback_batch_duplicate",
            Self::RollbackBatchUnavailable => "policy_rollback_batch_unavailable",
            Self::RollbackBatchTimeout => "policy_rollback_batch_timeout",
            Self::RollbackBatchReplyLost => "policy_rollback_batch_reply_lost",
            Self::RollbackBatchRejected => "policy_rollback_batch_rejected",
            Self::RollbackReceiptNotFound => "policy_rollback_receipt_not_found",
            Self::RollbackPendingDebt => "policy_rollback_pending_debt",
        }
    }
}

impl RuntimeConfigFenceReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::BudgetExpired => "budget_expired",
            Self::ExecutorLost => "executor_lost",
            Self::KnownDivergence => "known_divergence",
            Self::PublicationAmbiguous => "publication_ambiguous",
            Self::AcknowledgementLost => "acknowledgement_lost",
            Self::OperatorForced => "operator_forced",
        }
    }
}

const PHASE_PREFLIGHT: u8 = 0;
const PHASE_MUTATING: u8 = 1;
const PHASE_SETTLING: u8 = 2;
const PHASE_MASK: u8 = 0b11;
const TERMINAL_OWNED: u8 = 0;
const TERMINAL_SETTLED: u8 = 1 << 2;
const TERMINAL_AMBIGUOUS: u8 = 2 << 2;
const TERMINAL_MASK: u8 = 0b11 << 2;
const REASON_SHIFT: u8 = 4;
const REASON_MASK: u8 = 0b111 << REASON_SHIFT;
const AMBIGUITY_REASON_BUDGET: u8 = 1;
const AMBIGUITY_REASON_EXECUTOR: u8 = 2;
const FENCE_REASON_DIVERGENCE: u8 = 3;
const FENCE_REASON_PUBLICATION: u8 = 4;
const FENCE_REASON_ACKNOWLEDGEMENT: u8 = 5;
const FENCE_REASON_OPERATOR: u8 = 6;
const SIGHUP_RELOAD_STEP_NOT_RECORDED: &str = "not_recorded";
const SIGHUP_RELOAD_STEP_NOT_APPLICABLE: &str = "not_applicable";
const WARNING_HALF_BUDGET: Duration = Duration::from_mins(15);
const WARNING_FIVE_MINUTES_REMAINING: Duration = Duration::from_mins(25);
const WARNING_ONE_MINUTE_REMAINING: Duration = Duration::from_mins(29);
const WARNING_HALF_BIT: u8 = 1;
const WARNING_FIVE_MINUTES_BIT: u8 = 1 << 1;
const WARNING_ONE_MINUTE_BIT: u8 = 1 << 2;
const METRIC_LABELS: [&str; 4] = ["kind", "phase", "response_attached", "fence_reason"];

fn phase_from_state(state: u8) -> RuntimeConfigSettlementPhase {
    match state & PHASE_MASK {
        PHASE_PREFLIGHT => RuntimeConfigSettlementPhase::OwnedPreflight,
        PHASE_MUTATING => RuntimeConfigSettlementPhase::Mutating,
        _ => RuntimeConfigSettlementPhase::SettlingRollback,
    }
}

fn terminal_from_state(state: u8) -> RuntimeConfigSettlementTerminal {
    match state & TERMINAL_MASK {
        TERMINAL_OWNED => RuntimeConfigSettlementTerminal::Owned,
        TERMINAL_SETTLED => RuntimeConfigSettlementTerminal::Settled,
        _ => RuntimeConfigSettlementTerminal::RecoveryFenced,
    }
}

fn fence_reason_from_state(state: u8) -> Option<RuntimeConfigFenceReason> {
    match (state & REASON_MASK) >> REASON_SHIFT {
        AMBIGUITY_REASON_BUDGET => Some(RuntimeConfigFenceReason::BudgetExpired),
        AMBIGUITY_REASON_EXECUTOR => Some(RuntimeConfigFenceReason::ExecutorLost),
        FENCE_REASON_DIVERGENCE => Some(RuntimeConfigFenceReason::KnownDivergence),
        FENCE_REASON_PUBLICATION => Some(RuntimeConfigFenceReason::PublicationAmbiguous),
        FENCE_REASON_ACKNOWLEDGEMENT => Some(RuntimeConfigFenceReason::AcknowledgementLost),
        FENCE_REASON_OPERATOR => Some(RuntimeConfigFenceReason::OperatorForced),
        _ => None,
    }
}

#[derive(Debug)]
struct OwnedResources {
    _coordinator_permit: RuntimeConfigCoordinatorPermit,
    _stream_permit: Option<OwnedSemaphorePermit>,
    stream_admission: Option<Arc<Semaphore>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SighupRecoveryContext {
    reload_step: &'static str,
    accepted_effect: bool,
}

impl SighupRecoveryContext {
    const fn for_kind(kind: RuntimeConfigOperationKind) -> Self {
        Self {
            reload_step: if matches!(kind, RuntimeConfigOperationKind::Sighup) {
                SIGHUP_RELOAD_STEP_NOT_RECORDED
            } else {
                SIGHUP_RELOAD_STEP_NOT_APPLICABLE
            },
            accepted_effect: false,
        }
    }
}

struct OperationInner {
    id: u64,
    kind: RuntimeConfigOperationKind,
    registered_at: Instant,
    deadline: Instant,
    state: AtomicU8,
    response_attached: Arc<AtomicBool>,
    fatal_at_nanos: AtomicU64,
    warning_bits: AtomicU8,
    sighup_recovery: Mutex<SighupRecoveryContext>,
    propagation_claimed: AtomicBool,
    #[cfg(test)]
    propagation_completed: AtomicBool,
    #[cfg(test)]
    propagation_lock: Mutex<()>,
    #[cfg(test)]
    propagation_signal: std::sync::Condvar,
    coordinator: RuntimeConfigCoordinator,
    daemon_gate: DaemonGate,
    resources: Mutex<Option<OwnedResources>>,
    registry: Arc<Registry>,
}

impl OperationInner {
    #[cfg(test)]
    fn complete_propagation(&self) {
        let _guard = self
            .propagation_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.propagation_completed.store(true, Ordering::Release);
        self.propagation_signal.notify_all();
    }
}

impl std::fmt::Debug for OperationInner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OperationInner")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("registered_at", &self.registered_at)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl OperationInner {
    fn phase(&self) -> RuntimeConfigSettlementPhase {
        phase_from_state(self.state.load(Ordering::Acquire))
    }

    fn terminal(&self) -> RuntimeConfigSettlementTerminal {
        terminal_from_state(self.state.load(Ordering::Acquire))
    }

    fn fence_reason(&self) -> Option<RuntimeConfigFenceReason> {
        fence_reason_from_state(self.state.load(Ordering::Acquire))
    }

    /// Budget granted at registration, derived from the immutable deadline.
    /// Debug builds may register under a control-directory budget that
    /// differs from the watchdog default, so display sites must not read
    /// the registry value.
    fn budget(&self) -> Duration {
        self.deadline.saturating_duration_since(self.registered_at)
    }

    /// Elapsed ownership time, derived on every call from the stored
    /// `registered_at` instant. Nothing stores an elapsed value at phase
    /// transitions, so a wedged owner still reads a growing elapsed on a
    /// frozen phase at scrape time.
    fn elapsed(&self) -> Duration {
        let now = Instant::now();
        #[cfg(test)]
        let now = now
            + Duration::from_nanos(
                self.registry
                    .scrape_clock_advance_nanos
                    .load(Ordering::Acquire),
            );
        now.saturating_duration_since(self.registered_at)
    }
}

struct Registry {
    current: ArcSwapOption<OperationInner>,
    idle_lock: Mutex<()>,
    wake: Condvar,
    next_id: AtomicU64,
    budget: Duration,
    grace: Duration,
    epoch: Instant,
    stopping: AtomicBool,
    fatal_thread: OnceLock<thread::Thread>,
    observer_thread: OnceLock<thread::Thread>,
    #[cfg(test)]
    terminal: std::sync::mpsc::Sender<i32>,
    #[cfg(test)]
    terminal_fired: AtomicBool,
    /// Test-only clock advance applied to elapsed derivation, proving the
    /// scrape reads elapsed from `registered_at` instead of a value written
    /// at the last phase transition.
    #[cfg(test)]
    scrape_clock_advance_nanos: AtomicU64,
}

impl Registry {
    #[cfg(not(test))]
    fn new(budget: Duration, grace: Duration) -> Self {
        Self {
            current: ArcSwapOption::empty(),
            idle_lock: Mutex::new(()),
            wake: Condvar::new(),
            next_id: AtomicU64::new(1),
            budget,
            grace,
            epoch: Instant::now(),
            stopping: AtomicBool::new(false),
            fatal_thread: OnceLock::new(),
            observer_thread: OnceLock::new(),
        }
    }

    #[cfg(test)]
    fn new(budget: Duration, grace: Duration, terminal: std::sync::mpsc::Sender<i32>) -> Self {
        Self {
            current: ArcSwapOption::empty(),
            idle_lock: Mutex::new(()),
            wake: Condvar::new(),
            next_id: AtomicU64::new(1),
            budget,
            grace,
            epoch: Instant::now(),
            stopping: AtomicBool::new(false),
            fatal_thread: OnceLock::new(),
            observer_thread: OnceLock::new(),
            terminal,
            terminal_fired: AtomicBool::new(false),
            scrape_clock_advance_nanos: AtomicU64::new(0),
        }
    }

    fn instant_nanos(&self, instant: Instant) -> u64 {
        u64::try_from(instant.saturating_duration_since(self.epoch).as_nanos())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    fn nanos_instant(&self, nanos: u64) -> Instant {
        self.epoch + Duration::from_nanos(nanos)
    }

    fn wake_threads(&self) {
        self.wake.notify_all();
        if let Some(observer) = self.observer_thread.get() {
            observer.unpark();
        }
        if let Some(fatal) = self.fatal_thread.get() {
            fatal.unpark();
        }
    }

    fn unregister_settled_owner(&self) {
        let idle = self
            .idle_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.current.store(None);
        drop(idle);
        self.wake_threads();
    }
}

struct RuntimeConfigSettlementCollector {
    registry: Arc<Registry>,
    scrape_lock: Mutex<()>,
    active: GaugeVec,
    elapsed: GaugeVec,
    budget: GaugeVec,
    fail_stops: CounterVec,
    descs: Vec<Desc>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SettlementMetricSnapshot {
    phase: RuntimeConfigSettlementPhase,
    terminal: RuntimeConfigSettlementTerminal,
    fence_reason: Option<RuntimeConfigFenceReason>,
    response_attached: bool,
}

impl SettlementMetricSnapshot {
    fn capture(operation: &OperationInner) -> Self {
        let state = operation.state.load(Ordering::Acquire);
        let response_attached = operation.response_attached.load(Ordering::Acquire);
        Self::decode(state, response_attached)
    }

    fn decode(state: u8, response_attached: bool) -> Self {
        Self {
            phase: phase_from_state(state),
            terminal: terminal_from_state(state),
            fence_reason: fence_reason_from_state(state),
            response_attached,
        }
    }

    fn labels(self, kind: RuntimeConfigOperationKind) -> [&'static str; 4] {
        [
            kind.as_str(),
            self.phase.as_str(),
            if self.response_attached {
                "attached"
            } else {
                "detached"
            },
            self.fence_reason
                .map_or("none", RuntimeConfigFenceReason::as_str),
        ]
    }
}

impl RuntimeConfigSettlementCollector {
    fn new(registry: Arc<Registry>) -> Self {
        let active = GaugeVec::new(
            Opts::new(
                "bgp_runtime_config_settlement_active",
                "Whether one runtime-config settlement owner is active or recovery-fenced.",
            ),
            &METRIC_LABELS,
        )
        .expect("valid runtime-config settlement active metric");
        let elapsed = GaugeVec::new(
            Opts::new(
                "bgp_runtime_config_settlement_elapsed_seconds",
                "Elapsed wall-clock seconds for the current runtime-config settlement owner.",
            ),
            &METRIC_LABELS,
        )
        .expect("valid runtime-config settlement elapsed metric");
        let budget = GaugeVec::new(
            Opts::new(
                "bgp_runtime_config_settlement_budget_seconds",
                "Fixed wall-clock budget for the current runtime-config settlement owner.",
            ),
            &METRIC_LABELS,
        )
        .expect("valid runtime-config settlement budget metric");
        let fail_stops = CounterVec::new(
            Opts::new(
                "bgp_runtime_config_settlement_fail_stops_total",
                "Runtime-config settlement owners that won recovery fencing and armed exit 70.",
            ),
            &METRIC_LABELS,
        )
        .expect("valid runtime-config settlement fail-stop metric");
        let descs = active
            .desc()
            .into_iter()
            .chain(elapsed.desc())
            .chain(budget.desc())
            .chain(fail_stops.desc())
            .cloned()
            .collect();
        Self {
            registry,
            scrape_lock: Mutex::new(()),
            active,
            elapsed,
            budget,
            fail_stops,
            descs,
        }
    }
}

impl Collector for RuntimeConfigSettlementCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.descs.iter().collect()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let _scrape = self
            .scrape_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.active.reset();
        self.elapsed.reset();
        self.budget.reset();
        self.fail_stops.reset();
        let Some(operation) = self.registry.current.load_full() else {
            return Vec::new();
        };
        let snapshot = SettlementMetricSnapshot::capture(&operation);
        let labels = snapshot.labels(operation.kind);
        self.active.with_label_values(&labels).set(1.0);
        self.elapsed
            .with_label_values(&labels)
            .set(operation.elapsed().as_secs_f64());
        self.budget
            .with_label_values(&labels)
            .set(operation.budget().as_secs_f64());
        // The sole recovery-fenced owner cannot settle, and its fatal clock
        // exits this process. The process-lifetime counter therefore moves
        // only from 0 to 1; a fence-reason label change is a distinct series.
        let fail_stops_total =
            u32::from(snapshot.terminal == RuntimeConfigSettlementTerminal::RecoveryFenced);
        self.fail_stops
            .with_label_values(&labels)
            .inc_by(f64::from(fail_stops_total));
        let mut families = self.active.collect();
        families.extend(self.elapsed.collect());
        families.extend(self.budget.collect());
        families.extend(self.fail_stops.collect());
        families
    }
}

#[derive(Clone)]
pub struct RuntimeConfigSettlementWatchdog {
    registry: Arc<Registry>,
    #[cfg(test)]
    threads: Arc<Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl std::fmt::Debug for RuntimeConfigSettlementWatchdog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuntimeConfigSettlementWatchdog")
            .finish_non_exhaustive()
    }
}

impl RuntimeConfigSettlementWatchdog {
    /// Start the process watchdog with fixed production durations. Debug
    /// builds may accept a validated settlement-test duration override.
    #[must_use]
    #[cfg(not(test))]
    #[allow(
        clippy::new_without_default,
        reason = "construction starts the process watchdog thread, so Default would hide lifecycle side effects"
    )]
    pub fn new() -> Self {
        #[cfg(debug_assertions)]
        let (budget, grace) = settlement_test_control::duration_override()
            .unwrap_or((OWNED_SETTLEMENT_BUDGET, AMBIGUITY_FENCE_GRACE));
        #[cfg(not(debug_assertions))]
        let (budget, grace) = (OWNED_SETTLEMENT_BUDGET, AMBIGUITY_FENCE_GRACE);
        Self::start(budget, grace)
    }

    #[cfg(not(test))]
    fn start(budget: Duration, grace: Duration) -> Self {
        let registry = Arc::new(Registry::new(budget, grace));
        start_threads(&registry);
        Self { registry }
    }

    #[cfg(test)]
    fn start(budget: Duration, grace: Duration, terminal: std::sync::mpsc::Sender<i32>) -> Self {
        let registry = Arc::new(Registry::new(budget, grace, terminal));
        let threads = start_threads(&registry);
        Self {
            registry,
            threads: Arc::new(Mutex::new(threads)),
        }
    }

    /// Watchdog for other modules' crate tests. Its terminal action reports
    /// on the returned receiver instead of exiting the test process, and the
    /// returned guard stops and joins its threads on drop.
    #[cfg(test)]
    pub(crate) fn for_crate_test(
        budget: Duration,
    ) -> (TestWatchdog, std::sync::mpsc::Receiver<i32>) {
        let (terminal, receiver) = std::sync::mpsc::channel();
        (
            TestWatchdog(Self::start(budget, AMBIGUITY_FENCE_GRACE, terminal)),
            receiver,
        )
    }

    /// Register scrape-time settlement metrics in the daemon's private registry.
    ///
    /// # Panics
    ///
    /// Panics if the registry already contains one of the closed metric names.
    pub fn register_metrics(&self, registry: &prometheus::Registry) {
        registry
            .register(Box::new(RuntimeConfigSettlementCollector::new(Arc::clone(
                &self.registry,
            ))))
            .expect("runtime-config settlement metric definitions must be unique");
    }

    /// Budget for a settlement registered right now. Debug builds re-read
    /// the settlement-test control directory so a test can tighten the
    /// budget for exactly the settlement it arms; everything else uses the
    /// fixed watchdog budget.
    fn registration_budget(&self) -> Duration {
        #[cfg(all(debug_assertions, not(test)))]
        if let Some(budget) = settlement_test_control::registration_budget() {
            return budget;
        }
        self.registry.budget
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the closed ownership registration lists every retained fail-stop resource explicitly"
    )]
    /// Register the sole retained runtime-config owner.
    ///
    /// # Panics
    ///
    /// Panics if a second owner bypasses the coordinator invariant.
    pub fn register_owned(
        &self,
        kind: RuntimeConfigOperationKind,
        coordinator: RuntimeConfigCoordinator,
        coordinator_permit: RuntimeConfigCoordinatorPermit,
        daemon_gate: DaemonGate,
        stream_permit: Option<OwnedSemaphorePermit>,
        stream_admission: Option<Arc<Semaphore>>,
        response_attached: Arc<AtomicBool>,
    ) -> (OwnedRuntimeConfigOperation, RuntimeConfigExecutorGuard) {
        let registered_at = Instant::now();
        let deadline = registered_at + self.registration_budget();
        let id = self.registry.next_id.fetch_add(1, Ordering::Relaxed);
        let operation = Arc::new(OperationInner {
            id,
            kind,
            registered_at,
            deadline,
            state: AtomicU8::new(TERMINAL_OWNED | PHASE_PREFLIGHT),
            response_attached,
            fatal_at_nanos: AtomicU64::new(
                self.registry.instant_nanos(deadline + self.registry.grace),
            ),
            warning_bits: AtomicU8::new(0),
            sighup_recovery: Mutex::new(SighupRecoveryContext::for_kind(kind)),
            propagation_claimed: AtomicBool::new(false),
            #[cfg(test)]
            propagation_completed: AtomicBool::new(false),
            #[cfg(test)]
            propagation_lock: Mutex::new(()),
            #[cfg(test)]
            propagation_signal: std::sync::Condvar::new(),
            coordinator,
            daemon_gate,
            resources: Mutex::new(Some(OwnedResources {
                _coordinator_permit: coordinator_permit,
                _stream_permit: stream_permit,
                stream_admission,
            })),
            registry: Arc::clone(&self.registry),
        });
        let previous = self
            .registry
            .current
            .compare_and_swap(&None::<Arc<OperationInner>>, Some(Arc::clone(&operation)));
        assert!(
            previous.is_none(),
            "runtime-config settlement permits only one current operation"
        );
        tracing::info!(
            operation_id = operation.id,
            kind = operation.kind.as_str(),
            phase = operation.phase().as_str(),
            elapsed_seconds = operation.elapsed().as_secs(),
            budget_seconds = operation.budget().as_secs(),
            "runtime config settlement ownership registered"
        );
        self.registry.wake.notify_one();
        if let Some(observer) = self.registry.observer_thread.get() {
            observer.unpark();
        }
        if let Some(fatal) = self.registry.fatal_thread.get() {
            fatal.unpark();
        }
        (
            OwnedRuntimeConfigOperation {
                inner: Arc::clone(&operation),
            },
            RuntimeConfigExecutorGuard {
                inner: Some(operation),
            },
        )
    }

    /// Run one detached, owned mutation from coordinator acquisition through
    /// typed settlement. Registration is the first post-acquire operation.
    /// Caller cancellation detaches only the response; typed ambiguity,
    /// deadline, or executor loss fences and parks the retained owner.
    ///
    /// # Errors
    ///
    /// Returns only the error carried by a typed clean outcome or coordinator
    /// acquisition before ownership. Ambiguous owned outcomes never return.
    pub async fn execute_owned<T, E, F, Fut>(
        &self,
        kind: RuntimeConfigOperationKind,
        coordinator: RuntimeConfigCoordinator,
        daemon_gate: DaemonGate,
        response_attached: Arc<AtomicBool>,
        body: F,
    ) -> Result<T, E>
    where
        T: Send + 'static,
        E: From<crate::server::RuntimeConfigCoordinatorClosed> + Send + 'static,
        F: FnOnce(OwnedRuntimeConfigOperation) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = OwnedRuntimeConfigOutcome<T, E>> + Send + 'static,
    {
        let watchdog = self.clone();
        let join = tokio::spawn(async move {
            let coordinator_permit = coordinator.acquire().await?;
            let (operation, executor_guard) = watchdog.register_owned(
                kind,
                coordinator,
                coordinator_permit,
                daemon_gate.clone(),
                None,
                None,
                response_attached,
            );
            // A permit taken just before the coordinator closed can register
            // after coordinated shutdown stopped waiting for it. Shutdown
            // stores the gate flag and later loads the owner; this task
            // publishes the owner and then loads the flag. Both cells are
            // sequentially consistent, so at least one side sees the other:
            // either shutdown finds the owner and waits for it, or this load
            // finds shutdown and the body never runs. The caller then sees
            // exactly what losing the race with `close()` would have returned.
            if daemon_gate.is_shutting_down() {
                if !operation.try_settle() {
                    std::future::pending::<()>().await;
                }
                drop(executor_guard);
                return Err(crate::server::RuntimeConfigCoordinatorClosed.into());
            }
            let outcome = body(operation.clone()).await;
            match outcome {
                OwnedRuntimeConfigOutcome::CleanNoEffect(result) => {
                    if !operation.try_settle() {
                        std::future::pending::<()>().await;
                    }
                    drop(executor_guard);
                    result
                }
                OwnedRuntimeConfigOutcome::PublishedDurable(value)
                | OwnedRuntimeConfigOutcome::AcknowledgedAuthority(value) => {
                    if !operation.try_settle() {
                        std::future::pending::<()>().await;
                    }
                    drop(executor_guard);
                    Ok(value)
                }
                OwnedRuntimeConfigOutcome::Fenced { error, reason } => {
                    let _ = error;
                    let _ = operation.fence_recovery(reason);
                    std::future::pending().await
                }
            }
        });
        match join.await {
            Ok(result) => result,
            Err(_) => std::future::pending().await,
        }
    }

    /// Unbounded test-only wait for focused condition-variable settlement proofs.
    #[cfg(test)]
    fn wait_until_idle(&self) {
        let mut idle = self
            .registry
            .idle_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while self.registry.current.load().is_some() {
            idle = self
                .registry
                .wake
                .wait(idle)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// Whether a registered owner currently holds settlement ownership.
    ///
    /// Coordinated shutdown uses this to tell a coordinator permit held by an
    /// owner, whose wait only the watchdog may end, from one held outside the
    /// watchdog, which shutdown may stop waiting for.
    #[must_use]
    pub fn has_owner(&self) -> bool {
        self.registry.current.load().is_some()
    }

    /// Fence the registered owner as `OperatorForced`, accelerating it to the
    /// same fail-stop path the watchdog takes at budget expiry: readiness
    /// turns red, the fatal boundary moves to now plus the grace, and the
    /// process exits 70 with its recovery evidence untouched on disk.
    ///
    /// Returns `true` only when this call won the terminal transition. The
    /// terminal state is one compare-and-swap, so this call and the owner's
    /// `try_settle` have exactly one winner: an owner that settled first is
    /// left settled and the caller sees `false`; a fence that won leaves the
    /// owner's later settlement attempt returning `false` and parked until
    /// the fatal clock fires. No owner, or an owner already fenced, is a
    /// no-op that also returns `false`.
    #[must_use]
    pub fn force_fail_stop(&self) -> bool {
        self.registry.current.load_full().is_some_and(|operation| {
            transition_to_fenced(&operation, RuntimeConfigFenceReason::OperatorForced)
        })
    }

    /// Label of the current owner's fence reason, if an owner is registered
    /// and already fenced.
    ///
    /// Coordinated shutdown uses this to tell an owner it has just fenced
    /// itself from one the budget or an executor loss already fenced: in the
    /// second case a fail-stop is in flight before the signal arrives, so
    /// the signal is not what ends the process.
    #[must_use]
    pub fn owner_fence_reason(&self) -> Option<&'static str> {
        self.registry
            .current
            .load_full()
            .and_then(|operation| operation.fence_reason())
            .map(RuntimeConfigFenceReason::as_str)
    }

    /// Block until every clean registration settles, bounded by the current
    /// operation's registered deadline and pre-armed fatal boundary.
    ///
    /// A wait that reaches the ownership deadline fences the operation. A
    /// recovery-fenced operation reaches the same process fail-stop used by
    /// the independent fatal clock. This method returns only after the
    /// registry proves that no owner remains.
    pub fn wait_until_idle_or_fail_stop(&self) {
        let mut idle = self
            .registry
            .idle_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let Some(operation) = self.registry.current.load_full() else {
                return;
            };
            let now = Instant::now();
            let boundary = match operation.terminal() {
                RuntimeConfigSettlementTerminal::Owned => {
                    if now >= operation.deadline {
                        let _ = transition_to_fenced(
                            &operation,
                            RuntimeConfigFenceReason::BudgetExpired,
                        );
                        continue;
                    }
                    operation.deadline
                }
                RuntimeConfigSettlementTerminal::RecoveryFenced => {
                    let fatal_at = self
                        .registry
                        .nanos_instant(operation.fatal_at_nanos.load(Ordering::Acquire));
                    if now >= fatal_at {
                        run_terminal_action(&self.registry);
                    }
                    fatal_at
                }
                RuntimeConfigSettlementTerminal::Settled => {
                    // Settlement marks the operation before clearing `current`.
                    // Poll that pointer at a low rate instead of applying a
                    // fatal boundary to an operation whose outcome is already
                    // proven clean. The timeout also covers a notification
                    // delivered between the pointer load and this wait.
                    now + Duration::from_millis(10)
                }
            };
            (idle, _) = self
                .registry
                .wake
                .wait_timeout(idle, boundary.saturating_duration_since(now))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Typed result from an owned body; never inferred from transport status.
pub enum OwnedRuntimeConfigOutcome<T, E> {
    /// Success or a proven no-effect or fully-compensated failure.
    CleanNoEffect(Result<T, E>),
    /// The requested candidate is fully applied and durable.
    PublishedDurable(T),
    /// A non-publication operation whose authority was acknowledged by every
    /// runtime consumer.
    AcknowledgedAuthority(T),
    /// An accepted effect whose final state cannot be proved.
    /// Ownership must be retained until supervised recovery.
    Fenced {
        error: E,
        reason: RuntimeConfigFenceReason,
    },
}

/// Response attachment shared with a detached owned executor.
pub struct OwnedRuntimeConfigRequestContext {
    response_attached: Arc<AtomicBool>,
    principal: Option<Arc<str>>,
}

impl OwnedRuntimeConfigRequestContext {
    /// Create a unary response attachment owned by the outer RPC future.
    #[must_use]
    pub fn unary() -> (Self, OwnedRuntimeConfigResponseAttachment) {
        Self::unary_with_principal(None)
    }

    /// Create a unary response attachment carrying the authorizing principal
    /// the authorization layer resolved for this call.
    #[must_use]
    pub fn unary_with_principal(
        principal: Option<Arc<str>>,
    ) -> (Self, OwnedRuntimeConfigResponseAttachment) {
        let attached = Arc::new(AtomicBool::new(true));
        (
            Self {
                response_attached: Arc::clone(&attached),
                principal,
            },
            OwnedRuntimeConfigResponseAttachment(attached),
        )
    }

    /// Create a daemon-owned request with no response transport attached.
    ///
    /// Automatic rollback, SIGHUP and startup have no authenticated caller.
    /// Their history writers record an explicit empty principal.
    #[must_use]
    pub fn detached() -> Self {
        Self {
            response_attached: Arc::new(AtomicBool::new(false)),
            principal: None,
        }
    }

    /// The exact authorization-resolved principal, or `None` when the
    /// operation has no authenticated caller.
    #[must_use]
    pub fn principal(&self) -> Option<&Arc<str>> {
        self.principal.as_ref()
    }

    /// Transfer the shared attachment sentinel to the detached executor.
    #[must_use]
    pub fn response_attached(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.response_attached)
    }
}

/// Outer-RPC sentinel; dropping it records cancellation without releasing ownership.
pub struct OwnedRuntimeConfigResponseAttachment(Arc<AtomicBool>);

impl Drop for OwnedRuntimeConfigResponseAttachment {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Handle used by the daemon-owned operation to report progress and settlement.
#[derive(Clone, Debug)]
pub struct OwnedRuntimeConfigOperation {
    inner: Arc<OperationInner>,
}

impl OwnedRuntimeConfigOperation {
    /// Process-local identity carried by this operation's registration and settlement logs.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    #[must_use]
    pub fn kind(&self) -> RuntimeConfigOperationKind {
        self.inner.kind
    }

    #[must_use]
    pub fn deadline(&self) -> Instant {
        self.inner.deadline
    }

    /// Instant by which every wait before the first runtime effect must end.
    ///
    /// A stalled wait that precedes any runtime effect, such as a stage
    /// acknowledgement from a hung config filesystem, can still end as a
    /// provable clean no-effect. Past the budget it would instead fence as
    /// `budget_expired`. The margin, `min(30 s, budget / 10)`, leaves room
    /// to settle cleanly before the watchdog deadline and scales down with
    /// short debug-control budgets.
    #[must_use]
    pub fn pre_effect_deadline(&self) -> tokio::time::Instant {
        pre_effect_deadline(self.inner.registered_at, self.inner.deadline)
    }

    #[must_use]
    pub fn phase(&self) -> RuntimeConfigSettlementPhase {
        self.inner.phase()
    }

    /// Advance the phase monotonically while ownership is live.
    /// Settlement and recovery fencing atomically freeze the last phase.
    pub fn advance_phase(&self, phase: RuntimeConfigSettlementPhase) {
        let desired = match phase {
            RuntimeConfigSettlementPhase::OwnedPreflight => PHASE_PREFLIGHT,
            RuntimeConfigSettlementPhase::Mutating => PHASE_MUTATING,
            RuntimeConfigSettlementPhase::SettlingRollback => PHASE_SETTLING,
        };
        let mut observed = self.inner.state.load(Ordering::Acquire);
        loop {
            if observed & TERMINAL_MASK != TERMINAL_OWNED || observed & PHASE_MASK >= desired {
                return;
            }
            let next = (observed & !PHASE_MASK) | desired;
            match self.inner.state.compare_exchange_weak(
                observed,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    tracing::info!(
                        operation_id = self.inner.id,
                        kind = self.inner.kind.as_str(),
                        phase = phase.as_str(),
                        elapsed_seconds = self.inner.elapsed().as_secs(),
                        budget_seconds = self.inner.budget().as_secs(),
                        "runtime config settlement phase advanced"
                    );
                    return;
                }
                Err(actual) => observed = actual,
            }
        }
    }

    #[must_use]
    pub fn terminal(&self) -> RuntimeConfigSettlementTerminal {
        self.inner.terminal()
    }

    #[must_use]
    pub fn fence_reason(&self) -> Option<RuntimeConfigFenceReason> {
        self.inner.fence_reason()
    }

    /// Record that an earlier SIGHUP effect was accepted. The bit is monotonic
    /// and freezes when recovery fencing wins.
    pub fn mark_sighup_accepted_effect(&self) {
        if self.inner.kind != RuntimeConfigOperationKind::Sighup {
            return;
        }
        let mut context = self
            .inner
            .sighup_recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.inner.terminal() == RuntimeConfigSettlementTerminal::Owned {
            context.accepted_effect = true;
        }
    }

    /// Record the compile-time SIGHUP bucket that produced a typed recovery
    /// fence. Runtime targets and raw error text must never enter this field.
    pub fn record_sighup_recovery_step(&self, reload_step: &'static str) {
        if self.inner.kind != RuntimeConfigOperationKind::Sighup {
            return;
        }
        let mut context = self
            .inner
            .sighup_recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.inner.terminal() == RuntimeConfigSettlementTerminal::Owned {
            context.reload_step = reload_step;
        }
    }

    /// Fence a typed recovery result before any response can be published.
    #[must_use]
    pub fn fence_recovery(&self, reason: RuntimeConfigFenceReason) -> bool {
        fence(self.inner.as_ref(), reason)
    }

    #[must_use]
    pub fn response_attached(&self) -> bool {
        self.inner.response_attached.load(Ordering::Acquire)
    }

    /// Prove settlement and release physical ownership. Returns false after fencing.
    pub fn try_settle(&self) -> bool {
        let mut observed = self.inner.state.load(Ordering::Acquire);
        loop {
            if observed & TERMINAL_MASK != TERMINAL_OWNED {
                return false;
            }
            let settled = (observed & PHASE_MASK) | TERMINAL_SETTLED;
            match self.inner.state.compare_exchange_weak(
                observed,
                settled,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => observed = actual,
            }
        }
        tracing::info!(
            operation_id = self.inner.id,
            kind = self.inner.kind.as_str(),
            phase = self.inner.phase().as_str(),
            elapsed_seconds = self.inner.elapsed().as_secs(),
            budget_seconds = self.inner.budget().as_secs(),
            "runtime config settlement settled"
        );
        self.inner.registry.unregister_settled_owner();
        let resources = self
            .inner
            .resources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(resources);
        true
    }
}

/// Drop sentinel for loss of the daemon-owned executor after ownership.
#[must_use = "keep the executor guard alive until settlement is proved"]
#[derive(Debug)]
pub struct RuntimeConfigExecutorGuard {
    inner: Option<Arc<OperationInner>>,
}

impl Drop for RuntimeConfigExecutorGuard {
    fn drop(&mut self) {
        let Some(operation) = self.inner.take() else {
            return;
        };
        fence(&operation, RuntimeConfigFenceReason::ExecutorLost);
    }
}

fn fence(operation: &OperationInner, reason: RuntimeConfigFenceReason) -> bool {
    transition_to_fenced(operation, reason)
}

fn transition_to_fenced(operation: &OperationInner, reason: RuntimeConfigFenceReason) -> bool {
    let reason_value = match reason {
        RuntimeConfigFenceReason::BudgetExpired => AMBIGUITY_REASON_BUDGET,
        RuntimeConfigFenceReason::ExecutorLost => AMBIGUITY_REASON_EXECUTOR,
        RuntimeConfigFenceReason::KnownDivergence => FENCE_REASON_DIVERGENCE,
        RuntimeConfigFenceReason::PublicationAmbiguous => FENCE_REASON_PUBLICATION,
        RuntimeConfigFenceReason::AcknowledgementLost => FENCE_REASON_ACKNOWLEDGEMENT,
        RuntimeConfigFenceReason::OperatorForced => FENCE_REASON_OPERATOR,
    };
    // Serialize the winning terminal transition with SIGHUP diagnostic writes
    // so the fail-stop line cannot observe a post-fence bucket or effect bit.
    let _sighup_recovery = operation
        .sighup_recovery
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut observed = operation.state.load(Ordering::Acquire);
    loop {
        if observed & TERMINAL_MASK != TERMINAL_OWNED {
            return false;
        }
        let fenced = (observed & PHASE_MASK) | TERMINAL_AMBIGUOUS | (reason_value << REASON_SHIFT);
        match operation.state.compare_exchange_weak(
            observed,
            fenced,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(actual) => observed = actual,
        }
    }
    #[cfg(all(debug_assertions, not(test)))]
    let _ = settlement_test_control::before_fence_grace();
    shorten_fatal_deadline(operation, Instant::now() + operation.registry.grace);
    operation.registry.wake_threads();
    true
}

fn shorten_fatal_deadline(operation: &OperationInner, deadline: Instant) {
    let candidate = operation.registry.instant_nanos(deadline);
    let mut observed = operation.fatal_at_nanos.load(Ordering::Acquire);
    while candidate < observed {
        match operation.fatal_at_nanos.compare_exchange_weak(
            observed,
            candidate,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => observed = actual,
        }
    }
}

fn propagate_fence(operation: &OperationInner) {
    if operation.propagation_claimed.swap(true, Ordering::AcqRel) {
        return;
    }
    operation
        .daemon_gate
        .mark_not_ready(DaemonNotReady::RecoveryFence);
    operation.daemon_gate.begin_shutdown();
    operation.coordinator.close();
    if let Some(admission) = operation
        .resources
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .and_then(|resources| resources.stream_admission.as_ref())
    {
        admission.close();
    }
    let sighup_recovery = *operation
        .sighup_recovery
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tracing::error!(
        operation_id = operation.id,
        kind = operation.kind.as_str(),
        phase = operation.phase().as_str(),
        elapsed_seconds = operation.elapsed().as_secs(),
        budget_seconds = operation.budget().as_secs(),
        response_attached = if operation.response_attached.load(Ordering::Acquire) {
            "attached"
        } else {
            "detached"
        },
        terminal = "recovery_fenced",
        fence_reason = operation
            .fence_reason()
            .map_or("none", RuntimeConfigFenceReason::as_str),
        reload_step = sighup_recovery.reload_step,
        accepted_effect = sighup_recovery.accepted_effect,
        exit_status = AMBIGUOUS_CONFIG_EXIT_STATUS,
        "runtime config settlement fail-stop armed"
    );
    #[cfg(test)]
    operation.complete_propagation();
}

fn start_threads(registry: &Arc<Registry>) -> Vec<thread::JoinHandle<()>> {
    let observer_registry = Arc::clone(registry);
    let observer = thread::Builder::new()
        .name("config-settlement-observer".into())
        .spawn(move || observer_loop(&observer_registry))
        .expect("config settlement observer OS thread must start");
    let fatal_registry = Arc::clone(registry);
    let fatal = thread::Builder::new()
        .name("config-settlement-fatal-clock".into())
        .spawn(move || fatal_clock_loop(&fatal_registry))
        .expect("config settlement fatal-clock OS thread must start");
    vec![observer, fatal]
}

fn observer_loop(registry: &Arc<Registry>) {
    let _ = registry.observer_thread.set(thread::current());
    while !registry.stopping.load(Ordering::Acquire) {
        if let Some(operation) = registry.current.load_full() {
            if operation.terminal() == RuntimeConfigSettlementTerminal::RecoveryFenced {
                propagate_fence(&operation);
            } else if operation.terminal() == RuntimeConfigSettlementTerminal::Owned {
                emit_due_warnings(&operation, Instant::now());
            }
        }
        thread::park_timeout(Duration::from_secs(1));
    }
}

fn emit_due_warnings(operation: &OperationInner, now: Instant) {
    let elapsed = now.saturating_duration_since(operation.registered_at);
    for (threshold, bit, remaining) in [
        (WARNING_HALF_BUDGET, WARNING_HALF_BIT, "15_minutes"),
        (
            WARNING_FIVE_MINUTES_REMAINING,
            WARNING_FIVE_MINUTES_BIT,
            "5_minutes",
        ),
        (
            WARNING_ONE_MINUTE_REMAINING,
            WARNING_ONE_MINUTE_BIT,
            "1_minute",
        ),
    ] {
        if elapsed >= threshold && operation.warning_bits.fetch_or(bit, Ordering::AcqRel) & bit == 0
        {
            tracing::warn!(
                operation_id = operation.id,
                kind = operation.kind.as_str(),
                phase = operation.phase().as_str(),
                elapsed_seconds = elapsed.as_secs(),
                budget_seconds = operation.budget().as_secs(),
                response_attached = if operation.response_attached.load(Ordering::Acquire) {
                    "attached"
                } else {
                    "detached"
                },
                terminal = "owned",
                fence_reason = "none",
                remaining,
                "runtime config settlement budget warning"
            );
        }
    }
}

fn fatal_clock_loop(registry: &Arc<Registry>) {
    let _ = registry.fatal_thread.set(thread::current());
    while !registry.stopping.load(Ordering::Acquire) {
        let Some(operation) = registry.current.load_full() else {
            thread::park();
            continue;
        };
        let now = Instant::now();
        match operation.terminal() {
            RuntimeConfigSettlementTerminal::Owned => {
                if now >= operation.deadline {
                    let _ =
                        transition_to_fenced(&operation, RuntimeConfigFenceReason::BudgetExpired);
                    continue;
                }
                thread::park_timeout(operation.deadline.saturating_duration_since(now));
            }
            RuntimeConfigSettlementTerminal::RecoveryFenced => {
                let fatal_at =
                    registry.nanos_instant(operation.fatal_at_nanos.load(Ordering::Acquire));
                if now >= fatal_at {
                    run_terminal_action(registry);
                }
                thread::park_timeout(fatal_at.saturating_duration_since(now));
            }
            RuntimeConfigSettlementTerminal::Settled => thread::yield_now(),
        }
    }
}

#[cfg(not(test))]
#[allow(
    unsafe_code,
    reason = "the settlement fail-stop requires bare libc::_exit without unwinding"
)]
fn terminate_process() -> ! {
    unsafe { libc::_exit(AMBIGUOUS_CONFIG_EXIT_STATUS) }
}

#[cfg(not(test))]
fn run_terminal_action(_registry: &Registry) -> ! {
    // A failed test controller must not disable the mandatory exit.
    #[cfg(debug_assertions)]
    let _ = settlement_test_control::before_fail_stop();
    terminate_process()
}

#[cfg(test)]
fn run_terminal_action(registry: &Registry) {
    if !registry.terminal_fired.swap(true, Ordering::AcqRel) {
        let _ = registry.terminal.send(AMBIGUOUS_CONFIG_EXIT_STATUS);
    }
    thread::park();
}

/// Test watchdog guard. Dropping it stops and joins the observer and
/// fatal-clock threads, so a test leaks neither.
#[cfg(test)]
pub(crate) struct TestWatchdog(RuntimeConfigSettlementWatchdog);

#[cfg(test)]
impl std::ops::Deref for TestWatchdog {
    type Target = RuntimeConfigSettlementWatchdog;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TestWatchdog {
    fn drop(&mut self) {
        self.registry.stopping.store(true, Ordering::Release);
        self.registry.current.store(None);
        self.registry.wake_threads();
        for thread in self.0.threads.lock().unwrap().drain(..) {
            thread
                .join()
                .expect("watchdog test thread must stop cleanly");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::Encoder as _;
    use tracing::{Event, Level, Metadata, Subscriber, field::Visit, span};

    struct WarningFields {
        message: Option<String>,
        remaining: Option<String>,
    }

    impl Visit for WarningFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            let rendered = format!("{value:?}");
            self.record_str(field, rendered.trim_matches('"'));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            match field.name() {
                "message" => self.message = Some(value.to_owned()),
                "remaining" => self.remaining = Some(value.to_owned()),
                _ => {}
            }
        }
    }

    struct WarningEvents {
        events: Arc<Mutex<Vec<String>>>,
        notify: Option<std::sync::mpsc::Sender<String>>,
    }

    impl Subscriber for WarningEvents {
        fn register_callsite(
            &self,
            _: &'static Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::sometimes()
        }

        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

        fn event(&self, event: &Event<'_>) {
            if event.metadata().level() != &Level::WARN {
                return;
            }
            let mut fields = WarningFields {
                message: None,
                remaining: None,
            };
            event.record(&mut fields);
            if fields.message.as_deref() == Some("runtime config settlement budget warning") {
                let remaining = fields
                    .remaining
                    .expect("warning must include remaining budget");
                self.events.lock().unwrap().push(remaining.clone());
                if let Some(notify) = &self.notify {
                    let _ = notify.send(remaining);
                }
            }
        }

        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }

    #[test]
    fn policy_failure_codes_are_closed_and_secret_free() {
        let codes = [
            RuntimeConfigPolicyFailureCode::PreflightRejected,
            RuntimeConfigPolicyFailureCode::SessionApplyRejected,
            RuntimeConfigPolicyFailureCode::RibApplyRejected,
            RuntimeConfigPolicyFailureCode::RouteRefreshRejected,
            RuntimeConfigPolicyFailureCode::StateNonEstablished,
            RuntimeConfigPolicyFailureCode::StateSessionGone,
            RuntimeConfigPolicyFailureCode::StateRetryExhausted,
            RuntimeConfigPolicyFailureCode::StateRibQueryFailed,
            RuntimeConfigPolicyFailureCode::ConvergenceDebt,
            RuntimeConfigPolicyFailureCode::RollbackPeerGone,
            RuntimeConfigPolicyFailureCode::RollbackSessionRejected,
            RuntimeConfigPolicyFailureCode::RollbackBatchDuplicate,
            RuntimeConfigPolicyFailureCode::RollbackBatchUnavailable,
            RuntimeConfigPolicyFailureCode::RollbackBatchTimeout,
            RuntimeConfigPolicyFailureCode::RollbackBatchReplyLost,
            RuntimeConfigPolicyFailureCode::RollbackBatchRejected,
            RuntimeConfigPolicyFailureCode::RollbackReceiptNotFound,
            RuntimeConfigPolicyFailureCode::RollbackPendingDebt,
        ];
        let rendered = codes.map(RuntimeConfigPolicyFailureCode::as_str);
        assert_eq!(
            rendered
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            codes.len()
        );
        assert!(rendered.iter().all(|code| code.starts_with("policy_")));
    }

    fn test_watchdog(
        budget: Duration,
        grace: Duration,
    ) -> (TestWatchdog, std::sync::mpsc::Receiver<i32>) {
        let (sender, receiver) = std::sync::mpsc::channel();
        (
            TestWatchdog(RuntimeConfigSettlementWatchdog::start(
                budget, grace, sender,
            )),
            receiver,
        )
    }

    fn isolated_test_watchdog(
        budget: Duration,
        grace: Duration,
    ) -> (TestWatchdog, std::sync::mpsc::Receiver<i32>) {
        let (sender, receiver) = std::sync::mpsc::channel();
        (
            TestWatchdog(RuntimeConfigSettlementWatchdog {
                registry: Arc::new(Registry::new(budget, grace, sender)),
                threads: Arc::new(Mutex::new(Vec::new())),
            }),
            receiver,
        )
    }

    fn release_terminal_waiter(
        watchdog: &RuntimeConfigSettlementWatchdog,
        waiter: thread::JoinHandle<()>,
    ) {
        watchdog.registry.current.store(None);
        watchdog.registry.wake.notify_all();
        waiter.thread().unpark();
        waiter.join().unwrap();
    }

    async fn operation(
        watchdog: &RuntimeConfigSettlementWatchdog,
        stream: bool,
    ) -> (
        OwnedRuntimeConfigOperation,
        RuntimeConfigExecutorGuard,
        RuntimeConfigCoordinator,
        Option<Arc<Semaphore>>,
    ) {
        operation_with_kind(watchdog, stream, RuntimeConfigOperationKind::Apply).await
    }

    async fn operation_with_kind(
        watchdog: &RuntimeConfigSettlementWatchdog,
        stream: bool,
        kind: RuntimeConfigOperationKind,
    ) -> (
        OwnedRuntimeConfigOperation,
        RuntimeConfigExecutorGuard,
        RuntimeConfigCoordinator,
        Option<Arc<Semaphore>>,
    ) {
        let coordinator = RuntimeConfigCoordinator::new();
        let permit = coordinator.acquire().await.unwrap();
        let admission = stream.then(|| Arc::new(Semaphore::new(1)));
        let stream_permit = match &admission {
            Some(value) => Some(value.clone().acquire_owned().await.unwrap()),
            None => None,
        };
        let (operation, guard) = watchdog.register_owned(
            kind,
            coordinator.clone(),
            permit,
            DaemonGate::new(),
            stream_permit,
            admission.clone(),
            Arc::new(AtomicBool::new(true)),
        );
        (operation, guard, coordinator, admission)
    }

    fn metrics(watchdog: &RuntimeConfigSettlementWatchdog) -> String {
        let registry = prometheus::Registry::new();
        watchdog.register_metrics(&registry);
        encode_metric_families(&registry.gather())
    }

    fn encode_metric_families(families: &[MetricFamily]) -> String {
        let mut output = Vec::new();
        prometheus::TextEncoder::new()
            .encode(families, &mut output)
            .unwrap();
        String::from_utf8(output).unwrap()
    }

    fn wait_for_propagation(operation: &OwnedRuntimeConfigOperation) {
        let inner = &operation.inner;
        let mut guard = inner
            .propagation_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !inner.propagation_completed.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "fence propagation did not complete");
            let (next, timeout) = inner
                .propagation_signal
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next;
            assert!(
                !timeout.timed_out() || inner.propagation_completed.load(Ordering::Acquire),
                "fence propagation did not complete"
            );
        }
    }

    #[test]
    fn constants_and_closed_states_are_exact() {
        assert_eq!(OWNED_SETTLEMENT_BUDGET, Duration::from_mins(30));
        assert_eq!(AMBIGUITY_FENCE_GRACE, Duration::from_secs(5));
        assert_eq!(AMBIGUOUS_CONFIG_EXIT_STATUS, 70);
        assert_eq!(RuntimeConfigSettlementTerminal::Owned as u8, 0);
        assert_eq!(RuntimeConfigFenceReason::BudgetExpired as u8, 0);
        assert_eq!(WARNING_HALF_BUDGET, Duration::from_mins(15));
        assert_eq!(WARNING_FIVE_MINUTES_REMAINING, Duration::from_mins(25));
        assert_eq!(WARNING_ONE_MINUTE_REMAINING, Duration::from_mins(29));
        assert_eq!(
            [
                RuntimeConfigSettlementPhase::OwnedPreflight.as_str(),
                RuntimeConfigSettlementPhase::Mutating.as_str(),
                RuntimeConfigSettlementPhase::SettlingRollback.as_str(),
            ],
            ["owned_preflight", "mutating", "settling_rollback"]
        );
        assert_eq!(
            [
                RuntimeConfigFenceReason::BudgetExpired.as_str(),
                RuntimeConfigFenceReason::ExecutorLost.as_str(),
                RuntimeConfigFenceReason::KnownDivergence.as_str(),
                RuntimeConfigFenceReason::PublicationAmbiguous.as_str(),
                RuntimeConfigFenceReason::AcknowledgementLost.as_str(),
                RuntimeConfigFenceReason::OperatorForced.as_str(),
            ],
            [
                "budget_expired",
                "executor_lost",
                "known_divergence",
                "publication_ambiguous",
                "acknowledgement_lost",
                "operator_forced",
            ]
        );
    }

    #[test]
    fn operation_kind_labels_are_exact() {
        assert_eq!(
            [
                RuntimeConfigOperationKind::Sighup,
                RuntimeConfigOperationKind::Apply,
                RuntimeConfigOperationKind::GnmiSet,
                RuntimeConfigOperationKind::Confirm,
                RuntimeConfigOperationKind::Abort,
                RuntimeConfigOperationKind::Rollback,
                RuntimeConfigOperationKind::AutoRevert,
                RuntimeConfigOperationKind::NeighborAdd,
                RuntimeConfigOperationKind::NeighborDelete,
                RuntimeConfigOperationKind::NeighborEnable,
                RuntimeConfigOperationKind::DampeningCapacityDisable,
                RuntimeConfigOperationKind::DynamicNeighborAdd,
                RuntimeConfigOperationKind::DynamicNeighborDelete,
                RuntimeConfigOperationKind::FibSet,
                RuntimeConfigOperationKind::FibDelete,
                RuntimeConfigOperationKind::PeerGroupSet,
                RuntimeConfigOperationKind::PeerGroupDelete,
                RuntimeConfigOperationKind::NeighborPeerGroupSet,
                RuntimeConfigOperationKind::NeighborPeerGroupClear,
                RuntimeConfigOperationKind::PolicySet,
                RuntimeConfigOperationKind::PolicyDelete,
                RuntimeConfigOperationKind::NeighborSetSet,
                RuntimeConfigOperationKind::NeighborSetDelete,
                RuntimeConfigOperationKind::GlobalImportChainSet,
                RuntimeConfigOperationKind::GlobalExportChainSet,
                RuntimeConfigOperationKind::GlobalImportChainClear,
                RuntimeConfigOperationKind::GlobalExportChainClear,
                RuntimeConfigOperationKind::NeighborImportChainSet,
                RuntimeConfigOperationKind::NeighborExportChainSet,
                RuntimeConfigOperationKind::NeighborImportChainClear,
                RuntimeConfigOperationKind::NeighborExportChainClear,
            ]
            .map(RuntimeConfigOperationKind::as_str),
            [
                "sighup",
                "apply",
                "gnmi_set",
                "confirm",
                "abort",
                "rollback",
                "auto_revert",
                "neighbor_add",
                "neighbor_delete",
                "neighbor_enable",
                "dampening_capacity_disable",
                "dynamic_neighbor_add",
                "dynamic_neighbor_delete",
                "fib_set",
                "fib_delete",
                "peer_group_set",
                "peer_group_delete",
                "neighbor_peer_group_set",
                "neighbor_peer_group_clear",
                "policy_set",
                "policy_delete",
                "neighbor_set_set",
                "neighbor_set_delete",
                "global_import_chain_set",
                "global_export_chain_set",
                "global_import_chain_clear",
                "global_export_chain_clear",
                "neighbor_import_chain_set",
                "neighbor_export_chain_set",
                "neighbor_import_chain_clear",
                "neighbor_export_chain_clear",
            ]
        );
    }

    #[test]
    fn metric_snapshot_decodes_one_packed_state_coherently() {
        for (phase_bits, expected_phase) in [
            (
                PHASE_PREFLIGHT,
                RuntimeConfigSettlementPhase::OwnedPreflight,
            ),
            (PHASE_MUTATING, RuntimeConfigSettlementPhase::Mutating),
            (
                PHASE_SETTLING,
                RuntimeConfigSettlementPhase::SettlingRollback,
            ),
        ] {
            let owned = SettlementMetricSnapshot::decode(TERMINAL_OWNED | phase_bits, true);
            assert_eq!(owned.phase, expected_phase);
            assert_eq!(owned.terminal, RuntimeConfigSettlementTerminal::Owned);
            assert_eq!(owned.fence_reason, None);
            assert!(owned.response_attached);

            let settled = SettlementMetricSnapshot::decode(TERMINAL_SETTLED | phase_bits, false);
            assert_eq!(settled.phase, expected_phase);
            assert_eq!(settled.terminal, RuntimeConfigSettlementTerminal::Settled);
            assert_eq!(settled.fence_reason, None);
            assert!(!settled.response_attached);

            for (reason_bits, expected_reason) in [
                (
                    AMBIGUITY_REASON_BUDGET,
                    RuntimeConfigFenceReason::BudgetExpired,
                ),
                (
                    AMBIGUITY_REASON_EXECUTOR,
                    RuntimeConfigFenceReason::ExecutorLost,
                ),
                (
                    FENCE_REASON_DIVERGENCE,
                    RuntimeConfigFenceReason::KnownDivergence,
                ),
                (
                    FENCE_REASON_PUBLICATION,
                    RuntimeConfigFenceReason::PublicationAmbiguous,
                ),
                (
                    FENCE_REASON_ACKNOWLEDGEMENT,
                    RuntimeConfigFenceReason::AcknowledgementLost,
                ),
                (
                    FENCE_REASON_OPERATOR,
                    RuntimeConfigFenceReason::OperatorForced,
                ),
            ] {
                let fenced = SettlementMetricSnapshot::decode(
                    TERMINAL_AMBIGUOUS | phase_bits | (reason_bits << REASON_SHIFT),
                    false,
                );
                assert_eq!(fenced.phase, expected_phase);
                assert_eq!(
                    fenced.terminal,
                    RuntimeConfigSettlementTerminal::RecoveryFenced
                );
                assert_eq!(fenced.fence_reason, Some(expected_reason));
                assert!(!fenced.response_attached);
            }
        }
    }

    #[test]
    fn collector_source_captures_state_and_attachment_exactly_once() {
        let source = include_str!("runtime_config_settlement.rs");
        let capture = source
            .split_once("fn capture(operation: &OperationInner) -> Self {")
            .unwrap()
            .1
            .split_once("fn decode(state: u8, response_attached: bool) -> Self {")
            .unwrap()
            .0;
        assert_eq!(capture.matches("operation.state.load(").count(), 1);
        assert_eq!(
            capture.matches("operation.response_attached.load(").count(),
            1
        );

        let collect = source
            .split_once("impl Collector for RuntimeConfigSettlementCollector {")
            .unwrap()
            .1
            .split_once("#[derive(Clone)]\npub struct RuntimeConfigSettlementWatchdog")
            .unwrap()
            .0;
        assert_eq!(
            collect
                .matches("SettlementMetricSnapshot::capture(&operation)")
                .count(),
            1
        );
        for forbidden in [
            "operation.state.load(",
            "operation.response_attached.load(",
            "operation.phase()",
            "operation.terminal()",
            "operation.fence_reason()",
            "GaugeVec::new(",
            "CounterVec::new(",
        ] {
            assert!(!collect.contains(forbidden), "collector used {forbidden}");
        }
    }

    #[tokio::test]
    async fn metrics_are_dynamic_single_tuple_and_idle_is_empty() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let registry = prometheus::Registry::new();
        watchdog.register_metrics(&registry);
        assert_eq!(encode_metric_families(&registry.gather()).len(), 0);
        let (first_operation, guard, _, _) = operation(&watchdog, false).await;
        let attached = encode_metric_families(&registry.gather());
        assert!(attached.contains("kind=\"apply\""));
        assert!(attached.contains("phase=\"owned_preflight\""));
        assert!(attached.contains("response_attached=\"attached\""));
        assert!(attached.contains("fence_reason=\"none\""));
        first_operation
            .inner
            .response_attached
            .store(false, Ordering::Release);
        first_operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
        let detached = encode_metric_families(&registry.gather());
        assert!(detached.contains("phase=\"mutating\""));
        assert!(detached.contains("response_attached=\"detached\""));
        assert!(!detached.contains("phase=\"owned_preflight\""));
        assert!(!detached.contains("response_attached=\"attached\""));
        assert!(first_operation.try_settle());
        assert_eq!(encode_metric_families(&registry.gather()).len(), 0);
        drop(guard);

        let (operation, guard, _, _) = operation(&watchdog, false).await;
        assert!(operation.fence_recovery(RuntimeConfigFenceReason::KnownDivergence));
        wait_for_propagation(&operation);
        let fenced = metrics(&watchdog);
        assert!(fenced.contains("fence_reason=\"known_divergence\""));
        assert!(fenced.contains("bgp_runtime_config_settlement_fail_stops_total"));
        assert_eq!(
            fenced
                .lines()
                .filter(|line| line.starts_with("bgp_runtime_config_settlement_active{"))
                .count(),
            1
        );
        assert_eq!(receiver.recv_timeout(Duration::from_secs(1)).unwrap(), 70);
        drop(guard);
    }

    #[tokio::test]
    async fn scrape_derives_elapsed_from_start_instant_while_wedged_phase_is_frozen() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_mins(30), Duration::from_secs(5));
        let registry = prometheus::Registry::new();
        watchdog.register_metrics(&registry);
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
        // The operation is now wedged: nothing below writes any phase or
        // metric. Only the scrape clock advances, and each scrape must derive
        // elapsed from the stored start instant at that moment.
        let scrape_elapsed_at = |advance: Duration| {
            watchdog.registry.scrape_clock_advance_nanos.store(
                u64::try_from(advance.as_nanos()).unwrap(),
                Ordering::Release,
            );
            let text = encode_metric_families(&registry.gather());
            assert!(
                text.contains(
                    "bgp_runtime_config_settlement_active{fence_reason=\"none\",\
                     kind=\"apply\",phase=\"mutating\",response_attached=\"attached\"} 1"
                ),
                "wedged owner must stay active in its frozen phase: {text}"
            );
            assert!(!text.contains("phase=\"owned_preflight\""));
            assert!(text.contains("bgp_runtime_config_settlement_fail_stops_total{"));
            assert!(!text.contains("fail_stops_total{fence_reason=\"budget_expired\""));
            text.lines()
                .find(|line| line.starts_with("bgp_runtime_config_settlement_elapsed_seconds{"))
                .unwrap()
                .rsplit_once(' ')
                .unwrap()
                .1
                .parse::<f64>()
                .unwrap()
        };
        let fifteen = scrape_elapsed_at(Duration::from_mins(15));
        assert!(
            (900.0..905.0).contains(&fifteen),
            "scrape 15 minutes into the wedge must read 15 minutes, got {fifteen}"
        );
        let sixteen = scrape_elapsed_at(Duration::from_mins(16));
        assert!(
            sixteen - fifteen >= 59.0,
            "elapsed must keep growing on a frozen phase: {fifteen} -> {sixteen}"
        );
        assert_eq!(operation.phase(), RuntimeConfigSettlementPhase::Mutating);
        assert!(operation.try_settle());
        drop(guard);
    }

    #[tokio::test]
    async fn concurrent_scrapes_each_return_one_coherent_tuple() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
        operation
            .inner
            .response_attached
            .store(false, Ordering::Release);
        let collector = Arc::new(RuntimeConfigSettlementCollector::new(Arc::clone(
            &watchdog.registry,
        )));
        let barrier = Arc::new(std::sync::Barrier::new(9));
        let scrapes = (0..8)
            .map(|_| {
                let collector = Arc::clone(&collector);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    encode_metric_families(&collector.collect())
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        for scrape in scrapes {
            let text = scrape.join().unwrap();
            for name in [
                "bgp_runtime_config_settlement_active{",
                "bgp_runtime_config_settlement_elapsed_seconds{",
                "bgp_runtime_config_settlement_budget_seconds{",
                "bgp_runtime_config_settlement_fail_stops_total{",
            ] {
                assert_eq!(
                    text.lines().filter(|line| line.starts_with(name)).count(),
                    1
                );
            }
            assert_eq!(text.matches("kind=\"apply\"").count(), 4);
            assert_eq!(text.matches("phase=\"mutating\"").count(), 4);
            assert_eq!(text.matches("response_attached=\"detached\"").count(), 4);
            assert_eq!(text.matches("fence_reason=\"none\"").count(), 4);
        }
        assert!(operation.try_settle());
        drop(guard);
    }

    #[tokio::test]
    #[should_panic(expected = "permits only one current operation")]
    async fn second_current_registration_is_an_invariant_failure() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let (_operation, _guard, _, _) = operation(&watchdog, false).await;
        let coordinator = RuntimeConfigCoordinator::new();
        let permit = coordinator.acquire().await.unwrap();
        let _ = watchdog.register_owned(
            RuntimeConfigOperationKind::Confirm,
            coordinator.clone(),
            permit,
            DaemonGate::new(),
            None,
            None,
            Arc::new(AtomicBool::new(false)),
        );
    }

    #[tokio::test]
    async fn warning_boundaries_fire_once_without_changing_deadline() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_mins(30), Duration::from_secs(5));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let deadline = operation.deadline();
        let start = operation.inner.registered_at;
        let events = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(
            WarningEvents {
                events: Arc::clone(&events),
                notify: None,
            },
            || {
                // Warm and re-register the callsite before checking output: sibling
                // tests may have first registered it without a subscriber.
                emit_due_warnings(&operation.inner, start + WARNING_ONE_MINUTE_REMAINING);
                tracing::callsite::rebuild_interest_cache();
                operation.inner.warning_bits.store(0, Ordering::Release);
                events.lock().unwrap().clear();

                emit_due_warnings(
                    &operation.inner,
                    (start + WARNING_HALF_BUDGET)
                        .checked_sub(Duration::from_nanos(1))
                        .unwrap(),
                );
                assert_eq!(operation.inner.warning_bits.load(Ordering::Acquire), 0);
                emit_due_warnings(&operation.inner, start + WARNING_HALF_BUDGET);
                emit_due_warnings(
                    &operation.inner,
                    start + WARNING_HALF_BUDGET + Duration::from_nanos(1),
                );
                assert_eq!(
                    operation.inner.warning_bits.load(Ordering::Acquire),
                    WARNING_HALF_BIT
                );
                emit_due_warnings(&operation.inner, start + WARNING_FIVE_MINUTES_REMAINING);
                emit_due_warnings(&operation.inner, start + WARNING_ONE_MINUTE_REMAINING);
                emit_due_warnings(&operation.inner, start + WARNING_ONE_MINUTE_REMAINING);
                assert_eq!(operation.inner.warning_bits.load(Ordering::Acquire), 0b111);
            },
        );
        assert_eq!(
            *events.lock().unwrap(),
            ["15_minutes", "5_minutes", "1_minute"]
        );
        assert_eq!(operation.deadline(), deadline);
        assert!(operation.try_settle());
        drop(guard);
    }

    #[tokio::test]
    async fn observer_emits_warning_for_owned_operation() {
        let (watchdog, _receiver) =
            isolated_test_watchdog(Duration::from_mins(30), Duration::from_secs(5));
        let (mut operation, mut guard, _, _) = operation(&watchdog, false).await;

        // Prepare an aged owned operation before starting any observer thread.
        watchdog.registry.current.store(None);
        drop(guard.inner.take());
        let inner = Arc::get_mut(&mut operation.inner).unwrap();
        inner.registered_at = Instant::now()
            .checked_sub(WARNING_HALF_BUDGET + Duration::from_secs(1))
            .unwrap();
        inner.deadline = inner.registered_at + OWNED_SETTLEMENT_BUDGET;
        inner.fatal_at_nanos.store(
            watchdog
                .registry
                .instant_nanos(inner.deadline + watchdog.registry.grace),
            Ordering::Release,
        );
        guard.inner = Some(Arc::clone(&operation.inner));
        watchdog
            .registry
            .current
            .store(Some(Arc::clone(&operation.inner)));

        let events = Arc::new(Mutex::new(Vec::new()));
        let (sender, receiver) = std::sync::mpsc::channel();
        let observer = {
            let registry = Arc::clone(&watchdog.registry);
            let inner = Arc::clone(&operation.inner);
            let events = Arc::clone(&events);
            thread::spawn(move || {
                tracing::subscriber::with_default(
                    WarningEvents {
                        events: Arc::clone(&events),
                        notify: None,
                    },
                    || {
                        // Ensure this callsite is enabled even if another test first
                        // registered it with no subscriber.
                        emit_due_warnings(&inner, Instant::now());
                        tracing::callsite::rebuild_interest_cache();
                    },
                );
                inner.warning_bits.store(0, Ordering::Release);
                events.lock().unwrap().clear();
                tracing::subscriber::with_default(
                    WarningEvents {
                        events,
                        notify: Some(sender),
                    },
                    || {
                        tracing::callsite::rebuild_interest_cache();
                        observer_loop(&registry);
                    },
                );
            })
        };
        let warning = receiver.recv_timeout(Duration::from_secs(1));
        watchdog.registry.stopping.store(true, Ordering::Release);
        observer.thread().unpark();
        observer.join().unwrap();
        assert_eq!(warning.unwrap(), "15_minutes");
        assert_eq!(*events.lock().unwrap(), ["15_minutes"]);
        assert!(operation.try_settle());
        drop(guard);
    }

    #[tokio::test]
    async fn phase_is_monotonic_and_deadline_is_fixed() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(1), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let deadline = operation.deadline();
        operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
        operation.advance_phase(RuntimeConfigSettlementPhase::OwnedPreflight);
        assert_eq!(
            operation.phase(),
            RuntimeConfigSettlementPhase::SettlingRollback
        );
        assert_eq!(operation.deadline(), deadline);
        assert!(operation.try_settle());
        operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
        assert_eq!(
            operation.phase(),
            RuntimeConfigSettlementPhase::SettlingRollback
        );
        drop(guard);
    }

    #[tokio::test]
    async fn terminal_transition_freezes_phase_against_concurrent_advance() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(1), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let advance = {
            let operation = operation.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
            })
        };
        let settle = {
            let operation = operation.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                operation.try_settle()
            })
        };
        barrier.wait();
        advance.join().unwrap();
        assert!(settle.join().unwrap());
        let frozen = operation.phase();
        operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
        assert_eq!(operation.phase(), frozen);
        drop(guard);
    }

    #[tokio::test]
    async fn recovery_fence_freezes_last_owned_phase() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        operation.advance_phase(RuntimeConfigSettlementPhase::Mutating);
        assert!(operation.fence_recovery(RuntimeConfigFenceReason::KnownDivergence));
        operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
        assert_eq!(operation.phase(), RuntimeConfigSettlementPhase::Mutating);
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
        drop(guard);
    }

    #[tokio::test]
    async fn sighup_recovery_context_is_monotonic_and_freezes_with_fence() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, _, _) =
            operation_with_kind(&watchdog, false, RuntimeConfigOperationKind::Sighup).await;
        assert_eq!(
            *operation.inner.sighup_recovery.lock().unwrap(),
            SighupRecoveryContext {
                reload_step: SIGHUP_RELOAD_STEP_NOT_RECORDED,
                accepted_effect: false,
            }
        );
        operation.mark_sighup_accepted_effect();
        operation.record_sighup_recovery_step("neighbors.reconcile");
        assert!(operation.fence_recovery(RuntimeConfigFenceReason::AcknowledgementLost));
        operation.record_sighup_recovery_step("config_bridge");
        operation.mark_sighup_accepted_effect();
        assert_eq!(
            *operation.inner.sighup_recovery.lock().unwrap(),
            SighupRecoveryContext {
                reload_step: "neighbors.reconcile",
                accepted_effect: true,
            }
        );
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
        drop(guard);
    }

    #[tokio::test]
    async fn sighup_recovery_context_freezes_false_before_any_accepted_effect() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, _, _) =
            operation_with_kind(&watchdog, false, RuntimeConfigOperationKind::Sighup).await;
        assert_eq!(
            *operation.inner.sighup_recovery.lock().unwrap(),
            SighupRecoveryContext {
                reload_step: SIGHUP_RELOAD_STEP_NOT_RECORDED,
                accepted_effect: false,
            }
        );
        operation.record_sighup_recovery_step("neighbors.reconcile");
        assert!(operation.fence_recovery(RuntimeConfigFenceReason::AcknowledgementLost));
        operation.record_sighup_recovery_step("config_bridge");
        operation.mark_sighup_accepted_effect();
        assert_eq!(
            *operation.inner.sighup_recovery.lock().unwrap(),
            SighupRecoveryContext {
                reload_step: "neighbors.reconcile",
                accepted_effect: false,
            }
        );
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
        drop(guard);
    }

    #[tokio::test]
    async fn non_sighup_recovery_context_remains_not_applicable() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        operation.mark_sighup_accepted_effect();
        operation.record_sighup_recovery_step("neighbors.reconcile");
        assert_eq!(
            *operation.inner.sighup_recovery.lock().unwrap(),
            SighupRecoveryContext {
                reload_step: SIGHUP_RELOAD_STEP_NOT_APPLICABLE,
                accepted_effect: false,
            }
        );
        assert!(operation.try_settle());
        drop(guard);
    }

    #[tokio::test]
    async fn settlement_releases_both_permits() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(1), Duration::from_secs(1));
        let (operation, guard, coordinator, admission) = operation(&watchdog, true).await;
        let coordinator_waiter = tokio::spawn({
            let coordinator = coordinator.clone();
            async move { coordinator.acquire().await }
        });
        let admission_waiter = tokio::spawn(admission.unwrap().acquire_owned());
        assert!(operation.try_settle());
        drop(guard);
        assert!(coordinator_waiter.await.unwrap().is_ok());
        assert!(admission_waiter.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn clean_settlement_freezes_preflight_phase() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(1), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        assert!(operation.try_settle());
        operation.advance_phase(RuntimeConfigSettlementPhase::SettlingRollback);
        assert_eq!(
            operation.phase(),
            RuntimeConfigSettlementPhase::OwnedPreflight
        );
        drop(guard);
    }

    #[tokio::test]
    async fn executor_loss_fences_before_resources_release() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, coordinator, admission) = operation(&watchdog, true).await;
        drop(guard);
        wait_for_propagation(&operation);
        assert_eq!(
            operation.terminal(),
            RuntimeConfigSettlementTerminal::RecoveryFenced
        );
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::ExecutorLost)
        );
        assert!(coordinator.is_closed());
        assert!(admission.unwrap().is_closed());
        assert!(!operation.try_settle());
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
    }

    #[tokio::test]
    async fn detected_ambiguity_closes_both_admission_resources() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, coordinator, admission) = operation(&watchdog, true).await;
        assert!(operation.fence_recovery(RuntimeConfigFenceReason::PublicationAmbiguous));
        wait_for_propagation(&operation);
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::PublicationAmbiguous)
        );
        assert!(coordinator.is_closed());
        assert!(admission.unwrap().is_closed());
        assert!(!operation.try_settle());
        let fatal_at = operation.inner.fatal_at_nanos.load(Ordering::Acquire);
        assert!(!operation.fence_recovery(RuntimeConfigFenceReason::ExecutorLost));
        assert_eq!(
            operation.inner.fatal_at_nanos.load(Ordering::Acquire),
            fatal_at,
            "a repeated fence must neither reset nor extend grace"
        );
        assert!(metrics(&watchdog).contains(
            "bgp_runtime_config_settlement_fail_stops_total{fence_reason=\"publication_ambiguous\",kind=\"apply\",phase=\"owned_preflight\",response_attached=\"attached\"} 1"
        ));
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
        drop(guard);
    }

    #[tokio::test]
    async fn blocked_propagation_and_locks_cannot_delay_fatal_clock() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, _, _) = operation(&watchdog, true).await;
        let idle_lock = watchdog.registry.idle_lock.lock().unwrap();
        let resource_lock = operation.inner.resources.lock().unwrap();
        assert!(operation.fence_recovery(RuntimeConfigFenceReason::KnownDivergence));
        let deadline = Instant::now() + Duration::from_secs(1);
        while !operation.inner.propagation_claimed.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "observer did not claim propagation"
            );
            thread::yield_now();
        }
        assert!(metrics(&watchdog).contains(
            "bgp_runtime_config_settlement_fail_stops_total{fence_reason=\"known_divergence\",kind=\"apply\",phase=\"owned_preflight\",response_attached=\"attached\"} 1"
        ));
        assert!(
            !operation
                .inner
                .propagation_completed
                .load(Ordering::Acquire)
        );
        assert_eq!(receiver.recv_timeout(Duration::from_secs(1)).unwrap(), 70);
        drop(resource_lock);
        drop(idle_lock);
        wait_for_propagation(&operation);
        drop(guard);
    }

    #[test]
    fn production_terminal_wrapper_is_an_exact_exit_only_boundary() {
        let source = include_str!("runtime_config_settlement.rs");
        let production = source.split_once("\n#[cfg(test)]\nmod tests").unwrap().0;
        let body = production
            .split_once("fn terminate_process() -> ! {")
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0;
        assert_eq!(
            body.trim(),
            "unsafe { libc::_exit(AMBIGUOUS_CONFIG_EXIT_STATUS) }"
        );
        for forbidden in [
            "lock", "alloc", "clone", "drop", "tracing", "metric", "write", "wait", "park",
            "sleep", "spawn", "dispatch", "panic", "unwrap",
        ] {
            assert!(
                !body.contains(forbidden),
                "terminal wrapper contains {forbidden}"
            );
        }
        assert!(production.contains("current: ArcSwapOption<OperationInner>"));
        assert_eq!(
            production
                .matches("run_terminal_action(&self.registry);")
                .count(),
            1
        );
        assert_eq!(
            production.matches("run_terminal_action(registry);").count(),
            1
        );
        let final_decision = production
            .rsplit_once("if now >= fatal_at {")
            .unwrap()
            .1
            .split_once("\n                }")
            .unwrap()
            .0;
        assert_eq!(final_decision.trim(), "run_terminal_action(registry);");
    }

    #[tokio::test]
    async fn wait_until_idle_returns_only_after_clean_settlement() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let waiter = {
            let watchdog = watchdog.clone();
            thread::spawn(move || watchdog.wait_until_idle())
        };
        thread::sleep(Duration::from_millis(10));
        assert!(!waiter.is_finished());
        assert!(operation.try_settle());
        drop(guard);
        waiter.join().unwrap();
    }

    #[tokio::test]
    async fn bounded_wait_returns_after_clean_settlement() {
        let (watchdog, receiver) =
            isolated_test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let waiter = {
            let watchdog = watchdog.clone();
            thread::spawn(move || watchdog.wait_until_idle_or_fail_stop())
        };
        thread::sleep(Duration::from_millis(10));
        assert!(!waiter.is_finished());
        assert!(operation.try_settle());
        drop(guard);
        waiter.join().unwrap();
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn bounded_wait_ignores_spurious_condvar_wake() {
        let (watchdog, receiver) =
            isolated_test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let waiter = {
            let watchdog = watchdog.clone();
            thread::spawn(move || watchdog.wait_until_idle_or_fail_stop())
        };
        thread::sleep(Duration::from_millis(10));
        watchdog.registry.wake.notify_all();
        thread::sleep(Duration::from_millis(10));
        assert!(!waiter.is_finished());
        assert!(receiver.try_recv().is_err());
        assert!(operation.try_settle());
        drop(guard);
        waiter.join().unwrap();
    }

    #[tokio::test]
    async fn bounded_wait_rechecks_the_settled_unregister_window() {
        let (watchdog, receiver) =
            isolated_test_watchdog(Duration::from_millis(20), Duration::from_millis(20));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        operation
            .inner
            .state
            .store(TERMINAL_SETTLED | PHASE_PREFLIGHT, Ordering::Release);
        let waiter = {
            let watchdog = watchdog.clone();
            thread::spawn(move || watchdog.wait_until_idle_or_fail_stop())
        };
        thread::sleep(Duration::from_millis(50));
        assert!(!waiter.is_finished());
        assert!(receiver.try_recv().is_err());
        watchdog.registry.current.store(None);
        waiter.join().unwrap();
        assert!(receiver.try_recv().is_err());
        drop(guard);
    }

    #[tokio::test]
    async fn settled_unregister_synchronizes_with_the_idle_predicate() {
        let (watchdog, receiver) =
            isolated_test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let idle = watchdog.registry.idle_lock.lock().unwrap();
        let settler = {
            let operation = operation.clone();
            thread::spawn(move || operation.try_settle())
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        while operation.terminal() != RuntimeConfigSettlementTerminal::Settled {
            assert!(
                Instant::now() < deadline,
                "settlement did not become visible"
            );
            thread::yield_now();
        }
        assert!(!settler.is_finished());
        assert!(watchdog.registry.current.load().is_some());
        drop(idle);
        assert!(settler.join().unwrap());
        assert!(watchdog.registry.current.load().is_none());
        assert!(receiver.try_recv().is_err());
        drop(guard);
    }

    #[tokio::test]
    async fn bounded_wait_uses_existing_fenced_fatal_boundary() {
        let (watchdog, receiver) =
            isolated_test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let waiter = {
            let watchdog = watchdog.clone();
            thread::spawn(move || watchdog.wait_until_idle_or_fail_stop())
        };
        assert!(operation.fence_recovery(RuntimeConfigFenceReason::KnownDivergence));
        assert_eq!(receiver.recv_timeout(Duration::from_secs(1)).unwrap(), 70);
        let terminal_observed_at = Instant::now();
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::KnownDivergence)
        );
        release_terminal_waiter(&watchdog, waiter);
        assert!(
            terminal_observed_at
                >= watchdog
                    .registry
                    .nanos_instant(operation.inner.fatal_at_nanos.load(Ordering::Acquire))
        );
        drop(guard);
    }

    #[tokio::test]
    async fn bounded_wait_fences_owned_timeout_then_fail_stops() {
        let (watchdog, receiver) =
            isolated_test_watchdog(Duration::from_millis(30), Duration::from_millis(20));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let waiter = {
            let watchdog = watchdog.clone();
            thread::spawn(move || watchdog.wait_until_idle_or_fail_stop())
        };
        assert_eq!(receiver.recv_timeout(Duration::from_secs(1)).unwrap(), 70);
        assert_eq!(
            operation.terminal(),
            RuntimeConfigSettlementTerminal::RecoveryFenced
        );
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::BudgetExpired)
        );
        release_terminal_waiter(&watchdog, waiter);
        drop(guard);
    }

    #[tokio::test]
    async fn shared_executor_outlives_rpc_cancellation_and_settles_cleanly() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let coordinator = RuntimeConfigCoordinator::new();
        let gate = DaemonGate::new();
        let (context, attachment) = OwnedRuntimeConfigRequestContext::unary();
        let (operation_tx, operation_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let executor = tokio::spawn({
            let watchdog = watchdog.clone();
            let coordinator = coordinator.clone();
            async move {
                watchdog
                    .execute_owned(
                        RuntimeConfigOperationKind::Sighup,
                        coordinator,
                        gate,
                        context.response_attached(),
                        move |operation| async move {
                            let _ = operation_tx.send(operation);
                            let _ = release_rx.await;
                            OwnedRuntimeConfigOutcome::<(), tonic::Status>::AcknowledgedAuthority(())
                        },
                    )
                    .await
            }
        });
        let operation = operation_rx.await.unwrap();
        assert!(operation.response_attached());
        executor.abort();
        let _ = executor.await;
        drop(attachment);
        assert!(!operation.response_attached());
        assert_eq!(operation.terminal(), RuntimeConfigSettlementTerminal::Owned);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), coordinator.acquire())
                .await
                .is_err(),
            "caller cancellation must not release coordinator ownership"
        );
        release_tx.send(()).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), coordinator.acquire())
                .await
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            operation.terminal(),
            RuntimeConfigSettlementTerminal::Settled
        );
    }

    #[tokio::test]
    async fn shared_executor_rejects_an_owner_that_registers_after_shutdown_began() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let coordinator = RuntimeConfigCoordinator::new();
        let gate = DaemonGate::new();
        gate.begin_shutdown();
        let body_ran = Arc::new(AtomicBool::new(false));
        let result = watchdog
            .execute_owned(
                RuntimeConfigOperationKind::PolicySet,
                coordinator.clone(),
                gate,
                Arc::new(AtomicBool::new(true)),
                {
                    let body_ran = Arc::clone(&body_ran);
                    move |_operation| async move {
                        body_ran.store(true, Ordering::SeqCst);
                        OwnedRuntimeConfigOutcome::<(), tonic::Status>::AcknowledgedAuthority(())
                    }
                },
            )
            .await;
        assert!(
            !body_ran.load(Ordering::SeqCst),
            "an owner registered after shutdown began must not run its body"
        );
        let status = result.expect_err("a late owner must be rejected");
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(status.message(), "runtime config coordinator is closed");
        assert!(!watchdog.has_owner(), "the late owner must settle at once");
        tokio::time::timeout(Duration::from_secs(1), coordinator.wait_until_drained())
            .await
            .expect("the late owner must release the coordinator permit");
    }

    #[tokio::test]
    async fn shared_executor_ambiguity_fences_queued_and_future_owners() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let coordinator = RuntimeConfigCoordinator::new();
        let gate = DaemonGate::new();
        let (context, _attachment) = OwnedRuntimeConfigRequestContext::unary();
        let (operation_tx, operation_rx) = tokio::sync::oneshot::channel();
        let (ambiguous_tx, ambiguous_rx) = tokio::sync::oneshot::channel();
        let executor = tokio::spawn({
            let watchdog = watchdog.clone();
            let coordinator = coordinator.clone();
            let gate = gate.clone();
            async move {
                watchdog
                    .execute_owned(
                        RuntimeConfigOperationKind::FibDelete,
                        coordinator,
                        gate,
                        context.response_attached(),
                        move |operation| async move {
                            let _ = operation_tx.send(operation);
                            let _ = ambiguous_rx.await;
                            OwnedRuntimeConfigOutcome::<(), tonic::Status>::Fenced {
                                error: tonic::Status::internal("typed recovery test outcome"),
                                reason: RuntimeConfigFenceReason::PublicationAmbiguous,
                            }
                        },
                    )
                    .await
            }
        });
        let operation = operation_rx.await.unwrap();
        let queued = tokio::spawn({
            let coordinator = coordinator.clone();
            async move { coordinator.acquire().await }
        });
        ambiguous_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while operation.terminal() == RuntimeConfigSettlementTerminal::Owned {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            operation.terminal(),
            RuntimeConfigSettlementTerminal::RecoveryFenced
        );
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::PublicationAmbiguous)
        );
        wait_for_propagation(&operation);
        assert!(gate.is_shutting_down());
        assert!(queued.await.unwrap().is_err());
        assert!(coordinator.acquire().await.is_err());
        assert!(
            !executor.is_finished(),
            "ambiguous outcome must never return"
        );
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
        executor.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn std_thread_deadline_ignores_paused_tokio_clock_and_detach() {
        let (watchdog, receiver) =
            test_watchdog(Duration::from_millis(40), Duration::from_millis(20));
        let coordinator = RuntimeConfigCoordinator::new();
        let permit = coordinator.acquire().await.unwrap();
        let context = OwnedRuntimeConfigRequestContext::detached();
        let (operation, guard) = watchdog.register_owned(
            RuntimeConfigOperationKind::Sighup,
            coordinator.clone(),
            permit,
            DaemonGate::new(),
            None,
            None,
            context.response_attached(),
        );
        assert!(!operation.response_attached());
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
        wait_for_propagation(&operation);
        assert!(coordinator.is_closed());
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::BudgetExpired)
        );
        drop(guard);
    }

    #[tokio::test]
    async fn many_settlements_leave_no_registrations_and_share_thread() {
        let (watchdog, _receiver) = test_watchdog(Duration::from_secs(5), Duration::from_secs(1));
        let start_deadline = Instant::now() + Duration::from_secs(5);
        let thread_id = loop {
            if let Some(thread) = watchdog.registry.fatal_thread.get() {
                break thread.id();
            }
            assert!(
                Instant::now() < start_deadline,
                "watchdog thread failed to start"
            );
            thread::yield_now();
        };
        for _ in 0..32 {
            let (operation, guard, _, _) = operation(&watchdog, false).await;
            assert!(operation.try_settle());
            drop(guard);
        }
        assert!(watchdog.registry.current.load().is_none());
        assert_eq!(
            watchdog.registry.fatal_thread.get().map(thread::Thread::id),
            Some(thread_id),
        );
    }

    #[tokio::test]
    async fn settlement_and_executor_loss_have_exactly_one_winner() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let settle = {
            let operation = operation.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                operation.try_settle()
            })
        };
        let lose = {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                drop(guard);
            })
        };
        barrier.wait();
        let settled = settle.join().unwrap();
        lose.join().unwrap();
        assert_eq!(
            settled,
            operation.terminal() == RuntimeConfigSettlementTerminal::Settled
        );
        if settled {
            assert!(receiver.recv_timeout(Duration::from_millis(50)).is_err());
        } else {
            assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
        }
    }

    #[tokio::test]
    async fn settlement_and_deadline_have_exactly_one_winner() {
        let (watchdog, receiver) =
            test_watchdog(Duration::from_millis(2), Duration::from_millis(20));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        thread::sleep(Duration::from_millis(2));
        let settled = operation.try_settle();
        assert_eq!(
            settled,
            operation.terminal() == RuntimeConfigSettlementTerminal::Settled
        );
        if settled {
            assert!(receiver.recv_timeout(Duration::from_millis(50)).is_err());
        } else {
            assert_eq!(
                operation.fence_reason(),
                Some(RuntimeConfigFenceReason::BudgetExpired)
            );
            assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
        }
        drop(guard);
    }

    #[tokio::test]
    async fn operator_forced_fence_takes_the_watchdog_fail_stop_path() {
        let old_deadline = Duration::from_secs(4);
        let grace = Duration::from_millis(20);
        let (watchdog, receiver) = test_watchdog(old_deadline, grace);
        assert!(!watchdog.force_fail_stop(), "no owner must be a no-op");
        assert_eq!(watchdog.owner_fence_reason(), None);
        assert!(receiver.recv_timeout(Duration::from_millis(50)).is_err());

        let (operation, guard, coordinator, _) = operation(&watchdog, false).await;
        let prearmed = operation.inner.fatal_at_nanos.load(Ordering::Acquire);
        let started = Instant::now();
        assert!(watchdog.force_fail_stop());
        assert!(
            !watchdog.force_fail_stop(),
            "a fenced owner is not fenced twice"
        );
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::OperatorForced)
        );
        assert_eq!(watchdog.owner_fence_reason(), Some("operator_forced"));
        assert!(operation.inner.fatal_at_nanos.load(Ordering::Acquire) < prearmed);
        assert!(
            !operation.try_settle(),
            "settlement after the fence must lose"
        );
        assert_eq!(receiver.recv_timeout(Duration::from_secs(1)).unwrap(), 70);
        assert!(started.elapsed() < old_deadline);
        // The owner is retained through the fail-stop: the coordinator stays
        // closed and held, exactly as at budget expiry. `propagate_fence`
        // closes it on the observer thread while the exit-70 publication
        // above happens on the fatal clock, so receiving 70 orders nothing
        // against the close. Wait for propagation first, as the
        // budget-expiry sibling does: without it the acquire would park
        // forever on the permit the fenced owner retains instead of failing.
        assert!(watchdog.has_owner());
        wait_for_propagation(&operation);
        assert!(coordinator.acquire().await.is_err());
        assert!(
            metrics(&watchdog).contains(
                "bgp_runtime_config_settlement_fail_stops_total{fence_reason=\"operator_forced\",kind=\"apply\",phase=\"owned_preflight\",response_attached=\"attached\"} 1"
            )
        );
        drop(guard);
    }

    #[tokio::test]
    async fn settlement_and_operator_forced_fence_have_exactly_one_winner() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let settle = {
            let operation = operation.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                operation.try_settle()
            })
        };
        let force = {
            let watchdog = watchdog.0.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                watchdog.force_fail_stop()
            })
        };
        barrier.wait();
        let settled = settle.join().unwrap();
        let forced = force.join().unwrap();
        assert_ne!(
            settled, forced,
            "exactly one side wins the terminal transition"
        );
        assert_eq!(
            settled,
            operation.terminal() == RuntimeConfigSettlementTerminal::Settled
        );
        if settled {
            assert_eq!(operation.fence_reason(), None);
            assert!(receiver.recv_timeout(Duration::from_millis(50)).is_err());
            drop(guard);
        } else {
            assert_eq!(
                operation.fence_reason(),
                Some(RuntimeConfigFenceReason::OperatorForced)
            );
            assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 70);
            drop(guard);
        }
    }

    #[tokio::test]
    async fn executor_loss_shortens_prearmed_fatal_deadline() {
        let old_deadline = Duration::from_secs(4);
        let grace = Duration::from_millis(20);
        let (watchdog, receiver) = test_watchdog(old_deadline, grace);
        let (operation, guard, _, _) = operation(&watchdog, false).await;
        let prearmed = operation.inner.fatal_at_nanos.load(Ordering::Acquire);
        assert_eq!(
            watchdog.registry.nanos_instant(prearmed),
            operation.deadline() + grace
        );
        let started = Instant::now();
        drop(guard);
        let shortened = operation.inner.fatal_at_nanos.load(Ordering::Acquire);
        assert!(shortened < prearmed);
        assert_eq!(receiver.recv_timeout(Duration::from_secs(1)).unwrap(), 70);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= grace,
            "executor loss fired before grace: {elapsed:?}"
        );
        assert!(elapsed < old_deadline);
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::ExecutorLost)
        );
        // What coordinated shutdown reports when a signal arrives after some
        // other cause already fenced the owner.
        assert_eq!(watchdog.owner_fence_reason(), Some("executor_lost"));
    }

    #[test]
    fn debug_settlement_control_source_inventory_is_closed_and_ordered() {
        let runtime = include_str!("runtime_config_settlement.rs");
        let server = include_str!("server.rs");
        let controller = include_str!("../../../src/config_transaction_control.rs");
        let persister = include_str!("../../../src/config_persister.rs");
        let environment = ["RUSTBGPD_TEST_SETTLEMENT_", "CONTROL_DIR"].concat();
        assert_eq!(
            [runtime, server, controller, persister]
                .iter()
                .map(|source| source.matches(&environment).count())
                .sum::<usize>(),
            1
        );
        assert!(runtime.contains("settlement_test_control::duration_override()"));
        let ordered = |source: &str, needles: &[&str]| {
            let mut remainder = source;
            for needle in needles {
                remainder = remainder.split_once(needle).unwrap().1;
            }
        };
        ordered(
            controller
                .split_once("commit_candidate_snapshot_locked")
                .unwrap()
                .1,
            &[
                "progress.begin_mutation();",
                "Checkpoint::TransactionAfterBeginMutation",
                "stage_preloaded_config_snapshot(",
            ],
        );
        ordered(
            server
                .split_once("dispatch_owned_catalog_mutation")
                .unwrap()
                .1,
            &[
                "peer_mgr_tx.send(command)",
                "Checkpoint::CatalogActorCommandAccepted",
                "timeout(timeout, reply_rx)",
            ],
        );
        ordered(
            persister
                .split_once("ReplaceConfigAck(new_config, ack)")
                .unwrap()
                .1,
            &[
                "Checkpoint::ReplaceBeforePublish",
                "p.replace_ack(new_config)",
                "if !drop_ack",
            ],
        );
        ordered(
            persister.split_once("fn replace_ack(").unwrap().1,
            &[
                "self.discard_staged()",
                "let result = self.persist(new_config);",
            ],
        );
        ordered(
            persister
                .split_once("ConfigMutation::CommitStagedConfig(")
                .unwrap()
                .1,
            &[
                "Checkpoint::StagedCommitBeforePublish",
                "p.commit_staged(",
                "if !drop_ack",
            ],
        );
        ordered(
            persister
                .split_once("StageConfigAck(new_config, ack)")
                .unwrap()
                .1,
            &["Checkpoint::StageBeforeAck", "p.stage(new_config)"],
        );
    }

    #[test]
    fn pre_effect_deadline_margin_scales_with_the_budget() {
        let registered_at = Instant::now();
        for (budget, margin) in [
            (Duration::from_millis(250), Duration::from_millis(25)),
            (Duration::from_mins(30), Duration::from_secs(30)),
        ] {
            let deadline = registered_at + budget;
            let pre_effect = pre_effect_deadline(registered_at, deadline);
            let (registered_at, deadline) = (
                tokio::time::Instant::from_std(registered_at),
                tokio::time::Instant::from_std(deadline),
            );
            assert!(
                registered_at <= pre_effect && pre_effect < deadline,
                "{budget:?}"
            );
            assert_eq!(deadline - pre_effect, margin, "{budget:?}");
        }
        // A zero budget leaves no margin and no earlier deadline.
        assert_eq!(
            pre_effect_deadline(registered_at, registered_at),
            tokio::time::Instant::from_std(registered_at)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn late_clean_outcomes_never_return_after_a_recovery_fence() {
        for published in [false, true] {
            let (watchdog, receiver) =
                test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
            let coordinator = RuntimeConfigCoordinator::new();
            let gate = DaemonGate::new();
            let (operation_tx, operation_rx) = tokio::sync::oneshot::channel();
            let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            let task = tokio::spawn({
                let watchdog = watchdog.clone();
                async move {
                    let result: Result<(), tonic::Status> = watchdog
                        .execute_owned(
                            RuntimeConfigOperationKind::Apply,
                            coordinator,
                            gate,
                            Arc::new(AtomicBool::new(true)),
                            move |operation| async move {
                                let _ = operation_tx.send(operation);
                                let _ = release_rx.await;
                                if published {
                                    OwnedRuntimeConfigOutcome::PublishedDurable(())
                                } else {
                                    OwnedRuntimeConfigOutcome::CleanNoEffect(Ok(()))
                                }
                            },
                        )
                        .await;
                    let _ = result_tx.send(result);
                }
            });
            let operation = operation_rx.await.unwrap();
            assert!(watchdog.force_fail_stop());
            release_tx.send(()).unwrap();
            wait_for_propagation(&operation);
            assert_eq!(
                operation.terminal(),
                RuntimeConfigSettlementTerminal::RecoveryFenced
            );
            assert_eq!(
                operation.fence_reason(),
                Some(RuntimeConfigFenceReason::OperatorForced)
            );
            assert!(
                tokio::time::timeout(Duration::from_secs(10), &mut result_rx)
                    .await
                    .is_err(),
                "a fenced clean outcome must park instead of returning"
            );
            assert_eq!(receiver.recv_timeout(Duration::from_secs(10)).unwrap(), 70);
            task.abort();
            let _ = task.await;
            drop(watchdog);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn executor_panic_fences_and_leaves_the_call_pending() {
        let (watchdog, receiver) = test_watchdog(Duration::from_secs(5), Duration::from_millis(20));
        let coordinator = RuntimeConfigCoordinator::new();
        let gate = DaemonGate::new();
        let (operation_tx, operation_rx) = tokio::sync::oneshot::channel();
        let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn({
            let watchdog = watchdog.clone();
            async move {
                let result: Result<(), tonic::Status> = watchdog
                    .execute_owned(
                        RuntimeConfigOperationKind::Apply,
                        coordinator,
                        gate,
                        Arc::new(AtomicBool::new(true)),
                        move |operation| async move {
                            let _ = operation_tx.send(operation);
                            assert!(!std::hint::black_box(true), "executor body panic");
                            OwnedRuntimeConfigOutcome::<(), tonic::Status>::CleanNoEffect(Ok(()))
                        },
                    )
                    .await;
                let _ = result_tx.send(result);
            }
        });
        let operation = operation_rx.await.unwrap();
        wait_for_propagation(&operation);
        assert_eq!(
            operation.terminal(),
            RuntimeConfigSettlementTerminal::RecoveryFenced
        );
        assert_eq!(
            operation.fence_reason(),
            Some(RuntimeConfigFenceReason::ExecutorLost)
        );
        assert_eq!(receiver.recv_timeout(Duration::from_secs(10)).unwrap(), 70);
        assert!(
            tokio::time::timeout(Duration::from_secs(10), &mut result_rx)
                .await
                .is_err(),
            "a fenced call must stay pending instead of returning"
        );
        task.abort();
        let _ = task.await;
        drop(watchdog);
    }
}
