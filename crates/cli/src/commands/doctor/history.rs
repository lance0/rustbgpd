//! Config history can be on a different mount from the state journal. Never
//! inspect the contents of a history file: it can contain credentials.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::Duration;

use crate::commands::config::shell_word;
use crate::proto::config_service_client::ConfigServiceClient;
use crate::proto::{ConfigHistoryEntry, ListConfigHistoryRequest};

use super::{
    Check, CheckStatus, Connection, FreshnessReference, last_persist_marker, rpc_with_timeout,
};

pub(super) async fn checks(
    connection: &Connection,
    state_dir: &Path,
    daemon_uid: u32,
    read_budget: Duration,
) -> Vec<Check> {
    let dir = state_dir.join("config-history");
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return Vec::new();
    };
    let stats = meta
        .is_dir()
        .then(|| nix::sys::statvfs::statvfs(&dir).ok())
        .flatten();
    let read_only = stats
        .as_ref()
        .is_some_and(|fs| fs.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY));
    let mut checks = Vec::new();
    if let Some(check) = writable_check(&dir, &meta, read_only, daemon_uid) {
        checks.push(check);
    }
    if !meta.is_dir() || meta.uid() != daemon_uid {
        return checks;
    }
    if let Some(fs) = stats {
        // Match df and state_dir.disk. UID 0 in a container need not be able
        // to spend the filesystem's reserved blocks.
        let full =
            fs.blocks_available() == 0 && super::filesystem_id(state_dir) != Some(meta.dev());
        if let Some(check) = disk_check(&dir, full, fs.files() > 0 && fs.files_available() == 0) {
            checks.push(check);
        }
    }
    if !fs::symlink_metadata(state_dir.join(super::LAST_PERSIST_FILE))
        .is_ok_and(|meta| meta.is_file() && meta.uid() == daemon_uid)
    {
        return checks;
    }
    let Some(marker) = last_persist_marker(state_dir) else {
        return checks;
    };
    let mut client =
        ConfigServiceClient::with_interceptor(connection.channel(), connection.interceptor());
    match rpc_with_timeout(
        "ListConfigHistory",
        read_budget,
        client.list_config_history(ListConfigHistoryRequest {}),
    )
    .await
    {
        Ok(response) => {
            if let Some(check) = age_check(marker, response.get_ref().entries.first()) {
                checks.push(check);
            }
        }
        Err(e) if e.code() == tonic::Code::Unimplemented || !checks.is_empty() => {}
        Err(e) => checks.push(super::collection_check(
            "config_history",
            "ListConfigHistory",
            false,
            "age of the latest config history entry",
            &e,
        )),
    }
    checks
}

fn writable_check(dir: &Path, meta: &fs::Metadata, read_only: bool, uid: u32) -> Option<Check> {
    // The writer opens with O_RDONLY and O_NOFOLLOW, checks ownership and sets
    // mode 0700. A different mode prevents listing until the next write repairs
    // it. Without owner read, only root can open the directory to do so.
    let mode = meta.mode() & 0o7777;
    let (status, issue) = if !meta.is_dir() || meta.uid() != uid {
        (
            CheckStatus::Fail,
            format!("requires a directory owned by daemon uid {uid}, not a symlink"),
        )
    } else if read_only {
        (
            CheckStatus::Fail,
            "read-only mount prevents recording changes".into(),
        )
    } else if mode & 0o400 == 0 && uid != 0 {
        (
            CheckStatus::Fail,
            format!(
                "mode {mode:04o} lacks owner read, so the daemon cannot record changes or repair it; set 0700"
            ),
        )
    } else if mode != 0o700 {
        (
            CheckStatus::Warn,
            format!("mode {mode:04o}, history reads require 0700"),
        )
    } else {
        return None;
    };
    Some(Check {
        name: "config_history.writable".into(),
        status,
        detail: format!(
            "config history: {issue}; inspect `ls -ld {}`",
            shell_word(&dir.to_string_lossy())
        ),
    })
}

fn disk_check(dir: &Path, full: bool, no_inodes: bool) -> Option<Check> {
    let (resource, flag) = if full {
        ("blocks", "-h")
    } else if no_inodes {
        ("inodes", "-i")
    } else {
        return None;
    };
    Some(Check {
        name: "config_history.disk".into(),
        status: CheckStatus::Fail,
        detail: format!(
            "config history has no available {resource}; changes can succeed without a rollback copy; inspect `df {flag} {}`",
            shell_word(&dir.to_string_lossy())
        ),
    })
}

fn age_check(marker: FreshnessReference, newest: Option<&ConfigHistoryEntry>) -> Option<Check> {
    let persisted = match marker {
        FreshnessReference::Seconds(seconds) => seconds,
        FreshnessReference::Exact(time) => time.as_secs(),
    };
    let (status, observation) = match newest {
        None => (CheckStatus::Warn, "no retained rows".into()),
        Some(row) if row.sha256.is_empty() => (CheckStatus::Warn, "newest row unreadable".into()),
        Some(row) if row.timestamp_unix_seconds < persisted => {
            // A successful duplicate does not advance the row. The raw config
            // mtime and a redacted effective dump cannot prove a missing write.
            (
                CheckStatus::Ok,
                format!(
                    "newest row (unix {}) predates the accepted file mtime (unix {persisted}); identical loads can reuse a row",
                    row.timestamp_unix_seconds
                ),
            )
        }
        Some(_) => return None,
    };
    Some(Check {
        name: "config_history.current".into(),
        status,
        detail: format!(
            "config history: {observation}; check `rbgp config history` before rollback"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    #[test]
    fn writer_requires_a_private_directory_on_a_writable_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        let meta = dir.metadata().unwrap();
        let uid = meta.uid();
        assert!(writable_check(dir, &meta, false, uid).is_none());
        assert_eq!(
            writable_check(dir, &meta, true, uid).unwrap().status,
            CheckStatus::Fail
        );
        assert_eq!(
            writable_check(dir, &meta, false, uid ^ 1).unwrap().status,
            CheckStatus::Fail
        );
        let link = dir.join("config-history");
        symlink(dir, &link).unwrap();
        assert_eq!(
            writable_check(&link, &link.symlink_metadata().unwrap(), false, uid)
                .unwrap()
                .status,
            CheckStatus::Fail
        );
        fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            writable_check(dir, &dir.metadata().unwrap(), false, uid)
                .unwrap()
                .status,
            CheckStatus::Warn
        );
    }

    #[test]
    fn a_directory_without_owner_read_fails_unless_the_daemon_is_root() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let status = |mode, uid| {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
            let check = writable_check(dir, &dir.metadata().unwrap(), false, uid).unwrap();
            assert!(check.detail.contains(&format!("mode {mode:04o}")));
            check.status
        };
        let uid = dir.metadata().unwrap().uid();
        if uid == 0 {
            // Root bypasses the mode, so the writer still repairs it.
            assert_eq!(status(0o300, uid), CheckStatus::Warn);
            return;
        }
        for mode in [0o000, 0o300, 0o377] {
            assert_eq!(status(mode, uid), CheckStatus::Fail, "{mode:04o}");
        }
        for mode in [0o400, 0o500, 0o755] {
            assert_eq!(status(mode, uid), CheckStatus::Warn, "{mode:04o}");
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn history_mount_exhaustion_names_the_resource() {
        let dir = Path::new("/state dir/config-history");
        assert!(disk_check(dir, false, false).is_none());
        for (full, flag) in [(true, "-h"), (false, "-i")] {
            let row = disk_check(dir, full, !full).unwrap();
            assert_eq!(row.status, CheckStatus::Fail);
            assert!(
                row.detail
                    .contains(&format!("df {flag} '/state dir/config-history'"))
            );
        }
    }

    #[test]
    fn an_older_row_can_be_deduplicated_but_a_missing_row_is_not_a_backup() {
        let mut entry = ConfigHistoryEntry {
            timestamp_unix_seconds: 200,
            sha256: "a".repeat(64),
            ..Default::default()
        };
        let check = |mtime, row| age_check(FreshnessReference::Seconds(mtime), row);
        assert!(check(200, Some(&entry)).is_none());
        let older = check(201, Some(&entry)).unwrap();
        assert_eq!(older.status, CheckStatus::Ok);
        assert!(older.detail.contains("predates") && older.detail.contains("rbgp config history"));
        assert_eq!(check(200, None).unwrap().status, CheckStatus::Warn);
        entry.sha256.clear();
        assert_eq!(
            age_check(FreshnessReference::Seconds(200), Some(&entry))
                .unwrap()
                .status,
            CheckStatus::Warn
        );
    }
}
