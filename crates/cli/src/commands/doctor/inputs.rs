//! Compare the daemon's own load times with metadata, never file contents.

use std::path::Path;

use super::{Check, CheckStatus, config_value, open_daemon_path, parse_metric_labels, redact_text};

const DAY: u64 = 86_400;

pub(super) fn checks(proc_dir: &Path, document: &toml::Value, metrics: &str) -> Vec<Check> {
    let files = config_value(document, &["policy", "rpol_files"]).and_then(toml::Value::as_array);
    let datasets = config_value(document, &["policy", "datasets"]).and_then(toml::Value::as_table);
    if files.is_none_or(Vec::is_empty) && datasets.is_none_or(toml::Table::is_empty) {
        return Vec::new();
    }
    let mut checks = Vec::new();
    for line in metrics.lines() {
        if let Some(loaded) = line.strip_prefix("bgp_policy_generation_loaded_timestamp_seconds ")
            && let Ok(loaded @ 1..) = loaded.parse()
        {
            for (index, file) in files.into_iter().flatten().enumerate() {
                if let Some(path) = file.as_str()
                    && let Some(check) = file_check(proc_dir, path, loaded, || {
                        format!("policy.rpol_files[{index}]")
                    })
                {
                    checks.push(check);
                }
            }
        } else if let Some((labels, loaded)) = line
            .strip_prefix("bgp_policy_dataset_loaded_timestamp_seconds{")
            .and_then(|row| row.rsplit_once("} "))
            && let Ok(loaded @ 1..) = loaded.parse()
            && let Some(name) =
                parse_metric_labels(labels).and_then(|mut labels| labels.remove("dataset"))
            && let Some(path) = datasets
                .and_then(|rows| rows.get(&name))
                .and_then(|row| row.get("path"))
                .and_then(toml::Value::as_str)
            && let Some(check) = file_check(proc_dir, path, loaded, || {
                format!("policy.datasets.{}", redact_text(&name))
            })
        {
            checks.push(check);
        }
    }
    checks
}

fn file_check(
    proc_dir: &Path,
    path: &str,
    loaded: u64,
    name: impl FnOnce() -> String,
) -> Option<Check> {
    let path = Path::new(path);
    // A relative path in an older dump is relative to the config, not cwd.
    if !path.is_absolute() {
        return None;
    }
    let (status, observation) = match open_daemon_path(proc_dir, path) {
        Ok(file) => {
            let meta = file.metadata().ok()?;
            if meta.is_file() {
                let modified = meta
                    .modified()
                    .ok()?
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()?
                    .as_secs();
                if modified.abs_diff(loaded) <= DAY {
                    return None;
                }
                let order = if modified < loaded { "before" } else { "after" };
                (
                    CheckStatus::Ok,
                    format!(
                        "mtime is more than a day {order} load (mtime {modified}, load {loaded}); verify the publisher's last success"
                    ),
                )
            } else {
                (CheckStatus::Warn, "not a regular file".into())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (CheckStatus::Warn, "file missing since load".into())
        }
        Err(_) => return None,
    };
    let name = name();
    Some(Check {
        detail: format!(
            "{name} {}: {observation}; inspect the active generation with `rbgp policy stats --direction both`",
            redact_text(&path.display().to_string())
        ),
        name,
        status,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn each_input_uses_its_own_load_and_an_old_file_is_not_a_failed_job() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot");
        let file = std::fs::File::create(&path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(100_000))
            .unwrap();
        let document = toml::toml! {
            [policy]
            rpol_files = [(path.to_str().unwrap())]
            [policy.datasets.members]
            path = (path.to_str().unwrap())
        }
        .into();
        let inspect = |policy, dataset| {
            checks(
                Path::new("/proc/self"),
                &document,
                &format!(
                    "bgp_policy_generation_loaded_timestamp_seconds {policy}\nbgp_policy_dataset_loaded_timestamp_seconds{{dataset=\"members\"}} {dataset}"
                ),
            )
        };
        assert!(inspect(186_400, 100_000).is_empty());
        let old = inspect(100_000, 186_401);
        assert_eq!(old[0].name, "policy.datasets.members");
        assert_eq!(old[0].status, CheckStatus::Ok);
        assert!(old[0].detail.contains("before load"));
        let changed = inspect(1, 100_000);
        assert_eq!(changed[0].name, "policy.rpol_files[0]");
        assert!(changed[0].detail.contains("after load"));
        std::fs::remove_file(path).unwrap();
        let absent = inspect(100_000, 100_000);
        assert_eq!(absent.len(), 2);
        assert!(
            absent
                .iter()
                .all(|c| c.status == CheckStatus::Warn && c.detail.contains("missing"))
        );
    }
}
