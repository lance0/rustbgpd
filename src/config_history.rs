//! Bounded on-disk history of recorded config snapshots (Junos-style `rollback N`).
//!
//! [`crate::config_persister`] records each canonical, validated accepted
//! snapshot here on a best-effort basis after durable mutations, at boot, and
//! after successful SIGHUP refreshes. New v2 JSON entries retain normalized
//! TOML plus an integrity manifest for the accepted external-source roster;
//! they hash but do not archive referenced `.rpol` or dataset bytes.
//!
//! Payloads (v2/v4) and bounded metadata-only rows (v3/v5) share one chronology.
//! Retired TOML is ignored and retained.

#![deny(unsafe_code)]

pub(crate) mod v2;
pub(crate) mod v3;

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use crate::config::AcceptedConfigSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryStatus {
    Recorded,
    MetadataOnly,
    Unreadable,
}

#[derive(Debug, Clone)]
pub struct MixedHistoryEntry {
    pub index: usize,
    pub timestamp_unix_seconds: u64,
    pub sha256: Option<String>,
    pub source_sha256: Option<String>,
    pub status: HistoryStatus,
    pub summary: String,
    pub normalized_toml_bytes: Option<u64>,
    pub metadata_only_reason: Option<String>,
    pub principal: Option<String>,
    row: v2::StoredRow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordOutcome {
    Recorded { evicted: usize },
    Deduplicated { evicted: usize },
}

const MAX_HISTORY_PRINCIPAL: usize = 4096;

fn valid_principal(version: u32, legacy: u32, attributed: u32, principal: Option<&str>) -> bool {
    match principal {
        None => version == legacy,
        Some(name) => version == attributed && name.len() <= MAX_HISTORY_PRINCIPAL,
    }
}

#[cfg(test)]
pub fn record_accepted(dir: &Path, snapshot: &AcceptedConfigSnapshot) -> io::Result<RecordOutcome> {
    record_accepted_at(dir, None, snapshot, None)
}

pub(crate) fn record_accepted_at(
    dir: &Path,
    parent: Option<&std::fs::File>,
    snapshot: &AcceptedConfigSnapshot,
    principal: Option<&str>,
) -> io::Result<RecordOutcome> {
    v2::record_snapshot(dir, parent, snapshot, principal).map(|(recorded, evicted)| {
        if recorded {
            RecordOutcome::Recorded { evicted }
        } else {
            RecordOutcome::Deduplicated { evicted }
        }
    })
}

pub(crate) fn stored_manifest(snapshot: &AcceptedConfigSnapshot) -> v2::Manifest {
    let manifest = snapshot.source_manifest();
    v2::Manifest {
        toml_sha256: manifest.toml_sha256,
        rpol_units: manifest
            .rpol_units
            .iter()
            .map(|unit| v2::RpolUnit {
                modules: unit
                    .modules
                    .iter()
                    .map(|module| v2::RpolModule {
                        path: v2::LosslessPath(
                            crate::config::source_provenance::lossless_path_bytes(&module.path).1,
                        ),
                        length: module.length,
                        sha256: module.sha256,
                        imports: module.imports.clone(),
                    })
                    .collect(),
            })
            .collect(),
        datasets: manifest
            .datasets
            .iter()
            .map(|dataset| v2::Dataset {
                name: dataset.name.clone(),
                kind: match dataset.kind {
                    rustbgpd_policy::datasets::DatasetKind::Prefix => v2::DatasetKind::Prefix,
                    rustbgpd_policy::datasets::DatasetKind::Asn => v2::DatasetKind::Asn,
                    rustbgpd_policy::datasets::DatasetKind::Community => v2::DatasetKind::Community,
                },
                path: v2::LosslessPath(
                    crate::config::source_provenance::lossless_path_bytes(&dataset.path).1,
                ),
                length: dataset.length,
                sha256: dataset.sha256,
            })
            .collect(),
    }
}

#[cfg(test)]
pub fn list_mixed(dir: &Path) -> io::Result<Vec<MixedHistoryEntry>> {
    list_mixed_at(dir, None)
}

pub(crate) fn list_mixed_at(
    dir: &Path,
    parent: Option<&std::fs::File>,
) -> io::Result<Vec<MixedHistoryEntry>> {
    v2::scan_mixed_at(dir, parent).map(|rows| {
        rows.into_iter()
            .map(|mut row| MixedHistoryEntry {
                principal: row.principal.take(),
                index: row.index,
                timestamp_unix_seconds: row.timestamp_unix_seconds,
                sha256: row.verified_sha256.map(|digest| v2::encode_hex(&digest)),
                source_sha256: row
                    .verified_source_sha256
                    .map(|digest| v2::encode_hex(&digest)),
                status: match row.status {
                    v2::StoredStatus::Recorded => HistoryStatus::Recorded,
                    v2::StoredStatus::MetadataOnly => HistoryStatus::MetadataOnly,
                    v2::StoredStatus::Unreadable => HistoryStatus::Unreadable,
                },
                normalized_toml_bytes: row.normalized_toml_bytes,
                metadata_only_reason: row.metadata_only_reason.clone(),
                summary: row
                    .redacted_summary
                    .clone()
                    .unwrap_or_else(|| "(unreadable config history entry)".to_string()),
                row,
            })
            .collect()
    })
}

pub(crate) enum RollbackPayload {
    V2 {
        normalized_toml: String,
        manifest: v2::Manifest,
        source_sha256: [u8; 32],
    },
}

/// Reopen the exact row captured by [`list_mixed_at`]. The v2 codec verifies the
/// pinned identity, envelope, TOML digest, manifest, and source digest before
/// returning this payload.
#[cfg(test)]
pub(crate) fn read_mixed_rollback(
    dir: &Path,
    entry: &MixedHistoryEntry,
) -> io::Result<RollbackPayload> {
    read_mixed_rollback_at(dir, None, entry)
}

pub(crate) fn read_mixed_rollback_at(
    dir: &Path,
    parent: Option<&std::fs::File>,
    entry: &MixedHistoryEntry,
) -> io::Result<RollbackPayload> {
    if entry.status == HistoryStatus::MetadataOnly {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metadata-only history has no rollback payload",
        ));
    }
    match v2::read_mixed_at(dir, parent, &entry.row)? {
        v2::StoredPayload::V2(envelope) => Ok(RollbackPayload::V2 {
            normalized_toml: envelope.normalized_toml,
            manifest: envelope.manifest,
            source_sha256: envelope.source_sha256,
        }),
        v2::StoredPayload::V3(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metadata-only history has no rollback payload",
        )),
    }
}

pub(crate) fn verify_retained_snapshot(
    snapshot: &AcceptedConfigSnapshot,
    normalized_toml: &str,
    manifest: &v2::Manifest,
    source_sha256: [u8; 32],
) -> Result<(), String> {
    if snapshot.normalized_toml().as_bytes() != normalized_toml.as_bytes() {
        return Err("normalized TOML does not match the retained history snapshot".to_string());
    }
    verify_retained_sources(snapshot, manifest)?;
    if snapshot.source_manifest().toml_sha256 != manifest.toml_sha256
        || snapshot.source_sha256() != source_sha256
    {
        return Err(
            "external-source digest does not match the retained history snapshot".to_string(),
        );
    }
    Ok(())
}

/// Only the policy files and datasets of `snapshot`. A digest vouches for its
/// TOML if an undo wrote it. A transaction cannot change these files, so the
/// manifest of the prior config holds for that config too.
pub(crate) fn verify_retained_sources(
    snapshot: &AcceptedConfigSnapshot,
    manifest: &v2::Manifest,
) -> Result<(), String> {
    let loaded = stored_manifest(snapshot);
    if loaded.rpol_units == manifest.rpol_units && loaded.datasets == manifest.datasets {
        return Ok(());
    }
    let stored: HashSet<_> = sources(manifest).collect();
    let paths: HashSet<_> = stored.iter().map(|(path, ..)| *path).collect();
    // Name an edited file rather than one that its new text imports.
    let changed = sources(&loaded)
        .filter(|source| !stored.contains(source))
        .min_by_key(|(path, ..)| !paths.contains(path));
    let changed = if let Some((path, ..)) = changed {
        let path = String::from_utf8_lossy(path);
        format!("{path:?} is the first file that differs")
    } else {
        "the list of policy or dataset files differs".to_string()
    };
    Err(format!(
        "external-source manifest does not match the retained history snapshot: {changed}"
    ))
}

/// Every policy module and dataset of `manifest`. The import indexes are left
/// out: an edit of one module can move those of another.
fn sources(manifest: &v2::Manifest) -> impl Iterator<Item = (&[u8], u64, [u8; 32])> {
    let modules = manifest.rpol_units.iter().flat_map(|unit| &unit.modules);
    modules
        .map(|module| (module.path.0.as_slice(), module.length, module.sha256))
        .chain(
            manifest
                .datasets
                .iter()
                .map(|dataset| (dataset.path.0.as_slice(), dataset.length, dataset.sha256)),
        )
}

/// Directory name under `runtime_state_dir`.
pub const HISTORY_DIR_NAME: &str = "config-history";

/// Number of recorded config snapshots retained on disk. Deliberately a
/// fixed bound, same as the crash-report retention cap: N recent configs,
/// no candidate-config database.
pub const HISTORY_LIMIT: usize = 20;

#[must_use]
pub fn history_dir(runtime_state_dir: &Path) -> PathBuf {
    runtime_state_dir.join(HISTORY_DIR_NAME)
}

/// One-line redacted summary of a retained config document: identity and
/// object counts only, never field values beyond ASN / router id.
#[must_use]
pub fn summarize(toml_str: &str) -> String {
    let Ok(value) = toml_str.parse::<toml::Table>() else {
        return "(unparseable config snapshot)".to_string();
    };
    let global = value.get("global");
    let asn = global
        .and_then(|g| g.get("asn"))
        .and_then(toml::Value::as_integer)
        .map_or_else(|| "?".to_string(), |asn| asn.to_string());
    let router_id = global
        .and_then(|g| g.get("router_id"))
        .and_then(toml::Value::as_str)
        .unwrap_or("?");
    let array_len = |key: &str| {
        value
            .get(key)
            .and_then(toml::Value::as_array)
            .map_or(0, Vec::len)
    };
    let policies = value
        .get("policy")
        .and_then(|p| p.get("definitions"))
        .and_then(toml::Value::as_table)
        .map_or(0, toml::Table::len);
    format!(
        "asn {asn}, router-id {router_id}, {} neighbor(s), {} dynamic range(s), {} fib table(s), {policies} policy definition(s)",
        array_len("neighbors"),
        array_len("dynamic_neighbors"),
        array_len("fib_tables"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const MAIN_RPOL: &str =
        "import \"lib.rpol\"\nimport \"a-child.rpol\"\npolicy outbound { term rest { accept } }\n";
    const LIB_RPOL: &str = "dataset asn-set customers\npolicy inbound {\n  term customer { if route.origin-as in customers { accept } }\n  term rest { reject }\n}\n";

    fn external_source_fixture(dir: &Path) -> PathBuf {
        fs::write(dir.join("policy.rpol"), MAIN_RPOL).unwrap();
        fs::write(dir.join("lib.rpol"), LIB_RPOL).unwrap();
        fs::write(
            dir.join("a-child.rpol"),
            "policy child { term rest { accept } }\n",
        )
        .unwrap();
        fs::write(
            dir.join("a-unit.rpol"),
            "policy second-unit { term rest { accept } }\n",
        )
        .unwrap();
        fs::write(dir.join("customers.txt"), "64500\n").unwrap();
        let config = crate::test_support::tier_authorized_uds_test_config(
            r#"
[global]
asn = 65000
router_id = "192.0.2.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policy.rpol", "a-unit.rpol"]
[policy.datasets.customers]
path = "customers.txt"
"#,
        );
        let path = dir.join("config.toml");
        fs::write(&path, config).unwrap();
        path
    }

    fn config_toml(asn: u32) -> String {
        format!(
            "[global]\nasn = {asn}\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n"
        )
    }

    fn released_v074_history() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/state/v0.74.0/config-history");
        for entry in fs::read_dir(fixtures).unwrap() {
            let entry = entry.unwrap();
            let path = dir.path().join(entry.file_name());
            fs::copy(entry.path(), &path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        dir
    }

    fn released_history(version: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/fixtures/state/v{version}/config-history"));
        for entry in fs::read_dir(fixtures).unwrap() {
            let entry = entry.unwrap();
            let path = dir.path().join(entry.file_name());
            fs::copy(entry.path(), &path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        dir
    }

    #[test]
    fn released_v074_history_accepts_payload_and_metadata_without_timestamp_rewrite() {
        let dir = released_v074_history();
        let entries = list_mixed(dir.path()).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|entry| entry.principal.is_none()));
        let metadata = &entries[0];
        assert_eq!((metadata.index, metadata.row.sequence), (0, 2));
        assert_eq!(metadata.status, HistoryStatus::MetadataOnly);
        assert_eq!(metadata.timestamp_unix_seconds, 1_791_252_399);
        assert_eq!(metadata.normalized_toml_bytes, Some(10_486_982));
        assert_eq!(
            metadata.metadata_only_reason.as_deref(),
            Some("normalized_toml_exceeds_v2_payload_limit")
        );
        assert_eq!(
            metadata.sha256.as_deref(),
            Some("021506ea3855d25b9c7301975742267ffa24928cadaa7c4f8e89353e468a6427")
        );
        assert_eq!(
            metadata.source_sha256.as_deref(),
            Some("a010680810cd0711a6e1a759a3e60e014e70223e699e49d20cf693a77c739bf3")
        );
        assert!(
            read_mixed_rollback(dir.path(), metadata)
                .err()
                .unwrap()
                .to_string()
                .contains("metadata-only history has no rollback payload")
        );

        let recorded = &entries[1];
        assert_eq!((recorded.index, recorded.row.sequence), (1, 1));
        assert_eq!(recorded.status, HistoryStatus::Recorded);
        assert_eq!(recorded.timestamp_unix_seconds, 1_791_252_399);
        let expected_toml_sha = "14ed28de324cba207df0308d78ee133a26e6eb11668dc7e417866d3d6854679e";
        let expected_source_sha =
            "20547504d9be02d470a401e07762c696babb39ff7b5bd71b6565c15681885b23";
        assert_eq!(recorded.sha256.as_deref(), Some(expected_toml_sha));
        assert_eq!(recorded.source_sha256.as_deref(), Some(expected_source_sha));
        let RollbackPayload::V2 {
            normalized_toml,
            manifest,
            source_sha256,
        } = read_mixed_rollback(dir.path(), recorded).unwrap();
        let archived: serde_json::Value =
            serde_json::from_slice(&fs::read(&recorded.row.path).unwrap()).unwrap();
        assert_eq!(
            normalized_toml,
            archived["normalized_toml"].as_str().unwrap()
        );
        assert_eq!(v2::encode_hex(&manifest.toml_sha256), expected_toml_sha);
        assert_eq!(v2::encode_hex(&source_sha256), expected_source_sha);
        assert!(manifest.rpol_units.is_empty() && manifest.datasets.is_empty());
    }

    #[test]
    fn released_v087_v089_v090_history_loads_payload_attribution_and_config() {
        for (version, format_version, principal) in [
            ("0.87.0", 2, None),
            ("0.89.1", 4, Some("")),
            ("0.90.4", 4, Some("")),
        ] {
            let dir = released_history(version);
            let entries = list_mixed(dir.path()).unwrap();
            assert_eq!(entries.len(), 1, "{version}");
            let row = &entries[0];
            assert_eq!(row.status, HistoryStatus::Recorded, "{version}");
            assert_eq!(row.row.sequence, 1, "{version}");
            assert_eq!(row.principal.as_deref(), principal, "{version}");
            let archived: serde_json::Value =
                serde_json::from_slice(&fs::read(&row.row.path).unwrap()).unwrap();
            assert_eq!(
                archived["version"].as_u64(),
                Some(format_version),
                "{version}"
            );
            let RollbackPayload::V2 {
                normalized_toml,
                manifest,
                ..
            } = read_mixed_rollback(dir.path(), row).unwrap();
            assert_eq!(
                normalized_toml,
                archived["normalized_toml"].as_str().unwrap(),
                "{version}"
            );
            assert!(manifest.rpol_units.is_empty() && manifest.datasets.is_empty());
            let config = crate::config::Config::load_toml_with_diagnostics(
                &normalized_toml,
                "released history",
            )
            .unwrap();
            assert_eq!(config.global.asn, 65_001, "{version}");
            assert_eq!(config.global.router_id, "192.0.2.1", "{version}");
        }
    }

    #[test]
    fn duplicate_snapshot_keeps_the_first_principal() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot =
            AcceptedConfigSnapshot::load(&external_source_fixture(dir.path()), None).unwrap();
        let history = history_dir(dir.path());
        for caller in ["deployer", "on-call"] {
            record_accepted_at(&history, None, &snapshot, Some(caller)).unwrap();
        }
        let rows = list_mixed(&history).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].principal.as_deref(), Some("deployer"));
    }

    #[test]
    fn oversized_label_keeps_the_snapshot_without_inventing_a_shorter_name() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot =
            AcceptedConfigSnapshot::load(&external_source_fixture(dir.path()), None).unwrap();
        let history = history_dir(dir.path());
        let name = "a".repeat(MAX_HISTORY_PRINCIPAL + 1);
        record_accepted_at(&history, None, &snapshot, Some(&name)).unwrap();
        let rows = list_mixed(&history).unwrap();
        assert_eq!(rows[0].status, HistoryStatus::Recorded);
        assert!(rows[0].principal.is_none());
    }

    #[test]
    fn history_requires_matching_attribution_in_filename_and_payload() {
        let dir = released_v074_history();
        let old = list_mixed(dir.path()).unwrap();
        for (row, from, to) in [(&old[0], "v3-", "v5-"), (&old[1], "v2-", "v4-")] {
            let name = row.row.filename.to_str().unwrap();
            fs::rename(&row.row.path, dir.path().join(name.replacen(from, to, 1))).unwrap();
        }
        let entries = list_mixed(dir.path()).unwrap();
        assert!(
            entries
                .iter()
                .all(|row| row.status == HistoryStatus::Unreadable && row.principal.is_none())
        );
    }

    #[test]
    fn released_v074_history_future_copy_retains_slot_and_blocks_recording() {
        let dir = released_v074_history();
        let entries = list_mixed(dir.path()).unwrap();
        let metadata = &entries[0].row;
        let path = dir.path().join(
            metadata
                .filename
                .to_str()
                .unwrap()
                .replacen("v3-", "v6-", 1),
        );
        let future = fs::read_to_string(&metadata.path).unwrap().replacen(
            "\"version\":3",
            "\"version\":6",
            1,
        );
        fs::write(&path, &future).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&metadata.path).unwrap();
        let entries = list_mixed(dir.path()).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0].index, entries[0].row.sequence), (0, 2));
        assert_eq!(entries[0].status, HistoryStatus::Unreadable);
        assert_eq!(entries[1].status, HistoryStatus::Recorded);
        assert!(read_mixed_rollback(dir.path(), &entries[0]).is_err());
        let snapshot = AcceptedConfigSnapshot::from_config_for_test(
            crate::config::Config::load_toml_with_diagnostics(
                &include_str!("../tests/fixtures/state/v0.74.0/config.toml")
                    .replace("asn = 65001", "asn = 65003"),
                "test",
            )
            .unwrap(),
        );
        assert!(
            record_accepted(dir.path(), &snapshot)
                .unwrap_err()
                .to_string()
                .contains("written by a newer rustbgpd")
        );
        assert_eq!(fs::read_to_string(path).unwrap(), future);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        assert!(read_mixed_rollback(dir.path(), &entries[1]).is_ok());
    }

    /// Red proof: dropping or reordering any rpol unit, import edge, dataset,
    /// kind, path, length, or digest in the storage conversion changes the
    /// stored roster or source digest and makes this full-fixture test fail.
    #[test]
    fn history_manifest_preserves_the_full_accepted_source_identity() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot =
            AcceptedConfigSnapshot::load(&external_source_fixture(dir.path()), None).unwrap();
        let history = dir.path().join("history");

        // History must serialize the accepted snapshot, not reopen mutable
        // external sources after acceptance.
        for name in [
            "policy.rpol",
            "lib.rpol",
            "a-child.rpol",
            "a-unit.rpol",
            "customers.txt",
        ] {
            fs::remove_file(dir.path().join(name)).unwrap();
        }

        record_accepted(&history, &snapshot).unwrap();
        let row = v2::scan_mixed(&history).unwrap().remove(0);
        let v2::StoredPayload::V2(envelope) = v2::read_mixed(&history, &row).unwrap() else {
            panic!("expected v2")
        };

        assert_eq!(envelope.normalized_toml, snapshot.normalized_toml());
        assert_eq!(envelope.source_sha256, snapshot.source_sha256());
        assert_eq!(envelope.manifest.rpol_units.len(), 2);
        assert_eq!(envelope.manifest.rpol_units[0].modules.len(), 3);
        assert_eq!(envelope.manifest.rpol_units[0].modules[0].imports, [1, 2]);
        assert_eq!(envelope.manifest.datasets.len(), 1);
        assert_eq!(envelope.manifest.datasets[0].name, "customers");
        assert_eq!(envelope.manifest.datasets[0].kind, v2::DatasetKind::Asn);
    }

    /// Rollback compares the stored source digest, which covers each dataset's
    /// kind, with the reloaded sources.
    #[test]
    fn a_community_dataset_keeps_its_kind_and_digest_in_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = external_source_fixture(dir.path());
        fs::write(dir.path().join("customers.txt"), "65000:42\n").unwrap();
        fs::write(
            dir.path().join("lib.rpol"),
            "dataset community-set customers\npolicy inbound { term rest { reject } }\n",
        )
        .unwrap();
        let snapshot = AcceptedConfigSnapshot::load(&path, None).unwrap();
        let history = dir.path().join("history");
        record_accepted(&history, &snapshot).unwrap();
        let RollbackPayload::V2 {
            manifest,
            source_sha256,
            ..
        } = read_mixed_rollback(&history, &list_mixed(&history).unwrap()[0]).unwrap();
        assert_eq!(manifest.datasets[0].kind, v2::DatasetKind::Community);
        assert_eq!(source_sha256, snapshot.source_sha256());
    }

    #[test]
    fn record_outcome_is_explicit_and_oversize_records_metadata() {
        // An oversized accepted snapshot adds one metadata row and identical
        // subsequent acceptance deduplicates without retaining its payload.
        let dir = tempfile::tempdir().unwrap();
        let small_toml = crate::test_support::tier_authorized_uds_test_config(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#,
        );
        let small = AcceptedConfigSnapshot::from_config_for_test(
            crate::config::Config::load_toml_with_diagnostics(&small_toml, "small").unwrap(),
        );
        assert_eq!(
            record_accepted(dir.path(), &small).unwrap(),
            RecordOutcome::Recorded { evicted: 0 }
        );
        assert_eq!(
            record_accepted(dir.path(), &small).unwrap(),
            RecordOutcome::Deduplicated { evicted: 0 }
        );
        let roster = || {
            let mut entries = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    (entry.file_name(), fs::read(entry.path()).unwrap())
                })
                .collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            entries
        };
        let roster_before = roster();

        let large_toml = small_toml.replacen(
            "remote_asn = 65002\n",
            &format!(
                "remote_asn = 65002\ndescription = {:?}\n",
                "x".repeat(v2::MAX_TOML + 1)
            ),
            1,
        );
        let large = AcceptedConfigSnapshot::from_config_for_test(
            crate::config::Config::load_toml_with_diagnostics(&large_toml, "oversize").unwrap(),
        );
        assert!(large.normalized_toml().len() > v2::MAX_TOML);
        assert_eq!(
            record_accepted(dir.path(), &large).unwrap(),
            RecordOutcome::Recorded { evicted: 0 }
        );
        let roster_after = roster();
        assert_eq!(roster_after.len(), roster_before.len() + 1);
        let entries = list_mixed(dir.path()).unwrap();
        assert_eq!(entries[0].status, HistoryStatus::MetadataOnly);
        assert!(entries[0].summary.len() <= v3::MAX_SUMMARY);
        assert_eq!(
            record_accepted(dir.path(), &large).unwrap(),
            RecordOutcome::Deduplicated { evicted: 0 }
        );
    }

    /// Red proof: removing any of the three exact equality checks in
    /// `verify_retained_snapshot` makes its corresponding corrupted input
    /// succeed instead of producing the asserted stable category.
    #[test]
    fn retained_snapshot_verification_rejects_toml_manifest_and_source_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot =
            AcceptedConfigSnapshot::load(&external_source_fixture(dir.path()), None).unwrap();
        let manifest = stored_manifest(&snapshot);
        let source_sha256 = snapshot.source_sha256();

        assert!(
            verify_retained_snapshot(&snapshot, "changed", &manifest, source_sha256)
                .unwrap_err()
                .contains("normalized TOML")
        );
        let mut changed_manifest = manifest.clone();
        changed_manifest.datasets[0].length += 1;
        let path = String::from_utf8(manifest.datasets[0].path.0.clone()).unwrap();
        assert_eq!(
            verify_retained_snapshot(
                &snapshot,
                snapshot.normalized_toml(),
                &changed_manifest,
                source_sha256,
            )
            .unwrap_err(),
            format!(
                "external-source manifest does not match the retained history snapshot: \
                 {path:?} is the first file that differs"
            )
        );
        // No single file differs: a dataset now uses a file that another one
        // used too, a source is gone, or only an import is bound elsewhere.
        let mut moved = manifest.clone();
        moved.datasets.push(manifest.datasets[0].clone());
        moved.datasets[0].path.0.push(b'2');
        let mut gone = manifest.clone();
        gone.datasets.push(moved.datasets[0].clone());
        let mut bound = manifest.clone();
        bound.rpol_units[0].modules[0].imports.push(0);
        for changed in [moved, gone, bound] {
            let error = verify_retained_sources(&snapshot, &changed).unwrap_err();
            assert!(
                error.ends_with(": the list of policy or dataset files differs"),
                "{error}"
            );
        }
        let mut changed_source = source_sha256;
        changed_source[0] ^= 0xff;
        assert!(
            verify_retained_snapshot(
                &snapshot,
                snapshot.normalized_toml(),
                &manifest,
                changed_source,
            )
            .unwrap_err()
            .contains("source digest")
        );
    }

    /// Load-bearing retirement proof: old TOML-shaped files are ignored and retained.
    #[test]
    fn retired_toml_history_is_ignored_and_retained() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir
            .path()
            .join(format!("0000000001-1-{}.toml", "0".repeat(64)));
        let bytes = b"retired history bytes";
        fs::write(&path, bytes).unwrap();
        assert!(list_mixed(dir.path()).unwrap().is_empty());
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[test]
    fn summarize_reports_identity_and_counts_only() {
        let summary = summarize(&config_toml(65001));
        assert_eq!(
            summary,
            "asn 65001, router-id 10.0.0.1, 1 neighbor(s), 0 dynamic range(s), 0 fib table(s), 0 policy definition(s)"
        );
        assert_eq!(
            summarize("not [valid toml"),
            "(unparseable config snapshot)"
        );
    }

    #[test]
    fn summarize_counts_policy_definition_tables() {
        let toml_str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[policy.definitions.customer-in]

[policy.definitions.customer-out]
"#;

        let summary = summarize(toml_str);
        assert!(summary.contains("2 policy definition(s)"), "{summary}");
    }

    #[test]
    fn summary_never_leaks_secret_material() {
        let toml_str = "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\nmd5_password = \"super-secret\"\n";
        let summary = summarize(toml_str);
        assert!(!summary.contains("super-secret"), "{summary}");
    }
    #[test]
    fn normalized_exact_ten_mib_remains_v2_and_plus_one_is_metadata_only() {
        let dir = tempfile::tempdir().unwrap();
        let toml = crate::test_support::tier_authorized_uds_test_config(
            &(config_toml(65001)
                + "\n[[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
                   families = [\"ipv6_unicast\"]\n[global.telemetry]\nlog_format = \"json\"\n"),
        );
        let mut config =
            crate::config::Config::load_toml_with_diagnostics(&toml, "boundary").unwrap();
        config.neighbors[0].description = Some(String::new());
        let base = AcceptedConfigSnapshot::from_config_for_test(config.clone())
            .normalized_toml()
            .len();
        config.neighbors[0].description = Some("x".repeat(v2::MAX_TOML - base));
        let exact = AcceptedConfigSnapshot::from_config_for_test(config.clone());
        assert_eq!(exact.normalized_toml().len(), v2::MAX_TOML);
        record_accepted(dir.path(), &exact).unwrap();
        config.neighbors[0].description.as_mut().unwrap().push('x');
        let large = AcceptedConfigSnapshot::from_config_for_test(config);
        assert_eq!(large.normalized_toml().len(), v2::MAX_TOML + 1);
        record_accepted_at(dir.path(), None, &large, Some("deployer")).unwrap();
        let entries = list_mixed(dir.path()).unwrap();
        assert_eq!(entries[0].status, HistoryStatus::MetadataOnly);
        assert_eq!(entries[0].principal.as_deref(), Some("deployer"));
        assert_eq!(
            entries[0].normalized_toml_bytes,
            Some((v2::MAX_TOML + 1) as u64)
        );
        assert_eq!(
            entries[0].sha256.as_deref(),
            Some(v2::encode_hex(&large.source_manifest().toml_sha256).as_str())
        );
        assert_eq!(
            entries[0].source_sha256.as_deref(),
            Some(v2::encode_hex(&large.source_sha256()).as_str())
        );
        assert_eq!(entries[0].summary, summarize(exact.normalized_toml()));
        assert!(read_mixed_rollback(dir.path(), &entries[0]).is_err());
        assert_eq!(entries[1].status, HistoryStatus::Recorded);
        assert!(read_mixed_rollback(dir.path(), &entries[1]).is_ok());
        let bytes = fs::read(&entries[0].row.path).unwrap();
        assert!(bytes.len() <= v3::MAX_ENVELOPE);
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(json.get("normalized_toml").is_none() && json.get("manifest").is_none());
        assert!(!entries[0].summary.contains("xxxx"));
    }
    #[test]
    fn oversized_metadata_captures_source_identity_without_reopening_sources() {
        use std::fmt::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let path = external_source_fixture(dir.path());
        let mut text = fs::read_to_string(&path).unwrap();
        write!(
            text,
            "\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65002\ndescription = {:?}\n",
            "x".repeat(v2::MAX_TOML)
        )
        .unwrap();
        fs::write(&path, text).unwrap();
        let previous = AcceptedConfigSnapshot::load(&path, None).unwrap();
        fs::write(dir.path().join("customers.txt"), "64500\n64501\n").unwrap();
        let current = AcceptedConfigSnapshot::load(&path, None).unwrap();
        assert_eq!(previous.normalized_toml(), current.normalized_toml());
        assert_ne!(previous.source_sha256(), current.source_sha256());
        for name in [
            "policy.rpol",
            "lib.rpol",
            "a-child.rpol",
            "a-unit.rpol",
            "customers.txt",
        ] {
            fs::remove_file(dir.path().join(name)).unwrap();
        }
        let history = dir.path().join("history");
        record_accepted(&history, &previous).unwrap();
        assert_eq!(
            record_accepted(&history, &current).unwrap(),
            RecordOutcome::Recorded { evicted: 0 }
        );
        let entries = list_mixed(&history).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .iter()
                .all(|row| row.status == HistoryStatus::MetadataOnly)
        );
        assert_eq!(
            entries[0].source_sha256,
            Some(v2::encode_hex(&current.source_sha256()))
        );
        assert_eq!(
            entries[1].source_sha256,
            Some(v2::encode_hex(&previous.source_sha256()))
        );
        assert_eq!(entries[0].sha256, entries[1].sha256);
        assert_eq!(entries[0].summary, entries[1].summary);
    }

    /// Run this allocator receipt alone, after constructing accepted snapshots:
    /// ```console
    /// cargo test -p rustbgpd --bin rustbgpd --no-default-features --features dhat-heap metadata_history_allocation -- --ignored --test-threads=1
    /// ```
    #[cfg(feature = "dhat-heap")]
    #[test]
    #[ignore = "isolated dhat allocation receipt; requires --features dhat-heap and --test-threads=1"]
    fn metadata_history_allocation_is_independent_of_oversized_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let toml = crate::test_support::tier_authorized_uds_test_config(
            &(config_toml(65001) + "\n[global.telemetry]\nlog_format = \"json\"\n"),
        );
        let mut config =
            crate::config::Config::load_toml_with_diagnostics(&toml, "allocation").unwrap();
        config.neighbors[0].description = Some("x".repeat(v2::MAX_TOML));
        let first = AcceptedConfigSnapshot::from_config_for_test(config.clone());
        config.neighbors[0].description.as_mut().unwrap().push('x');
        let second = AcceptedConfigSnapshot::from_config_for_test(config);
        for n in 0..20 {
            record_accepted(dir.path(), if n % 2 == 0 { &first } else { &second }).unwrap();
        }
        let _profiler = dhat::Profiler::builder()
            .testing()
            .trim_backtraces(Some(0))
            .build();
        assert_eq!(
            record_accepted(dir.path(), &first).unwrap(),
            RecordOutcome::Recorded { evicted: 1 }
        );
        let rows = list_mixed(dir.path()).unwrap();
        assert_eq!(rows.len(), 20);
        let stats = dhat::HeapStats::get();
        // Includes twenty-row scans, revalidation, summary strings, encoding,
        // and publication. A Config/TOML/manifest clone or reparse exceeds it.
        dhat::assert!(stats.max_bytes < 256 * 1024);
        dhat::assert!(stats.total_bytes < 512 * 1024);
        eprintln!(
            "metadata history allocation: peak={} total={}",
            stats.max_bytes, stats.total_bytes
        );
    }
}
