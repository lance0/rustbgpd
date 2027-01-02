//! Accepted-config ownership and same-read source identity (ADR-0121).

#![allow(
    dead_code,
    reason = "accepted ownership is active while digest and v2 exposure remain private"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustbgpd_policy::datasets::{
    DatasetData, DatasetFileFingerprint, DatasetHandle, DatasetKind, DatasetSnapshot,
    MAX_DATASET_BYTES, SourceFileProtection, read_regular_file_bounded_protected,
};
use rustbgpd_policy::rpol::RpolFile;
use sha2::{Digest, Sha256};

use super::diagnostic::toml_error_summary;
use super::{Config, DatasetBindMode, absolute_config_path, persisted_config_document_bounded};

pub(crate) const SOURCE_DIGEST_DOMAIN: &[u8] = b"rustbgpd.config-source.v2\0";
const EXTERNAL_SOURCES_DIGEST_DOMAIN: &[u8] = b"rustbgpd.config-external-sources.v2\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceManifest {
    pub(crate) toml_sha256: [u8; 32],
    pub(crate) rpol_units: Vec<RpolUnitSource>,
    pub(crate) datasets: Vec<DatasetSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpolUnitSource {
    pub(crate) modules: Vec<RpolModuleSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpolModuleSource {
    pub(crate) path: PathBuf,
    pub(crate) length: u64,
    pub(crate) sha256: [u8; 32],
    pub(crate) imports: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DatasetSource {
    pub(crate) name: String,
    pub(crate) kind: DatasetKind,
    pub(crate) path: PathBuf,
    pub(crate) length: u64,
    pub(crate) sha256: [u8; 32],
}

#[derive(Debug)]
pub(super) enum CapturedDatasetLoad {
    Parsed(DatasetData),
    ExactContent(Arc<DatasetSnapshot>),
}

#[derive(Debug)]
pub(super) struct CapturedDatasetRead {
    pub(super) load: CapturedDatasetLoad,
    pub(super) source: DatasetFileFingerprint,
    pub(super) source_rebound: bool,
}

#[derive(Debug)]
pub(super) struct CapturedDatasetError {
    pub(super) reason: String,
    pub(super) source: Option<DatasetFileFingerprint>,
    pub(super) source_rebound: bool,
}

#[derive(Default)]
pub(super) struct SourceCapture {
    rpol_units: Vec<RpolUnitSource>,
    datasets: Vec<DatasetSource>,
}

impl SourceCapture {
    pub(super) fn push_rpol_unit(&mut self, file: &RpolFile) {
        let fingerprints = file.source_fingerprints();
        assert_eq!(file.modules().len(), fingerprints.len());
        let modules = file
            .modules()
            .iter()
            .zip(fingerprints)
            .map(|(module, (path, length, sha256))| RpolModuleSource {
                path: path.to_path_buf(),
                length,
                sha256,
                imports: module.imports.clone(),
            })
            .collect();
        self.rpol_units.push(RpolUnitSource { modules });
    }

    pub(super) fn push_dataset(
        &mut self,
        name: &str,
        kind: DatasetKind,
        source: &DatasetFileFingerprint,
    ) {
        self.datasets.push(DatasetSource {
            name: name.to_string(),
            kind,
            path: source.canonical_path.clone(),
            length: source.raw_len,
            sha256: source.raw_sha256,
        });
    }

    pub(super) fn retain_dataset(
        &mut self,
        name: &str,
        prior: Option<&SourceManifest>,
    ) -> Result<(), &'static str> {
        let source = prior
            .and_then(|manifest| manifest.dataset_named(name))
            .ok_or("failed staged dataset refresh has no prior accepted provenance")?;
        self.datasets.push(source.clone());
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rpol_units.is_empty() && self.datasets.is_empty()
    }

    pub(super) fn finish(mut self, toml_sha256: [u8; 32]) -> SourceManifest {
        self.datasets
            .sort_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));
        SourceManifest {
            toml_sha256,
            rpol_units: self.rpol_units,
            datasets: self.datasets,
        }
    }
}

impl SourceManifest {
    fn dataset_named(&self, name: &str) -> Option<&DatasetSource> {
        // Binding emits one entry per name; SourceCapture::finish sorts them.
        self.datasets
            .binary_search_by(|source| source.name.as_str().cmp(name))
            .ok()
            .map(|index| &self.datasets[index])
    }

    fn dataset(&self, name: &str, kind: DatasetKind) -> Option<&DatasetSource> {
        self.dataset_named(name)
            .filter(|source| source.kind == kind)
    }

    fn source_sha256(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(SOURCE_DIGEST_DOMAIN);
        frame(&mut digest, &self.toml_sha256);
        self.frame_external_sources(&mut digest);
        digest.finalize().into()
    }

    /// Domain-separated digest over the external-source rosters alone
    /// (the `.rpol` module fingerprints and dataset fingerprints, in the
    /// exact `source_sha256` framing with the document hash excluded).
    /// Two manifests produce the same value exactly when substituting one
    /// document hash into the other yields the same `source_sha256` —
    /// i.e. when their captured external inputs are byte-identical.
    pub(crate) fn external_sources_sha256(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(EXTERNAL_SOURCES_DIGEST_DOMAIN);
        self.frame_external_sources(&mut digest);
        digest.finalize().into()
    }

    fn frame_external_sources(&self, digest: &mut Sha256) {
        frame_u64(digest, self.rpol_units.len());
        for unit in &self.rpol_units {
            frame_u64(digest, unit.modules.len());
            for module in &unit.modules {
                frame_path(digest, &module.path);
                frame_u64_value(digest, module.length);
                frame(digest, &module.sha256);
                frame_u64(digest, module.imports.len());
                for &import in &module.imports {
                    frame(digest, &import.to_be_bytes());
                }
            }
        }
        frame_u64(digest, self.datasets.len());
        for dataset in &self.datasets {
            frame(digest, dataset.name.as_bytes());
            frame(digest, dataset.kind.as_str().as_bytes());
            frame_path(digest, &dataset.path);
            frame_u64_value(digest, dataset.length);
            frame(digest, &dataset.sha256);
        }
    }
}

/// `checked` is the canonical path a confined load already checked; it is
/// read as is, never resolved again.
#[expect(
    clippy::too_many_arguments,
    reason = "the confined canonical path joins the existing per-dataset reuse inputs"
)]
pub(super) fn load_dataset_captured(
    path: &Path,
    checked: Option<&Path>,
    name: &str,
    kind: DatasetKind,
    existing: Option<&Arc<DatasetHandle>>,
    accepted: Option<&Arc<DatasetHandle>>,
    prior_manifest: Option<&SourceManifest>,
    protection: &SourceFileProtection,
) -> Result<CapturedDatasetRead, CapturedDatasetError> {
    let failure = |reason| CapturedDatasetError {
        reason,
        source: None,
        source_rebound: false,
    };
    let canonical_path = match checked {
        Some(checked) => checked.to_path_buf(),
        None => path.canonicalize().map_err(|error| {
            failure(format!("cannot stat {:?}: {error}", path.to_string_lossy()))
        })?,
    };
    let bytes = read_regular_file_bounded_protected(&canonical_path, MAX_DATASET_BYTES, protection)
        .map_err(|error| failure(format!("cannot read {:?}: {error}", path.to_string_lossy())))?;
    let source = DatasetFileFingerprint {
        canonical_path,
        raw_len: u64::try_from(bytes.len()).expect("bounded source length fits u64"),
        raw_sha256: Sha256::digest(&bytes).into(),
    };
    let prior = prior_manifest.and_then(|manifest| manifest.dataset(name, kind));
    let source_rebound = prior.is_some_and(|prior| prior.path != source.canonical_path);
    if prior
        .is_some_and(|prior| prior.length == source.raw_len && prior.sha256 == source.raw_sha256)
        && let Some((live, accepted)) = existing
            .filter(|handle| handle.kind() == kind)
            .zip(accepted.filter(|handle| handle.kind() == kind))
    {
        let live = live.pin();
        let accepted = accepted.pin();
        if Arc::ptr_eq(&live, &accepted) || live.data == accepted.data {
            return Ok(CapturedDatasetRead {
                load: CapturedDatasetLoad::ExactContent(live),
                source,
                source_rebound,
            });
        }
    }

    let text = String::from_utf8(bytes).map_err(|error| CapturedDatasetError {
        reason: format!("cannot read {:?}: {error}", path.to_string_lossy()),
        source: Some(source.clone()),
        source_rebound,
    })?;
    let data = rustbgpd_policy::rpol::parse_dataset_text(&text, kind).map_err(|reason| {
        CapturedDatasetError {
            reason,
            source: Some(source.clone()),
            source_rebound,
        }
    })?;
    Ok(CapturedDatasetRead {
        load: CapturedDatasetLoad::Parsed(data),
        source,
        source_rebound,
    })
}

fn frame(digest: &mut Sha256, bytes: &[u8]) {
    digest.update(
        u64::try_from(bytes.len())
            .expect("field length fits u64")
            .to_be_bytes(),
    );
    digest.update(bytes);
}

fn frame_u64(digest: &mut Sha256, value: usize) {
    frame_u64_value(digest, u64::try_from(value).expect("roster count fits u64"));
}

fn frame_u64_value(digest: &mut Sha256, value: u64) {
    frame(digest, &value.to_be_bytes());
}

fn frame_path(digest: &mut Sha256, path: &Path) {
    let (encoding, bytes) = lossless_path_bytes(path);
    frame(digest, encoding);
    frame(digest, &bytes);
}

pub(crate) fn lossless_path_bytes(path: &Path) -> (&'static [u8], Vec<u8>) {
    use std::os::unix::ffi::OsStrExt;
    (b"unix-os-bytes", path.as_os_str().as_bytes().to_vec())
}

pub(crate) struct AcceptedConfigSnapshot {
    config: Arc<Config>,
    normalized_toml: Arc<String>,
    manifest: SourceManifest,
    sha256: [u8; 32],
    source_sha256: [u8; 32],
    /// Full-resolution mtime (since the Unix epoch) of the config file as it
    /// was read or written by the daemon, for snapshots tied to the file.
    /// `None` for snapshots derived in memory.
    read_mtime: Option<std::time::Duration>,
    /// SHA-256 of the config file bytes this snapshot was read from (boot,
    /// SIGHUP); `None` for snapshots not read from the config file.
    read_sha256: Option<[u8; 32]>,
    /// What candidates below `operator_only` may name, resolved once when
    /// this config was accepted.
    source_limits: super::CandidateSourceLimits,
}

impl AcceptedConfigSnapshot {
    pub(crate) fn load(path: &Path, prior: Option<&Self>) -> Result<Self, super::LoadFailure> {
        Self::load_with_hook(path, prior, || {})
    }

    /// Load a retained normalized document while resolving its declared
    /// external inputs relative to the daemon's real config path. The retained
    /// TOML bytes are already pinned by the history reader; this performs the
    /// one detached external-source capture used by provenance-aware restore.
    #[cfg(test)]
    pub(crate) fn load_retained(content: &str, config_path: &Path) -> Result<Arc<Self>, String> {
        Self::load_retained_with_hook(content, config_path, || {})
    }

    #[cfg(test)]
    pub(crate) fn load_retained_with_target(
        content: &str,
        config_path: &Path,
        target: Option<rustbgpd_policy::datasets::SourceFileTarget>,
    ) -> Result<Arc<Self>, String> {
        Self::load_retained_with_authority(
            content,
            config_path,
            |_| Ok(target),
            || {},
            super::SourceRules::OnDisk,
            None,
            super::ErrorText::Source,
        )
        .map(Arc::new)
        .map_err(super::RetainedConfigLoadError::into_string)
    }

    /// Load a retained normalized document for an API answer: its errors quote
    /// no policy or dataset file text.
    pub(crate) fn load_retained_for_api(
        content: &str,
        config_path: &Path,
        target: Option<rustbgpd_policy::datasets::SourceFileTarget>,
    ) -> Result<Arc<Self>, String> {
        Self::load_retained_with_authority(
            content,
            config_path,
            |_| Ok(target),
            || {},
            super::SourceRules::Api(None),
            None,
            super::ErrorText::Source,
        )
        .map(Arc::new)
        .map_err(super::RetainedConfigLoadError::into_string)
    }

    /// Load a retained history snapshot for rollback or rollback preview,
    /// distinguishing external-source failures from config parse/validation
    /// refusals and omitting TOML source lines so secrets never escape.
    pub(crate) fn load_retained_for_rollback(
        content: &str,
        config_path: &Path,
        target: Option<rustbgpd_policy::datasets::SourceFileTarget>,
        expected_toml_sha256: [u8; 32],
        expected_source_sha256: [u8; 32],
    ) -> Result<Arc<Self>, super::RetainedConfigLoadError> {
        Self::load_retained_with_authority(
            content,
            config_path,
            |_| Ok(target),
            || {},
            super::SourceRules::Api(None),
            Some((expected_toml_sha256, expected_source_sha256)),
            super::ErrorText::Summary,
        )
        .map(Arc::new)
    }

    /// Load a retained document that the caller writes to the
    /// config file itself (a commit-confirm boot revert's restore). The
    /// snapshot records `content` as the file's bytes, so the persister's
    /// stale-source fence is armed from boot rather than off until the
    /// daemon's first write or SIGHUP.
    pub(crate) fn load_restored(
        content: &str,
        config_path: &Path,
        target: rustbgpd_policy::datasets::SourceFileTarget,
    ) -> Result<Self, String> {
        let mut snapshot = Self::load_retained_with_authority(
            content,
            config_path,
            |_| Ok(Some(target)),
            || {},
            super::SourceRules::OnDisk,
            None,
            super::ErrorText::Source,
        )
        .map_err(super::RetainedConfigLoadError::into_string)?;
        snapshot.read_sha256 = Some(Sha256::digest(content.as_bytes()).into());
        Ok(snapshot)
    }

    #[cfg(test)]
    fn load_retained_with_hook(
        content: &str,
        config_path: &Path,
        after_capture: impl FnOnce(),
    ) -> Result<Arc<Self>, String> {
        Self::load_retained_with_authority(
            content,
            config_path,
            |path| {
                rustbgpd_policy::datasets::SourceFileTarget::resolve(path)
                    .map(Some)
                    .map_err(|_| "accepted config target authority unavailable".to_string())
            },
            after_capture,
            super::SourceRules::OnDisk,
            None,
            super::ErrorText::Source,
        )
        .map(Arc::new)
        .map_err(super::RetainedConfigLoadError::into_string)
    }

    fn load_retained_with_authority(
        content: &str,
        config_path: &Path,
        target: impl FnOnce(
            &Path,
        )
            -> Result<Option<rustbgpd_policy::datasets::SourceFileTarget>, String>,
        after_capture: impl FnOnce(),
        sources: super::SourceRules<'_>,
        expected_sources: Option<([u8; 32], [u8; 32])>,
        error_text: super::ErrorText,
    ) -> Result<Self, super::RetainedConfigLoadError> {
        let config_path = absolute_config_path(config_path)
            .map_err(super::RetainedConfigLoadError::ExternalSource)?;
        let mut capture = SourceCapture::default();
        let mut config = match Config::load_from_toml_source_classified(
            content,
            "retained config history snapshot",
            config_path.parent(),
            None,
            DatasetBindMode::Stage,
            Some(&mut capture),
            None,
            None,
            sources,
            error_text,
        ) {
            Ok(config) => config,
            Err(super::RetainedConfigLoadError::InvalidConfig(reason)) => {
                // If an external policy or dataset file changed on disk (for
                // instance removing a policy that validation then reports as
                // undefined), classify it as an external-source mismatch.
                if let Some((expected_toml_sha256, expected_source_sha256)) = expected_sources
                    && !capture.is_empty()
                    && capture.finish(expected_toml_sha256).source_sha256()
                        != expected_source_sha256
                {
                    return Err(super::RetainedConfigLoadError::ExternalSource(reason));
                }
                return Err(super::RetainedConfigLoadError::InvalidConfig(reason));
            }
            Err(error) => return Err(error),
        };
        config.source_file_target = target(&config_path)
            .map_err(super::RetainedConfigLoadError::ExternalSource)?
            .map(|target| target.fork());
        config.file_path = Some(config_path);
        after_capture();
        config.policy.dataset_bindings = config.policy.dataset_bindings.detached_clone();
        let normalized_toml = Arc::new(persisted_config_document_bounded(&mut config).map_err(
            |error| {
                super::RetainedConfigLoadError::ExternalSource(format!(
                    "failed to normalize retained config: {error}"
                ))
            },
        )?);
        let sha256 = Sha256::digest(normalized_toml.as_bytes()).into();
        let manifest = capture.finish(sha256);
        let source_sha256 = manifest.source_sha256();
        Ok(Self {
            source_limits: config.candidate_source_limits(),
            config: Arc::new(config),
            normalized_toml,
            manifest,
            sha256,
            source_sha256,
            read_mtime: None,
            read_sha256: None,
        })
    }

    pub(crate) fn declares_external_sources(&self) -> bool {
        Self::config_declares_external_sources(&self.config)
    }

    pub(crate) fn toml_declares_external_sources(content: &str) -> Result<bool, String> {
        let config: Config = toml::from_str(content).map_err(|error| {
            format!(
                "invalid config transaction document: {}",
                toml_error_summary(content, &error)
            )
        })?;
        Ok(Self::config_declares_external_sources(&config))
    }

    pub(crate) fn config_declares_external_sources(config: &Config) -> bool {
        !config.policy.rpol_files.is_empty() || !config.policy.datasets.is_empty()
    }

    pub(crate) fn load_for_reload(
        path: &Path,
        prior: &Self,
        live_bindings: &rustbgpd_policy::datasets::DatasetBindings,
    ) -> Result<Self, super::LoadFailure> {
        Self::load_captured(path, Some(prior), Some(live_bindings), || {}, || {})
    }

    fn load_with_hook(
        path: &Path,
        prior: Option<&Self>,
        after_capture: impl FnOnce(),
    ) -> Result<Self, super::LoadFailure> {
        Self::load_captured(
            path,
            prior,
            prior.map(|snapshot| &snapshot.config.policy.dataset_bindings),
            || {},
            after_capture,
        )
    }

    fn load_captured(
        path: &Path,
        prior: Option<&Self>,
        live_bindings: Option<&rustbgpd_policy::datasets::DatasetBindings>,
        after_read: impl FnOnce(),
        after_capture: impl FnOnce(),
    ) -> Result<Self, super::LoadFailure> {
        use super::LoadFailure;

        // Check the same open file on both sides of the read. A valid TOML
        // prefix can omit neighbors while an in-place save is in progress.
        // Leave ctime out: a rename over the path, a chmod or a
        // hard link changes it too, while the open file stays complete.
        let (bytes, read_mtime, source_file_target) = super::open_config_file(path)
            .and_then(|(mut file, target)| {
                let before = file.metadata()?;
                let modified = before.modified()?;
                let mut bytes = Vec::new();
                rustbgpd_api::credential_file::read_bounded(
                    &mut file,
                    super::MAX_CONFIG_FILE_BYTES,
                    &mut bytes,
                )?;
                after_read();
                let after = file.metadata()?;
                rustbgpd_policy::datasets::check_unchanged_after_read(
                    &before,
                    &after,
                    bytes.len(),
                )?;
                let mtime = modified.duration_since(std::time::UNIX_EPOCH).ok();
                Ok((bytes, mtime, target))
            })
            .map_err(|error| format!("error: failed to read {}: {error}", path.display()))
            .map_err(LoadFailure::plain)?;
        if let Some(prior_target) =
            prior.and_then(|snapshot| snapshot.config.source_file_target.as_ref())
        {
            source_file_target.inherit_superseded_from(prior_target);
        }
        let read_sha256 = Some(Sha256::digest(&bytes).into());
        let content = String::from_utf8(bytes)
            .map_err(|error| format!("error: failed to read {}: {error}", path.display()))
            .map_err(LoadFailure::plain)?;
        let file_path = absolute_config_path(path)?;
        let mut capture = SourceCapture::default();
        let source_name = path.display().to_string();
        let load = |capture: &mut SourceCapture, sources, error_text| {
            Config::load_from_toml_source_classified(
                &content,
                &source_name,
                file_path.parent(),
                live_bindings,
                DatasetBindMode::Stage,
                Some(capture),
                prior.map(|snapshot| &snapshot.manifest),
                prior.map(|snapshot| &snapshot.config.policy.dataset_bindings),
                sources,
                error_text,
            )
            .map_err(super::RetainedConfigLoadError::into_string)
        };
        let mut config = load(
            &mut capture,
            super::SourceRules::OnDisk,
            super::ErrorText::Source,
        )
        .map_err(|text| {
            // The same load again, with the rules of an API answer: it quotes
            // no file. It has no effect of its own (`DatasetBindMode::Stage`).
            let located = load(
                &mut SourceCapture::default(),
                super::SourceRules::Api(None),
                super::ErrorText::Located,
            )
            .err()
            .unwrap_or_default();
            LoadFailure { text, located }
        })?;
        config.file_path = Some(file_path);
        config.source_file_target = Some(source_file_target);
        after_capture();
        if let Some(prior) = prior {
            // History compares normalized documents, not reload plans. Keep
            // the prior spelling without losing the new file's digest or mtime.
            let mut next = std::borrow::Cow::Owned(config);
            super::defaults::keep_empty_tables(&mut next, &prior.config);
            config = next.into_owned();
            config
                .policy
                .rpol
                .reuse_unchanged_files_from(&prior.config.policy.rpol);
        }
        config.policy.dataset_bindings = config.policy.dataset_bindings.detached_clone();

        let normalized_toml = Arc::new(
            persisted_config_document_bounded(&mut config)
                .map_err(|error| format!("failed to normalize accepted config: {error}"))?,
        );
        let sha256 = Sha256::digest(normalized_toml.as_bytes()).into();
        let manifest = capture.finish(sha256);
        let source_sha256 = manifest.source_sha256();
        Ok(Self {
            source_limits: config
                .candidate_source_limits_with_prior(prior.map(|snapshot| &snapshot.source_limits)),
            config: Arc::new(config),
            normalized_toml,
            manifest,
            sha256,
            source_sha256,
            read_mtime,
            read_sha256,
        })
    }

    pub(crate) fn record_published_file(&self, file: std::fs::File) {
        if let Some(target) = &self.config.source_file_target {
            target.record_published_file(file);
        }
    }

    /// Record the restored file's mtime and share the snapshot with the caller.
    pub(crate) fn with_restored_write_mtime(
        mut self,
        mtime: Option<std::time::Duration>,
    ) -> Arc<Self> {
        self.read_mtime = mtime;
        Arc::new(self)
    }

    pub(crate) fn derive_config(&self, mut config: Config) -> Result<Arc<Self>, String> {
        self.require_same_external_roster(&config)?;
        config.file_path.clone_from(&self.config.file_path);
        config.source_file_target = self
            .config
            .source_file_target
            .as_ref()
            .map(rustbgpd_policy::datasets::SourceFileTarget::fork);
        config.policy.dataset_bindings = config.policy.dataset_bindings.detached_clone();
        let normalized_toml = Arc::new(
            persisted_config_document_bounded(&mut config)
                .map_err(|error| format!("failed to normalize accepted config: {error}"))?,
        );
        let sha256 = Sha256::digest(normalized_toml.as_bytes()).into();
        let mut manifest = self.manifest.clone();
        manifest.toml_sha256 = sha256;
        let source_sha256 = manifest.source_sha256();
        // The external-source roster is unchanged, so keep the roots resolved
        // when it was accepted rather than following a later symlink swap,
        // and keep every file protected then.
        let source_limits = self.source_limits.for_commit(&config);
        Ok(Arc::new(Self {
            source_limits,
            config: Arc::new(config),
            normalized_toml,
            manifest,
            sha256,
            source_sha256,
            read_mtime: None,
            read_sha256: None,
        }))
    }

    /// Derive the snapshot of a config transaction's document. No file that it
    /// names is read or looked up. A new candidate had full validation when it
    /// was loaded. A revert restores a config that already ran, and must work
    /// when a credential file of that config is missing or does not answer.
    pub(crate) fn derive_toml_without_sources(
        &self,
        content: &str,
        source_name: &str,
    ) -> Result<Arc<Self>, String> {
        let mut config: Config = toml::from_str(content).map_err(|error| {
            format!(
                "invalid {source_name}: {}",
                toml_error_summary(content, &error)
            )
        })?;
        self.require_same_external_roster(&config)?;
        config.file_path.clone_from(&self.config.file_path);
        config
            .source_file_target
            .clone_from(&self.config.source_file_target);
        config.policy.rpol.clone_from(&self.config.policy.rpol);
        config.policy.dataset_bindings = self.config.policy.dataset_bindings.detached_clone();
        config.policy.dataset_events = self.config.policy.dataset_events.clone();
        config
            .validate_structure()
            .map_err(|error| format!("invalid {source_name}: {error}"))?;
        self.derive_config(config)
    }

    pub(crate) fn runtime_config_without_sources(
        &self,
        content: &str,
        rpol_files: &[String],
        rpol: rustbgpd_policy::rpol::RpolPolicySet,
        live_bindings: &rustbgpd_policy::datasets::DatasetBindings,
    ) -> Result<Config, String> {
        let mut config: Config = toml::from_str(content).map_err(|error| {
            format!(
                "invalid runtime config snapshot: {}",
                toml_error_summary(content, &error)
            )
        })?;
        if config.policy.rpol_files != rpol_files {
            return Err(
                "runtime config snapshot rpol roster disagrees with live registry".to_string(),
            );
        }
        config.file_path.clone_from(&self.config.file_path);
        config
            .source_file_target
            .clone_from(&self.config.source_file_target);
        config.policy.rpol = rpol;
        config.policy.dataset_bindings = live_bindings.clone();
        // The running baseline already passed validation. Reopening its files
        // would prevent SIGHUP from retiring a target whose CA has disappeared.
        config
            .validate_structure()
            .map_err(|error| format!("invalid runtime config snapshot: {error}"))?;
        Ok(config)
    }

    /// Reconstruct a config document for transaction editing or rollback
    /// serialization without attaching any accepted or live external data.
    ///
    /// A partial SIGHUP may leave runtime generation A beside accepted desired
    /// generation B. Transaction construction needs A's document shape, but
    /// must not validate it against B's detached datasets or expose those
    /// bindings to policy planning. The eventual transaction executor reloads
    /// and validates the candidate at its existing accepted-input boundary.
    pub(crate) fn transaction_config_without_sources(
        &self,
        content: &str,
        rpol_files: &[String],
    ) -> Result<Config, String> {
        let mut config: Config = toml::from_str(content).map_err(|error| {
            format!(
                "invalid runtime config document: {}",
                toml_error_summary(content, &error)
            )
        })?;
        if config.policy.rpol_files != rpol_files {
            return Err(
                "runtime config document rpol roster disagrees with live registry".to_string(),
            );
        }
        config.file_path.clone_from(&self.config.file_path);
        config
            .source_file_target
            .clone_from(&self.config.source_file_target);
        Ok(config)
    }

    pub(crate) fn require_same_external_roster(&self, config: &Config) -> Result<(), String> {
        if config.policy.rpol_files != self.config.policy.rpol_files
            || config.policy.rpol_roots != self.config.policy.rpol_roots
            || config.policy.rpol_max_graph_bytes != self.config.policy.rpol_max_graph_bytes
            || config.policy.require_passing_tests != self.config.policy.require_passing_tests
            || config.policy.datasets != self.config.policy.datasets
        {
            return Err(
                "runtime config mutation cannot change external policy-source inventory; edit the config file and use SIGHUP"
                    .to_string(),
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn from_config_for_test(mut config: Config) -> Arc<Self> {
        let normalized_toml = Arc::new(persisted_config_document_bounded(&mut config).unwrap());
        let sha256 = Sha256::digest(normalized_toml.as_bytes()).into();
        let manifest = SourceCapture::default().finish(sha256);
        Arc::new(Self {
            source_limits: config.candidate_source_limits(),
            config: Arc::new(config),
            normalized_toml,
            source_sha256: manifest.source_sha256(),
            manifest,
            sha256,
            read_mtime: None,
            read_sha256: None,
        })
    }

    pub(crate) fn config(&self) -> Config {
        let mut config = (*self.config).clone();
        config.policy.dataset_bindings = config.policy.dataset_bindings.detached_clone();
        config
    }

    pub(crate) fn config_ref(&self) -> &Config {
        &self.config
    }

    /// The candidate source limits taken when this config was accepted.
    pub(crate) fn candidate_source_limits(&self) -> super::CandidateSourceLimits {
        self.source_limits.clone()
    }

    pub(crate) fn normalized_toml(&self) -> &str {
        self.normalized_toml.as_str()
    }

    pub(crate) fn source_manifest(&self) -> &SourceManifest {
        &self.manifest
    }

    pub(crate) fn source_sha256(&self) -> [u8; 32] {
        self.source_sha256
    }

    /// The config file's mtime when this snapshot's bytes were read from it.
    pub(crate) fn read_mtime(&self) -> Option<std::time::Duration> {
        self.read_mtime
    }

    /// SHA-256 of the config file bytes this snapshot was read from, if it
    /// was read from the file.
    pub(crate) fn read_sha256(&self) -> Option<[u8; 32]> {
        self.read_sha256
    }
}

impl std::ops::Deref for AcceptedConfigSnapshot {
    type Target = Config;

    fn deref(&self) -> &Self::Target {
        self.config_ref()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rustbgpd_policy::datasets::DatasetData;
    use rustbgpd_policy::sets::AsnSet;

    use super::*;
    use crate::test_support::tier_authorized_uds_test_config;

    const MAIN_RPOL: &str =
        "import \"lib.rpol\"\nimport \"a-child.rpol\"\npolicy outbound { term rest { accept } }\n";
    const LIB_RPOL: &str = "dataset asn-set customers\npolicy inbound {\n  term customer { if route.origin-as in customers { accept } }\n  term rest { reject }\n}\n";

    // The benchmark library has no `config_history` in its test build; the
    // daemon target runs this test.
    #[cfg(not(feature = "bench-internals"))]
    #[test]
    fn reload_of_empty_tables_keeps_history_and_adopts_the_new_file() {
        use crate::config_history::{RecordOutcome, record_accepted};

        let base = tier_authorized_uds_test_config(
            "[global]\nasn = 65000\nrouter_id = '192.0.2.1'\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = 'json'\n",
        );
        let tables = format!("{base}\n[bmp]\n[rpki]\n[gnmi_dialout]\n");
        for (old, new) in [(&base, &tables), (&tables, &base)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("router.toml");
            let history = dir.path().join("history");
            fs::write(&path, old).unwrap();
            let prior = AcceptedConfigSnapshot::load(&path, None).unwrap();
            record_accepted(&history, &prior).unwrap();

            fs::write(&path, new).unwrap();
            let reload = |prior: &AcceptedConfigSnapshot| {
                AcceptedConfigSnapshot::load_for_reload(
                    &path,
                    prior,
                    &prior.policy.dataset_bindings,
                )
                .unwrap()
            };
            let next = reload(&prior);
            assert_ne!(prior.read_sha256(), next.read_sha256());
            assert_eq!(
                record_accepted(&history, &next).unwrap(),
                RecordOutcome::Deduplicated { evicted: 0 }
            );

            fs::write(&path, new.replace("65000", "65001")).unwrap();
            assert_eq!(
                record_accepted(&history, &reload(&next)).unwrap(),
                RecordOutcome::Recorded { evicted: 0 }
            );
        }
    }

    fn fixture(dir: &Path) -> PathBuf {
        fs::write(dir.join("policy.rpol"), MAIN_RPOL).expect("main rpol");
        fs::write(dir.join("lib.rpol"), LIB_RPOL).expect("import rpol");
        fs::write(
            dir.join("a-child.rpol"),
            "policy child { term rest { accept } }\n",
        )
        .expect("second import");
        fs::write(
            dir.join("a-unit.rpol"),
            "policy second-unit { term rest { accept } }\n",
        )
        .expect("second unit");
        fs::write(dir.join("customers.txt"), "64500\n").expect("dataset");
        let config = tier_authorized_uds_test_config(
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
        fs::write(&path, config).expect("config");
        path
    }

    fn reuse_fixture(dir: &Path) -> PathBuf {
        fs::write(
            dir.join("policy.rpol"),
            "import \"lib.rpol\"\npolicy outbound { term rest { accept } }\n",
        )
        .unwrap();
        fs::write(
            dir.join("lib.rpol"),
            "dataset asn-set customers\n\
             prefix-set edge { 10.0.0.0/8 ge 8 le 32 }\n\
             community-set marked { 65000:1 }\n\
             asn-set origins { 64500 }\n\
             as-path-set paths { \"^64500_\" }\n\
             policy inbound {\n\
               term customer { if route.prefix in edge && route.communities in marked && route.origin-as in origins && route.origin-as in customers { accept } }\n\
               term path { if route.as-path in paths { reject } }\n\
               term rest { reject }\n\
             }\n",
        )
        .unwrap();
        fs::write(dir.join("customers.txt"), "64500\n").unwrap();
        let config = tier_authorized_uds_test_config(
            r#"
[global]
asn = 65000
router_id = "192.0.2.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy]
rpol_files = ["policy.rpol"]
[policy.datasets.customers]
path = "customers.txt"
[[neighbors]]
address = "192.0.2.2"
remote_asn = 65001
import_policy_chain = ["inbound"]
[[neighbors]]
address = "192.0.2.3"
remote_asn = 65002
import_policy_chain = ["inbound"]
[[neighbors]]
address = "192.0.2.4"
remote_asn = 65003
import_policy_chain = ["inbound"]
[[neighbors]]
address = "192.0.2.5"
remote_asn = 65004
import_policy_chain = ["inbound"]
"#,
        );
        let path = dir.join("config.toml");
        fs::write(&path, config).unwrap();
        path
    }

    fn fingerprint(path: &Path, bytes: &[u8]) -> DatasetFileFingerprint {
        DatasetFileFingerprint {
            canonical_path: path.to_path_buf(),
            raw_len: u64::try_from(bytes.len()).unwrap(),
            raw_sha256: Sha256::digest(bytes).into(),
        }
    }

    fn dataset(snapshot: &AcceptedConfigSnapshot) -> Arc<rustbgpd_policy::datasets::DatasetHandle> {
        Arc::clone(
            snapshot
                .config
                .policy
                .dataset_bindings
                .get("customers")
                .unwrap(),
        )
    }

    fn reuse_ctx(origin_asn: u32) -> rustbgpd_policy::RouteContext<'static> {
        static COMMUNITIES: [u32; 1] = [(65_000_u32 << 16) | 1];
        rustbgpd_policy::RouteContext {
            prefix: Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                "10.1.0.0".parse().unwrap(),
                24,
            ))),
            next_hop: None,
            extended_communities: &[],
            communities: &COMMUNITIES,
            large_communities: &[],
            as_path_str: "",
            as_path: None,
            as_path_len: 0,
            origin_asn: Some(origin_asn),
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            peer_address: None,
            peer_asn: None,
            peer_group: None,
            route_type: None,
            family: None,
            evpn_route_type: None,
            local_pref: None,
            med: None,
        }
    }

    fn module_names(unit: &RpolUnitSource) -> Vec<&str> {
        unit.modules
            .iter()
            .map(|module| module.path.file_name().unwrap().to_str().unwrap())
            .collect()
    }

    #[test]
    fn captured_dataset_identity_uses_name_kind_and_bytes_not_path() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let first_path = first.path().join("customers.txt");
        let second_path = second.path().join("customers.txt");
        fs::write(&first_path, "64500\n").unwrap();
        fs::write(&second_path, "64500\n").unwrap();
        let handle = Arc::new(DatasetHandle::new(
            "customers",
            DatasetKind::Asn,
            DatasetData::Asn(AsnSet::new([64500])),
        ));
        let prior = SourceManifest {
            toml_sha256: [0; 32],
            rpol_units: Vec::new(),
            datasets: vec![DatasetSource {
                name: "customers".to_string(),
                kind: DatasetKind::Asn,
                path: first_path.canonicalize().unwrap(),
                length: 6,
                sha256: Sha256::digest(b"64500\n").into(),
            }],
        };

        let exact = load_dataset_captured(
            &second_path,
            None,
            "customers",
            DatasetKind::Asn,
            Some(&handle),
            Some(&handle),
            Some(&prior),
            &SourceFileProtection::default(),
        )
        .unwrap();
        assert!(exact.source_rebound);
        assert_eq!(
            exact.source.canonical_path,
            second_path.canonicalize().unwrap()
        );
        let CapturedDatasetLoad::ExactContent(snapshot) = exact.load else {
            panic!("identical bytes in a new generation directory must skip parsing")
        };
        assert!(Arc::ptr_eq(&snapshot, &handle.pin()));

        fs::write(&first_path, "64501\n").unwrap();
        assert!(matches!(
            load_dataset_captured(
                &first_path,
                None,
                "customers",
                DatasetKind::Asn,
                Some(&handle),
                Some(&handle),
                Some(&prior),
                &SourceFileProtection::default(),
            )
            .unwrap()
            .load,
            CapturedDatasetLoad::Parsed(_)
        ));
        fs::write(&second_path, "64502\n").unwrap();
        let changed_path = load_dataset_captured(
            &second_path,
            None,
            "customers",
            DatasetKind::Asn,
            Some(&handle),
            Some(&handle),
            Some(&prior),
            &SourceFileProtection::default(),
        )
        .unwrap();
        assert!(changed_path.source_rebound);
        assert!(matches!(changed_path.load, CapturedDatasetLoad::Parsed(_)));

        fs::write(&second_path, "64500\n").unwrap();
        assert!(matches!(
            load_dataset_captured(
                &second_path,
                None,
                "vendors",
                DatasetKind::Asn,
                Some(&handle),
                Some(&handle),
                Some(&prior),
                &SourceFileProtection::default(),
            )
            .unwrap()
            .load,
            CapturedDatasetLoad::Parsed(_)
        ));
        let kind_mismatch = load_dataset_captured(
            &second_path,
            None,
            "customers",
            DatasetKind::Prefix,
            Some(&handle),
            Some(&handle),
            Some(&prior),
            &SourceFileProtection::default(),
        )
        .expect_err("kind mismatch must parse as the candidate kind");
        assert!(kind_mismatch.source.is_some());
    }

    #[test]
    fn identical_dataset_in_new_generation_reuses_isolated_candidate_snapshot() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let first_path = reuse_fixture(first.path());
        let second_path = reuse_fixture(second.path());
        let prior = AcceptedConfigSnapshot::load(&first_path, None).unwrap();
        let prior_handle = dataset(&prior);
        let prior_snapshot = prior_handle.pin();

        let candidate = AcceptedConfigSnapshot::load(&second_path, Some(&prior)).unwrap();
        let candidate_handle = dataset(&candidate);
        assert!(!Arc::ptr_eq(&prior_handle, &candidate_handle));
        assert!(Arc::ptr_eq(&prior_snapshot, &candidate_handle.pin()));
        assert_eq!(candidate.policy.dataset_events.swapped.len(), 0);
        assert_eq!(candidate.policy.dataset_events.failed.len(), 0);
        assert_eq!(
            candidate.manifest.datasets[0].path,
            second.path().join("customers.txt").canonicalize().unwrap()
        );
        assert_eq!(
            candidate.manifest.datasets[0].sha256,
            prior.manifest.datasets[0].sha256
        );

        let resolved = candidate.resolved_neighbors().unwrap();
        let compiled = resolved[0].import_policy.as_ref().unwrap();
        fs::write(second.path().join("customers.txt"), "64502\n").unwrap();
        let changed_path = AcceptedConfigSnapshot::load(&second_path, Some(&prior)).unwrap();
        assert_eq!(changed_path.policy.dataset_events.swapped, ["customers"]);
        assert!(!Arc::ptr_eq(&dataset(&changed_path).pin(), &prior_snapshot));
        assert_eq!(
            changed_path.manifest.datasets[0].path,
            second.path().join("customers.txt").canonicalize().unwrap()
        );
        assert_ne!(
            changed_path.manifest.datasets[0].sha256,
            prior.manifest.datasets[0].sha256
        );

        prior_handle.refresh(DatasetData::Asn(AsnSet::new([64501])));
        assert_eq!(candidate_handle.pin().data, prior_snapshot.data);
        assert_eq!(
            compiled.evaluate(&reuse_ctx(64500)).action,
            rustbgpd_policy::PolicyAction::Permit
        );
        assert_eq!(
            compiled.evaluate(&reuse_ctx(64501)).action,
            rustbgpd_policy::PolicyAction::Deny
        );
    }

    #[test]
    fn retry_after_accepted_effect_before_dataset_commit_reparses_live_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = reuse_fixture(dir.path());
        let accepted_a = AcceptedConfigSnapshot::load(&path, None).unwrap();
        let live_bindings = accepted_a.policy.dataset_bindings.detached_clone();
        let live_config = accepted_a
            .runtime_config_without_sources(
                accepted_a.normalized_toml(),
                &accepted_a.policy.rpol_files,
                accepted_a.policy.rpol.clone(),
                &live_bindings,
            )
            .unwrap();
        let live_resolved = live_config.resolved_neighbors().unwrap();
        let installed = live_resolved[0].import_policy.as_ref().unwrap();
        assert_eq!(
            installed.evaluate(&reuse_ctx(64500)).action,
            rustbgpd_policy::PolicyAction::Permit
        );

        fs::write(dir.path().join("customers.txt"), "64502\n").unwrap();
        let accepted_b =
            AcceptedConfigSnapshot::load_for_reload(&path, &accepted_a, &live_bindings).unwrap();
        assert_eq!(accepted_b.policy.dataset_events.swapped, ["customers"]);
        // Model a later pre-commit failure: desired provenance advanced to B,
        // but the running handle and every installed dependent still serve A.
        assert_eq!(
            installed.evaluate(&reuse_ctx(64500)).action,
            rustbgpd_policy::PolicyAction::Permit
        );

        let retry =
            AcceptedConfigSnapshot::load_for_reload(&path, &accepted_b, &live_bindings).unwrap();
        let retry_handle = dataset(&retry);
        assert_eq!(retry.policy.dataset_events.swapped, ["customers"]);
        assert!(!Arc::ptr_eq(
            &retry_handle.pin(),
            &dataset(&accepted_b).pin()
        ));
        assert_eq!(
            retry.manifest.datasets[0].sha256,
            <[u8; 32]>::from(Sha256::digest(b"64502\n"))
        );
        assert_eq!(
            retry.resolved_neighbors().unwrap()[0]
                .import_policy
                .as_ref()
                .unwrap()
                .evaluate(&reuse_ctx(64500))
                .action,
            rustbgpd_policy::PolicyAction::Deny
        );

        let mut retry_config = retry.config();
        let commit = retry_config.prepare_staged_datasets(&live_bindings);
        assert!(!commit.is_empty());
        assert_eq!(
            installed.evaluate(&reuse_ctx(64500)).action,
            rustbgpd_policy::PolicyAction::Permit
        );
        commit.commit();
        assert_eq!(
            installed.evaluate(&reuse_ctx(64500)).action,
            rustbgpd_policy::PolicyAction::Deny
        );
        assert_eq!(
            live_bindings.get("customers").unwrap().pin().data,
            retry_handle.pin().data
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario proves reuse, candidate dataset ownership, evaluation, and rejection isolation"
    )]
    fn accepted_reload_reuses_rpol_storage_without_reusing_dataset_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = reuse_fixture(dir.path());
        let prior = AcceptedConfigSnapshot::load(&path, None).unwrap();
        let prior_file = Arc::clone(&prior.policy.rpol.policies["inbound"].file);
        let prior_dataset = dataset(&prior);
        let prior_resolved = prior.resolved_neighbors().unwrap();
        let compiled = |neighbor: &crate::config::ResolvedNeighbor| {
            Arc::clone(
                neighbor.import_policy.as_ref().unwrap().policies[0]
                    .rpol
                    .as_ref()
                    .unwrap(),
            )
        };
        let prior_compiled: Vec<_> = prior_resolved.iter().map(compiled).collect();
        assert!(
            prior_compiled[1..]
                .iter()
                .all(|chain| Arc::ptr_eq(&chain.prefix_sets[0], &prior_compiled[0].prefix_sets[0]))
        );
        assert!(
            prior_compiled[1..].iter().all(|chain| Arc::ptr_eq(
                &chain.as_path_sets[0],
                &prior_compiled[0].as_path_sets[0]
            ))
        );

        let unchanged = AcceptedConfigSnapshot::load(&path, Some(&prior)).unwrap();
        let unchanged_dataset = dataset(&unchanged);
        assert!(!Arc::ptr_eq(&unchanged_dataset, &prior_dataset));
        assert!(Arc::ptr_eq(&unchanged_dataset.pin(), &prior_dataset.pin()));
        assert!(Arc::ptr_eq(
            &unchanged.policy.rpol.policies["inbound"].file,
            &prior_file
        ));
        assert!(Arc::ptr_eq(
            &unchanged.policy.rpol.policies["outbound"].file,
            &prior_file
        ));
        let unchanged_resolved = unchanged.resolved_neighbors().unwrap();
        for (old, new) in prior_compiled
            .iter()
            .zip(unchanged_resolved.iter().map(compiled))
        {
            assert!(!Arc::ptr_eq(old, &new));
            assert!(Arc::ptr_eq(&old.prefix_sets[0], &new.prefix_sets[0]));
            assert!(Arc::ptr_eq(&old.community_sets[0], &new.community_sets[0]));
            assert!(Arc::ptr_eq(&old.asn_sets[0], &new.asn_sets[0]));
            assert!(Arc::ptr_eq(&old.as_path_sets[0], &new.as_path_sets[0]));
        }

        fs::write(dir.path().join("customers.txt"), "64501\n").unwrap();
        let changed_dataset = AcceptedConfigSnapshot::load(&path, Some(&prior)).unwrap();
        assert!(Arc::ptr_eq(
            &changed_dataset.policy.rpol.policies["inbound"].file,
            &prior_file
        ));
        let candidate_dataset = dataset(&changed_dataset);
        assert!(!Arc::ptr_eq(&candidate_dataset, &prior_dataset));
        assert!(!Arc::ptr_eq(&candidate_dataset.pin(), &prior_dataset.pin()));
        assert_eq!(changed_dataset.policy.dataset_events.swapped, ["customers"]);
        assert_ne!(
            changed_dataset.manifest.datasets[0].sha256,
            prior.manifest.datasets[0].sha256
        );
        let candidate = changed_dataset.resolved_neighbors().unwrap();
        let candidate_compiled = candidate[0].import_policy.as_ref().unwrap().policies[0]
            .rpol
            .as_ref()
            .unwrap();
        assert!(Arc::ptr_eq(
            &candidate_compiled.datasets[0].handle,
            &candidate_dataset
        ));
        assert_eq!(
            prior_resolved[0]
                .import_policy
                .as_ref()
                .unwrap()
                .evaluate(&reuse_ctx(64500))
                .action,
            rustbgpd_policy::PolicyAction::Permit
        );
        assert_eq!(
            candidate[0]
                .import_policy
                .as_ref()
                .unwrap()
                .evaluate(&reuse_ctx(64500))
                .action,
            rustbgpd_policy::PolicyAction::Deny
        );

        let prior_config = fs::read_to_string(&path).unwrap();
        fs::write(
            &path,
            prior_config.replace("remote_asn = 65001", "remote_asn = 0"),
        )
        .unwrap();
        assert!(AcceptedConfigSnapshot::load(&path, Some(&prior)).is_err());
        assert!(Arc::ptr_eq(
            &prior.policy.rpol.policies["inbound"].file,
            &prior_file
        ));
        assert_eq!(
            prior_dataset.pin().data,
            DatasetData::Asn(AsnSet::new([64500]))
        );
        let after_rejection = prior.resolved_neighbors().unwrap();
        assert!(Arc::ptr_eq(
            &prior_compiled[0].prefix_sets[0],
            &compiled(&after_rejection[0]).prefix_sets[0]
        ));
    }

    #[test]
    fn source_free_derivation_retains_roster_and_rejects_inventory_change() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = AcceptedConfigSnapshot::load(&fixture(dir.path()), None).unwrap();
        fs::remove_file(dir.path().join("policy.rpol")).unwrap();
        fs::remove_file(dir.path().join("lib.rpol")).unwrap();
        fs::remove_file(dir.path().join("a-child.rpol")).unwrap();
        fs::remove_file(dir.path().join("a-unit.rpol")).unwrap();
        fs::remove_file(dir.path().join("customers.txt")).unwrap();

        let mut fib_only = snapshot.config();
        fib_only.fib_tables.push(super::super::FibTableConfig {
            name: "edge".to_string(),
            table_id: 100,
            vrf: None,
            metric: 100,
            protocol: super::super::DEFAULT_FIB_PROTOCOL,
            resolve_via_table: None,
            families: super::super::default_fib_families(),
            allowed_peer_groups: Vec::new(),
            allowed_neighbors: Vec::new(),
            max_routes: None,
            maximum_paths: None,
            maximum_paths_ebgp: None,
            maximum_paths_ibgp: None,
            policy: None,
            allow_default_route: false,
            preferred_sources: Vec::new(),
        });
        let derived = snapshot
            .derive_config(fib_only)
            .expect("post-capture derivation must not reread deleted sources");
        assert_eq!(derived.manifest.rpol_units, snapshot.manifest.rpol_units);
        assert_eq!(derived.manifest.datasets, snapshot.manifest.datasets);

        let live_bindings = snapshot.policy.dataset_bindings.detached_clone();
        let live_dataset = Arc::clone(live_bindings.get("customers").unwrap());
        let supplied_rpol = snapshot.policy.rpol.clone();
        let supplied_file = Arc::clone(&supplied_rpol.policies["outbound"].file);
        let runtime = snapshot
            .runtime_config_without_sources(
                snapshot.normalized_toml(),
                &snapshot.policy.rpol_files,
                supplied_rpol,
                &live_bindings,
            )
            .expect("runtime reconstruction must not reread deleted external sources");
        assert!(Arc::ptr_eq(
            runtime.policy.dataset_bindings.get("customers").unwrap(),
            &live_dataset
        ));
        assert!(Arc::ptr_eq(
            &runtime.policy.rpol.policies["outbound"].file,
            &supplied_file
        ));

        let mut changed_roster = snapshot.config();
        changed_roster
            .policy
            .rpol_files
            .push("/new/source.rpol".to_string());
        assert!(
            snapshot.derive_config(changed_roster).is_err(),
            "a source-free mutation must not relabel changed external inventory"
        );
    }

    #[test]
    fn dialout_target_can_be_retired_after_its_ca_disappears() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let ca = dir.path().join("collector.pem");
        fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let retired = tier_authorized_uds_test_config(
            r#"
[global]
asn = 65000
router_id = "192.0.2.1"
listen_port = 179
[global.telemetry]
log_format = "json"
"#,
        );
        let target = format!(
            "{retired}\n[[gnmi_dialout.targets]]\nname = \"collector\"\naddress = \"192.0.2.9:50051\"\n\
             tls_ca_file = {ca:?}\n\
             paths = [\"network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/global/state/as\"]\n"
        );
        fs::write(&path, &target).unwrap();
        let accepted = AcceptedConfigSnapshot::load(&path, None).unwrap();
        fs::remove_file(&ca).unwrap();

        let bindings = accepted.policy.dataset_bindings.clone();
        let running = accepted
            .runtime_config_without_sources(
                accepted.normalized_toml(),
                &[],
                rustbgpd_policy::rpol::RpolPolicySet::default(),
                &bindings,
            )
            .expect("the running baseline must not reopen credential files");
        assert_eq!(running.gnmi_dialout, accepted.config_ref().gnmi_dialout);

        let error = AcceptedConfigSnapshot::load_for_reload(&path, &accepted, &bindings)
            .err()
            .expect("a candidate that names the missing CA must be refused");
        assert!(error.contains("gnmi_dialout.tls_ca_file"), "{error}");
        fs::write(&path, &retired).unwrap();
        let desired = AcceptedConfigSnapshot::load_for_reload(&path, &accepted, &bindings).unwrap();
        assert!(desired.config_ref().gnmi_dialout.is_none());
    }

    #[test]
    fn partial_reload_runtime_roster_stays_distinct_from_accepted_desired() {
        let dir = tempfile::tempdir().unwrap();
        let desired = AcceptedConfigSnapshot::load(&fixture(dir.path()), None).unwrap();
        fs::remove_file(dir.path().join("policy.rpol")).unwrap();
        fs::remove_file(dir.path().join("lib.rpol")).unwrap();
        fs::remove_file(dir.path().join("a-child.rpol")).unwrap();
        fs::remove_file(dir.path().join("a-unit.rpol")).unwrap();
        fs::remove_file(dir.path().join("customers.txt")).unwrap();

        let runtime_toml = tier_authorized_uds_test_config(
            r#"
[global]
asn = 65000
router_id = "192.0.2.1"
listen_port = 179
[global.telemetry]
log_format = "json"
"#,
        );
        let runtime = desired
            .runtime_config_without_sources(
                &runtime_toml,
                &[],
                rustbgpd_policy::rpol::RpolPolicySet::default(),
                &rustbgpd_policy::datasets::DatasetBindings::default(),
            )
            .expect("runtime A must reconstruct independently of desired roster B");

        assert_eq!(runtime.policy.rpol_files.len(), 0);
        assert!(runtime.policy.datasets.is_empty());
        assert_eq!(desired.policy.rpol_files.len(), 2);
        assert_eq!(desired.policy.datasets.len(), 1);
    }

    #[test]
    fn digest_canonical_framing_is_stable() {
        let manifest = SourceManifest {
            toml_sha256: [0x11; 32],
            rpol_units: vec![RpolUnitSource {
                modules: vec![RpolModuleSource {
                    path: PathBuf::from("/policy"),
                    length: 3,
                    sha256: [0x22; 32],
                    imports: vec![0, 1],
                }],
            }],
            datasets: vec![DatasetSource {
                name: "customers".to_string(),
                kind: DatasetKind::Asn,
                path: PathBuf::from("/dataset"),
                length: 4,
                sha256: [0x33; 32],
            }],
        };
        // Golden over the ADR-0121 domain, every roster count, and every
        // field length. Removing any one of those production frames changes
        // this digest and makes the test red.
        assert_eq!(
            manifest.source_sha256(),
            [
                0xea, 0x0d, 0x43, 0x50, 0x1b, 0x20, 0x1f, 0xce, 0xc9, 0x72, 0x4d, 0x17, 0xad, 0xa9,
                0x60, 0x3e, 0x72, 0xa6, 0x35, 0xcc, 0x9c, 0x04, 0x85, 0x23, 0xb6, 0x44, 0x9f, 0x0e,
                0x4c, 0x7e, 0x60, 0x09,
            ]
        );
    }

    #[test]
    fn external_sources_digest_ignores_document_but_not_source_bytes() {
        let manifest = SourceManifest {
            toml_sha256: [0x11; 32],
            rpol_units: vec![RpolUnitSource {
                modules: vec![RpolModuleSource {
                    path: PathBuf::from("/policy"),
                    length: 3,
                    sha256: [0x22; 32],
                    imports: vec![0, 1],
                }],
            }],
            datasets: vec![DatasetSource {
                name: "customers".to_string(),
                kind: DatasetKind::Asn,
                path: PathBuf::from("/dataset"),
                length: 4,
                sha256: [0x33; 32],
            }],
        };
        let mut document_only = manifest.clone();
        document_only.toml_sha256 = [0x44; 32];
        assert_eq!(
            manifest.external_sources_sha256(),
            document_only.external_sources_sha256(),
            "a document-only edit is not an external-source change"
        );
        assert_ne!(manifest.source_sha256(), document_only.source_sha256());

        let mut dataset_edit = manifest.clone();
        dataset_edit.datasets[0].sha256 = [0x55; 32];
        assert_ne!(
            manifest.external_sources_sha256(),
            dataset_edit.external_sources_sha256()
        );
        let mut rpol_edit = manifest.clone();
        rpol_edit.rpol_units[0].modules[0].sha256 = [0x66; 32];
        assert_ne!(
            manifest.external_sources_sha256(),
            rpol_edit.external_sources_sha256()
        );
        // Distinct domain separation from the full source digest even for
        // identical rosters.
        assert_ne!(manifest.external_sources_sha256(), manifest.source_sha256());
    }

    #[test]
    fn datasets_finish_in_name_byte_order_not_insertion_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut left = SourceCapture::default();
        left.push_dataset(
            "zeta",
            DatasetKind::Asn,
            &fingerprint(&dir.path().join("z"), b"1"),
        );
        left.push_dataset(
            "alpha",
            DatasetKind::Prefix,
            &fingerprint(&dir.path().join("a"), b"2"),
        );
        let mut right = SourceCapture::default();
        right.push_dataset(
            "alpha",
            DatasetKind::Prefix,
            &fingerprint(&dir.path().join("a"), b"2"),
        );
        right.push_dataset(
            "zeta",
            DatasetKind::Asn,
            &fingerprint(&dir.path().join("z"), b"1"),
        );
        let left = left.finish([7; 32]);
        let right = right.finish([7; 32]);
        assert_eq!(left.datasets[0].name, "alpha");
        assert_eq!(
            left.dataset("alpha", DatasetKind::Prefix),
            Some(&left.datasets[0])
        );
        assert_eq!(
            left.dataset("zeta", DatasetKind::Asn),
            Some(&left.datasets[1])
        );
        assert!(left.dataset("zeta", DatasetKind::Prefix).is_none());
        assert!(left.dataset_named("beta").is_none());
        assert_eq!(left, right);
        assert_eq!(left.source_sha256(), right.source_sha256());
    }

    #[test]
    fn capture_keeps_configured_rpol_unit_order() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = AcceptedConfigSnapshot::load(&fixture(dir.path()), None).unwrap();
        let units = &snapshot.manifest.rpol_units;
        assert_eq!(module_names(&units[0])[0], "policy.rpol");
        assert_eq!(module_names(&units[1])[0], "a-unit.rpol");
    }

    #[test]
    fn capture_keeps_resolver_file_index_order() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = AcceptedConfigSnapshot::load(&fixture(dir.path()), None).unwrap();
        assert_eq!(
            module_names(&snapshot.manifest.rpol_units[0]),
            ["policy.rpol", "lib.rpol", "a-child.rpol"]
        );
    }

    #[test]
    fn capture_keeps_import_edge_declaration_order() {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = AcceptedConfigSnapshot::load(&fixture(dir.path()), None).unwrap();
        let unit = &snapshot.manifest.rpol_units[0];
        let names = module_names(unit);
        let targets: Vec<_> = unit.modules[0]
            .imports
            .iter()
            .map(|&index| names[index as usize])
            .collect();
        assert_eq!(targets, ["lib.rpol", "a-child.rpol"]);
    }

    #[test]
    fn semantically_equal_dataset_rewrite_changes_source_identity() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = fixture(dir.path());
        let before = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        fs::write(dir.path().join("customers.txt"), "# same set\n64500\n").unwrap();
        let after = AcceptedConfigSnapshot::load(&config_path, Some(&before)).unwrap();

        assert_eq!(dataset(&before).pin().data, dataset(&after).pin().data);
        assert_ne!(
            before.manifest.datasets[0].sha256,
            after.manifest.datasets[0].sha256
        );
        assert_ne!(before.source_sha256, after.source_sha256);
    }

    #[test]
    fn config_changed_during_read_rejects_a_valid_prefix() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path());
        let prior = AcceptedConfigSnapshot::load(&path, None).unwrap();
        // The second case rewrites bytes in place, so only the mtime moves.
        for append in [true, false] {
            let error = AcceptedConfigSnapshot::load_captured(
                &path,
                Some(&prior),
                Some(&prior.config.policy.dataset_bindings),
                || {
                    let mut file = fs::OpenOptions::new()
                        .write(true)
                        .append(append)
                        .open(&path)
                        .unwrap();
                    if append {
                        writeln!(file, "\n# rest of save").unwrap();
                    } else {
                        let bytes = fs::read(&path).unwrap();
                        file.write_all(&bytes).unwrap();
                        file.set_modified(std::time::UNIX_EPOCH).unwrap();
                    }
                },
                || {},
            )
            .err()
            .expect("must not accept an incomplete save");
            assert!(
                error.contains("changed while reading; retry after the save finishes"),
                "append={append}: {error}"
            );
        }
        AcceptedConfigSnapshot::load(&path, Some(&prior)).expect("complete save loads");
    }

    #[test]
    fn config_replaced_by_rename_during_read_keeps_the_complete_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path());
        let prior = AcceptedConfigSnapshot::load(&path, None).unwrap();
        let replacement = dir.path().join("replacement.toml");
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("\n# next generation\n");
        fs::write(&replacement, text).unwrap();
        let during = AcceptedConfigSnapshot::load_captured(
            &path,
            None,
            None,
            || fs::rename(&replacement, &path).unwrap(),
            || {},
        )
        .expect("a rename leaves the open file complete");
        assert_eq!(during.read_sha256, prior.read_sha256);
        let next = AcceptedConfigSnapshot::load(&path, None).unwrap();
        assert_ne!(next.read_sha256, prior.read_sha256);
    }

    #[test]
    fn dataset_changed_during_reload_keeps_previous_dataset_and_reports_retry() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path());
        let dataset_path = dir.path().join("customers.txt");
        let prior = AcceptedConfigSnapshot::load(&path, None).unwrap();
        let prior_handle = prior
            .config
            .policy
            .dataset_bindings
            .get("customers")
            .unwrap();
        let prior_data = prior_handle.pin().data.clone();
        assert_eq!(prior_data.records(), 1);
        assert_eq!(prior_handle.status().last_error, None);

        // Simulate an in-place save that has written the first line when the
        // reload reads the file, then appends the remaining line before the
        // load finishes.
        let dataset_canon = dataset_path.canonicalize().unwrap();
        let edit_dataset = dataset_path.clone();
        let _guard =
            rustbgpd_policy::datasets::set_after_read_hook(Some(dataset_canon), move |_| {
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .open(&edit_dataset)
                    .unwrap();
                writeln!(file, "64501").unwrap();
            });
        let mut reloaded = AcceptedConfigSnapshot::load_for_reload(
            &path,
            &prior,
            &prior.config.policy.dataset_bindings,
        )
        .expect("reload keeps prior dataset when a dataset refresh fails");
        let failed = &reloaded.config.policy.dataset_events.failed;
        assert_eq!(failed.len(), 1, "torn dataset read must fail: {failed:?}");
        assert_eq!(failed[0].0, "customers");
        assert!(
            failed[0]
                .1
                .contains("changed while reading; retry after the save finishes"),
            "{}",
            failed[0].1
        );
        assert_eq!(reloaded.config.policy.dataset_events.swapped.len(), 0);
        // SIGHUP prepares the staged dataset generation and rejects any
        // failed refresh without mutating the live handle's snapshot, while
        // recording the failure reason for operator status.
        assert_eq!(prior_handle.status().last_error, None);
        let plan = Arc::make_mut(&mut reloaded.config)
            .prepare_staged_datasets(&prior.config.policy.dataset_bindings);
        let err = plan
            .prepare_generation(&prior.config, &reloaded.config)
            .err()
            .expect("generation preparation must reject a failed dataset refresh");
        assert!(
            err.contains("changed while reading; retry after the save finishes"),
            "{err}"
        );
        assert_eq!(prior_handle.pin().data, prior_data);
        assert!(
            prior_handle
                .status()
                .last_error
                .as_deref()
                .is_some_and(|reason| {
                    reason.contains("changed while reading; retry after the save finishes")
                }),
            "{:?}",
            prior_handle.status()
        );

        // Once the save has finished, the next reload starts from `prior`
        // (not the refused candidate) and publishes the complete file.
        let mut next = AcceptedConfigSnapshot::load_for_reload(
            &path,
            &prior,
            &prior.config.policy.dataset_bindings,
        )
        .unwrap();
        assert_eq!(next.config.policy.dataset_events.failed.len(), 0);
        let plan = Arc::make_mut(&mut next.config)
            .prepare_staged_datasets(&prior.config.policy.dataset_bindings);
        let prepared = plan
            .prepare_generation(&prior.config, &next.config)
            .expect("clean reload prepares generation");
        drop(prepared.publish());
        assert_eq!(prior_handle.pin().data.records(), 2);
        assert_eq!(prior_handle.status().last_error, None);
    }

    #[test]
    fn dataset_replaced_by_rename_during_reload_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path());
        let dataset_path = dir.path().join("customers.txt");
        let replacement = dir.path().join("customers.txt.new");
        let prior = AcceptedConfigSnapshot::load(&path, None).unwrap();
        fs::write(&dataset_path, "64500\n64501\n").unwrap();
        fs::write(&replacement, "64500\n64501\n64502\n").unwrap();

        let dataset_canon = dataset_path.canonicalize().unwrap();
        let swap_dataset = dataset_path.clone();
        let _guard =
            rustbgpd_policy::datasets::set_after_read_hook(Some(dataset_canon), move |_| {
                fs::rename(&replacement, &swap_dataset).unwrap();
            });
        let mut during = AcceptedConfigSnapshot::load_for_reload(
            &path,
            &prior,
            &prior.config.policy.dataset_bindings,
        )
        .unwrap();
        assert_eq!(during.config.policy.dataset_events.failed.len(), 0);
        let plan = Arc::make_mut(&mut during.config)
            .prepare_staged_datasets(&prior.config.policy.dataset_bindings);
        let prepared = plan
            .prepare_generation(&prior.config, &during.config)
            .expect("rename leaves open descriptor complete for generation");
        drop(prepared.publish());
        let handle = prior
            .config
            .policy
            .dataset_bindings
            .get("customers")
            .unwrap();
        assert_eq!(handle.pin().data.records(), 2);
        assert_eq!(handle.status().last_error, None);
    }

    #[test]
    fn dataset_and_rpol_changed_during_startup_or_reload_report_retry() {
        use std::io::Write as _;

        // Startup: dataset modified mid-read fails fatally with retry message.
        let dir = tempfile::tempdir().unwrap();
        let path = fixture(dir.path());
        let dataset_path = dir.path().join("customers.txt");
        let dataset_canon = dataset_path.canonicalize().unwrap();
        let edit_dataset = dataset_path.clone();
        let _guard =
            rustbgpd_policy::datasets::set_after_read_hook(Some(dataset_canon), move |_| {
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .open(&edit_dataset)
                    .unwrap();
                writeln!(file, "64501").unwrap();
            });
        let err = AcceptedConfigSnapshot::load(&path, None)
            .err()
            .expect("startup must refuse a dataset changed mid-read");
        assert!(
            err.contains("changed while reading; retry after the save finishes"),
            "{err}"
        );

        // Reload: .rpol module modified mid-read rejects the reload with retry message.
        let prior = AcceptedConfigSnapshot::load(&path, None).unwrap();
        let rpol_path = dir.path().join("lib.rpol");
        let rpol_canon = rpol_path.canonicalize().unwrap();
        let edit_rpol = rpol_path.clone();
        let _guard = rustbgpd_policy::datasets::set_after_read_hook(Some(rpol_canon), move |_| {
            let mut file = fs::OpenOptions::new()
                .append(true)
                .open(&edit_rpol)
                .unwrap();
            writeln!(file, "# rest of save").unwrap();
        });
        let err = AcceptedConfigSnapshot::load_for_reload(
            &path,
            &prior,
            &prior.config.policy.dataset_bindings,
        )
        .err()
        .expect("reload must refuse an .rpol module changed mid-read");
        assert!(
            err.contains("changed while reading; retry after the save finishes"),
            "{err}"
        );
    }

    #[test]
    fn capture_never_rereads_external_sources() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = fixture(dir.path());
        let snapshot = AcceptedConfigSnapshot::load_with_hook(&config_path, None, || {
            fs::remove_file(dir.path().join("policy.rpol")).unwrap();
            fs::remove_file(dir.path().join("lib.rpol")).unwrap();
            fs::remove_file(dir.path().join("a-child.rpol")).unwrap();
            fs::remove_file(dir.path().join("a-unit.rpol")).unwrap();
            fs::remove_file(dir.path().join("customers.txt")).unwrap();
        })
        .unwrap();

        assert_eq!(snapshot.manifest.rpol_units[0].modules.len(), 3);
        assert_eq!(snapshot.manifest.datasets[0].length, 6);
        assert_eq!(
            snapshot.manifest.datasets[0].sha256,
            <[u8; 32]>::from(Sha256::digest(b"64500\n"))
        );
    }

    /// Red proof: moving the hook before external capture, omitting detached
    /// bindings, or rereading a source after the hook changes the captured
    /// digest and makes the first/second generation assertions collapse.
    #[test]
    fn retained_load_captures_one_detached_external_generation() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = fixture(dir.path());
        let retained = fs::read_to_string(&config_path).unwrap();
        let first =
            AcceptedConfigSnapshot::load_retained_with_hook(&retained, &config_path, || {
                fs::write(dir.path().join("customers.txt"), "64501\n").unwrap();
            })
            .unwrap();
        let second = AcceptedConfigSnapshot::load_retained(&retained, &config_path).unwrap();
        assert_ne!(first.source_sha256(), second.source_sha256());
        let first_handle = first
            .config_ref()
            .policy
            .dataset_bindings
            .handles()
            .next()
            .unwrap();
        let second_handle = second
            .config_ref()
            .policy
            .dataset_bindings
            .handles()
            .next()
            .unwrap();
        assert!(!Arc::ptr_eq(first_handle, second_handle));
        let DatasetData::Asn(first_data) = &first_handle.pin().data else {
            panic!("fixture dataset must be an ASN set");
        };
        assert!(first_data.contains(64500));
        assert!(!first_data.contains(64501));
        let DatasetData::Asn(second_data) = &second_handle.pin().data else {
            panic!("fixture dataset must be an ASN set");
        };
        assert!(!second_data.contains(64500));
        assert!(second_data.contains(64501));
    }

    #[test]
    fn failed_staged_refresh_retains_prior_accepted_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = fixture(dir.path());
        let before = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        fs::write(dir.path().join("customers.txt"), "not-an-asn\n").unwrap();
        let after = AcceptedConfigSnapshot::load(&config_path, Some(&before)).unwrap();

        assert_eq!(after.config.policy.dataset_events.failed.len(), 1);
        assert_eq!(after.manifest.datasets, before.manifest.datasets);
        assert_eq!(after.source_sha256, before.source_sha256);
        let after_handle = dataset(&after);
        let generation = after_handle.pin().generation;
        dataset(&before).refresh(DatasetData::Asn(AsnSet::new([64501])));
        assert_eq!(after_handle.pin().generation, generation);
        assert_eq!(
            after_handle.pin().data,
            DatasetData::Asn(AsnSet::new([64500]))
        );

        after
            .config()
            .policy
            .dataset_bindings
            .get("customers")
            .unwrap()
            .refresh(DatasetData::Asn(AsnSet::new([64502])));
        assert_eq!(after_handle.pin().generation, generation);
        assert_eq!(
            after_handle.pin().data,
            DatasetData::Asn(AsnSet::new([64500]))
        );
    }

    #[cfg(unix)]
    #[test]
    fn canonical_rpol_path_preserves_invalid_utf8_bytes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let config_path = fixture(dir.path());
        fs::remove_file(dir.path().join("policy.rpol")).unwrap();
        let first_target = dir
            .path()
            .join(OsString::from_vec(b"policy-\xff.rpol".to_vec()));
        let second_target = dir
            .path()
            .join(OsString::from_vec(b"policy-\xfe.rpol".to_vec()));
        fs::write(&first_target, MAIN_RPOL).unwrap();
        fs::write(&second_target, MAIN_RPOL).unwrap();
        let entry = dir.path().join("policy.rpol");
        symlink(&first_target, &entry).unwrap();

        let first = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        fs::remove_file(&entry).unwrap();
        symlink(&second_target, &entry).unwrap();
        let second = AcceptedConfigSnapshot::load(&config_path, None).unwrap();
        let first_raw_path = first.manifest.rpol_units[0].modules[0]
            .path
            .as_os_str()
            .as_bytes();
        assert!(first_raw_path.contains(&0xff));
        assert!(
            second.manifest.rpol_units[0].modules[0]
                .path
                .as_os_str()
                .as_bytes()
                .contains(&0xfe)
        );
        // Lossy display renders both bytes as U+FFFD; if digest identity uses it,
        // snapshots collapse and this assertion goes red.
        assert_ne!(first.source_sha256, second.source_sha256);
    }

    #[test]
    fn relative_config_path_records_the_absolute_launch_roster() {
        const CHILD_DIR_ENV: &str = "RUSTBGPD_RELATIVE_CONFIG_TEST_DIR";
        let Some(dir) = std::env::var_os(CHILD_DIR_ENV) else {
            // The working directory is process-wide: resolve the relative
            // launch only in a dedicated invocation of this one test.
            let dir = tempfile::tempdir().unwrap();
            let config_path = fixture(dir.path());
            fs::create_dir(dir.path().join("roots")).unwrap();
            let toml = fs::read_to_string(&config_path).unwrap();
            fs::write(
                &config_path,
                toml.replace("rpol_files = [", "rpol_roots = [\"roots\"]\nrpol_files = ["),
            )
            .unwrap();
            let dir = fs::canonicalize(dir.path()).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "config::source_provenance::tests::relative_config_path_records_the_absolute_launch_roster",
                    "--test-threads=1",
                ])
                .current_dir(&dir)
                .env(CHILD_DIR_ENV, &dir)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        };
        let dir = PathBuf::from(dir);
        let relative = AcceptedConfigSnapshot::load(Path::new("config.toml"), None).unwrap();
        let absolute = AcceptedConfigSnapshot::load(&dir.join("config.toml"), None).unwrap();
        let roster = |snapshot: &AcceptedConfigSnapshot| {
            let policy = &snapshot.config.policy;
            (
                policy.rpol_files.clone(),
                policy.rpol_roots.clone(),
                policy
                    .datasets
                    .values()
                    .map(|dataset| dataset.path.clone())
                    .collect::<Vec<_>>(),
                snapshot.config.file_path.clone(),
            )
        };
        let expected = (
            vec![
                dir.join("policy.rpol").display().to_string(),
                dir.join("a-unit.rpol").display().to_string(),
            ],
            vec![dir.join("roots").display().to_string()],
            vec![dir.join("customers.txt").display().to_string()],
            Some(dir.join("config.toml")),
        );
        assert_eq!(roster(&absolute), expected);
        assert_eq!(roster(&relative), expected);
        assert_eq!(relative.normalized_toml, absolute.normalized_toml);
        assert_eq!(relative.source_sha256, absolute.source_sha256);
    }
}
