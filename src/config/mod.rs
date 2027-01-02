mod canonical;
mod defaults;
pub mod diagnostic;
mod networks;
mod parse;
pub(crate) mod policy_equivalence;
use policy_equivalence::retain_installed_policy;
pub mod profiles;
mod resolution;
pub(crate) use resolution::{ChunkedSetStore, transport_tcp_ao_keyring};
mod restart_fields;
pub(crate) use defaults::{keep_fib_maximum_paths, keep_fib_tables, keep_running_form};
mod schema;
pub(crate) mod source_provenance;
mod srv6;
pub mod srv6_import;
pub(crate) use source_provenance::AcceptedConfigSnapshot;
mod unnumbered;
use unnumbered::interface_only_counts;
#[cfg(test)]
pub(crate) use unnumbered::interface_only_session_changes;
pub(crate) use unnumbered::{BindTimeProjection, pin_reload_tcp_mss};
pub use unnumbered::{
    NeighborList, RemoteAsn, UnnumberedConfig, interface_only_neighbors_changed,
    interface_only_rebinds, unnumbered_settings_changed,
};
mod validation;
pub use networks::NetworkDiff;
pub(crate) use networks::rib_updates as network_rib_updates;
mod vrf;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use srv6::validate_srv6_supported_on;
#[allow(
    unused_imports,
    reason = "public config resolution surface used by tests and the next SRv6 slice"
)]
pub use srv6::{
    ResolvedSrv6, ResolvedSrv6Locator, ResolvedVrf, Srv6Encapsulation, Srv6RuntimeChange,
    Srv6RuntimeChangeClass, VrfSidBehavior, VrfSidRequest, VrfSids, assign_sid_functions,
};
pub(crate) use srv6::{
    pin_srv6_runtime_fields, srv6_sections_changed, srv6_traffic_loss_lines,
    srv6_traffic_loss_lines_for_configs,
};
#[cfg(test)]
pub(crate) use validation::credential_read_probe;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use validation::validate_next_hop_tracking_on;
pub(crate) use vrf::copy_vrfs;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustbgpd_evpn::runtime_plan_shape::validate_supported_plan_shape;
use rustbgpd_evpn::{
    BridgeVlan, DfAlgorithm, DuplicateIpConfig, DuplicateMacAction, DuplicateMacConfig,
    EthernetSegment, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, EvpnRuntimeCandidate,
    EvpnRuntimeModel, IpVrf, IpVrfId, IpVrfTable, OverlayIndexMode, RedundancyMode, RouteTarget,
    parse_esi, parse_mac_address,
};
use rustbgpd_policy::{
    CommunityMatch, NextHopAction, Policy, PolicyAction, PolicyChain, PolicyStatement,
    RouteModifications, parse_community_match,
};
// ADR-0112 reserved chain names live in the policy crate so the daemon, the
// RIB's export explain, and the CLI all test the same identity.
pub use rustbgpd_policy::{RFC8212_MISSING_EXPORT_POLICY, RFC8212_MISSING_IMPORT_POLICY};
use rustbgpd_wire::{
    Afi, EthernetSegmentIdentifier, EthernetTagId, ExtendedCommunity, Ipv4Prefix, Ipv6Prefix,
    LargeCommunity, MacAddress, Prefix, RouteDistinguisher, Safi,
};

pub(crate) use resolution::UnpolicedEbgpBoundary;
#[allow(
    unused_imports,
    reason = "preserve the crate::config helper path for sibling modules; the binary mirror has no local importer"
)]
pub(crate) use resolution::reserved_rfc8212_deny_chain;
#[cfg(test)]
pub(crate) use resolution::{CLUSTER_ID_NEIGHBOR_VISITS, POLICY_RESOLUTIONS};
#[allow(
    unused_imports,
    reason = "preserve the public crate::config API for library consumers; the binary mirror cannot observe external use"
)]
pub use resolution::{
    EffectivePolicyChains, ResolvedNeighbor, UnpolicedEbgpNeighbor, is_reserved_rfc8212_deny,
    outbound_prefix_limits_loosen,
};
pub(crate) use restart_fields::{
    bmp_reload_changes, mrt_restart_required_changes, rpki_restart_required_changes,
};
pub use schema::*;
pub(crate) use validation::{
    effective_prefix, effective_prefix_str, format_local_asn_self_prepend_error,
};

/// Validate before narrowing the API field. Use the same rule when reading
/// a table or accepting a persisted route as evidence of ownership.
pub(crate) fn fib_protocol(value: u32, name: &str) -> Result<u8, String> {
    match u8::try_from(value) {
        Ok(197) => Err(format!(
            "name {name:?}: protocol 197 is reserved for SRv6 edge; choose another protocol in 5..=255"
        )),
        Ok(number @ 5..=255) => Ok(number),
        _ => Err(format!(
            "name {name:?}: protocol {value} must be in 5..=255; Linux reserves 0 to 4"
        )),
    }
}

/// Validate an optional recursive next-hop lookup table before narrowing.
pub(crate) fn fib_resolve_via_table(value: u32, name: &str) -> Result<u32, String> {
    if value == 0 || value == 255 {
        Err(format!(
            "name {name:?}: resolve_via_table {value} must be in 1..=254 or 256..=4294967295; 255 (local) is reserved"
        ))
    } else {
        Ok(value)
    }
}

/// Map entries in sorted name order so validation diagnostics and
/// persistence-side checks do not depend on `HashMap` seed order.
fn sorted_by_name<V>(map: &HashMap<String, V>) -> Vec<(&String, &V)> {
    let mut entries: Vec<(&String, &V)> = map.iter().collect();
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
    entries
}

/// Normalize the raw optional representation used by config inheritance.
/// An explicit empty set clears inheritance and is therefore effective-empty,
/// exactly like an omitted peer-group value once the group itself is resolved.
pub(crate) fn normalized_discard_path_attributes(
    value: Option<&BTreeSet<u8>>,
) -> Option<&BTreeSet<u8>> {
    value.filter(|codes| !codes.is_empty())
}

use self::schema::DEFAULT_HOLD_TIME;

#[cfg(test)]
use self::parse::parse_named_policy;

#[derive(Clone, Copy)]
enum DatasetBindMode {
    Apply,
    Stage,
}

#[derive(Default)]
struct DatasetLoadSummary {
    hashed: usize,
    parsed: usize,
    exact_content_reused: usize,
    source_rebound: usize,
    dataset_changed: usize,
    failed: usize,
}

#[derive(Default)]
pub(crate) struct StagedDatasetCommit {
    updates: Vec<StagedDatasetUpdate>,
    failures: Vec<StagedDatasetFailure>,
}

/// An unpublished dataset generation, with every rollback pin captured
/// before the owner starts changing policy or runtime state. Content moves
/// through the stable live handles; added and removed bindings ride in the
/// candidate config the owner adopts and restores as a whole.
#[derive(Default)]
pub(crate) struct PreparedDatasetGeneration {
    commit: StagedDatasetCommit,
    rollback: DatasetRollback,
}

#[derive(Default)]
pub(crate) struct DatasetRollback {
    priors: Vec<DatasetPrior>,
}

struct DatasetPrior {
    handle: Arc<rustbgpd_policy::datasets::DatasetHandle>,
    snapshot: Arc<rustbgpd_policy::datasets::DatasetSnapshot>,
    error: Option<String>,
    content_changed: bool,
}

struct StagedDatasetUpdate {
    handle: Arc<rustbgpd_policy::datasets::DatasetHandle>,
    data: rustbgpd_policy::datasets::DatasetData,
}

struct StagedDatasetFailure {
    handle: Arc<rustbgpd_policy::datasets::DatasetHandle>,
    reason: String,
}

impl StagedDatasetCommit {
    pub(crate) fn is_empty(&self) -> bool {
        self.updates.is_empty() && self.failures.is_empty()
    }

    pub(crate) fn prepare_generation(
        self,
        prior: &Config,
        candidate: &Config,
    ) -> Result<PreparedDatasetGeneration, String> {
        // Every staged update targets a live handle the candidate keeps;
        // a handle the candidate adds carries its own loaded content and
        // one it drops is left untouched for the retained prior config.
        debug_assert!(
            self.updates
                .iter()
                .map(|update| &update.handle)
                .chain(self.failures.iter().map(|failure| &failure.handle))
                .all(|handle| {
                    prior
                        .policy
                        .dataset_bindings
                        .get(handle.name())
                        .zip(candidate.policy.dataset_bindings.get(handle.name()))
                        .is_some_and(|(live, next)| {
                            Arc::ptr_eq(live, handle) && Arc::ptr_eq(next, handle)
                        })
                })
        );
        let mut priors = Vec::with_capacity(self.updates.len());
        for update in &self.updates {
            let handle = &update.handle;
            let snapshot = handle.pin();
            let content_changed = snapshot.data != update.data;
            let prior = DatasetPrior {
                handle: Arc::clone(handle),
                snapshot,
                error: handle.status().last_error,
                content_changed,
            };
            prior.validate_generation_headroom()?;
            priors.push(prior);
        }
        if let Some(first) = self.failures.first() {
            let error = format!(
                "dataset {} failed to load: {}",
                first.handle.name(),
                first.reason
            );
            for failure in &self.failures {
                failure.handle.record_error(failure.reason.clone());
            }
            return Err(error);
        }
        Ok(PreparedDatasetGeneration {
            commit: self,
            rollback: DatasetRollback { priors },
        })
    }

    pub(crate) fn commit(self) {
        let changes = self.updates.into_iter().map(|u| (u.handle, u.data));
        for (handle, generation) in rustbgpd_policy::datasets::DatasetHandle::refresh_batch(changes)
        {
            tracing::info!(
                dataset = %handle.name(),
                %generation,
                "dataset content swapped; scoped peer refresh follows"
            );
        }
    }
}

impl DatasetPrior {
    fn validate_generation_headroom(&self) -> Result<(), String> {
        if self.content_changed && self.snapshot.generation.checked_add(2).is_none() {
            return Err(format!(
                "dataset {} has no generation headroom for publication and compensation",
                self.handle.name()
            ));
        }
        Ok(())
    }
}

impl PreparedDatasetGeneration {
    pub(crate) fn changed_names(&self) -> Vec<String> {
        self.rollback
            .priors
            .iter()
            .filter(|prior| prior.content_changed)
            .map(|prior| prior.handle.name().to_string())
            .collect()
    }

    /// Bind `candidate` to the new contents in handles of their own and
    /// publish nothing. Chains resolved from it afterwards read the new
    /// contents, and installed ones keep the prior contents, so a reload
    /// that also changes policy never runs a chain on the other
    /// generation's data. Restoring the prior config needs no contents.
    pub(crate) fn rebind(&mut self, candidate: &mut Config) {
        self.rollback = DatasetRollback::default();
        for update in std::mem::take(&mut self.commit).updates {
            let next = update.handle.successor(update.data);
            tracing::info!(
                dataset = %next.name(),
                generation = next.pin().generation,
                "dataset content staged in a new handle for the candidate policies"
            );
            candidate.policy.dataset_bindings.insert(Arc::new(next));
        }
    }

    /// Publish one set per evaluation, not a simultaneous switch of all peers.
    pub(crate) fn publish(self) -> DatasetRollback {
        self.commit.commit();
        self.rollback
    }
}

impl DatasetRollback {
    /// The published content swaps, each with the snapshot it replaced, for
    /// the RIB to bound export re-evaluation by.
    pub(crate) fn swaps(&self) -> Vec<rustbgpd_rib::DatasetSwap> {
        self.priors
            .iter()
            .filter(|prior| prior.content_changed)
            .map(|prior| rustbgpd_rib::DatasetSwap {
                handle: Arc::clone(&prior.handle),
                prior: Arc::clone(&prior.snapshot),
            })
            .collect()
    }

    /// Restore all content before any asynchronous runtime compensation.
    /// Republish changed data at the next generation rather than rewinding it.
    pub(crate) fn restore(self) {
        let changes = self
            .priors
            .iter()
            .filter(|p| p.content_changed)
            .map(|p| (Arc::clone(&p.handle), p.snapshot.data.clone()));
        drop(rustbgpd_policy::datasets::DatasetHandle::refresh_batch(
            changes,
        ));
        for prior in self.priors {
            if let Some(error) = prior.error {
                prior.handle.record_error(error);
            }
        }
    }
}

/// Saturating whole-millisecond elapsed time for structured log fields.
fn elapsed_ms(started: std::time::Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// A config file path made absolute lexically (`std::path::absolute`: the
/// working directory is prefixed, symlinks and `..` are kept), the same
/// normalization `rbgp` applies to candidate paths. Relative external inputs
/// resolve against its parent, so a relative launch records the same absolute
/// `rpol_files`, `rpol_roots`, dataset paths and `file_path` as the equivalent
/// absolute launch.
pub(crate) fn absolute_config_path(path: &std::path::Path) -> Result<PathBuf, String> {
    std::path::absolute(path)
        .map_err(|error| format!("error: failed to resolve {}: {error}", path.display()))
}

/// Failure classification when reloading a retained config snapshot.
pub(crate) enum RetainedConfigLoadError {
    /// A declared external `.rpol` or dataset file is missing, unreadable,
    /// invalid, failed tests, or changed on disk.
    ExternalSource(String),
    /// The retained TOML itself failed parsing or config validation.
    InvalidConfig(String),
}

impl RetainedConfigLoadError {
    pub(super) fn into_string(self) -> String {
        match self {
            Self::ExternalSource(message) | Self::InvalidConfig(message) => message,
        }
    }
}

/// Why a config file did not load.
#[derive(Clone, Debug)]
pub(crate) struct LoadFailure {
    /// For the log and `--check`; it can quote the config and policy files.
    pub(crate) text: String,
    /// For an API answer: positions and messages, with no source text and no
    /// value of the file. Empty when the failure has no such form.
    pub(crate) located: String,
}

impl LoadFailure {
    /// A failure whose text names only the file.
    fn plain(text: String) -> Self {
        Self {
            located: text.clone(),
            text,
        }
    }
}

impl<T: Into<String>> From<T> for LoadFailure {
    fn from(text: T) -> Self {
        Self {
            text: text.into(),
            located: String::new(),
        }
    }
}

impl std::ops::Deref for LoadFailure {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for LoadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// How a load error describes the config text.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ErrorText {
    /// Quotes the source line (the log and `--check`).
    Source,
    /// Line number and message, for stored documents.
    Summary,
    /// `path:line:column: message` without any value ([`LoadFailure::located`]).
    Located,
}

impl ErrorText {
    /// A rejected document or one of its files, with the source line unless
    /// the form is [`Self::Located`].
    fn render(self, content: &str, source_name: &str, error: &ConfigError) -> String {
        if self == Self::Located {
            return diagnostic::render_location(content, source_name, error);
        }
        diagnostic::render_diagnostic(content, source_name, error).unwrap_or_else(|| {
            if matches!(error, ConfigError::InvalidRpolFile { .. }) {
                format!("error: {error}")
            } else {
                format!("error: {source_name}: {error}")
            }
        })
    }
}

/// How a config load treats the `.rpol`, policy-root and dataset paths it
/// reads.
#[derive(Clone, Copy)]
enum SourceRules<'a> {
    /// The on-disk config or a snapshot of it: paths are the host
    /// operator's include directives, and diagnostics quote source text.
    OnDisk,
    /// A candidate received over the API. Errors quote no file text; with
    /// `Some` (callers below `operator_only`), its paths must stay within
    /// these limits, whose roots are canonical.
    Api(Option<&'a CandidateSourceLimits>),
}

impl SourceRules<'_> {
    /// Protection for a source about to be read. Below `operator_only` this
    /// takes the backup inventory on the first read of the load.
    fn protection(self) -> Result<rustbgpd_policy::datasets::SourceFileProtection, ConfigError> {
        match self {
            Self::Api(Some(limits)) => {
                limits
                    .protection()
                    .map_err(|error| ConfigError::InvalidPolicyEntry {
                        reason: error.to_string(),
                    })
            }
            _ => Ok(rustbgpd_policy::datasets::SourceFileProtection::default()),
        }
    }
}

/// Why an API candidate failed to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CandidateLoadError {
    /// The candidate is refused as submitted.
    Invalid(String),
    /// The accepted config file was replaced on disk: a candidate that names
    /// source files can load once the daemon has reloaded. Only a caller below
    /// `operator_only` meets this.
    ConfigReplaced(String),
    /// The config directory changed during the load; retrying can succeed.
    Unavailable(String),
}

impl std::fmt::Display for CandidateLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Invalid(message) | Self::ConfigReplaced(message) | Self::Unavailable(message)) =
            self;
        f.write_str(message)
    }
}

impl From<CandidateLoadError> for rustbgpd_api::peer_types::RuntimeConfigDiffError {
    fn from(error: CandidateLoadError) -> Self {
        match error {
            CandidateLoadError::Invalid(message) | CandidateLoadError::ConfigReplaced(message) => {
                Self::InvalidCandidate(message)
            }
            CandidateLoadError::Unavailable(message) => Self::Unavailable(message),
        }
    }
}

impl From<CandidateLoadError> for rustbgpd_api::peer_types::RuntimeConfigTransactionPlanError {
    fn from(error: CandidateLoadError) -> Self {
        match error {
            CandidateLoadError::Invalid(message) | CandidateLoadError::ConfigReplaced(message) => {
                Self::InvalidCandidate(message)
            }
            CandidateLoadError::Unavailable(message) => Self::Unavailable(message),
        }
    }
}

impl From<CandidateLoadError> for rustbgpd_api::evpn_service::EvpnRuntimeApplyError {
    fn from(error: CandidateLoadError) -> Self {
        match error {
            CandidateLoadError::Invalid(message) => Self::InvalidArgument(message),
            CandidateLoadError::ConfigReplaced(message) => Self::FailedPrecondition(message),
            CandidateLoadError::Unavailable(message) => Self::Unavailable(message),
        }
    }
}

const ACCEPTED_CONFIG_CHANGED: &str = "error: the accepted config file was replaced or removed \
     on disk; reload the daemon (SIGHUP) to accept it before a candidate below operator_only \
     names .rpol or dataset files";
const CONFIG_DIRECTORY_CHANGED: &str =
    "error: the config directory changed while the candidate's sources were read; retry";

#[cfg(test)]
thread_local! {
    /// Runs once the lazy backup inventory is taken, before any source read.
    pub(crate) static AFTER_INVENTORY: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    /// Runs once a dataset path is confined, before that dataset is read.
    pub(crate) static AFTER_DATASET_CONFINEMENT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// One configured policy root as resolved when the daemon first accepted that
/// configured path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AcceptedSourceRoot {
    canonical: PathBuf,
    is_dir: bool,
}

/// What an API candidate below `operator_only` may name, taken from the
/// running config by [`Config::candidate_source_limits`].
#[derive(Debug, Clone, Default)]
pub(crate) struct CandidateSourceLimits {
    /// Configured (absolutized) root paths mapped to the canonical path and
    /// directory/file kind resolved when that configured path was accepted
    /// (`None` if it could not be resolved then). Across SIGHUP reloads, an
    /// unchanged configured path keeps its accepted resolution rather than
    /// following a symlink swapped in between.
    configured_roots: BTreeMap<PathBuf, Option<AcceptedSourceRoot>>,
    /// Canonical directories every `.rpol`, policy-root and dataset path
    /// must resolve under, resolved once when the config was accepted.
    roots: Vec<PathBuf>,
    /// Canonical roots that were not directories when the config was
    /// accepted. Each admits exactly that path, never what lies beneath or
    /// beside it, even if a directory later takes its place.
    root_files: Vec<PathBuf>,
    /// The gRPC credential files (TLS material, tokens) the candidate may
    /// name. Validation reads them, so a candidate may not name others.
    credential_files: Vec<String>,
    /// Files no source may resolve to even inside a root: the running
    /// config file (it can hold inline secrets) and its credential files.
    /// The packaged layout keeps them in the same directory as the policy.
    /// Canonical as of accept and kept across API commits
    /// ([`Self::for_commit`]); each load adds what `credential_files` resolve to
    /// by then ([`Self::for_load`]). Nothing removes an entry before the next
    /// accepted reload.
    protected_files: Vec<PathBuf>,
    /// File identities captured for those protected paths when the config was
    /// accepted and as credential paths are resolved again for a load. They
    /// keep a protected file refused under a new name after a rename.
    protected_identities: Vec<(PathBuf, rustbgpd_policy::datasets::SourceFileIdentity)>,
    /// Running config path, used to refuse adjacent unconfirmed backups.
    config_file: Option<PathBuf>,
    source_file_target: Option<rustbgpd_policy::datasets::SourceFileTarget>,
    /// Taken once per load, and only if the candidate reads a source file.
    inventory: std::sync::OnceLock<
        Result<rustbgpd_policy::datasets::SourceFileProtection, CandidateLoadError>,
    >,
    /// The running config's `[policy] rpol_max_graph_bytes`; a candidate
    /// cannot raise its own read budget.
    max_graph_bytes: usize,
}

impl CandidateSourceLimits {
    /// These limits for one candidate load: a fresh backup inventory, and
    /// the credential paths resolved again. A credential symlink rotated
    /// since the config was accepted then protects its new target as well as
    /// the accepted one. Unlike a root, a deny list resolved again can only
    /// add refusals.
    fn for_load(&self) -> Self {
        let mut limits = Self {
            inventory: std::sync::OnceLock::new(),
            ..self.clone()
        };
        for path in &self.credential_files {
            if let Ok(canonical) = std::path::Path::new(path).canonicalize() {
                if !limits.protected_files.contains(&canonical) {
                    limits.protected_files.push(canonical.clone());
                }
                if let Some(identity) =
                    rustbgpd_policy::datasets::SourceFileIdentity::capture(&canonical)
                    && !limits
                        .protected_identities
                        .iter()
                        .any(|(path, recorded)| *path == canonical && *recorded == identity)
                {
                    limits.protected_identities.push((canonical, identity));
                }
            }
        }
        limits
    }

    /// The limits of an API commit on top of these: the same roots and
    /// protected files, and the credential files that `config` names. A commit
    /// reloads no credential, so a file the accepted config protected can still
    /// be the live one after its symlink was rotated. No path is resolved: a
    /// file system that does not answer must not stop the commit, and
    /// [`Self::for_load`] resolves the credential paths for each load.
    fn for_commit(&self, config: &Config) -> Self {
        Self {
            source_file_target: config.source_file_target.clone(),
            credential_files: config.grpc_credential_files().map(str::to_string).collect(),
            ..self.clone()
        }
    }

    /// Whether `dir` is, or lies under, a root accepted as a directory.
    fn admits_dir(&self, dir: &std::path::Path) -> bool {
        self.roots.iter().any(|root| dir.starts_with(root))
    }

    /// Verify the accepted config target and take the backup inventory, once
    /// per load. A candidate that names no source file never gets here, so a
    /// replaced config file does not block it.
    fn protection(
        &self,
    ) -> Result<rustbgpd_policy::datasets::SourceFileProtection, CandidateLoadError> {
        self.inventory
            .get_or_init(|| {
                let changed =
                    || CandidateLoadError::ConfigReplaced(ACCEPTED_CONFIG_CHANGED.to_string());
                let target = match (&self.config_file, &self.source_file_target) {
                    (Some(_), Some(target)) => {
                        target.verify_target().map_err(|_| changed())?;
                        Some(target.clone())
                    }
                    (Some(launch), None) => Some(
                        rustbgpd_policy::datasets::SourceFileTarget::resolve(launch)
                            .map_err(|_| changed())?,
                    ),
                    (None, _) => None,
                };
                let config_file = target.as_ref().map(|target| target.path().to_path_buf());
                let mut protected_files = self.protected_files.clone();
                protected_files.extend(config_file.clone());
                let protection = rustbgpd_policy::datasets::SourceFileProtection::new(
                    protected_files,
                    config_file,
                )
                .with_protected_identities(self.protected_identities.clone())
                .confined()
                .snapshot(target.as_ref())
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::ResourceBusy {
                        CandidateLoadError::Unavailable(CONFIG_DIRECTORY_CHANGED.to_string())
                    } else {
                        CandidateLoadError::Invalid(
                            "error: protected config source inventory is unavailable or changed"
                                .to_string(),
                        )
                    }
                })?;
                #[cfg(test)]
                if let Some(hook) = AFTER_INVENTORY.with(|hook| hook.borrow_mut().take()) {
                    hook();
                }
                Ok(protection)
            })
            .clone()
    }
}

/// Check that an external source named by an RPC candidate resolves under
/// one of the limits' canonical roots, and is not a protected file. Returns
/// the checked canonical path: the caller reads that path, never `path` again,
/// so a symlink retargeted after this check cannot redirect the read.
///
/// A file (`as_root` false) must sit in a directory under a root, so a
/// directory root later replaced by a file admits nothing; a policy root
/// (`as_root`) may also be the root directory itself. Either may instead be
/// exactly a root accepted as a file.
///
/// Every refusal is the same message, whatever stopped the path: missing,
/// unreadable, not a directory, outside every root, or protected. A caller
/// learns only that the path is not an admissible source, never whether
/// or what it names. `Path::starts_with` compares components without
/// collapsing `..`, so only the canonical path is ever compared.
fn confined_source_path(
    path: &std::path::Path,
    limits: &CandidateSourceLimits,
    as_root: bool,
) -> Result<PathBuf, String> {
    let admitted = |canonical: &std::path::Path| {
        let dir = if as_root {
            Some(canonical)
        } else {
            canonical.parent()
        };
        dir.is_some_and(|dir| limits.admits_dir(dir))
            || limits.root_files.iter().any(|file| file == canonical)
    };
    match path.canonicalize() {
        Ok(canonical) if admitted(&canonical) && !limits.protected_files.contains(&canonical) => {
            Ok(canonical)
        }
        _ => Err(format!(
            "{} is not a file under the accepted config's policy directories \
             ([policy] rpol_roots and the directories of its .rpol and dataset files); \
             add new locations through the on-disk config and a reload",
            path.display()
        )),
    }
}

/// A dataset parse error (`line N: …`) can quote the offending entry; keep
/// only its line number.
fn redact_dataset_reason(reason: String) -> String {
    match reason
        .strip_prefix("line ")
        .and_then(|rest| rest.split_once(':'))
    {
        Some((line, _)) => format!("line {line}: invalid entry"),
        None => reason,
    }
}

impl Config {
    fn peer_group_for_neighbor(
        &self,
        neighbor: &Neighbor,
    ) -> Result<Option<&PeerGroupConfig>, ConfigError> {
        neighbor
            .peer_group
            .as_deref()
            .map(|name| {
                self.peer_groups
                    .get(name)
                    .ok_or_else(|| ConfigError::UndefinedPeerGroup {
                        name: name.to_string(),
                        context: None,
                    })
            })
            .transpose()
    }

    fn load_from_toml_source(
        content: &str,
        source_name: &str,
        base_dir: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        Self::load_from_toml_source_with_datasets(
            content,
            source_name,
            base_dir,
            None,
            DatasetBindMode::Apply,
        )
    }

    fn load_from_toml_source_with_datasets(
        content: &str,
        source_name: &str,
        base_dir: Option<&std::path::Path>,
        prior_datasets: Option<&rustbgpd_policy::datasets::DatasetBindings>,
        dataset_bind_mode: DatasetBindMode,
    ) -> Result<Self, String> {
        Self::load_from_toml_source_with_capture(
            content,
            source_name,
            base_dir,
            prior_datasets,
            dataset_bind_mode,
            None,
            None,
            None,
            SourceRules::OnDisk,
        )
    }

    /// `sources` is [`SourceRules::Api`] for a candidate received over the
    /// API (see [`Self::load_rpc_candidate`]).
    #[expect(
        clippy::too_many_arguments,
        reason = "captured reload keeps live handles, accepted evidence, and source provenance explicit"
    )]
    fn load_from_toml_source_with_capture(
        content: &str,
        source_name: &str,
        base_dir: Option<&std::path::Path>,
        prior_datasets: Option<&rustbgpd_policy::datasets::DatasetBindings>,
        dataset_bind_mode: DatasetBindMode,
        capture: Option<&mut source_provenance::SourceCapture>,
        prior_manifest: Option<&source_provenance::SourceManifest>,
        accepted_datasets: Option<&rustbgpd_policy::datasets::DatasetBindings>,
        sources: SourceRules<'_>,
    ) -> Result<Self, String> {
        Self::load_from_toml_source_classified(
            content,
            source_name,
            base_dir,
            prior_datasets,
            dataset_bind_mode,
            capture,
            prior_manifest,
            accepted_datasets,
            sources,
            ErrorText::Source,
        )
        .map_err(RetainedConfigLoadError::into_string)
    }

    fn format_toml_parse_error(
        content: &str,
        source_name: &str,
        e: toml::de::Error,
        error_text: ErrorText,
    ) -> String {
        match error_text {
            ErrorText::Source => {
                let error = ConfigError::Parse(e.clone());
                diagnostic::render_diagnostic(content, source_name, &error).unwrap_or_else(|| {
                    format!(
                        "error: {source_name}: {}",
                        diagnostic::toml_error_summary(content, &e)
                    )
                })
            }
            ErrorText::Summary => diagnostic::toml_error_summary(content, &e),
            ErrorText::Located => {
                diagnostic::render_location(content, source_name, &ConfigError::Parse(e))
            }
        }
    }

    fn parse_toml_source(
        content: &str,
        source_name: &str,
        error_text: ErrorText,
    ) -> Result<Self, RetainedConfigLoadError> {
        toml::from_str(content).map_err(|e| {
            // Retired config syntax fails typed deserialization. Replace the
            // bare serde diagnostic with a migration pointer when the exact
            // semantic path is responsible for the failure.
            if let Some(migration) = retired_key_error(content) {
                return RetainedConfigLoadError::InvalidConfig(match error_text {
                    ErrorText::Source => format!("error: {migration}"),
                    ErrorText::Summary => migration,
                    ErrorText::Located => format!("{source_name}: {migration}"),
                });
            }
            RetainedConfigLoadError::InvalidConfig(Self::format_toml_parse_error(
                content,
                source_name,
                e,
                error_text,
            ))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared capture loader keeps reload and rollback validation identical"
    )]
    fn load_from_toml_source_classified(
        content: &str,
        source_name: &str,
        base_dir: Option<&std::path::Path>,
        prior_datasets: Option<&rustbgpd_policy::datasets::DatasetBindings>,
        dataset_bind_mode: DatasetBindMode,
        mut capture: Option<&mut source_provenance::SourceCapture>,
        prior_manifest: Option<&source_provenance::SourceManifest>,
        accepted_datasets: Option<&rustbgpd_policy::datasets::DatasetBindings>,
        sources: SourceRules<'_>,
        error_text: ErrorText,
    ) -> Result<Self, RetainedConfigLoadError> {
        let load_started = std::time::Instant::now();
        let render_error = |error: ConfigError| error_text.render(content, source_name, &error);
        let external = |error| RetainedConfigLoadError::ExternalSource(render_error(error));
        let invalid = |error: ConfigError| {
            RetainedConfigLoadError::InvalidConfig(if error_text == ErrorText::Summary {
                error.to_string()
            } else {
                render_error(error)
            })
        };
        let mut config = Self::parse_toml_source(content, source_name, error_text)?;
        let toml_parse_ms = elapsed_ms(load_started);
        if let SourceRules::Api(Some(limits)) = sources
            && let Some(path) = config
                .grpc_credential_files()
                .find(|path| !limits.credential_files.iter().any(|known| known == path))
        {
            return Err(RetainedConfigLoadError::ExternalSource(format!(
                "error: gRPC credential file {path:?} is not one the running config uses; \
                 below operator_only a candidate can name only those"
            )));
        }
        // Compile referenced .rpol files before validation: chain
        // references resolve against the combined TOML + rpol policy
        // namespace, and rpol compile diagnostics (already
        // ariadne-rendered against the .rpol source) are config load
        // errors in their own right.
        let phase_started = std::time::Instant::now();
        let rpol_result = match capture.as_deref_mut() {
            Some(capture) => config.load_rpol_files_capturing(base_dir, Some(capture), sources),
            None => config.load_rpol_files_capturing(base_dir, None, sources),
        };
        rpol_result.map_err(|error| match error {
            // A setting outside its limits, found before any file is read.
            ConfigError::InvalidPolicyEntry { .. } => invalid(error),
            error => external(error),
        })?;
        let rpol_load_ms = elapsed_ms(phase_started);
        let phase_started = std::time::Instant::now();
        if config.policy.require_passing_tests {
            config.policy.verify_rpol_tests().map_err(external)?;
        }
        let rpol_test_ms = elapsed_ms(phase_started);
        // Bind dataset declarations to their snapshot files (LAN-305)
        // before validation: chain references probe datasets, so the
        // resolver needs the handles. With `prior_datasets` (the
        // SIGHUP reload path) existing handles are reused — content
        // swaps happen inside them and a failed refresh keeps the
        // prior snapshot instead of failing the load.
        let phase_started = std::time::Instant::now();
        let dataset_result = match capture {
            Some(capture) => config.bind_datasets_capturing(
                base_dir,
                prior_datasets,
                dataset_bind_mode,
                Some(capture),
                prior_manifest,
                accepted_datasets,
                sources,
            ),
            None => config.bind_datasets_capturing(
                base_dir,
                prior_datasets,
                dataset_bind_mode,
                None,
                None,
                None,
                sources,
            ),
        };
        let dataset_summary = dataset_result.map_err(|error| {
            // Only policy files declare datasets: without one, no dataset
            // file is read either.
            if config.policy.rpol_files.is_empty() {
                invalid(error)
            } else {
                external(error)
            }
        })?;
        let dataset_bind_ms = elapsed_ms(phase_started);
        let phase_started = std::time::Instant::now();
        config.validate().map_err(invalid)?;
        let validate_ms = elapsed_ms(phase_started);
        // LAN-888: phase-attributed load timing so the daemon log alone
        // answers where a slow config load (notably an IRR-scale SIGHUP
        // reload) spends its time. One Instant pair per phase — no
        // per-entry work.
        tracing::info!(
            source = source_name,
            elapsed_ms = elapsed_ms(load_started),
            toml_parse_ms,
            rpol_load_ms,
            rpol_test_ms,
            dataset_bind_ms,
            validate_ms,
            dataset_hashed = dataset_summary.hashed,
            dataset_parsed = dataset_summary.parsed,
            dataset_exact_content_reused = dataset_summary.exact_content_reused,
            dataset_source_rebound = dataset_summary.source_rebound,
            dataset_changed = dataset_summary.dataset_changed,
            dataset_failed = dataset_summary.failed,
            "config source loaded"
        );
        config.canonicalize_neighbor_addresses();
        Ok(config)
    }

    /// Use the same identity for runtime lookups, reload and confirmed-apply
    /// preflight, including before the candidate has passed validation.
    pub(crate) fn canonicalize_neighbor_addresses(&mut self) {
        for neighbor in &mut self.neighbors {
            if let Ok(address) = neighbor.address.parse::<IpAddr>() {
                neighbor.address = address.to_string();
            }
            if let Some(local) = neighbor.local_address.as_mut()
                && let Ok(address) = local.parse::<IpAddr>()
            {
                *local = address.to_string();
            }
        }
        for group in self.peer_groups.values_mut() {
            if let Some(local) = group.local_address.as_mut()
                && let Ok(address) = local.parse::<IpAddr>()
            {
                *local = address.to_string();
            }
        }
    }

    /// Read, parse, and typecheck every `[policy] rpol_files` entry
    /// (ADR-0096), populating the compiled registry and rewriting
    /// relative paths to absolute against `base_dir` (the config
    /// file's directory when known, the process working directory
    /// otherwise). Name collisions — with `[policy.definitions]` or
    /// across `.rpol` files — are load errors naming both sources.
    ///
    /// Path resolution is deliberately **not** confined to `base_dir`.
    /// `rpol_files` is an operator-authored include directive — the same
    /// trust model as an nginx `include` or a systemd drop-in: whoever
    /// writes the on-disk config is the trusted host operator, and
    /// absolute paths (`/etc/rbgp/policies/common.rpol`) and
    /// parent-relative references into a shared policy library are
    /// legitimate and expected. There is therefore no `..`/symlink
    /// *confinement*: a `base.join(entry)` that escapes `base_dir` is
    /// intended behavior, not a traversal to reject. Each entry is,
    /// however, `canonicalize()`d immediately before it is read
    /// (LAN-218), which narrows the window between path resolution and
    /// open to the time between two syscalls; canonicalization resolves
    /// the target, it does not confine it. The window is not closed: a
    /// local user who can write inside a policy directory could swap a
    /// path component in between. Remote callers cannot act in it, and
    /// that local race is accepted (`openat2` with `RESOLVE_BENEATH`
    /// would close it). That trust model covers the on-disk config
    /// and operator API callers only: other API callers' candidates are
    /// held under the accepted config's policy directories (see
    /// [`Self::load_rpc_candidate`]).
    ///
    /// In-language `import` declarations (LAN-300) are the opposite:
    /// they are transitive rather than operator-listed, so they ARE
    /// confined — every import must resolve inside the importing
    /// entry's directory or a configured `[policy] rpol_roots` entry
    /// (enforced by `RpolFile::load`).
    #[cfg(test)]
    fn load_rpol_files(&mut self, base_dir: Option<&std::path::Path>) -> Result<(), ConfigError> {
        self.load_rpol_files_capturing(base_dir, None, SourceRules::OnDisk)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "confined loads keep their checked canonical paths beside the lexical config paths in one pass"
    )]
    fn load_rpol_files_capturing(
        &mut self,
        base_dir: Option<&std::path::Path>,
        mut capture: Option<&mut source_provenance::SourceCapture>,
        sources: SourceRules<'_>,
    ) -> Result<(), ConfigError> {
        use rustbgpd_policy::rpol::{LoadError, RpolFile, RpolPolicyEntry};

        // Bounds-check the graph budget here rather than in
        // `validate()`: this method runs first and consumes the value.
        const MIN_RPOL_GRAPH_BYTES: usize = 1024 * 1024;
        const MAX_RPOL_GRAPH_BYTES: usize = 4 * 1024 * 1024 * 1024;
        let mut max_graph_bytes = self.policy.rpol_max_graph_bytes;
        if !(MIN_RPOL_GRAPH_BYTES..=MAX_RPOL_GRAPH_BYTES).contains(&max_graph_bytes) {
            return Err(ConfigError::InvalidPolicyEntry {
                reason: format!(
                    "rpol_max_graph_bytes = {max_graph_bytes} out of range; expected \
                     {MIN_RPOL_GRAPH_BYTES}..={MAX_RPOL_GRAPH_BYTES} (1 MiB..=4 GiB)"
                ),
            });
        }

        if let SourceRules::Api(Some(limits)) = sources {
            max_graph_bytes = max_graph_bytes.min(limits.max_graph_bytes);
        }

        // Policy roots for `import` resolution (LAN-300): absolutize
        // against the config directory and rewrite, like `rpol_files`.
        // A confined load keeps the lexical paths in the config but resolves
        // imports against the checked canonical roots.
        let mut confined_roots = Vec::new();
        for root in &mut self.policy.rpol_roots {
            let mut path = PathBuf::from(&*root);
            if path.is_relative()
                && let Some(base) = base_dir
            {
                path = base.join(path);
            }
            if let SourceRules::Api(Some(limits)) = sources {
                let canonical = confined_source_path(&path, limits, true).map_err(|reason| {
                    ConfigError::InvalidPolicyEntry {
                        reason: format!("[policy] rpol_roots: {reason}"),
                    }
                })?;
                // A root accepted as a file stays nameable, but is never a
                // directory imports resolve from or into.
                if limits.admits_dir(&canonical) {
                    confined_roots.push(canonical);
                }
            }
            *root = path.display().to_string();
        }
        let roots: Vec<PathBuf> = self.policy.rpol_roots.iter().map(PathBuf::from).collect();

        let mut owner_by_name: HashMap<String, String> = HashMap::new();
        for entry in &mut self.policy.rpol_files {
            let mut path = PathBuf::from(&*entry);
            if path.is_relative()
                && let Some(base) = base_dir
            {
                path = base.join(path);
            }
            let display = path.display().to_string();
            let checked = match sources {
                SourceRules::Api(Some(limits)) => {
                    let canonical =
                        confined_source_path(&path, limits, false).map_err(|reason| {
                            ConfigError::InvalidRpolFile {
                                path: display.clone(),
                                reason,
                            }
                        })?;
                    // An entry admitted as a root that is itself a file does
                    // not admit the rest of its directory.
                    let dir_admitted = canonical.parent().is_some_and(|dir| limits.admits_dir(dir));
                    Some((canonical, dir_admitted))
                }
                _ => None,
            };
            // `RpolFile::load` canonicalizes before reading (LAN-218):
            // symlinks and `..` resolve once, then that resolved path
            // is read (closes the symlink TOCTOU window). It also
            // resolves the file's `import` graph against `roots`
            // (LAN-300) as one compilation unit — a missing or broken
            // import anywhere rejects the whole load.
            // Imports may not reach a protected file either.
            // A confined load reads the checked canonical path and roots
            // without resolving them again.
            let excluded = sources.protection()?;
            let loaded = match &checked {
                Some((canonical, dir_admitted)) => RpolFile::load_canonical(
                    canonical,
                    &confined_roots,
                    *dir_admitted,
                    max_graph_bytes,
                    &excluded,
                ),
                None => RpolFile::load_protected(&path, &roots, max_graph_bytes, &excluded),
            };
            let file = match loaded {
                Ok(file) => file,
                Err(LoadError::Io { path, reason }) => {
                    // Name the entry as the candidate spelled it.
                    let path = if checked.is_some() {
                        display.clone()
                    } else {
                        path
                    };
                    return Err(ConfigError::InvalidRpolFile { path, reason });
                }
                Err(error @ LoadError::Compile { .. }) => {
                    // The caller of an RPC candidate did not supply the file:
                    // report locations only, never its text.
                    let rendered = if matches!(sources, SourceRules::Api(_)) {
                        error.render_locations()
                    } else {
                        error.render(false)
                    };
                    return Err(ConfigError::InvalidRpolFile {
                        path: display.clone(),
                        reason: format!("compile failed\n{rendered}"),
                    });
                }
            };
            if let Some(capture) = capture.as_deref_mut() {
                capture.push_rpol_unit(&file);
            }
            let file = Arc::new(file);
            for (name, params) in file.policies() {
                if self.policy.definitions.contains_key(name) {
                    return Err(ConfigError::InvalidRpolFile {
                        path: display.clone(),
                        reason: format!(
                            "policy {name:?} is already defined in [policy.definitions.{name}]; \
                             rpol and TOML policies share one namespace"
                        ),
                    });
                }
                if let Some(previous) = owner_by_name.get(name) {
                    return Err(ConfigError::InvalidRpolFile {
                        path: display.clone(),
                        reason: format!("policy {name:?} is already defined in {previous:?}"),
                    });
                }
                owner_by_name.insert(name.to_string(), display.clone());
                self.policy.rpol.policies.insert(
                    name.to_string(),
                    RpolPolicyEntry {
                        file: Arc::clone(&file),
                        params,
                        path: display.clone(),
                    },
                );
            }
            *entry = display;
        }
        Ok(())
    }

    /// Bind every `dataset` declared across the loaded `.rpol` units
    /// to its `[policy.datasets]` snapshot file (LAN-305), populating
    /// `policy.dataset_bindings` and `policy.dataset_events`.
    ///
    /// Validation (all load errors): kind agreement when two units
    /// declare the same name, a `[policy.datasets]` entry for every
    /// declaration, and a declaration for every entry. Loading:
    /// declared datasets with a kind-matching handle in `prior` reuse
    /// it — fresh content swaps atomically inside the handle
    /// (generation bump, recorded in `dataset_events.swapped`),
    /// content-equal files are no-ops, and a load/parse failure keeps
    /// the prior snapshot with the error recorded on the handle and in
    /// `dataset_events.failed` (never empty data — ADR-0103 Decision
    /// 8.5). Datasets with no prior handle (initial load, new
    /// declarations, kind changes) must load cleanly or the whole load
    /// fails — introducing a dataset is a config transaction.
    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "active provenance capture and RPC confinement preserve the existing linear load state machine"
    )]
    fn bind_datasets_capturing(
        &mut self,
        base_dir: Option<&std::path::Path>,
        prior: Option<&rustbgpd_policy::datasets::DatasetBindings>,
        mode: DatasetBindMode,
        mut capture: Option<&mut source_provenance::SourceCapture>,
        prior_manifest: Option<&source_provenance::SourceManifest>,
        accepted_datasets: Option<&rustbgpd_policy::datasets::DatasetBindings>,
        sources: SourceRules<'_>,
    ) -> Result<DatasetLoadSummary, ConfigError> {
        use rustbgpd_policy::datasets::{DatasetBindings, DatasetHandle, DatasetKind};

        let mut summary = DatasetLoadSummary::default();
        let mut direct = StagedDatasetCommit::default();

        // Declarations across every loaded unit: name → (kind, owner
        // path), kind conflicts rejected. Iterate registry entries
        // deduped by owning file (entries share `Arc<RpolFile>`).
        let mut declared: HashMap<String, (DatasetKind, String)> = HashMap::new();
        let mut seen_files = HashSet::new();
        for (_, entry) in sorted_by_name(&self.policy.rpol.policies) {
            if !seen_files.insert(Arc::as_ptr(&entry.file)) {
                continue;
            }
            for (name, kind) in entry.file.dataset_decls() {
                match declared.get(name) {
                    Some((existing, owner)) if *existing != kind => {
                        return Err(ConfigError::InvalidPolicyEntry {
                            reason: format!(
                                "dataset {name:?} is declared as {existing} in {owner:?} but as                                  {kind} in {:?}; dataset kinds are daemon-global",
                                entry.path
                            ),
                        });
                    }
                    Some(_) => {}
                    None => {
                        declared.insert(name.to_string(), (kind, entry.path.clone()));
                    }
                }
            }
        }

        // Both directions of declaration ↔ binding coverage.
        for (name, (_, owner)) in sorted_by_name(&declared) {
            if !self.policy.datasets.contains_key(name) {
                return Err(ConfigError::InvalidPolicyEntry {
                    reason: format!(
                        "dataset {name:?} (declared in {owner:?}) has no [policy.datasets.{name}] entry naming its snapshot file"
                    ),
                });
            }
        }
        for (name, _) in sorted_by_name(&self.policy.datasets) {
            if !declared.contains_key(name) {
                return Err(ConfigError::InvalidPolicyEntry {
                    reason: format!(
                        "[policy.datasets.{name}] does not match any `dataset` declaration in the loaded rpol files — remove the entry or declare the dataset"
                    ),
                });
            }
        }

        // Absolutize + rewrite paths like `rpol_files`.
        for entry in self.policy.datasets.values_mut() {
            let mut path = PathBuf::from(&entry.path);
            if path.is_relative()
                && let Some(base) = base_dir
            {
                path = base.join(path);
            }
            entry.path = path.display().to_string();
        }

        // Load / refresh, deterministically ordered for stable logs.
        let mut names: Vec<&String> = declared.keys().collect();
        names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        for name in names {
            let (kind, _) = declared[name.as_str()];
            let path = PathBuf::from(&self.policy.datasets[name.as_str()].path);
            let existing = prior
                .and_then(|bindings| bindings.get(name))
                .filter(|handle| handle.kind() == kind);
            let accepted = accepted_datasets
                .and_then(|bindings| bindings.get(name))
                .filter(|handle| handle.kind() == kind);
            let checked = match sources {
                SourceRules::Api(Some(limits)) => Some(
                    confined_source_path(&path, limits, false).map_err(|reason| {
                        ConfigError::InvalidPolicyEntry {
                            reason: format!("dataset {name:?}: {reason}"),
                        }
                    })?,
                ),
                _ => None,
            };
            #[cfg(test)]
            if let Some(hook) = AFTER_DATASET_CONFINEMENT.with(|hook| hook.borrow_mut().take()) {
                hook();
            }
            let loaded = if let Some(capture) = capture.as_deref_mut() {
                match source_provenance::load_dataset_captured(
                    &path,
                    checked.as_deref(),
                    name,
                    kind,
                    existing,
                    accepted,
                    prior_manifest,
                    &sources.protection()?,
                ) {
                    Ok(read) => {
                        summary.hashed += 1;
                        summary.source_rebound += usize::from(read.source_rebound);
                        capture.push_dataset(name, kind, &read.source);
                        match read.load {
                            source_provenance::CapturedDatasetLoad::Parsed(data) => {
                                summary.parsed += 1;
                                Ok(source_provenance::CapturedDatasetLoad::Parsed(data))
                            }
                            source_provenance::CapturedDatasetLoad::ExactContent(snapshot) => {
                                summary.exact_content_reused += 1;
                                Ok(source_provenance::CapturedDatasetLoad::ExactContent(
                                    snapshot,
                                ))
                            }
                        }
                    }
                    Err(error) => {
                        summary.hashed += usize::from(error.source.is_some());
                        summary.source_rebound += usize::from(error.source_rebound);
                        summary.failed += 1;
                        if existing.is_some() {
                            capture
                                .retain_dataset(name, prior_manifest)
                                .map_err(|reason| ConfigError::InvalidPolicyEntry {
                                    reason: format!("dataset {name:?}: {reason}"),
                                })?;
                        }
                        Err(error.reason)
                    }
                }
            } else {
                let protection = sources.protection()?;
                let loaded = match &checked {
                    Some(canonical) => rustbgpd_policy::datasets::load_dataset_file_canonical(
                        canonical,
                        kind,
                        &protection,
                    ),
                    None => rustbgpd_policy::datasets::load_dataset_file_protected(
                        &path,
                        kind,
                        &protection,
                    ),
                };
                match loaded {
                    Ok(data) => {
                        summary.parsed += 1;
                        Ok(source_provenance::CapturedDatasetLoad::Parsed(data))
                    }
                    Err(reason) => {
                        summary.failed += 1;
                        Err(reason)
                    }
                }
            };
            // A dataset parse error quotes the offending entry; an RPC
            // candidate's caller did not supply the file.
            let loaded = match loaded {
                Err(reason) if matches!(sources, SourceRules::Api(_)) => {
                    Err(redact_dataset_reason(reason))
                }
                loaded => loaded,
            };
            match (existing, loaded, mode) {
                (
                    Some(handle),
                    Ok(source_provenance::CapturedDatasetLoad::ExactContent(snapshot)),
                    DatasetBindMode::Stage,
                ) => {
                    debug_assert!(Arc::ptr_eq(&snapshot, &handle.pin()));
                    let mut binding = DatasetBindings::new();
                    binding.insert(Arc::clone(handle));
                    let detached = binding.detached_clone();
                    self.policy
                        .dataset_bindings
                        .insert(Arc::clone(detached.get(name).unwrap()));
                }
                (
                    Some(handle),
                    Ok(source_provenance::CapturedDatasetLoad::ExactContent(snapshot)),
                    DatasetBindMode::Apply,
                ) => {
                    debug_assert!(Arc::ptr_eq(&snapshot, &handle.pin()));
                    self.policy.dataset_bindings.insert(Arc::clone(handle));
                }
                (
                    Some(handle),
                    Ok(source_provenance::CapturedDatasetLoad::Parsed(data)),
                    DatasetBindMode::Stage,
                ) => {
                    if handle.pin().data != data {
                        self.policy.dataset_events.swapped.push(name.clone());
                        summary.dataset_changed += 1;
                    }
                    // Validate the candidate against its proposed snapshot,
                    // but do not mutate the live handle until the complete
                    // reload preflight has passed.
                    self.policy
                        .dataset_bindings
                        .insert(Arc::new(handle.staged(data)));
                }
                (Some(handle), Err(reason), DatasetBindMode::Stage) => {
                    // A failed reload read retains the prior snapshot. Defer
                    // recording the operational error on the live handle too:
                    // an otherwise rejected config must have no side effects.
                    self.policy
                        .dataset_events
                        .failed
                        .push((name.clone(), reason));
                    self.policy.dataset_bindings.insert(Arc::clone(handle));
                }
                (
                    Some(handle),
                    Ok(source_provenance::CapturedDatasetLoad::Parsed(data)),
                    DatasetBindMode::Apply,
                ) => {
                    if handle.pin().data == data {
                        handle.clear_error();
                    } else {
                        direct.updates.push(StagedDatasetUpdate {
                            handle: Arc::clone(handle),
                            data,
                        });
                        self.policy.dataset_events.swapped.push(name.clone());
                        summary.dataset_changed += 1;
                    }
                    self.policy.dataset_bindings.insert(Arc::clone(handle));
                }
                (Some(handle), Err(reason), DatasetBindMode::Apply) => {
                    // Keep the prior snapshot serving probes; surface
                    // the failure (WARN here, counter + `rbgp policy
                    // stats` via the recorded error).
                    tracing::warn!(
                        dataset = %name,
                        error = %reason,
                        "dataset refresh failed; retaining prior snapshot"
                    );
                    handle.record_error(reason.clone());
                    self.policy
                        .dataset_events
                        .failed
                        .push((name.clone(), reason));
                    self.policy.dataset_bindings.insert(Arc::clone(handle));
                }
                (None, Ok(source_provenance::CapturedDatasetLoad::Parsed(data)), _) => {
                    self.policy
                        .dataset_bindings
                        .insert(Arc::new(DatasetHandle::new(name, kind, data)));
                }
                (None, Ok(source_provenance::CapturedDatasetLoad::ExactContent(_)), _) => {
                    unreachable!("exact content reuse requires a compatible prior handle")
                }
                (None, Err(reason), _) => {
                    return Err(ConfigError::InvalidPolicyEntry {
                        reason: format!(
                            "dataset {name}: cannot load {:?}: {reason}",
                            path.to_string_lossy()
                        ),
                    });
                }
            }
        }
        direct.commit();
        Ok(summary)
    }

    /// Load config from TOML text and render diagnostics against `source_name`.
    ///
    /// Used by read-only API surfaces that receive candidate config
    /// content instead of a filesystem path. The returned config does
    /// not expose a `file_path`.
    pub fn load_toml_with_diagnostics(content: &str, source_name: &str) -> Result<Self, String> {
        // No config-file directory here: relative `rpol_files` paths
        // resolve against the process working directory. Initial load
        // rewrites them absolute, so snapshots / candidates derived
        // from a running config are unaffected.
        Self::load_from_toml_source(content, source_name, None)
    }

    /// [`Self::load_toml_with_diagnostics`], resolving relative
    /// `rpol_files`, `rpol_roots` and dataset paths against `base_dir`
    /// instead of the process working directory.
    ///
    /// The offline config migrator passes the lexical parent of the
    /// spelled `CONFIG_PATH` — [`absolute_config_path`] keeps symlinks — so
    /// it resolves exactly like boot (`load_from_toml_source_with_capture`
    /// with `file_path.parent()`).
    pub(crate) fn load_toml_with_diagnostics_at(
        content: &str,
        source_name: &str,
        base_dir: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        Self::load_from_toml_source(content, source_name, base_dir)
    }

    /// [`Self::load_toml_with_diagnostics`] additionally capturing the
    /// byte identity of every external policy source the load actually
    /// read (`.rpol` module graphs and dataset files) into
    /// `policy.external_sources_digest` (ADR-0121 v2 framing).
    ///
    /// Only the config-transaction plan and apply paths use this loader:
    /// the captured digest lets the planner admit a full-snapshot
    /// candidate whose external inputs are byte-identical to the
    /// accepted snapshot's, and every other load path leaves the digest
    /// empty so classification falls back to the presence fence.
    #[cfg(test)]
    pub(crate) fn load_toml_candidate_captured(
        content: &str,
        source_name: &str,
    ) -> Result<Self, String> {
        Self::load_candidate(content, source_name, true, SourceRules::OnDisk)
    }

    /// What an API candidate below `operator_only` may name, from this
    /// running config: policy sources under its `[policy] rpol_roots` and
    /// the directories of its `.rpol` and dataset files, and only the gRPC
    /// credential files it already uses. See [`Self::load_rpc_candidate`].
    ///
    /// Roots and protected files are canonicalized here, once; a path that
    /// does not resolve is left out. Build the limits when a config is
    /// accepted ([`AcceptedConfigSnapshot::candidate_source_limits`]), not per
    /// candidate: resolving a root again would follow a symlink swapped in
    /// after the operator accepted the config. Whether each root is a
    /// directory is recorded here too, for the same reason.
    pub(crate) fn candidate_source_limits(&self) -> CandidateSourceLimits {
        self.candidate_source_limits_with_prior(None)
    }

    fn candidate_configured_roots(
        &self,
        prior: Option<&CandidateSourceLimits>,
    ) -> BTreeMap<PathBuf, Option<AcceptedSourceRoot>> {
        let parent = |path: &str| std::path::Path::new(path).parent().map(PathBuf::from);
        let resolve_root = |path: &std::path::Path| {
            path.canonicalize()
                .ok()
                .map(|canonical| AcceptedSourceRoot {
                    is_dir: canonical.is_dir(),
                    canonical,
                })
        };
        let mut configured_roots: BTreeMap<PathBuf, Option<AcceptedSourceRoot>> = BTreeMap::new();
        for (raw, directory_only) in self
            .policy
            .rpol_roots
            .iter()
            .map(|root| (PathBuf::from(root), false))
            .chain(
                self.policy
                    .rpol_files
                    .iter()
                    .filter_map(|path| parent(path))
                    .map(|parent| (parent, true)),
            )
            .chain(
                self.policy
                    .datasets
                    .values()
                    .filter_map(|dataset| parent(&dataset.path))
                    .map(|parent| (parent, true)),
            )
        {
            if configured_roots.contains_key(&raw) {
                continue;
            }
            let current = resolve_root(&raw).filter(|root| !directory_only || root.is_dir);
            let accepted = if let Some(prior_entry) =
                prior.and_then(|limits| limits.configured_roots.get(&raw))
            {
                match prior_entry {
                    None => {
                        if current.is_some() {
                            tracing::warn!(
                                configured_root = %raw.display(),
                                "reload: configured policy root changed on disk without a config change; keeping the previously accepted confinement root"
                            );
                        }
                        None
                    }
                    Some(root) if directory_only && !root.is_dir => None,
                    Some(root) => {
                        let prior_root = Some(root.clone());
                        if current != prior_root {
                            tracing::warn!(
                                configured_root = %raw.display(),
                                "reload: configured policy root changed on disk without a config change; keeping the previously accepted confinement root"
                            );
                        }
                        prior_root
                    }
                }
            } else {
                current
            };
            configured_roots.insert(raw, accepted);
        }
        configured_roots
    }

    /// Build candidate-source confinement limits for this config. When `prior`
    /// is supplied (a SIGHUP reload over an accepted snapshot), any configured
    /// root path that also appeared in `prior` keeps its previously resolved
    /// canonical target and file/directory kind rather than following a
    /// symlink or replacement swapped in between; a root whose configured path
    /// is new or changed in the config text resolves fresh and is adopted.
    pub(crate) fn candidate_source_limits_with_prior(
        &self,
        prior: Option<&CandidateSourceLimits>,
    ) -> CandidateSourceLimits {
        let canonical = |path: PathBuf| path.canonicalize().ok();
        let configured_roots = self.candidate_configured_roots(prior);
        let mut roots = Vec::new();
        let mut root_files = Vec::new();
        for entry in configured_roots.values().flatten() {
            let bucket = if entry.is_dir {
                &mut roots
            } else {
                &mut root_files
            };
            if !bucket.contains(&entry.canonical) {
                bucket.push(entry.canonical.clone());
            }
        }
        let protected_files: Vec<PathBuf> = self
            .file_path
            .iter()
            .cloned()
            .chain(self.grpc_credential_files().map(|path| {
                #[cfg(test)]
                credential_read_probe::hold(path);
                PathBuf::from(path)
            }))
            .filter_map(canonical)
            .chain(
                self.source_file_target
                    .as_ref()
                    .map(|target| target.path().to_path_buf()),
            )
            .collect();
        let config_files: Vec<PathBuf> = self
            .file_path
            .iter()
            .cloned()
            .filter_map(canonical)
            .chain(
                self.source_file_target
                    .as_ref()
                    .map(|target| target.path().to_path_buf()),
            )
            .collect();
        let protected_identities = protected_files
            .iter()
            .filter(|path| !config_files.contains(path))
            .filter_map(|path| {
                rustbgpd_policy::datasets::SourceFileIdentity::capture(path)
                    .map(|identity| (path.clone(), identity))
            })
            .collect();
        CandidateSourceLimits {
            configured_roots,
            roots,
            root_files,
            config_file: self.file_path.clone(),
            source_file_target: self.source_file_target.clone(),
            inventory: std::sync::OnceLock::new(),
            credential_files: self.grpc_credential_files().map(str::to_string).collect(),
            protected_files,
            protected_identities,
            max_graph_bytes: self.policy.rpol_max_graph_bytes,
        }
    }

    /// The listener and gNMI dial-out credential files validation reads: every
    /// file a candidate load opens besides its policy sources.
    fn grpc_credential_files(&self) -> impl Iterator<Item = &str> {
        let telemetry = &self.global.telemetry;
        let tcp = telemetry.grpc_tcp.iter().flat_map(|tcp| {
            [
                &tcp.token_file,
                &tcp.tls_cert_file,
                &tcp.tls_key_file,
                &tcp.tls_client_ca_file,
                &tcp.tls_client_crl_file,
            ]
        });
        let uds = telemetry.grpc_uds.iter().map(|uds| &uds.token_file);
        let dialout = self
            .gnmi_dialout
            .iter()
            .flat_map(|section| &section.targets)
            .flat_map(|target| {
                [
                    &target.tls_ca_file,
                    &target.tls_cert_file,
                    &target.tls_key_file,
                ]
            });
        tcp.chain(uds)
            .chain(dialout)
            .filter_map(|path| path.as_deref())
    }

    /// Load a candidate received over the API (config diff, plan, apply,
    /// EVPN apply). Compile and dataset parse errors carry locations,
    /// never file text: the caller did not supply those files.
    ///
    /// With `limits` (callers below `operator_only`), the load is
    /// confined: every `.rpol` file, `[policy] rpol_roots` entry and
    /// dataset file must resolve (symlinks included) under one of its
    /// roots and is then read at that checked canonical path, never resolved
    /// again, and the gRPC credential files must be ones the running config
    /// already uses. The limits come from [`Self::candidate_source_limits`]
    /// of the running config. Imports stay confined as usual, to the
    /// candidate's own roots, which are themselves inside, and may not
    /// reach a protected file either. `None` is for
    /// operator callers, who may stage a candidate's sources anywhere the
    /// daemon can read, as an on-disk config can.
    ///
    /// With `capture_external_inputs`, the byte identity of every external
    /// source read is recorded in `policy.external_sources_digest`
    /// (ADR-0121 v2 framing). Only the config-transaction plan and apply
    /// paths capture: the digest lets the planner admit a full-snapshot
    /// candidate whose external inputs are byte-identical to the accepted
    /// snapshot's; every other path leaves it empty, so classification
    /// falls back to the presence fence.
    ///
    /// This reads files: run it off the peer-manager actor.
    pub(crate) fn load_rpc_candidate(
        content: &str,
        source_name: &str,
        capture_external_inputs: bool,
        limits: Option<&CandidateSourceLimits>,
    ) -> Result<Self, CandidateLoadError> {
        // The roots were resolved when the config was accepted.
        let canonical = limits.map(CandidateSourceLimits::for_load);
        Self::load_candidate(
            content,
            source_name,
            capture_external_inputs,
            SourceRules::Api(canonical.as_ref()),
        )
        .map_err(|error| {
            match canonical.as_ref().and_then(|limits| limits.inventory.get()) {
                Some(Err(refusal)) => refusal.clone(),
                Some(Ok(protection)) if protection.inventory_changed() => {
                    CandidateLoadError::Unavailable(CONFIG_DIRECTORY_CHANGED.to_string())
                }
                _ => CandidateLoadError::Invalid(error),
            }
        })
    }

    fn load_candidate(
        content: &str,
        source_name: &str,
        capture_external_inputs: bool,
        sources: SourceRules<'_>,
    ) -> Result<Self, String> {
        if !capture_external_inputs {
            return Self::load_from_toml_source_with_capture(
                content,
                source_name,
                None,
                None,
                DatasetBindMode::Apply,
                None,
                None,
                None,
                sources,
            );
        }
        let mut capture = source_provenance::SourceCapture::default();
        let mut config = Self::load_from_toml_source_with_capture(
            content,
            source_name,
            None,
            None,
            DatasetBindMode::Apply,
            Some(&mut capture),
            None,
            None,
            sources,
        )?;
        // The document hash is irrelevant here: only the external-source
        // frames feed the digest.
        config.policy.external_sources_digest =
            ExternalSourcesDigest(Some(capture.finish([0; 32]).external_sources_sha256()));
        Ok(config)
    }

    /// Load config and, on failure, render a diagnostic with source context.
    ///
    /// Returns the rendered diagnostic string on error (suitable for direct
    /// printing to stderr). Without a TOML span, validation errors name the
    /// config file; policy-file errors retain their own path.
    pub fn load_with_diagnostics(path: &str) -> Result<Self, String> {
        Self::load_with_diagnostics_and_datasets(path, None)
    }

    /// [`Self::load_with_diagnostics`] carrying the running config's
    /// dataset bindings (LAN-305) — the SIGHUP reload entry point.
    /// Declared datasets reuse the running handles: unchanged content
    /// is a no-op, changed content swaps in place (generation bump,
    /// recorded in `policy.dataset_events.swapped`), and a file that
    /// fails to load/parse keeps the prior snapshot with the error
    /// recorded instead of rejecting the reload.
    pub fn load_with_diagnostics_and_datasets(
        path: &str,
        prior_datasets: Option<&rustbgpd_policy::datasets::DatasetBindings>,
    ) -> Result<Self, String> {
        let (content, source_file_target) = read_config_text(std::path::Path::new(path))
            .map_err(|e| format!("error: failed to read {path}: {e}"))?;
        let file_path = absolute_config_path(std::path::Path::new(path))?;
        let mut config = Self::load_from_toml_source_with_datasets(
            &content,
            path,
            file_path.parent(),
            prior_datasets,
            DatasetBindMode::Apply,
        )?;
        config.file_path = Some(file_path);
        config.source_file_target = Some(source_file_target);
        Ok(config)
    }

    /// Load a reload candidate against the running dataset snapshots without
    /// mutating their shared handles. Call [`Self::prepare_staged_datasets`]
    /// after every no-side-effect reload preflight has passed, then commit the
    /// returned plan at the ordered dataset reconciliation step.
    #[cfg(test)]
    pub(crate) fn load_with_diagnostics_and_staged_datasets(
        path: &str,
        prior_datasets: &rustbgpd_policy::datasets::DatasetBindings,
    ) -> Result<Self, String> {
        let (content, source_file_target) = read_config_text(std::path::Path::new(path))
            .map_err(|error| format!("error: failed to read {path}: {error}"))?;
        let file_path = absolute_config_path(std::path::Path::new(path))?;
        let mut config = Self::load_from_toml_source_with_datasets(
            &content,
            path,
            file_path.parent(),
            Some(prior_datasets),
            DatasetBindMode::Stage,
        )?;
        config.file_path = Some(file_path);
        config.source_file_target = Some(source_file_target);
        Ok(config)
    }

    /// Rewrite staged bindings to stable running-handle identities and return
    /// the still-unapplied content/error changes. The caller commits the plan
    /// only after earlier fallible reload reconciliation has succeeded.
    pub(crate) fn prepare_staged_datasets(
        &mut self,
        prior: &rustbgpd_policy::datasets::DatasetBindings,
    ) -> StagedDatasetCommit {
        use rustbgpd_policy::datasets::DatasetBindings;

        let failed: HashMap<&str, &str> = self
            .policy
            .dataset_events
            .failed
            .iter()
            .map(|(name, reason)| (name.as_str(), reason.as_str()))
            .collect();
        let mut committed = DatasetBindings::new();
        let mut failures = Vec::new();
        let mut staged_handles: Vec<_> = self.policy.dataset_bindings.handles().cloned().collect();
        staged_handles.sort_by(|left, right| left.name().cmp(right.name()));
        let mut updates = Vec::new();
        for staged in staged_handles {
            let Some(live) = prior
                .get(staged.name())
                .filter(|live| live.kind() == staged.kind())
            else {
                committed.insert(staged);
                continue;
            };
            if let Some(reason) = failed.get(staged.name().as_ref()) {
                failures.push(StagedDatasetFailure {
                    handle: Arc::clone(live),
                    reason: (*reason).to_string(),
                });
            } else {
                let staged_snapshot = staged.pin();
                let live_snapshot = live.pin();
                let content_changed = !Arc::ptr_eq(&staged_snapshot, &live_snapshot)
                    && staged_snapshot.data != live_snapshot.data;
                if content_changed {
                    updates.push(StagedDatasetUpdate {
                        handle: Arc::clone(live),
                        data: staged_snapshot.data.clone(),
                    });
                }
            }
            committed.insert(Arc::clone(live));
        }
        self.policy.dataset_bindings = committed;
        StagedDatasetCommit { updates, failures }
    }

    pub fn prometheus_addr(&self) -> Option<SocketAddr> {
        self.global
            .telemetry
            .prometheus_addr
            .as_ref()
            .map(|s| s.parse().expect("validated in Config::load"))
    }

    /// The default dual-family wildcard addresses at `listen_port`. These are
    /// used only when `listen_addresses` is absent; an unavailable family then
    /// degrades to a warning while the other keeps serving.
    pub fn listen_addrs(&self) -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.global.listen_port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), self.global.listen_port),
        )
    }

    /// Exact opt-in BGP endpoints, or `None` for the default tolerant dual
    /// wildcard listener.
    pub(crate) fn explicit_listen_endpoints(&self) -> Option<Vec<SocketAddr>> {
        self.global.listen_addresses.as_ref().map(|addresses| {
            addresses
                .iter()
                .copied()
                .map(|address| SocketAddr::new(address, self.global.listen_port))
                .collect()
        })
    }

    /// Source address selected for an active open to `remote` in explicit
    /// mode. Default wildcard mode leaves source selection to the kernel.
    pub(crate) fn active_source_for(&self, remote: IpAddr) -> Option<IpAddr> {
        self.global.listen_addresses.as_ref().and_then(|addresses| {
            addresses
                .iter()
                .copied()
                .find(|address| address.is_ipv4() == remote.is_ipv4())
        })
    }

    /// Resolve the configured gRPC listeners.
    ///
    /// Unless `[global.telemetry.grpc_uds]` is declared explicitly (which
    /// includes `enabled = false` as an opt-out), a secure local-only UDS
    /// listener is enabled at `<runtime_state_dir>/grpc.sock` — including
    /// alongside an explicit TCP listener.
    pub fn grpc_listeners(&self) -> Vec<GrpcListener> {
        let telemetry = &self.global.telemetry;
        let tcp = telemetry.grpc_tcp.as_ref().filter(|cfg| cfg.enabled);
        let uds = telemetry.grpc_uds.as_ref().filter(|cfg| cfg.enabled);

        let mut listeners = Vec::new();
        if let Some(cfg) = tcp {
            let addr = cfg
                .address
                .as_ref()
                .expect("validated in Config::load")
                .parse()
                .expect("validated in Config::load");
            let tls = match (
                cfg.tls_cert_file.as_ref(),
                cfg.tls_key_file.as_ref(),
                cfg.tls_client_ca_file.as_ref(),
            ) {
                (Some(cert), Some(key), Some(ca)) => Some(GrpcTlsPaths {
                    cert_file: PathBuf::from(cert),
                    key_file: PathBuf::from(key),
                    client_ca_file: PathBuf::from(ca),
                    client_crl_file: cfg.tls_client_crl_file.as_ref().map(PathBuf::from),
                }),
                // Partial TLS config rejected at Config::load via
                // validate_grpc_tls_config(); the all-None and
                // any-partial cases both resolve to no-TLS here.
                _ => None,
            };
            listeners.push(GrpcListener::Tcp {
                addr,
                max_tier: grpc_max_tier(cfg.max_tier),
                token_file: cfg.token_file.as_ref().map(PathBuf::from),
                principal: cfg.principal.clone(),
                tls,
            });
        }
        if let Some(cfg) = uds {
            let path = cfg
                .path
                .as_ref()
                .map_or_else(|| self.default_grpc_uds_path(), PathBuf::from);
            listeners.push(GrpcListener::Uds {
                path,
                mode: cfg.mode,
                max_tier: grpc_max_tier(cfg.max_tier),
                token_file: cfg.token_file.as_ref().map(PathBuf::from),
                principal: cfg.principal.clone(),
            });
        } else if telemetry.grpc_uds.is_none() {
            // Implicit owner-only local socket; its clients authorize as
            // the implicit `local-operator` identity (ADR-0064 amendment).
            listeners.push(GrpcListener::Uds {
                path: self.default_grpc_uds_path(),
                mode: 0o600,
                max_tier: GrpcMaxTier::OperatorOnly,
                token_file: None,
                principal: None,
            });
        }
        listeners
    }

    /// Directory for daemon-owned runtime state files.
    #[must_use]
    pub fn runtime_state_dir(&self) -> PathBuf {
        PathBuf::from(&self.global.runtime_state_dir)
    }

    /// Marker file used for restarting-speaker Graceful Restart.
    #[must_use]
    pub fn gr_restart_marker_path(&self) -> PathBuf {
        self.runtime_state_dir().join("gr-restart.toml")
    }

    /// Fixed daemon-private directory for shutdown warm-checkpoint bundles.
    ///
    /// Checkpoint publication deliberately has no configurable path: one path
    /// rooted in `runtime_state_dir` keeps ownership, deployment, and marker
    /// binding unambiguous. No boot-side restore exists yet.
    #[must_use]
    pub fn warm_bundle_dir(&self) -> PathBuf {
        self.runtime_state_dir().join("warm-bundle-v1")
    }

    #[must_use]
    pub fn default_grpc_uds_path(&self) -> PathBuf {
        self.runtime_state_dir().join("grpc.sock")
    }

    /// Resolve `[[evpn_instances]]` entries into a runtime
    /// [`EvpnInstanceTable`].
    ///
    /// Mirrors the per-entry validation done at `Config::load` time —
    /// VNI range, RD/RT parsing, unicast VTEP IP — and additionally
    /// enforces table-level uniqueness on VNI and RD. The validation
    /// pass already runs the same checks; this method exists to give
    /// the daemon and the gRPC layer a typed, indexed view that they
    /// can hand to downstream consumers (CLI list output today, kernel
    /// reconciliation tomorrow).
    ///
    /// # Errors
    /// Surfaces every malformed entry as a [`ConfigError::InvalidEvpnInstance`]
    /// with the offending VNI or duplicate marker in the message — the
    /// entries are processed in declaration order so the first error
    /// reflects the first bad block.
    pub fn resolve_evpn_instances(&self) -> Result<EvpnInstanceTable, ConfigError> {
        let mut table = EvpnInstanceTable::new();
        for cfg in &self.evpn_instances {
            let inst = parse_evpn_instance(cfg, self.global.asn)?;
            table
                .insert(inst)
                .map_err(|e| ConfigError::InvalidEvpnInstance {
                    reason: e.to_string(),
                })?;
        }
        self.validate_vlan_aware_bundle_rows(&table)?;
        Ok(table)
    }

    /// ADR-0092 amendment E table-level rules for `vlan_aware_bundle` rows,
    /// checked in declaration order so the error names the later row. Every
    /// load, SIGHUP and runtime-apply candidate resolves through
    /// [`Self::resolve_evpn_instances`], so each one runs these rules
    /// before commit.
    fn validate_vlan_aware_bundle_rows(
        &self,
        table: &EvpnInstanceTable,
    ) -> Result<(), ConfigError> {
        let is_bundle = |cfg: &EvpnInstanceConfig| {
            cfg.service_interface == EvpnServiceInterfaceConfig::VlanAwareBundle
        };
        if !self.evpn_instances.iter().any(is_bundle) {
            // VLAN-Based-only configurations keep their existing rules.
            return Ok(());
        }
        let invalid = |reason: String| Err(ConfigError::InvalidEvpnInstance { reason });
        let mode = |bundle: bool| {
            if bundle {
                "vlan_aware_bundle"
            } else {
                "vlan_based"
            }
        };
        let mut rt_owner: BTreeMap<RouteTarget, (bool, u32)> = BTreeMap::new();
        let mut rt_tag_owner: BTreeMap<(RouteTarget, EthernetTagId), u32> = BTreeMap::new();
        let mut bridge_owner: BTreeMap<(&str, Option<u32>), (bool, u32)> = BTreeMap::new();
        for cfg in &self.evpn_instances {
            let bundle = is_bundle(cfg);
            let Some(inst) = EvpnInstanceId::new(cfg.vni)
                .ok()
                .and_then(|id| table.get(id))
            else {
                continue;
            };
            for rt in &inst.route_targets {
                let (owner_bundle, owner) = *rt_owner.entry(*rt).or_insert((bundle, cfg.vni));
                if owner_bundle != bundle {
                    return invalid(format!(
                        "vni {}: route target {rt} is also used by {} vni {owner}; \
                         a route target cannot be shared between vlan_based and \
                         vlan_aware_bundle instances",
                        cfg.vni,
                        mode(owner_bundle),
                    ));
                }
                if bundle
                    && let Some(owner) = rt_tag_owner.insert((*rt, inst.ethernet_tag), cfg.vni)
                {
                    return invalid(format!(
                        "vni {}: ethernet_tag {} for route target {rt} is already used by vni {owner}",
                        cfg.vni, inst.ethernet_tag.0,
                    ));
                }
            }
            if let Some(bridge) = cfg.bridge.as_deref() {
                let (owner_bundle, owner) = *bridge_owner
                    .entry((bridge, cfg.bridge_vlan))
                    .or_insert((bundle, cfg.vni));
                if owner != cfg.vni && (bundle || owner_bundle) {
                    let vlan = cfg
                        .bridge_vlan
                        .map_or_else(|| "unset".to_string(), |vlan| vlan.to_string());
                    return invalid(format!(
                        "vni {}: bridge {bridge:?} bridge_vlan {vlan} is already claimed by \
                         {} vni {owner}; a vlan_aware_bundle row needs its own \
                         (bridge, bridge_vlan)",
                        cfg.vni,
                        mode(owner_bundle),
                    ));
                }
            }
        }
        for cfg in self.evpn_instances.iter().filter(|cfg| is_bundle(cfg)) {
            if let Some(segment) = self
                .ethernet_segments
                .iter()
                .find(|segment| segment.member_vnis.contains(&cfg.vni))
            {
                return invalid(format!(
                    "vni {}: ethernet segment esi {:?} lists this vlan_aware_bundle row in \
                     member_vnis; multi-homing is not supported for bundle members yet",
                    cfg.vni, segment.esi,
                ));
            }
        }
        Ok(())
    }

    /// Resolve `[[ethernet_segments]]` entries into runtime
    /// [`EthernetSegment`] domain objects.
    ///
    /// Validates that every member VNI is also declared in
    /// `[[evpn_instances]]` — orphan members are rejected at config
    /// load time so the daemon never spawns a Type 1 EAD-per-EVI
    /// originator for a VNI it has no instance for.
    ///
    /// # Errors
    /// Surfaces every malformed entry as a
    /// [`ConfigError::InvalidEthernetSegment`] with the offending
    /// ESI string in the message.
    pub fn resolve_ethernet_segments(&self) -> Result<Vec<EthernetSegment>, ConfigError> {
        self.resolve_ethernet_segments_with(&AutoLacpEsis::default())
    }

    /// [`Self::resolve_ethernet_segments`] with `auto-lacp` segments
    /// resolved through the runtime readiness table `esis`.
    ///
    /// # Errors
    /// As [`Self::resolve_ethernet_segments`].
    pub(crate) fn resolve_ethernet_segments_with(
        &self,
        esis: &AutoLacpEsis,
    ) -> Result<Vec<EthernetSegment>, ConfigError> {
        let mut known_vnis: BTreeSet<EvpnInstanceId> = BTreeSet::new();
        for cfg in &self.evpn_instances {
            if let Ok(id) = EvpnInstanceId::new(cfg.vni) {
                known_vnis.insert(id);
            }
        }
        let mut seen_esis: BTreeSet<EthernetSegmentIdentifier> = BTreeSet::new();
        // ESI-aware MAC origination resolves a Type 2 NLRI's ESI by
        // looking up the MAC's VNI in `vni_to_esi` (built in
        // `src/main.rs` from the resolved segments). That model
        // requires each member VNI to belong to **at most one**
        // segment on this PE — otherwise the daemon would have to
        // know the learned MAC's CE-side ifindex to disambiguate,
        // which Gate 8b doesn't yet plumb. Reject the ambiguous
        // shape at config load so silent wrong-ESI origination is
        // structurally impossible.
        // Checked on the config shape, so a NotReady `auto-lacp`
        // segment is held to the same rule before it has an ESI.
        let esis = self.ethernet_segment_esis(esis)?;
        let mut vni_owner: BTreeMap<u32, &str> = BTreeMap::new();
        let mut auto_interfaces: BTreeSet<&str> = BTreeSet::new();
        let mut out = Vec::with_capacity(self.ethernet_segments.len());
        for (cfg, esi) in self.ethernet_segments.iter().zip(esis) {
            let seg = parse_ethernet_segment(cfg, esi, &known_vnis)?;
            for &vni in &cfg.member_vnis {
                if let Some(prior_esi) = vni_owner.insert(vni, &cfg.esi) {
                    return Err(ConfigError::InvalidEthernetSegment {
                        reason: format!(
                            "VNI {vni} is listed under multiple ethernet_segments \
                             (current segment esi {:?}, prior segment esi {prior_esi:?}); \
                             one local Ethernet Segment per VNI is required for \
                             ESI-aware MAC origination — disambiguation by \
                             learned-port ifindex is not yet plumbed",
                            cfg.esi,
                        ),
                    });
                }
            }
            if cfg.esi == AUTO_LACP_ESI
                && let Some(interface) = cfg.interface.as_deref()
                && !auto_interfaces.insert(interface)
            {
                return Err(ConfigError::InvalidEthernetSegment {
                    reason: format!(
                        "two {AUTO_LACP_ESI:?} segments name interface {interface:?}; \
                         one bond derives one ESI"
                    ),
                });
            }
            let Some(seg) = seg else {
                continue;
            };
            if !seen_esis.insert(seg.esi) {
                return Err(ConfigError::InvalidEthernetSegment {
                    reason: format!(
                        "duplicate ESI {} from esi {:?} (every [[ethernet_segments]] entry \
                         must have a unique ESI)",
                        seg.esi, cfg.esi
                    ),
                });
            }
            out.push(seg);
        }
        Ok(out)
    }

    /// Per-entry ESI aligned with `ethernet_segments`. `None` is a
    /// not-ready `auto-lacp` segment: no LACP partner yet, or a derived
    /// ESI that collides with another segment's. A collision is kernel
    /// state, not a config error, so validation never depends on the
    /// live partner; explicit ESIs and the first derived one win.
    fn ethernet_segment_esis(
        &self,
        esis: &AutoLacpEsis,
    ) -> Result<Vec<Option<EthernetSegmentIdentifier>>, ConfigError> {
        let explicit: BTreeSet<EthernetSegmentIdentifier> = self
            .ethernet_segments
            .iter()
            .filter(|cfg| cfg.esi != AUTO_LACP_ESI)
            .filter_map(|cfg| parse_esi(&cfg.esi).ok())
            .collect();
        let mut derived = BTreeSet::new();
        self.ethernet_segments
            .iter()
            .map(|cfg| {
                let esi = segment_esi(cfg, esis)?;
                if cfg.esi == AUTO_LACP_ESI
                    && let Some(esi) = esi
                    && (explicit.contains(&esi) || !derived.insert(esi))
                {
                    // Reported by the readiness probe as `esi_collision`.
                    return Ok(None);
                }
                Ok(esi)
            })
            .collect()
    }

    /// `auto-lacp` bonds whose derived ESI in `esis` is suppressed
    /// because it collides with another segment's ESI.
    pub(crate) fn auto_lacp_collisions(&self, esis: &AutoLacpEsis) -> BTreeSet<String> {
        let Ok(resolved) = self.ethernet_segment_esis(esis) else {
            return BTreeSet::new();
        };
        self.ethernet_segments
            .iter()
            .zip(resolved)
            .filter(|(cfg, esi)| cfg.esi == AUTO_LACP_ESI && esi.is_none())
            .filter_map(|(cfg, _)| cfg.interface.clone())
            .filter(|bond| esis.get(bond).is_some())
            .collect()
    }

    /// Bonds named by `esi = "auto-lacp"` segments — the set the
    /// runtime readiness probe watches.
    pub(crate) fn auto_lacp_interfaces(&self) -> BTreeSet<String> {
        self.ethernet_segments
            .iter()
            .filter(|cfg| cfg.esi == AUTO_LACP_ESI)
            .filter_map(|cfg| cfg.interface.clone())
            .collect()
    }

    /// Resolve the ADR-0085 attachment-circuit bindings declared on
    /// `[[ethernet_segments]]` entries (`interface` +
    /// `recovery_delay_seconds`) into the daemon-side map keyed by ESI.
    ///
    /// Deliberately separate from [`Self::resolve_ethernet_segments`]:
    /// the binding is coordinator-side trigger state, not part of the
    /// [`EthernetSegment`] domain type the segment actor diffs — a
    /// binding-only edit must not register as a "redefined" segment
    /// and re-originate its routes. Binding-field validation lives in
    /// `parse_ethernet_segment` so every config path rejects malformed
    /// bindings.
    ///
    /// # Errors
    /// Surfaces a malformed ESI as
    /// [`ConfigError::InvalidEthernetSegment`] (already rejected by
    /// full validation; kept as an error so this resolver is safe to
    /// call on any `Config`). `auto-lacp` segments resolve through the
    /// readiness table `esis`; one that is not ready has no binding.
    pub(crate) fn resolve_es_link_bindings(
        &self,
        esis: &AutoLacpEsis,
    ) -> Result<BTreeMap<EthernetSegmentIdentifier, EsLinkBinding>, ConfigError> {
        let mut out = BTreeMap::new();
        for (cfg, esi) in self
            .ethernet_segments
            .iter()
            .zip(self.ethernet_segment_esis(esis)?)
        {
            let Some(interface) = cfg.interface.clone() else {
                continue;
            };
            // A NotReady `auto-lacp` segment has no ESI to key on yet.
            let Some(esi) = esi else {
                continue;
            };
            out.insert(
                esi,
                EsLinkBinding {
                    interface,
                    recovery_delay: std::time::Duration::from_secs(
                        cfg.recovery_delay_seconds
                            .unwrap_or(DEFAULT_ES_RECOVERY_DELAY_SECS),
                    ),
                    auto_lacp: cfg.esi == AUTO_LACP_ESI,
                    incarnation: 0,
                },
            );
        }
        Ok(out)
    }

    /// Configured ADR-0085 recovery delays of every interface-bound
    /// segment, keyed by interface and ESI text, with the default filled
    /// in. Unlike [`Self::resolve_es_link_bindings`] this sees an
    /// `auto-lacp` segment before its ESI is ready, so a delay-only edit
    /// there is still a binding change.
    pub(crate) fn es_link_recovery_delays(&self) -> BTreeMap<(&str, &str), u64> {
        self.ethernet_segments
            .iter()
            .filter_map(|cfg| {
                let interface = cfg.interface.as_deref()?;
                Some((
                    (interface, cfg.esi.as_str()),
                    cfg.recovery_delay_seconds
                        .unwrap_or(DEFAULT_ES_RECOVERY_DELAY_SECS),
                ))
            })
            .collect()
    }

    /// ADR-0140: the core-isolation view of this config — the
    /// `[evpn_core_isolation]` table when present, and every bound
    /// segment keyed by interface with its configured ESI text, resolved
    /// ESI (`None` while an `auto-lacp` bond is not ready) and originator.
    pub(crate) fn core_isolation_snapshot(&self, esis: &AutoLacpEsis) -> CoreIsolationSnapshot {
        // Apply collision precedence across all segments before filtering
        // for interfaces. A losing bond must not borrow the winner's peers.
        let resolved = self.ethernet_segment_esis(esis).ok();
        let bindings = self
            .ethernet_segments
            .iter()
            .enumerate()
            .filter_map(|(index, cfg)| {
                let interface = cfg.interface.clone()?;
                let esi = resolved.as_ref().and_then(|entries| entries[index]);
                let collision =
                    esi.is_none() && cfg.esi == AUTO_LACP_ESI && esis.get(&interface).is_some();
                Some((
                    interface,
                    CoreIsolationBinding {
                        esi_text: cfg.esi.clone(),
                        esi,
                        collision,
                        originator_ip: cfg.originator_ip.parse().ok(),
                    },
                ))
            })
            .collect();
        CoreIsolationSnapshot {
            settings: self.evpn_core_isolation.clone(),
            bindings,
        }
    }

    /// Resolve `[[evpn_ip_vrfs]]` entries into runtime [`IpVrfTable`].
    ///
    /// Validates:
    ///
    /// - Each IP-VRF entry's own field constraints (delegates to
    ///   `parse_evpn_ip_vrf`).
    /// - Uniqueness of `name` and `vni` across the table (delegated to
    ///   [`IpVrfTable::insert`]), and unique route distinguishers.
    /// - No L3VNI collides with any L2VNI in `[[evpn_instances]]` —
    ///   the wire VNI space is shared, so reusing a number across L2
    ///   and L3 would create wire ambiguity.
    /// - Every `[[evpn_instances]].ip_vrf` reference resolves to a
    ///   declared IP-VRF. Marks each referenced IP-VRF in the table
    ///   so downstream layers can spot "declared but unused" entries.
    ///
    /// # Errors
    /// Surfaces every malformed or conflicting entry as a
    /// [`ConfigError::InvalidEvpnIpVrf`] with the offending name in
    /// the message.
    pub fn resolve_evpn_ip_vrfs(&self) -> Result<IpVrfTable, ConfigError> {
        let mut table = IpVrfTable::new();
        // Pre-compute the L2VNI set so we can reject any L3VNI that
        // collides with one.
        let l2_vnis: BTreeSet<u32> = self.evpn_instances.iter().map(|c| c.vni).collect();
        let mut rds = HashSet::with_capacity(self.evpn_ip_vrfs.len());
        for cfg in &self.evpn_ip_vrfs {
            let vrf = parse_evpn_ip_vrf(cfg, self.global.asn)?;
            if l2_vnis.contains(&vrf.id.as_u32()) {
                return Err(ConfigError::InvalidEvpnIpVrf {
                    reason: format!(
                        "evpn_ip_vrfs[{}]: L3VNI {} collides with an [[evpn_instances]] entry of the same VNI; \
                         L2VNIs and L3VNIs share the wire VNI space and must not overlap",
                        cfg.name,
                        vrf.id.as_u32()
                    ),
                });
            }
            let rd = vrf.rd;
            table
                .insert(vrf)
                .map_err(|e| ConfigError::InvalidEvpnIpVrf {
                    reason: e.to_string(),
                })?;
            if !rds.insert(rd) {
                return Err(ConfigError::InvalidEvpnIpVrf {
                    reason: format!(
                        "evpn_ip_vrfs[{}]: duplicate route distinguisher {}",
                        cfg.name, cfg.rd
                    ),
                });
            }
        }
        // Validate L2→L3 bindings + record references.
        for inst in &self.evpn_instances {
            if let Some(ref name) = inst.ip_vrf {
                let Some(vrf) = table.get(name) else {
                    return Err(ConfigError::InvalidEvpnIpVrf {
                        reason: format!(
                            "evpn_instances[vni={}]: ip_vrf {:?} does not match any declared [[evpn_ip_vrfs]] entry",
                            inst.vni, name
                        ),
                    });
                };
                if inst.service_interface == EvpnServiceInterfaceConfig::VlanAwareBundle
                    && vrf.overlay_index_mode != OverlayIndexMode::InterfaceLess
                {
                    return Err(ConfigError::InvalidEvpnIpVrf {
                        reason: format!(
                            "evpn_instances[vni={}]: vlan_aware_bundle ip_vrf {:?} requires \
                             overlay_index_mode = \"interface_less\"",
                            inst.vni, name
                        ),
                    });
                }
                let vni = rustbgpd_evpn::EvpnInstanceId::new(inst.vni).map_err(|e| {
                    ConfigError::InvalidEvpnIpVrf {
                        reason: format!(
                            "evpn_instances[vni={}]: cannot record ip_vrf {:?} reference: {e}",
                            inst.vni, name
                        ),
                    }
                })?;
                table.mark_referenced_by_l2vni(name.clone(), vni);
            }
        }
        // ADR-0087: GW-IP overlay-index origination requires a linked
        // L2VNI — the receive side scopes the recursive Type 2 lookup
        // to the tenant's MAC-VRFs through that link, so a gateway_ip
        // VRF with no L2VNI could never produce a resolvable route.
        // ESI overlay-index mode needs the same IP-VRF<->MAC-VRF link
        // plus a configured Ethernet Segment member to make EAD-based
        // recursive resolution possible.
        // Reject at load rather than silently originate unresolvable
        // Type 5s. Checked after references are recorded so the
        // L2VNI->IP-VRF bindings are complete.
        let es_members_by_esi = if table
            .iter()
            .any(|vrf| vrf.overlay_index_mode == OverlayIndexMode::Esi)
        {
            Some(self.overlay_index_esi_member_map()?)
        } else {
            None
        };
        for vrf in table.iter() {
            if vrf.overlay_index_mode == OverlayIndexMode::GatewayIp
                && table
                    .referenced_l2vnis(&vrf.name)
                    .is_none_or(std::collections::BTreeSet::is_empty)
            {
                return Err(ConfigError::InvalidEvpnIpVrf {
                    reason: format!(
                        "evpn_ip_vrfs[{}]: overlay_index_mode = \"gateway_ip\" requires at least one \
                         [[evpn_instances]] with ip_vrf = {:?} (the GW-IP receive side scopes its \
                         recursive Type 2 lookup to the linked L2VNIs); link an L2VNI or use \
                         \"interface_less\"",
                        vrf.name, vrf.name
                    ),
                });
            }
            if vrf.overlay_index_mode == OverlayIndexMode::Esi {
                validate_esi_overlay_index_vrf(
                    vrf,
                    &table,
                    es_members_by_esi
                        .as_ref()
                        .expect("ES member map exists when any VRF uses ESI mode"),
                )?;
            }
        }
        Ok(table)
    }

    /// Resolve `[managed_netdevs]` into ADR-0091 desired state.
    ///
    /// The config validation pass already enforces owner-token, bridge-name,
    /// duplicate-name, and derived-altname bounds. This method exists so
    /// daemon wiring can hand a typed, ordered table to the EVPN dataplane
    /// without duplicating the ownership-stamp format.
    ///
    /// # Errors
    /// Returns [`ConfigError::InvalidManagedNetdev`] if a caller bypassed
    /// validation: the owner-token requirement and the SVD VLAN→VNI
    /// resolution run through the same shared functions the config-load
    /// validation pass uses, so both call sites fail closed with
    /// identical diagnostics.
    pub fn resolve_managed_netdevs(
        &self,
    ) -> Result<rustbgpd_evpn::ManagedNetdevTable, ConfigError> {
        let owner_token = self.managed_netdevs.owner_token.as_str();
        validation::require_managed_netdev_owner_token(&self.managed_netdevs)?;
        if owner_token.is_empty() {
            // The shared guard above proved there are no rows either.
            return Ok(rustbgpd_evpn::ManagedNetdevTable::new());
        }
        let bridges = self
            .managed_netdevs
            .bridges
            .iter()
            .map(|bridge| (bridge.name.clone(), bridge.vlan_filtering))
            .collect();
        let vxlans = self
            .managed_netdevs
            .vxlans
            .iter()
            .map(|vxlan| {
                (
                    vxlan.name.clone(),
                    rustbgpd_evpn::ManagedVxlanNetdevSpec {
                        vni: vxlan.vni,
                        local_ip: vxlan.local,
                        dstport: vxlan.dstport,
                        bridge: vxlan.bridge.clone(),
                    },
                )
            })
            .collect();
        let svd_vxlans = self.resolve_managed_svd_vxlans()?;
        let vrfs = self
            .managed_netdevs
            .vrfs
            .iter()
            .map(|vrf| {
                (
                    vrf.name.clone(),
                    rustbgpd_evpn::ManagedVrfNetdevSpec {
                        table_id: vrf.table_id,
                    },
                )
            })
            .collect();
        let l3vxlans = self
            .managed_netdevs
            .l3vxlans
            .iter()
            .map(|l3vxlan| {
                let router_mac = parse_mac_address(&l3vxlan.router_mac).map_err(|e| {
                    ConfigError::InvalidManagedNetdev {
                        reason: format!(
                            "managed L3VXLAN {:?}: invalid router_mac {:?}: {e}",
                            l3vxlan.name, l3vxlan.router_mac
                        ),
                    }
                })?;
                Ok((
                    l3vxlan.name.clone(),
                    rustbgpd_evpn::ManagedL3VxlanNetdevSpec {
                        vni: l3vxlan.vni,
                        local_ip: l3vxlan.local,
                        dstport: l3vxlan.dstport,
                        vrf: l3vxlan.vrf.clone(),
                        router_mac,
                    },
                ))
            })
            .collect::<Result<_, ConfigError>>()?;
        let vlan_uppers = self
            .managed_netdevs
            .vlan_uppers
            .iter()
            .map(|vlan_upper| {
                (
                    vlan_upper.name.clone(),
                    rustbgpd_evpn::ManagedVlanUpperNetdevSpec {
                        bridge: vlan_upper.bridge.clone(),
                        vlan: vlan_upper.vlan,
                    },
                )
            })
            .collect();
        Ok(rustbgpd_evpn::ManagedNetdevTable::from_all_maps_with_svd(
            owner_token.to_string(),
            bridges,
            vxlans,
            svd_vxlans,
            vrfs,
            l3vxlans,
            vlan_uppers,
        ))
    }

    fn resolve_managed_svd_vxlans(
        &self,
    ) -> Result<BTreeMap<String, rustbgpd_evpn::ManagedSvdVxlanNetdevSpec>, ConfigError> {
        self.managed_netdevs
            .svd_vxlans
            .iter()
            .map(|svd| {
                let bindings = validation::svd_vxlan_vlan_bindings(self, svd)?;
                Ok((
                    svd.name.clone(),
                    rustbgpd_evpn::ManagedSvdVxlanNetdevSpec {
                        local_ip: svd.local,
                        dstport: svd.dstport,
                        bridge: svd.bridge.clone(),
                        bindings: bindings
                            .into_iter()
                            .map(|(bridge_vlan, vni)| rustbgpd_evpn::ManagedSvdVxlanBinding {
                                bridge_vlan,
                                vni,
                            })
                            .collect(),
                    },
                ))
            })
            .collect()
    }

    fn overlay_index_esi_member_map(
        &self,
    ) -> Result<BTreeMap<EthernetSegmentIdentifier, BTreeSet<EvpnInstanceId>>, ConfigError> {
        let esis = self
            // Shape view: an overlay index must name an explicit ESI.
            .ethernet_segment_esis(&AutoLacpEsis::default())
            .map_err(|e| ConfigError::InvalidEvpnIpVrf {
                reason: format!("invalid ESI needed for ESI overlay-index validation: {e}"),
            })?;
        let mut out = BTreeMap::new();
        for (cfg, esi) in self.ethernet_segments.iter().zip(esis) {
            let Some(esi) = esi else {
                continue;
            };
            let mut members = BTreeSet::new();
            for &raw_vni in &cfg.member_vnis {
                let vni =
                    EvpnInstanceId::new(raw_vni).map_err(|e| ConfigError::InvalidEvpnIpVrf {
                        reason: format!(
                            "ethernet_segments[esi={:?}]: invalid member VNI {raw_vni} needed for \
                             ESI overlay-index validation: {e}",
                            cfg.esi
                        ),
                    })?;
                members.insert(vni);
            }
            out.insert(esi, members);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum GrpcListener {
    Tcp {
        addr: SocketAddr,
        max_tier: GrpcMaxTier,
        token_file: Option<PathBuf>,
        principal: Option<String>,
        tls: Option<GrpcTlsPaths>,
    },
    Uds {
        path: PathBuf,
        mode: u32,
        max_tier: GrpcMaxTier,
        token_file: Option<PathBuf>,
        principal: Option<String>,
    },
}

/// PEM file paths for native gRPC mTLS on a TCP listener. All three
/// fields are required together — there is no "TLS-without-mTLS"
/// half-mode.
#[derive(Debug, Clone, PartialEq)]
#[expect(
    clippy::struct_field_names,
    reason = "field-name-postfix repetition mirrors the TOML schema (tls_cert_file / tls_key_file / tls_client_ca_file); operators read TOML, so dropping the suffix here would diverge from the user-facing config keys"
)]
pub struct GrpcTlsPaths {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub client_ca_file: PathBuf,
    pub client_crl_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GrpcMaxTier {
    Read,
    SensitiveRead,
    Mutating,
    OperatorOnly,
}

pub(crate) const TRANSACTION_FIB_SECTION: &str = "[[fib_tables]]";
pub(crate) const TRANSACTION_VRF_SECTION: &str = "[[vrfs]]";
pub(crate) const TRANSACTION_SRV6_SECTION: &str = "[srv6]";
pub(crate) const TRANSACTION_SRV6_LOCATOR_SECTION: &str = "[[srv6_locators]]";
const TRANSACTION_MIXED_FAMILIES: &str = "mixed transaction families";
const TRANSACTION_MIXED_IMPACT: &str = "effective neighbor inheritance impact";
pub(crate) const TRANSACTION_DYNAMIC_SECTION: &str = "[[dynamic_neighbors]]";
pub(crate) const TRANSACTION_NEIGHBOR_ADD_SECTION: &str = "[[neighbors]] add";
pub(crate) const TRANSACTION_NEIGHBOR_DELETE_SECTION: &str = "[[neighbors]] delete";
pub(crate) const TRANSACTION_NEIGHBOR_MODIFY_SECTION: &str = "[[neighbors]] modify";
pub(crate) const TRANSACTION_BFD_PROFILES_SECTION: &str = "[[bfd_profiles]]";
pub(crate) const TRANSACTION_PEER_GROUP_CATALOG_SECTION: &str = "[peer_groups] catalog";
pub(crate) const TRANSACTION_POLICY_DEFINITIONS_SECTION: &str = "[policy] definitions";
pub(crate) const TRANSACTION_POLICY_NEIGHBOR_SETS_SECTION: &str = "[policy] neighbor_sets";
pub(crate) const TRANSACTION_POLICY_GLOBAL_CHAINS_SECTION: &str = "[policy] global chains";
pub(crate) const TRANSACTION_POLICY_LIVE_IMPACT_SECTION: &str = "[policy] live impact";
pub(crate) const TRANSACTION_SESSION_RESHAPE_SECTION: &str = "effective neighbor session reshape";
/// Interface-only `[[neighbors]]`: staged with the full candidate snapshot and
/// reconciled by the peer manager once the commit clears the stage.
pub(crate) const TRANSACTION_INTERFACE_ONLY_SECTION: &str = "[[neighbors]] interface-only";
/// The three `SRv6` VPN-edge sections share one transaction family; its
/// executor stages the full candidate snapshot.
pub(crate) const TRANSACTION_SRV6_SECTIONS: [&str; 3] = [
    TRANSACTION_SRV6_SECTION,
    TRANSACTION_VRF_SECTION,
    TRANSACTION_SRV6_LOCATOR_SECTION,
];
/// Sections of one family: its executors stage the full candidate snapshot. The
/// live-impact section stems from a policy, peer-group or chain edit.
const TRANSACTION_CATALOG_SECTIONS: [&str; 6] = [
    TRANSACTION_PEER_GROUP_CATALOG_SECTION,
    TRANSACTION_POLICY_DEFINITIONS_SECTION,
    TRANSACTION_POLICY_NEIGHBOR_SETS_SECTION,
    TRANSACTION_POLICY_GLOBAL_CHAINS_SECTION,
    TRANSACTION_POLICY_LIVE_IMPACT_SECTION,
    TRANSACTION_INTERFACE_ONLY_SECTION,
];
/// Diagnostic settings that a session reads when it establishes.
pub(crate) const TRANSACTION_NEXT_SESSION_SECTIONS: [&str; 2] =
    ["[policy.explain]", "[policy.reject_retention]"];
/// Reload-applied BMP configuration. It rides the full candidate snapshot
/// beside every transaction family except the targeted FIB executor.
pub(crate) const TRANSACTION_BMP_SECTION: &str = "[bmp]";
/// The peer manager hands the whole list to the RIB at the commit.
pub(crate) const TRANSACTION_NETWORKS_SECTION: &str = "[[networks]]";

/// Sections without an executor of their own: every executor that adopts the
/// full candidate snapshot applies them too. The FIB one does not.
pub(crate) fn rides_in_candidate_snapshot(section: &str) -> bool {
    section == TRANSACTION_NETWORKS_SECTION
        || section == TRANSACTION_BMP_SECTION
        || TRANSACTION_NEXT_SESSION_SECTIONS.contains(&section)
}

/// The running config stays as it is, and the config file does not. What
/// happens to the file follows this prefix.
pub(crate) const TRANSACTION_CONFIG_FILE_SECTION: &str = "config file only: ";
const TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION: &str =
    "[policy] external inputs (rpol_files / datasets; deploy files and apply via SIGHUP reload)";

/// Detect retired config syntax in a TOML document that failed typed
/// deserialization and return its time-bounded migration pointer.
fn retired_key_error(content: &str) -> Option<String> {
    let document: toml::Value = toml::from_str(content).ok()?;
    retired_access_mode_error(&document).or_else(|| renamed_key_error(&document))
}

/// Key spellings removed in favor of a renamed key, per TOML table kind:
/// (table, old, new).
const RENAMED_KEYS: &[(&str, &str, &str)] = &[
    (
        "neighbors",
        "max_prefixes_ipv4",
        "max_prefixes_ipv4_unicast",
    ),
    (
        "neighbors",
        "max_prefixes_ipv6",
        "max_prefixes_ipv6_unicast",
    ),
    (
        "neighbors",
        "max_prefixes_received_ipv4",
        "max_prefixes_received_ipv4_unicast",
    ),
    (
        "neighbors",
        "max_prefixes_received_ipv6",
        "max_prefixes_received_ipv6_unicast",
    ),
    (
        "neighbors",
        "max_prefixes_out_ipv4",
        "max_prefixes_out_ipv4_unicast",
    ),
    (
        "neighbors",
        "max_prefixes_out_ipv6",
        "max_prefixes_out_ipv6_unicast",
    ),
    (
        "peer_groups",
        "max_prefixes_ipv4",
        "max_prefixes_ipv4_unicast",
    ),
    (
        "peer_groups",
        "max_prefixes_ipv6",
        "max_prefixes_ipv6_unicast",
    ),
    (
        "peer_groups",
        "max_prefixes_received_ipv4",
        "max_prefixes_received_ipv4_unicast",
    ),
    (
        "peer_groups",
        "max_prefixes_received_ipv6",
        "max_prefixes_received_ipv6_unicast",
    ),
    (
        "peer_groups",
        "max_prefixes_out_ipv4",
        "max_prefixes_out_ipv4_unicast",
    ),
    (
        "peer_groups",
        "max_prefixes_out_ipv6",
        "max_prefixes_out_ipv6_unicast",
    ),
    (
        "ethernet_segments",
        "recovery_delay_secs",
        "recovery_delay_seconds",
    ),
];

/// Name the replacement for a removed key spelling. `[[neighbors]]`,
/// `[[ethernet_segments]]` are arrays of tables; `[peer_groups.<name>]` is a
/// table of tables.
fn renamed_key_error(document: &toml::Value) -> Option<String> {
    RENAMED_KEYS.iter().find_map(|&(table, old, new)| {
        let tables: Vec<&toml::Value> = match document.get(table)? {
            toml::Value::Array(items) => items.iter().collect(),
            toml::Value::Table(groups) => groups.values().collect(),
            _ => return None,
        };
        tables.iter().any(|t| t.get(old).is_some()).then(|| {
            format!(
                "`{old}` in {table} was removed; rename it to `{new}` \
                 (migration: docs/reference/configuration.md)"
            )
        })
    })
}

fn retired_access_mode_error(document: &toml::Value) -> Option<String> {
    let telemetry = document.get("global")?.get("telemetry")?;
    ["grpc_tcp", "grpc_uds"].into_iter().find_map(|table| {
        let listener = telemetry.get(table)?;
        let access_mode = listener.get("access_mode")?;
        Some(retired_access_mode_migration(
            table,
            access_mode.as_str(),
            listener.get("max_tier").and_then(toml::Value::as_str),
        ))
    })
}

/// Migration for the removed listener `access_mode`: `read_only` becomes
/// the stricter of `sensitive_read` and any existing `max_tier`;
/// `read_write` is deleted. The effective ceiling never widens.
fn retired_access_mode_migration(
    table: &str,
    access_mode: Option<&str>,
    max_tier: Option<&str>,
) -> String {
    let fix = match (access_mode, max_tier) {
        (Some("read_only"), Some("read")) => {
            "delete access_mode and keep max_tier = \"read\"".to_string()
        }
        (Some("read_only"), _) => {
            "delete access_mode and set max_tier = \"sensitive_read\" (the stricter of \
             \"sensitive_read\" and any existing max_tier)"
                .to_string()
        }
        (Some("read_write"), Some(tier)) => {
            format!("delete access_mode and keep max_tier = {tier:?}")
        }
        (Some("read_write"), None) => {
            "delete access_mode; without max_tier the listener serves every tier".to_string()
        }
        _ => "with access_mode = \"read_only\", delete it and set max_tier to the stricter of \
              \"sensitive_read\" and any existing max_tier; with access_mode = \"read_write\", \
              delete it and keep any existing max_tier"
            .to_string(),
    };
    format!(
        "global.telemetry.{table}.access_mode was removed; max_tier is the only listener \
         ceiling: {fix} (migration: docs/reference/configuration.md [global.telemetry.{table}])"
    )
}

fn grpc_max_tier(configured: Option<GrpcMaxTierConfig>) -> GrpcMaxTier {
    configured.map_or(GrpcMaxTier::OperatorOnly, GrpcMaxTier::from)
}

/// Differences between two neighbor lists, keyed by address.
pub struct NeighborDiff {
    pub added: Vec<Neighbor>,
    pub removed: Vec<rustbgpd_api::peer_types::PeerKey>,
    pub changed: Vec<Neighbor>,
}

/// Live-impact class for a single `[[neighbors]]` / `[peer_groups]` field
/// edit, surfaced from the reload matrix (`docs/reference/reload-matrix.md`, the
/// per-field classification pinned by the reload-matrix structural tests)
/// so diff renderings can annotate each changed field with what applying
/// it does to the affected peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigFieldImpact {
    /// The spelling changed, but the neighbor resolves to the same settings.
    ConfigOnly,
    /// Reload-matrix class `live`: applying the value does not require
    /// replacing the session task. Enforcement of the new value can still
    /// stop BGP, for example when a lowered prefix limit is exceeded.
    HotApplied,
    /// Reload-matrix class `live (effective next session)`: the value is
    /// OPEN-negotiated, socket-scoped, or registered at session
    /// establishment, so applying it takes a session reset.
    SessionReset,
    /// Reload-matrix class `restart-required`: a daemon restart is needed.
    RestartRequired,
}

/// Reload-matrix impact class + human annotation for one neighbor /
/// peer-group field named by [`describe_neighbor_changes`] /
/// [`describe_peer_group_changes`].
///
/// Adjudicated live against a lab peer for LAN-341, so the classes below
/// are the shipped reload behavior, not aspiration:
/// - Hot-applied fields are applied in place by the reload partition
///   (`neighbor_change_hot_applicable` → `HotUpdatePeer`) without
///   replacing the session task. BFD attachment reconciliation is separate:
///   strict admission may stop BGP until BFD is Up without rebuilding it.
/// - `remote_asn`: `diff_neighbors` keys on `(address, interface)`, so
///   an ASN edit flows through reconcile as an immediate session rebuild
///   under the new ASN — identity delete+add semantics without a daemon
///   restart.
/// - `peer_group`: a reassignment changes the peer's effective inherited
///   config, so both SIGHUP reconcile and the transaction session-reshape
///   executor rebuild the session.
/// - `tcp_ao`: the field-only transaction/diff classifier remains
///   `RestartRequired`. Only the SIGHUP coordinator can prove that a complete
///   candidate is a supported ordered generation shape and apply it
///   across the listener plus every affected managed session.
#[expect(
    clippy::too_many_lines,
    reason = "flat reload-matrix field-to-impact mapping"
)]
fn config_field_impact(field: &str) -> Option<(ConfigFieldImpact, &'static str)> {
    Some(match field {
        "description"
        | "max_prefixes"
        | "max_prefixes_ipv4_unicast"
        | "max_prefixes_ipv6_unicast"
        | "max_prefixes_received_ipv4_unicast"
        | "max_prefixes_received_ipv6_unicast"
        | "max_prefixes_l3vpn_ipv4_unicast"
        | "max_prefixes_l3vpn_ipv6_unicast"
        | "max_prefixes_ipv4_labeled_unicast"
        | "max_prefixes_ipv6_labeled_unicast"
        | "max_prefixes_l2vpn_evpn"
        | "max_prefixes_ipv4_flowspec"
        | "max_prefixes_ipv6_flowspec"
        | "max_prefixes_rtc"
        | "max_prefixes_linkstate"
        | "max_prefixes_linkstate_vpn"
        | "max_prefix_action"
        | "max_prefix_warning_percent"
        | "max_prefixes_out_ipv4_unicast"
        | "max_prefixes_out_ipv6_unicast"
        | "max_prefix_restart_seconds"
        | "gr_peer_restart_time_max"
        | "gr_stale_routes_time"
        | "local_ipv6_nexthop"
        | "remove_private_as"
        | "retain_pre_policy"
        | "log_level"
        | "import_policy"
        | "export_policy"
        | "import_policy_chain"
        | "export_policy_chain"
        | "route_flap_dampening"
        | "conditional_advertisements" => (ConfigFieldImpact::HotApplied, "hot-applied"),
        "fast_external_failover" => (
            ConfigFieldImpact::HotApplied,
            "hot-applied: read when the next interface-down event arrives",
        ),
        "admin_down" => (
            ConfigFieldImpact::HotApplied,
            "hot-applied: setting sends Cease/Administrative Shutdown; clearing enables the peer",
        ),
        "gr_eor_grace_time" => (
            ConfigFieldImpact::HotApplied,
            "hot-applied: read only when a planned restart starts",
        ),
        "admin_down_reason" => (
            ConfigFieldImpact::HotApplied,
            "hot-applied: sent with the next admin_down shutdown",
        ),
        "remote_asn" => (
            ConfigFieldImpact::SessionReset,
            "session reset: peer re-established with new ASN",
        ),
        "discard_path_attributes" => (
            ConfigFieldImpact::SessionReset,
            "session reset: inbound path-attribute discard set changed",
        ),
        "peer_group" => (
            ConfigFieldImpact::SessionReset,
            "session reset: reassignment rebuilds the session",
        ),
        "hold_time"
        | "min_hold_time"
        | "families"
        | "required_families"
        | "graceful_restart"
        | "gr_restart_time"
        | "llgr_stale_time"
        | "role"
        | "strict_role"
        | "prefix_orf_receive"
        | "disable_ipv4_unicast"
        | "link_local_next_hop"
        | "local_asn"
        | "local_asn_mode"
        | "add_path" => (
            ConfigFieldImpact::SessionReset,
            "session reset: OPEN renegotiation",
        ),
        "local_address" | "md5_password" | "ttl_security" | "ttl_security_hops"
        | "send_hold_time" => (
            ConfigFieldImpact::SessionReset,
            "session reset: TCP re-establish",
        ),
        "route_reflector_client"
        | "orr_vantage"
        | "route_server_client"
        | "allow_own_as"
        | "as_override"
        | "remote_port"
        | "passive"
        | "connect_retry_time"
        | "send_non_transitive_extended_communities"
        | "per_client_best"
        | "next_hop_ownership"
        | "interpret_rfc1997"
        | "accept_origin_validation_state"
        | "rs_control_communities"
        | "slow_peer_threshold_pct"
        | "slow_peer_duration"
        | "slow_peer_isolation" => (
            ConfigFieldImpact::SessionReset,
            "session reset: session re-establish",
        ),
        "bfd" => (
            ConfigFieldImpact::HotApplied,
            "reload-applied: BFD reconciliation; strict BFD may stop BGP until Up",
        ),
        "tcp_ao" | "tcp_mss" => (ConfigFieldImpact::RestartRequired, "restart required"),
        _ => return None,
    })
}

/// One changed field on a neighbor or peer group.
///
/// Serializes with the stable key set `{field, old, new, impact}`:
/// `old`/`new` are the JSON forms of the config values with honest `null`
/// for an absent optional (rendered `(unset)` in human output), and
/// `impact` is the reload-matrix class or `null` when unknown.
/// Secret-bearing and inline-policy fields carry `null` on both value
/// sides and render `<changed>` — the values are never exposed.
#[derive(Clone, Debug, serde::Serialize)]
pub struct FieldChange {
    pub field: std::borrow::Cow<'static, str>,
    pub old: serde_json::Value,
    pub new: serde_json::Value,
    pub impact: Option<ConfigFieldImpact>,
    #[serde(skip)]
    annotation: Option<&'static str>,
    #[serde(skip)]
    values_summarized: bool,
}

impl FieldChange {
    fn new<T: serde::Serialize>(field: &'static str, old: &T, new: &T) -> Self {
        let (impact, annotation) = match config_field_impact(field) {
            Some((impact, annotation)) => (Some(impact), Some(annotation)),
            None => (None, None),
        };
        Self {
            field: field.into(),
            old: json_config_value(old),
            new: json_config_value(new),
            impact,
            annotation,
            values_summarized: false,
        }
    }

    /// A change whose values are deliberately withheld (secrets such as
    /// `md5_password` / `tcp_ao`, or inline policy bodies too large to
    /// inline): both value sides are `null` and the human rendering says
    /// `<changed>`.
    fn summarized(field: &'static str) -> Self {
        let (impact, annotation) = match config_field_impact(field) {
            Some((impact, annotation)) => (Some(impact), Some(annotation)),
            None => (None, None),
        };
        Self {
            field: field.into(),
            old: serde_json::Value::Null,
            new: serde_json::Value::Null,
            impact,
            annotation,
            values_summarized: true,
        }
    }

    fn withheld_restart_field(field: impl Into<std::borrow::Cow<'static, str>>) -> Self {
        Self {
            field: field.into(),
            old: serde_json::Value::Null,
            new: serde_json::Value::Null,
            impact: Some(ConfigFieldImpact::RestartRequired),
            annotation: None,
            values_summarized: true,
        }
    }

    /// Human line for this change: `hold_time: 90 → 30  [session reset:
    /// OPEN renegotiation]`. Absent values render `(unset)`; withheld
    /// values render `<changed>`.
    pub fn render(&self) -> String {
        let values = if self.values_summarized {
            "<changed>".to_string()
        } else {
            format!(
                "{} → {}",
                render_json_config_value(&self.old),
                render_json_config_value(&self.new)
            )
        };
        match self.annotation {
            Some(annotation) => format!("{}: {values}  [{annotation}]", self.field),
            None => format!("{}: {values}", self.field),
        }
    }

    /// True when applying this field edit resets the affected session.
    pub fn resets_session(&self) -> bool {
        self.impact == Some(ConfigFieldImpact::SessionReset)
    }
}

fn json_config_value<T: serde::Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or(serde_json::Value::Null)
}

/// Render one JSON config value for human output: `null` → `(unset)`,
/// strings bare, everything else (numbers, bools, arrays, objects) as
/// compact JSON — never Rust `Debug` syntax.
fn render_json_config_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "(unset)".to_string(),
        // Escape control characters so a value cannot split an output or
        // log line.
        serde_json::Value::String(s) => s
            .chars()
            .flat_map(|c| {
                let escaped = c.is_control().then(|| c.escape_default());
                escaped
                    .into_iter()
                    .flatten()
                    .chain((!c.is_control()).then_some(c))
            })
            .collect(),
        other => other.to_string(),
    }
}

/// Describe which fields changed between two `Neighbor` configurations.
#[expect(clippy::too_many_lines, reason = "one comparison per field")]
pub fn describe_neighbor_changes(old: &Neighbor, new: &Neighbor) -> Vec<FieldChange> {
    let mut changes = Vec::new();

    macro_rules! cmp_field {
        ($field:ident) => {
            if old.$field != new.$field {
                changes.push(FieldChange::new(
                    stringify!($field),
                    &old.$field,
                    &new.$field,
                ));
            }
        };
    }

    cmp_field!(remote_asn);
    cmp_field!(description);
    cmp_field!(peer_group);
    cmp_field!(admin_down);
    cmp_field!(admin_down_reason);
    cmp_field!(hold_time);
    cmp_field!(min_hold_time);
    cmp_field!(send_hold_time);
    cmp_field!(slow_peer_threshold_pct);
    cmp_field!(slow_peer_duration);
    cmp_field!(slow_peer_isolation);
    cmp_field!(fast_external_failover);
    cmp_field!(max_prefixes);
    cmp_field!(max_prefixes_ipv4_unicast);
    cmp_field!(max_prefixes_ipv6_unicast);
    cmp_field!(max_prefixes_received_ipv4_unicast);
    cmp_field!(max_prefixes_received_ipv6_unicast);
    cmp_field!(max_prefixes_l3vpn_ipv4_unicast);
    cmp_field!(max_prefixes_l3vpn_ipv6_unicast);
    cmp_field!(max_prefixes_ipv4_labeled_unicast);
    cmp_field!(max_prefixes_ipv6_labeled_unicast);
    cmp_field!(max_prefixes_l2vpn_evpn);
    cmp_field!(max_prefixes_ipv4_flowspec);
    cmp_field!(max_prefixes_ipv6_flowspec);
    cmp_field!(max_prefixes_rtc);
    cmp_field!(max_prefixes_linkstate);
    cmp_field!(max_prefixes_linkstate_vpn);
    cmp_field!(max_prefix_action);
    cmp_field!(max_prefix_warning_percent);
    cmp_field!(max_prefixes_out_ipv4_unicast);
    cmp_field!(max_prefixes_out_ipv6_unicast);
    cmp_field!(max_prefix_restart_seconds);
    cmp_field!(ttl_security);
    cmp_field!(ttl_security_hops);
    cmp_field!(tcp_mss);
    cmp_field!(families);
    cmp_field!(required_families);
    cmp_field!(graceful_restart);
    cmp_field!(gr_restart_time);
    cmp_field!(gr_peer_restart_time_max);
    cmp_field!(gr_stale_routes_time);
    cmp_field!(gr_eor_grace_time);
    cmp_field!(llgr_stale_time);
    cmp_field!(local_address);
    cmp_field!(local_asn);
    cmp_field!(local_asn_mode);
    cmp_field!(allow_own_as);
    cmp_field!(as_override);
    cmp_field!(remote_port);
    cmp_field!(passive);
    cmp_field!(connect_retry_time);
    cmp_field!(local_ipv6_nexthop);
    cmp_field!(route_reflector_client);
    cmp_field!(orr_vantage);
    cmp_field!(route_server_client);
    cmp_field!(send_non_transitive_extended_communities);
    cmp_field!(per_client_best);
    cmp_field!(next_hop_ownership);
    cmp_field!(interpret_rfc1997);
    cmp_field!(accept_origin_validation_state);
    cmp_field!(retain_pre_policy);
    cmp_field!(rs_control_communities);
    cmp_field!(role);
    cmp_field!(strict_role);
    cmp_field!(prefix_orf_receive);
    cmp_field!(disable_ipv4_unicast);
    cmp_field!(link_local_next_hop);
    cmp_field!(remove_private_as);
    cmp_field!(discard_path_attributes);
    cmp_field!(add_path);
    cmp_field!(log_level);

    // Secret-bearing fields: report the change without revealing values.
    if old.md5_password != new.md5_password {
        changes.push(FieldChange::summarized("md5_password"));
    }
    if old.tcp_ao != new.tcp_ao {
        changes.push(FieldChange::summarized("tcp_ao"));
    }
    if old.bfd != new.bfd {
        changes.push(FieldChange::summarized("bfd"));
    }

    // Inline policy bodies: summarize rather than dump full config.
    if old.import_policy != new.import_policy {
        changes.push(FieldChange::summarized("import_policy"));
    }
    if old.export_policy != new.export_policy {
        changes.push(FieldChange::summarized("export_policy"));
    }
    cmp_field!(import_policy_chain);
    cmp_field!(export_policy_chain);
    cmp_field!(conditional_advertisements);
    cmp_field!(route_flap_dampening);

    changes
}

/// True when every field that differs between `old` and `new` is
/// reload-matrix `live` (hot-applied), so a SIGHUP reload can apply the
/// change to the running peer in place instead of delete/re-adding the
/// session task (LAN-341).
///
/// Conservative on both edges: an empty change list (a runtime-relevant
/// field `describe_neighbor_changes` doesn't cover) and any field with an
/// unknown impact class both return `false`, keeping the rebuild path as
/// the fallback.
#[cfg(test)]
pub fn neighbor_change_hot_applicable(old: &Neighbor, new: &Neighbor) -> bool {
    let changes = describe_neighbor_changes(old, new);
    !changes.is_empty()
        && changes
            .iter()
            .all(|change| change.impact == Some(ConfigFieldImpact::HotApplied))
}

fn neighbor_effective_source(config: &Config, neighbor: &Neighbor) -> Option<IpAddr> {
    let peer_addr: IpAddr = neighbor.address.parse().ok()?;
    let configured = neighbor
        .local_address
        .as_deref()
        .or_else(|| {
            neighbor
                .peer_group
                .as_deref()
                .and_then(|name| config.peer_groups.get(name))
                .and_then(|group| group.local_address.as_deref())
        })
        .and_then(|addr| addr.parse::<IpAddr>().ok());
    configured.or_else(|| config.active_source_for(peer_addr))
}

pub(crate) fn neighbor_change_hot_applicable_in(
    config: &Config,
    old: &Neighbor,
    new: &Neighbor,
) -> bool {
    let changes = describe_neighbor_changes(old, new);
    !changes.is_empty()
        && changes.iter().all(|change| {
            change.impact == Some(ConfigFieldImpact::HotApplied)
                || (change.field == "local_address"
                    && neighbor_effective_source(config, old)
                        == neighbor_effective_source(config, new))
        })
}

/// True when a config transaction applies the changed fields in place and can
/// take them back exactly, so the session stays. `log_level` takes effect at
/// the next SIGHUP, and `gr_eor_grace_time` at the next planned restart. The
/// other hot-applied fields can stop a session, or lose routes it has
/// retained, and their undo assumes that the transaction replaced the session.
pub(crate) fn transaction_keeps_session(changes: &[FieldChange]) -> bool {
    !changes.is_empty()
        && changes.iter().all(|change| {
            matches!(
                change.field.as_ref(),
                "description"
                    | "admin_down_reason"
                    | "gr_eor_grace_time"
                    | "gr_peer_restart_time_max"
                    | "gr_stale_routes_time"
                    | "local_ipv6_nexthop"
                    | "log_level"
                    | "remove_private_as"
            )
        })
}

/// Compare two neighbor lists and return the differences.
///
/// Two neighbors with the same address but different runtime-affecting
/// configuration are reported in `changed`. TCP-AO edits are deliberately
/// excluded here because they require listener/session-wide coordination:
/// `diff_config` reports them through `neighbor_tcp_ao_changed`, while the
/// reload coordinator either commits a supported ordered generation or
/// pins the unsupported edit rather than rebuilding one peer against stale
/// listener MKTs.
pub fn diff_neighbors(old: &[Neighbor], new: &[Neighbor]) -> NeighborDiff {
    let old_map: std::collections::HashMap<NeighborKey<'_>, &Neighbor> =
        old.iter().map(|n| (neighbor_key(n), n)).collect();
    let new_keys: std::collections::HashSet<NeighborKey<'_>> =
        new.iter().map(neighbor_key).collect();

    // In file order, so reports and session starts do not change between runs.
    let mut added = Vec::new();
    let mut changed = Vec::new();
    for new_n in new {
        match old_map.get(&neighbor_key(new_n)) {
            None => added.push(new_n.clone()),
            Some(old_n) => {
                if !neighbor_runtime_equal(old_n, new_n) {
                    changed.push(new_n.clone());
                }
            }
        }
    }

    let removed: Vec<rustbgpd_api::peer_types::PeerKey> = old
        .iter()
        .filter(|neighbor| !new_keys.contains(&neighbor_key(neighbor)))
        .filter_map(|neighbor| {
            neighbor.address.parse::<IpAddr>().ok().map(|address| {
                rustbgpd_api::peer_types::PeerKey::new(
                    address,
                    neighbor.interface.clone(),
                    neighbor.vrf(),
                )
            })
        })
        .collect();

    NeighborDiff {
        added,
        removed,
        changed,
    }
}

fn neighbor_runtime_equal(old: &Neighbor, new: &Neighbor) -> bool {
    neighbor_key(old) == neighbor_key(new)
        && old.remote_asn == new.remote_asn
        && old.description == new.description
        && old.peer_group == new.peer_group
        && old.admin_down == new.admin_down
        && old.admin_down_reason == new.admin_down_reason
        && old.hold_time == new.hold_time
        && old.min_hold_time == new.min_hold_time
        && old.send_hold_time == new.send_hold_time
        && old.slow_peer_threshold_pct == new.slow_peer_threshold_pct
        && old.slow_peer_duration == new.slow_peer_duration
        && old.slow_peer_isolation == new.slow_peer_isolation
        && old.fast_external_failover == new.fast_external_failover
        && old.max_prefixes == new.max_prefixes
        && old.max_prefixes_ipv4_unicast == new.max_prefixes_ipv4_unicast
        && old.max_prefixes_ipv6_unicast == new.max_prefixes_ipv6_unicast
        && old.max_prefixes_received_ipv4_unicast == new.max_prefixes_received_ipv4_unicast
        && old.max_prefixes_received_ipv6_unicast == new.max_prefixes_received_ipv6_unicast
        && old.max_prefixes_l3vpn_ipv4_unicast == new.max_prefixes_l3vpn_ipv4_unicast
        && old.max_prefixes_l3vpn_ipv6_unicast == new.max_prefixes_l3vpn_ipv6_unicast
        && old.max_prefixes_ipv4_labeled_unicast == new.max_prefixes_ipv4_labeled_unicast
        && old.max_prefixes_ipv6_labeled_unicast == new.max_prefixes_ipv6_labeled_unicast
        && old.max_prefixes_l2vpn_evpn == new.max_prefixes_l2vpn_evpn
        && old.max_prefixes_ipv4_flowspec == new.max_prefixes_ipv4_flowspec
        && old.max_prefixes_ipv6_flowspec == new.max_prefixes_ipv6_flowspec
        && old.max_prefixes_rtc == new.max_prefixes_rtc
        && old.max_prefixes_linkstate == new.max_prefixes_linkstate
        && old.max_prefixes_linkstate_vpn == new.max_prefixes_linkstate_vpn
        && old.max_prefix_action == new.max_prefix_action
        && old.max_prefix_warning_percent == new.max_prefix_warning_percent
        && old.max_prefixes_out_ipv4_unicast == new.max_prefixes_out_ipv4_unicast
        && old.max_prefixes_out_ipv6_unicast == new.max_prefixes_out_ipv6_unicast
        && old.max_prefix_restart_seconds == new.max_prefix_restart_seconds
        && old.md5_password == new.md5_password
        && old.bfd == new.bfd
        && old.tcp_mss == new.tcp_mss
        && old.ttl_security == new.ttl_security
        && old.ttl_security_hops == new.ttl_security_hops
        && old.families == new.families
        && old.required_families == new.required_families
        && old.graceful_restart == new.graceful_restart
        && old.gr_restart_time == new.gr_restart_time
        && old.gr_peer_restart_time_max == new.gr_peer_restart_time_max
        && old.gr_stale_routes_time == new.gr_stale_routes_time
        && old.gr_eor_grace_time == new.gr_eor_grace_time
        && old.llgr_stale_time == new.llgr_stale_time
        && old.local_address == new.local_address
        && old.local_asn == new.local_asn
        && old.local_asn_mode == new.local_asn_mode
        && old.allow_own_as == new.allow_own_as
        && old.as_override == new.as_override
        && old.remote_port == new.remote_port
        && old.passive == new.passive
        && old.connect_retry_time == new.connect_retry_time
        && old.local_ipv6_nexthop == new.local_ipv6_nexthop
        && old.route_reflector_client == new.route_reflector_client
        && old.orr_vantage == new.orr_vantage
        && old.route_server_client == new.route_server_client
        && old.send_non_transitive_extended_communities
            == new.send_non_transitive_extended_communities
        && old.per_client_best == new.per_client_best
        && old.next_hop_ownership == new.next_hop_ownership
        && old.interpret_rfc1997 == new.interpret_rfc1997
        && old.accept_origin_validation_state == new.accept_origin_validation_state
        && old.retain_pre_policy == new.retain_pre_policy
        && old.rs_control_communities == new.rs_control_communities
        && old.role == new.role
        && old.strict_role == new.strict_role
        && old.prefix_orf_receive == new.prefix_orf_receive
        && old.disable_ipv4_unicast == new.disable_ipv4_unicast
        && old.link_local_next_hop == new.link_local_next_hop
        && old.remove_private_as == new.remove_private_as
        && old.discard_path_attributes == new.discard_path_attributes
        && old.add_path == new.add_path
        && old.log_level == new.log_level
        && old.import_policy == new.import_policy
        && old.export_policy == new.export_policy
        && old.import_policy_chain == new.import_policy_chain
        && old.export_policy_chain == new.export_policy_chain
        && old.conditional_advertisements == new.conditional_advertisements
        && old.route_flap_dampening == new.route_flap_dampening
}

/// Differences between two peer group maps, keyed by name.
#[derive(Debug, serde::Serialize)]
pub struct PeerGroupDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

impl PeerGroupDiff {
    fn affected_names(&self) -> HashSet<&str> {
        self.changed
            .iter()
            .chain(&self.added)
            .chain(&self.removed)
            .map(String::as_str)
            .collect()
    }
}

/// Canonical records changed relative to one live dataset.
#[derive(Debug, serde::Serialize)]
pub struct DatasetChange {
    pub name: String,
    pub path: String,
    pub added: usize,
    pub removed: usize,
}

/// File details available to a live diff, independent of reload acceptance.
#[derive(Debug, Default, serde::Serialize)]
pub struct PolicyFileDiff {
    pub datasets: Vec<DatasetChange>,
    pub rpol_files: BTreeSet<String>,
}

/// Differences between two policy configurations.
#[derive(Debug, serde::Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "diff flags intentionally mirror independently reportable policy surfaces"
)]
pub struct PolicyDiff {
    pub definitions_added: Vec<String>,
    pub definitions_removed: Vec<String>,
    pub definitions_changed: Vec<String>,
    pub neighbor_sets_added: Vec<String>,
    pub neighbor_sets_removed: Vec<String>,
    pub neighbor_sets_changed: Vec<String>,
    pub import_chain_changed: bool,
    pub export_chain_changed: bool,
    /// Sorted names of `[policy.conditional_advertisements]` definitions
    /// added, removed, or changed (ADR-0137).
    pub conditional_advertisements_changed: Vec<String>,
    /// Disabled-only alpha dampening schema changed; no route behavior changes.
    pub route_flap_dampening_changed: bool,
    /// The `[policy] rpol_files` / `rpol_roots` / `rpol_max_graph_bytes` /
    /// `require_passing_tests` settings or any referenced `.rpol` file's compiled graph changed
    /// (ADR-0096). Reload-applied: chains referencing rpol policies
    /// re-resolve and hot-swap through the same live-policy path as
    /// `[policy.definitions]` edits.
    pub rpol_changed: bool,
    /// A `[policy.datasets.<name>]` binding or path changed. Dataset
    /// contents live outside TOML; this flag describes only the binding
    /// surface visible in a config diff.
    pub datasets_changed: bool,
    /// Number of datasets declared in the candidate's `[policy.datasets]`
    /// section.
    pub declared_datasets_count: usize,
    /// Only a live diff has a running snapshot to compare against.
    #[serde(skip)]
    pub files: Option<PolicyFileDiff>,
    /// Internal transaction-planning fence: either side of this diff
    /// references `.rpol` or dataset files. Kept out of serialized diff
    /// output; the public JSON surface exposes only actual changes.
    #[serde(skip)]
    #[doc(hidden)]
    pub external_inputs_present: bool,
    /// Whether a transaction planner verified the candidate's freshly
    /// captured external policy sources as byte-identical to the accepted
    /// snapshot's. `diff_config` always initializes this to
    /// [`ExternalInputsIdentity::Unverified`]; only the config-transaction
    /// plan path upgrades it after an actual digest comparison, so a
    /// caller that never verifies keeps the presence fence. Kept out of
    /// serialized diff output like `external_inputs_present`.
    #[serde(skip)]
    #[doc(hidden)]
    pub external_inputs_identity: ExternalInputsIdentity,
}

/// Identity verdict for a candidate's declared external policy inputs
/// (`[policy] rpol_files` / `[policy.datasets]`), consumed by
/// [`classify_config_transaction_v1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExternalInputsIdentity {
    /// No verification was performed (the safe default): the presence of
    /// external inputs fences every transaction that would adopt the full
    /// candidate snapshot (#1370). The gNMI Set bridge and every
    /// non-transaction caller stay here.
    #[default]
    Unverified,
    /// The candidate load's captured `.rpol` + dataset byte identity
    /// equals the accepted snapshot's manifest identity (domain-separated
    /// digest match), so adopting the candidate snapshot cannot change
    /// external policy content.
    VerifiedUnchanged,
}

impl PolicyDiff {
    fn dataset_contents_changed(&self) -> bool {
        self.files.as_ref().is_some_and(|f| !f.datasets.is_empty())
    }

    pub fn has_changes(&self) -> bool {
        !self.definitions_added.is_empty()
            || !self.definitions_removed.is_empty()
            || !self.definitions_changed.is_empty()
            || !self.neighbor_sets_added.is_empty()
            || !self.neighbor_sets_removed.is_empty()
            || !self.neighbor_sets_changed.is_empty()
            || self.import_chain_changed
            || self.export_chain_changed
            || !self.conditional_advertisements_changed.is_empty()
            || self.route_flap_dampening_changed
            || self.rpol_changed
            || self.datasets_changed
            || self.dataset_contents_changed()
    }
}

/// Full config diff result.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each config change dimension is independently applicable"
)]
#[derive(Debug, serde::Serialize)]
pub struct ConfigDiff {
    pub neighbors: NeighborDiffSummary,
    /// Neighbors whose effective config — after peer-group inheritance
    /// and policy-chain resolution — differs between old and new
    /// configs, even though their direct neighbor record may be
    /// unchanged. Surfaces inheritance-driven impact: a peer-group or
    /// policy edit that flows down to existing members shows up here,
    /// not just in the raw `peer_groups` / `policy` diffs.
    pub effective_neighbor_impact: Vec<EffectiveNeighborImpact>,
    pub peer_groups: PeerGroupDiff,
    pub peer_group_details: Vec<(String, Vec<FieldChange>)>,
    pub policy: PolicyDiff,
    /// `[global] honor_graceful_shutdown` changed. This is
    /// reload-applied through the peer manager, not restart-required.
    pub honor_graceful_shutdown_changed: bool,
    /// `[global] honor_blackhole` changed in the control-plane-only
    /// case. When BLACKHOLE FIB discard is enabled or requested, the
    /// same raw edit is represented by `blackhole_fib_discard_changed`
    /// instead because it affects the startup-only reconciler spawn
    /// gate.
    pub honor_blackhole_changed: bool,
    /// `[global]` changed in a restart-required field; `global_changes` names
    /// each one.
    pub global_changed: bool,
    /// One entry per restart-required `[global]` field edit, with its old and
    /// new value. The SIGHUP reload ERROR uses the same comparator.
    pub global_changes: Vec<FieldChange>,
    /// The raw candidate's `tcp_ao` change is held by the startup pin; only an
    /// unpinned change is a live rotation. Set by `diff_config` from the same
    /// pin SIGHUP applies.
    pub neighbor_tcp_ao_pinned: bool,
    /// Changed fields and definitions held by the static pin, never their values.
    pub neighbor_tcp_ao_held: Vec<String>,
    /// The reload planner accepts the TCP-AO edits as one live rotation.
    pub tcp_ao_live_rotation: bool,
    /// The MSS pin held back a protected static owner even though
    /// another owner's keyring can rotate.
    #[serde(skip)]
    static_ao_held_by_mss: bool,
    #[serde(skip)]
    static_ao_rotation: bool,
    /// The post-pin candidate SIGHUP would validate failed; the reload refuses
    /// it with this message, so `--diff` must not report the edit as applied.
    pub reload_validation_error: Option<String>,
    /// Root epoch raw/effective/source tuple changed and needs a restart. False
    /// for the canonical form of the old tuple, which a durable runtime mutation
    /// writes; [`Self::config_epoch`] still names that transition.
    pub config_epoch_changed: bool,
    pub config_epoch: Option<Rfc8212EpochChange>,
    /// `[global] ebgp_requires_policy` changed. Reported here rather than in
    /// the `global_changed` restart bucket, so receipts name the RFC 8212
    /// posture with its raw/effective/source tuple. ADR-0112 requires the RFC 8212
    /// enforcement mode to be named explicitly, because the running mode stays
    /// at its startup value while the on-disk candidate reads differently.
    /// False for the canonical form, as for [`Self::config_epoch_changed`].
    pub ebgp_requires_policy_changed: bool,
    pub ebgp_requires_policy: Option<Rfc8212PolicyChange>,
    pub rpki_changed: bool,
    pub rpki_changes: Vec<FieldChange>,
    pub bmp_changed: bool,
    pub bmp_changes: Vec<FieldChange>,
    /// `[gnmi_dialout]` changed. Reload-applied: the dial-out manager
    /// diffs the target set on SIGHUP — removed targets stop (their
    /// `gnmi_dialout_connected` series is reaped), added targets start,
    /// changed targets redial, unchanged targets keep their connection.
    pub gnmi_dialout_changed: bool,
    pub mrt_changed: bool,
    pub mrt_changes: Vec<FieldChange>,
    /// `[[evpn_instances]]` blocks added/removed/modified between old and
    /// new. Classified by [`Self::evpn_runtime_change_class`]: supported
    /// ADR-0063 shapes hot-apply through the EVPN runtime coordinator,
    /// while rejected shapes are restart-required.
    pub evpn_instances_changed: bool,
    /// `[[evpn_ip_vrfs]]` blocks added/removed/modified between old
    /// and new. Classified by [`Self::evpn_runtime_change_class`]:
    /// supported ADR-0063 shapes hot-apply through the EVPN runtime
    /// coordinator, while identity changes and rejected shapes are
    /// restart-required.
    pub evpn_ip_vrfs_changed: bool,
    /// `[[ethernet_segments]]` blocks added/removed/modified between old
    /// and new. Classified by [`Self::evpn_runtime_change_class`]:
    /// supported ADR-0063 shapes hot-apply through the EVPN runtime
    /// coordinator, while rejected shapes are restart-required.
    pub ethernet_segments_changed: bool,
    /// `[evpn_core_isolation]` changed (ADR-0140). Hot-applied through the
    /// EVPN runtime commit, which republishes the hold's configuration.
    pub evpn_core_isolation_changed: bool,
    /// The EVPN edit is restart-required because it needs an actor that the
    /// daemon starts only for its startup config; see [`EvpnActors`].
    pub evpn_actor_missing: bool,
    /// `[managed_netdevs]` changed. ADR-0091 resolves this table at
    /// startup and reconciles it through the Linux dataplane actor; live
    /// lifecycle changes are restart-required.
    pub managed_netdevs_changed: bool,
    /// `[[vrfs]]` changed. Classified by [`Self::srv6_runtime_change`]: VRF
    /// add/remove, device, locator and SID behavior hot-apply.
    pub vrfs_changed: bool,
    /// `[srv6]` changed. Classified by [`Self::srv6_runtime_change`]:
    /// encapsulation and source address hot-apply; underlay stays pinned
    /// while a VRF table is retained.
    pub srv6_changed: bool,
    /// `[[srv6_locators]]` changed. Classified by [`Self::srv6_runtime_change`]:
    /// locator layout changes hot-apply.
    pub srv6_locators_changed: bool,
    /// Per-section live and restart-required classification of the three
    /// `SRv6` VPN-edge sections.
    #[serde(skip)]
    pub srv6_runtime_change: Srv6RuntimeChangeClass,
    /// Effect on the originated `[[networks]]`. Applies live.
    pub networks: NetworkDiff,
    /// User-facing lines naming every retained `SRv6` VRF that loses traffic
    /// when its device, SID behavior or source address changes.
    pub srv6_traffic_loss: Vec<String>,
    /// `[security.grpc]` (enforcement mode / principal roles) changed.
    /// The authorization context is built once per listener at startup,
    /// so edits are restart-required and must remain visible in `--diff`.
    pub security_grpc_changed: bool,
    /// `[inbound_admission]` changed. The ADR-0120 accept-path limiter
    /// is built once at startup (all fields are restart-required per
    /// the reload matrix), so edits must remain visible in `--diff`.
    pub inbound_admission_changed: bool,
    /// `[flowspec]` receive-side validation mode changed. The RIB owns the
    /// startup mode; edits require a restart and stay visible in diffs.
    pub flowspec_changed: bool,
    /// `[[fib_tables]]` blocks added/removed/modified between old and new.
    /// Reload-applied in the common case: the ADR-0061 general-FIB actor
    /// accepts a runtime table-set swap on SIGHUP
    /// (`FibRuntimeCommand::OwnedReplaceTables`), so edits hot-apply when the
    /// reconciler is running. The one exception the static diff *can* know is
    /// the startup-from-empty case — see [`Self::fib_tables_requires_restart`].
    pub fib_tables_changed: bool,
    /// The `[[fib_tables]]` change is the startup-from-empty (0→N) case: old
    /// had no tables, new has at least one. The reconciler is spawned only
    /// when ≥1 table is present at startup, so SIGHUP rejects this as
    /// restart-required (`src/reload.rs` logs it; the runtime cannot hot-start
    /// the actor). The static diff cannot predict a netlink spawn *failure*,
    /// but it can know the empty-startup case, so it classifies 0→N as
    /// restart-required to match the runtime. All other edits (N→M, N→0) stay
    /// reload-applied.
    pub fib_tables_requires_restart: bool,
    /// See [`fib_policy_reload_order`].
    pub(crate) fib_policy_order: Vec<String>,
    /// `[[dynamic_neighbors]]` blocks added/removed/modified between old and
    /// new. Reload-applied by replacing the peer-manager config snapshot and
    /// rebuilding the live longest-prefix matcher.
    pub dynamic_neighbors_changed: bool,
    /// The portion of a dynamic-neighbor edit that remains after startup-only
    /// TCP-AO ranges are pinned back to the live listener snapshot.
    pub dynamic_neighbors_reload_applied_changed: bool,
    /// `[global].dynamic_neighbor_limit` changed. Reload-applied: the peer
    /// manager adopts the new admission ceiling immediately and updates its
    /// headroom metrics without dropping existing dynamic sessions.
    pub dynamic_neighbor_limit_changed: bool,
    /// Raw dynamic TCP-AO owner or keyring change, including live rotations.
    pub dynamic_neighbor_tcp_ao_changed: bool,
    /// Top-level Gate 8b kernel-enforcement opt-in changed. The
    /// dataplane actor reads this once at startup, so SIGHUP must not
    /// silently advance the in-memory snapshot.
    pub apply_bum_enforcement_changed: bool,
    /// `[global] install_blackhole_discard`,
    /// `[global] allow_blackhole_broad_prefixes`, or the
    /// `honor_blackhole` component of an enabled/requested FIB
    /// discard spawn gate changed. The BLACKHOLE FIB actor is spawned
    /// once at startup, so edits are restart-required and must remain
    /// visible in `--diff`.
    pub blackhole_fib_discard_changed: bool,
    /// Raw static TCP-AO owner or keyring change, including live rotations.
    pub neighbor_tcp_ao_changed: bool,
    /// Effective static-neighbor or peer-group `tcp_mss` changed. Active-open
    /// sockets and every passive listener socket install the clamp only when
    /// they are created, so edits remain pinned to the startup snapshot until
    /// the daemon restarts.
    pub tcp_mss_changed: bool,
    /// Interface-only `[[neighbors]]` (ADR-0142) added, removed or edited,
    /// directly or through their peer group, after the reload's `tcp_mss`
    /// pins. Reload and transactions apply these live.
    pub interface_only_neighbors_changed: bool,
    /// Interface-only neighbors the reload rebinds (bind-time settings
    /// changed), by label. Each is a session reset.
    pub interface_only_rebinds: Vec<String>,
    /// Interface-only neighbors added, changed and removed by a direct edit.
    #[serde(skip)]
    interface_only_counts: [usize; 3],
    /// `[global.unnumbered]` changed: the RA discovery actor takes it only
    /// when it starts, so it stays restart-required.
    pub unnumbered_changed: bool,
    /// Profile edits that the reload applies, independent of declaration
    /// order. An edit to a profile in use waits, so the reverse diff of two
    /// files can differ.
    pub bfd_changed: bool,
    #[serde(skip)]
    pub(crate) bfd_profiles: BfdProfileDiff,
    #[serde(skip)]
    pub(crate) bfd_pending: BfdProfileUsers,
    /// Held for this reload only: it takes their last user away, so the next
    /// one applies the edit.
    #[serde(skip)]
    pub(crate) bfd_reload_again: BfdProfileUsers,
    /// Member attachments need the SIGHUP BFD coordinator; v1 transactions
    /// cannot atomically settle the BFD actor with their peer mutations.
    #[serde(skip)]
    pub(crate) bfd_members_changed: bool,
    /// Only attachments left after restart-only settings are pinned can
    /// require the SIGHUP coordinator. Transactions check the raw edit.
    #[serde(skip)]
    pub(crate) bfd_members_reload_applied_changed: bool,
    /// An enabled-BFD dynamic range was added or removed. SIGHUP applies it
    /// through the existing socket-family path; only a v1 transaction must
    /// refuse it up front.
    #[serde(skip)]
    pub(crate) dynamic_range_bfd_member_changed: bool,
    /// A range's `bfd` changed: SIGHUP applies it with the generation.
    #[serde(skip)]
    pub(crate) dynamic_range_bfd_changed: bool,
    /// `[policy.explain]` (`enabled` / `cache_size`, ADR-0073) changed.
    /// These are read at establishment: the daemon adopts them without a
    /// restart, and each peer uses them from its next session. Diagnostic
    /// retention only; never affects which routes are accepted.
    pub policy_explain_changed: bool,
    /// `[policy.reject_retention]` (`enabled` / `capacity`, LAN-472)
    /// changed. Same contract as `[policy.explain]`: read at session
    /// establishment, diagnostic retention only.
    pub policy_reject_retention_changed: bool,
    /// Shape-aware ADR-0063 / ADR-0085 classification for EVPN runtime
    /// table changes. The raw `evpn_*_changed` booleans above still say
    /// which TOML tables moved; this field says whether SIGHUP can route
    /// that specific shape through the EVPN runtime coordinator or must
    /// leave it restart-required.
    pub evpn_runtime_change_class: EvpnRuntimeChangeClass,
    /// Startup-owned bridge mappings changed by the candidate's instance rows.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    managed_svd_binding_changes: Vec<String>,
    /// The listener's authentication-bearing inbound inventory (MD5 keys or
    /// enforcing GTSM selectors) changed for a static neighbor present in both
    /// configs or for a dynamic range. Such an edit keeps a reload on the
    /// sequential path. A static neighbor added or removed with its own key or
    /// selector does not set this.
    pub listener_inbound_auth_changed: bool,
    /// The executor a SIGHUP of this candidate reaches after preflight, from
    /// the families visible in a diff. Dataset content and the compiled
    /// TCP-AO rotation shape are known only at reload time.
    pub sighup_route: SighupReloadRoute,
    /// Count the resets of a config transaction instead of a SIGHUP.
    #[serde(skip)]
    applied_by_transaction: bool,
    /// Like `listener_inbound_auth_changed`, but set for a static neighbor
    /// added or removed with its own key or selector as well.
    #[serde(skip)]
    listener_auth_roster_changed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Rfc8212EpochState {
    pub raw: Option<ConfigEpoch>,
    pub effective: ConfigEpoch,
    pub source: ConfigEpochSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Rfc8212PolicyState {
    pub raw: Option<bool>,
    pub effective: bool,
    pub source: Rfc8212PolicySource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Rfc8212EpochChange {
    pub before: Rfc8212EpochState,
    pub after: Rfc8212EpochState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Rfc8212PolicyChange {
    pub before: Rfc8212PolicyState,
    pub after: Rfc8212PolicyState,
}

/// Static SIGHUP classification for EVPN runtime table edits.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvpnRuntimeChangeClass {
    /// No `[[evpn_instances]]`, `[[evpn_ip_vrfs]]`, or
    /// `[[ethernet_segments]]` TOML changed.
    Unchanged,
    /// The edit is in an ADR-0063/0085 shape the runtime coordinator
    /// can hot-apply on SIGHUP, subject to the live actor being
    /// present and accepting the candidate.
    ReloadApplied,
    /// The edit is a mixed shape the #268 plan decomposer splits into
    /// `steps` ordered primitive plans, each committed by SIGHUP as its
    /// own runtime generation (operators see `steps` generations for
    /// one reload).
    ReloadAppliedDecomposed { steps: usize },
    /// The edit is a generic/mixed/identity shape the current
    /// runtime coordinator rejects, or the diff could not resolve a
    /// typed EVPN model defensively. A restart is required.
    RestartRequired,
}

impl EvpnRuntimeChangeClass {
    const fn is_reload_applied(self) -> bool {
        matches!(
            self,
            Self::ReloadApplied | Self::ReloadAppliedDecomposed { .. }
        )
    }

    /// Number of decomposed primitive steps when the edit hot-applies
    /// via the #268 plan decomposer.
    const fn decomposed_steps(self) -> Option<usize> {
        match self {
            Self::ReloadAppliedDecomposed { steps } => Some(steps),
            _ => None,
        }
    }

    pub(crate) const fn is_restart_required(self) -> bool {
        matches!(self, Self::RestartRequired)
    }
}

/// The EVPN actors that a daemon starts for its startup config. None of them
/// starts later, so the runtime coordinator refuses a candidate that needs a
/// missing one, and the edit waits for a restart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvpnActors {
    l2vni: bool,
    svi_mac: bool,
    ip_vrf: bool,
}

impl EvpnActors {
    /// The actors that `config` needs, which are those it starts.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        Self {
            l2vni: !config.evpn_instances.is_empty(),
            svi_mac: config.evpn_instances.iter().any(|i| i.advertise_svi_mac),
            ip_vrf: !config.evpn_ip_vrfs.is_empty(),
        }
    }

    /// Whether the coordinator finds every actor that it needs to change the
    /// EVPN tables from `old` to `new`. It removes several IP-VRFs at once as a
    /// tenant teardown, which also takes the L2VNI actors.
    fn cover(self, old: &Config, new: &Config) -> bool {
        let needed = Self::of(new);
        let removed_ip_vrfs = (old.evpn_ip_vrfs.iter())
            .filter(|old| new.evpn_ip_vrfs.iter().all(|new| new.name != old.name))
            .count();
        (self.l2vni || !(needed.l2vni || removed_ip_vrfs > 1))
            && (self.svi_mac || !needed.svi_mac)
            && (self.ip_vrf || !needed.ip_vrf)
    }

    /// Whether a reload-applied EVPN change from `old` to `new` needs an actor
    /// that this startup inventory does not have. The reload and its preview
    /// both use this check, so they classify the edit the same way.
    pub(crate) fn missing_for(
        self,
        change: EvpnRuntimeChangeClass,
        old: &Config,
        new: &Config,
    ) -> bool {
        change.is_reload_applied() && !self.cover(old, new)
    }
}

/// Per-neighbor impact derived from inheritance / chain resolution.
///
/// `reasons` is a short list of upstream changes that flow down to
/// this neighbor. Possible entries (subset, not exhaustive):
///
/// - `"import policy resolved differently"` — the resolved import
///   chain (peer-group inherited + neighbor inline + global) moved.
/// - `"export policy resolved differently"` — same, for export.
/// - `"peer_group \"X\" changed"` — the named peer-group this
///   neighbor belongs to had a field edit that flows down (no
///   reassignment, just the group's record moved).
/// - `"peer_group resolved as <new> (was <old>)"` — the neighbor was
///   reassigned to a different peer-group.
/// - `"policy \"foo\" changed"` — a named policy referenced via the
///   neighbor's chain or peer-group's chain moved.
/// - `"global import/export chain changed"` — the top-level chain
///   reference list was edited.
/// - `"referenced neighbor_set changed"` — a `neighbor_set` edit
///   may reshape match results for any policy that uses it
///   (coarse: not resolved per neighbor).
///
/// The neighbor address may already appear in the raw `neighbors`
/// diff (added/removed/changed); the effective view is additive — it
/// catches the case where the raw record didn't move but the
/// resolved chain did.
///
/// Restart-required `[global]` / `[rpki]` / `[mrt]` edits are
/// deliberately excluded: those flow through different fields
/// (`local_asn`, `local_router_id` on `PeerConfig`) and reload
/// cannot apply them, so surfacing them under `effective_neighbor_impact`
/// (which lands under "Reload-applied" in `--diff`) would mislead
/// operators into expecting a reload to absorb a restart-only edit.
/// BMP view flags change resolved transport configs, but `take_next_session_settings`
/// neutralizes them before comparison: the peer manager switches them live.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveNeighborImpactKind {
    /// The resolved import/export policy chain moved and can be handled by the
    /// live-policy transaction executor.
    PolicyChain,
    /// Resolved transport/session state or peer-group membership moved. These
    /// impacts route to the session reshape executor: static members get a
    /// rollback-capable in-place reconfigure; live dynamic sessions get a
    /// post-persist graceful reset and re-accept under the committed config.
    SessionReshape,
}

impl EffectiveNeighborImpactKind {
    /// True when this impact is a pure resolved import/export `PolicyChain`
    /// move that can be applied without rebuilding the session.
    pub const fn is_policy_chain(self) -> bool {
        matches!(self, Self::PolicyChain)
    }

    /// Stable `snake_case` label (matches the serde rename) for human-readable
    /// rendering and the `--diff` JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyChain => "policy_chain",
            Self::SessionReshape => "session_reshape",
        }
    }
}

#[derive(Debug, serde::Serialize)]
pub struct EffectiveNeighborImpact {
    pub address: String,
    /// The interface of a link-local neighbor; with `address` it names one
    /// of several neighbors that share a link-local address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// The VRF of the neighbor, absent for the global table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    pub reasons: Vec<String>,
    /// Operator-visible impact kind. `policy_chain` commits through the
    /// live-policy executor; `session_reshape` commits through the session
    /// reshape executor (static members are reconfigured in place, live
    /// dynamic sessions are gracefully reset to re-accept under the committed
    /// config) unless mixed with `policy_chain` impacts.
    pub kind: EffectiveNeighborImpactKind,
    /// True when `address` identifies a `[[dynamic_neighbors]]` range rather
    /// than a static neighbor. Skipped from `--diff`; used to route the
    /// impact to the matching executor arm (dynamic ranges expand to live
    /// sessions inside the peer manager rather than resolving to a static
    /// neighbor record).
    #[serde(skip)]
    pub is_dynamic_range: bool,
    /// Whether a SIGHUP of the diff ends the session. It applies some
    /// `session_reshape` impacts in place; a transaction applies none.
    #[serde(skip)]
    pub resets_session: bool,
    /// The interface of an interface-only neighbor (ADR-0142) whose bound
    /// peer this impact targets; `address` is then its label. Only policy
    /// chain moves are reported for it: a session change rebinds the peer
    /// through the peer manager's port reconcile instead.
    #[serde(skip)]
    pub interface_only: Option<String>,
}

impl EffectiveNeighborImpact {
    /// The static neighbor this names, as [`neighbor_key`] does.
    pub(crate) fn key(&self) -> NeighborKey<'_> {
        (
            self.address.as_str(),
            self.interface.as_deref(),
            self.vrf.as_deref(),
        )
    }

    /// Whether this impact is for the static neighbor `neighbor`.
    /// The impact on the `[[dynamic_neighbors]]` range `prefix`.
    fn dynamic_range(
        prefix: String,
        reasons: Vec<String>,
        kind: EffectiveNeighborImpactKind,
        resets_session: bool,
    ) -> Self {
        Self {
            address: prefix,
            interface: None,
            vrf: None,
            reasons,
            kind,
            is_dynamic_range: true,
            resets_session,
            interface_only: None,
        }
    }

    pub fn names(&self, neighbor: &Neighbor) -> bool {
        !self.is_dynamic_range && self.key() == neighbor_key(neighbor)
    }

    /// The address, scoped to its interface for a link-local neighbor.
    pub fn label(&self) -> String {
        scoped_neighbor_label(self.key())
    }
}

/// Address, interface and VRF.
pub(crate) type NeighborKey<'a> = (&'a str, Option<&'a str>, Option<&'a str>);

/// A static neighbor's identity: its address and, when it has them, its
/// interface and VRF.
pub(crate) fn neighbor_key(neighbor: &Neighbor) -> NeighborKey<'_> {
    (
        neighbor.address.as_str(),
        neighbor.interface.as_deref(),
        neighbor.vrf_name(),
    )
}

/// `address`, or `address%interface` for an interface-scoped neighbor, after
/// `vrf=NAME/` for one in a VRF.
pub(crate) fn scoped_neighbor_label((address, interface, vrf): NeighborKey<'_>) -> String {
    let vrf = vrf.map_or_else(String::new, |vrf| {
        format!("{}{vrf}/", rustbgpd_telemetry::VRF_LABEL_PREFIX)
    });
    match interface {
        Some(interface) => format!("{vrf}{address}%{interface}"),
        None => format!("{vrf}{address}"),
    }
}

/// Serializable neighbor diff summary (`NeighborDiff` uses `IpAddr` which is fine,
/// but we want address strings + field-level details).
#[derive(Debug, serde::Serialize)]
pub struct NeighborDiffSummary {
    pub added: Vec<NeighborAddSummary>,
    pub removed: Vec<String>,
    pub changed: Vec<NeighborChangeSummary>,
}

#[derive(Debug, serde::Serialize)]
pub struct NeighborAddSummary {
    pub address: String,
    /// The interface of a link-local neighbor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// The VRF of the neighbor, absent for the global table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// The resolved ASN: the number, `global.asn` for `internal`, 0 for
    /// `external`. `remote_asn_mode` says which.
    pub remote_asn: u32,
    /// `numeric`, `external` or `internal`.
    pub remote_asn_mode: &'static str,
}

impl NeighborAddSummary {
    /// The static neighbor this names, as [`neighbor_key`] does.
    pub(crate) fn key(&self) -> NeighborKey<'_> {
        (
            self.address.as_str(),
            self.interface.as_deref(),
            self.vrf.as_deref(),
        )
    }
}

#[derive(Debug, serde::Serialize)]
pub struct NeighborChangeSummary {
    pub address: String,
    /// The interface of a link-local neighbor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// The VRF of the neighbor, absent for the global table.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    pub changes: Vec<FieldChange>,
    /// Whether a SIGHUP of the diff ends the session.
    #[serde(skip)]
    pub resets_session: bool,
    // A sequential group step can replace a member even when the final
    // settings match. Transactions compare only the final settings.
    #[serde(skip)]
    config_only: bool,
}

impl NeighborChangeSummary {
    /// The static neighbor this names, as [`neighbor_key`] does.
    pub(crate) fn key(&self) -> NeighborKey<'_> {
        (
            self.address.as_str(),
            self.interface.as_deref(),
            self.vrf.as_deref(),
        )
    }

    /// Whether the neighbor resolves to the settings that it already has.
    pub(crate) fn config_only(&self) -> bool {
        self.config_only
    }

    pub(crate) fn transaction_keeps_session(&self) -> bool {
        self.config_only || transaction_keeps_session(&self.changes)
    }
}

impl ConfigDiff {
    /// A sequential reload can replace the .rpol registry, then stop before
    /// installing the TOML definition an existing chain still names. Check
    /// raw references, not just changes to chains that resolved both ways.
    pub(crate) fn existing_catalog_reference(&self, running: &Config) -> Option<String> {
        // Diff names are sorted. Walk owners once per kind, not once per
        // addition. Pick a stable name even when owners come from a map.
        fn conflict<'a>(
            kind: &str,
            added: &[String],
            references: impl Iterator<Item = &'a String>,
        ) -> Option<String> {
            if added.is_empty() {
                return None;
            }
            let name = references
                .filter(|name| added.binary_search(name).is_ok())
                .min()?;
            Some(format!(
                "New {kind} {name:?} is already referenced by the running configuration. \
                 Resolve the existing reference first."
            ))
        }

        let policy = &running.policy;
        let groups = running
            .neighbors
            .all()
            .filter_map(|n| n.peer_group.as_ref())
            .chain(
                running
                    .dynamic_neighbors
                    .iter()
                    .map(|range| &range.peer_group),
            )
            .chain(
                policy
                    .neighbor_sets
                    .values()
                    .flat_map(|set| &set.peer_groups),
            )
            .chain(
                running
                    .fib_tables
                    .iter()
                    .flat_map(|table| &table.allowed_peer_groups),
            );
        let definitions = policy
            .import_chain
            .iter()
            .chain(&policy.export_chain)
            .chain(running.neighbors.all().flat_map(direct_policy_names))
            .chain(running.peer_groups.values().flat_map(|group| {
                group
                    .import_policy_chain
                    .iter()
                    .chain(&group.export_policy_chain)
            }))
            .chain(policy.conditional_advertisements.values().flat_map(|gate| {
                std::iter::once(&gate.advertise_policy).chain(&gate.condition_policy)
            }));
        let statements = policy
            .definitions
            .values()
            .flat_map(|definition| &definition.statements)
            .chain(
                running
                    .peer_groups
                    .values()
                    .flat_map(|group| group.import_policy.iter().chain(&group.export_policy)),
            );
        let sets = running
            .neighbors
            .all()
            .flat_map(inline_neighbor_sets)
            .chain(statements.filter_map(|statement| statement.match_neighbor_set.as_ref()));
        conflict("peer group", &self.peer_groups.added, groups)
            .or_else(|| conflict("policy", &self.policy.definitions_added, definitions))
            .or_else(|| conflict("neighbor set", &self.policy.neighbor_sets_added, sets))
    }

    /// The planner accepts one ordered generation across all owners or pins
    /// the changed keyrings. Only SIGHUP can execute a live generation.
    fn live_tcp_ao_rotation(&self) -> bool {
        self.tcp_ao_live_rotation && !self.applied_by_transaction
    }

    fn static_ao_rotates(&self) -> bool {
        self.static_ao_rotation && !self.applied_by_transaction
    }

    fn static_ao_needs_restart(&self) -> bool {
        self.static_ao_held_by_mss || (self.neighbor_tcp_ao_changed && !self.live_tcp_ao_rotation())
    }

    /// Give the `tcp_ao` change of every neighbor the impact it has here.
    fn set_tcp_ao_impact(&mut self) {
        let (impact, annotation) = if self.live_tcp_ao_rotation() {
            (ConfigFieldImpact::HotApplied, "live key rotation")
        } else {
            (ConfigFieldImpact::RestartRequired, "restart required")
        };
        for change in (self.neighbors.changed.iter_mut())
            .flat_map(|neighbor| &mut neighbor.changes)
            .filter(|change| change.field == "tcp_ao")
        {
            change.impact = Some(impact);
            change.annotation = Some(annotation);
        }
    }

    /// SIGHUP refuses this candidate before any effect. A transaction can
    /// apply what SIGHUP refuses, and has its own verdict.
    fn reload_refused(&self) -> bool {
        self.reload_validation_error.is_some()
            || (!self.applied_by_transaction
                && matches!(self.sighup_route, SighupReloadRoute::Rejected { .. }))
    }

    fn bfd_needs_another_reload(&self) -> bool {
        // A transaction cannot detach a user and edit its profile together.
        !self.applied_by_transaction && !self.bfd_reload_again.is_empty() && !self.reload_refused()
    }

    /// Changes that SIGHUP will actually reconcile: neighbor
    /// add/remove/modify, plus policy / peer-group / neighbor-set /
    /// global-chain edits that flow down through inheritance.
    pub fn has_reload_applied_changes(&self) -> bool {
        // A refused diff must not report its edits as applied.
        if self.reload_refused() {
            return false;
        }
        !self.neighbors.added.is_empty()
            || !self.neighbors.removed.is_empty()
            || !self.neighbors.changed.is_empty()
            || !self.peer_groups.added.is_empty()
            || !self.peer_groups.removed.is_empty()
            || !self.peer_groups.changed.is_empty()
            || self.policy.has_changes()
            || self.honor_graceful_shutdown_changed
            || self.honor_blackhole_changed
            || self.live_tcp_ao_rotation()
            || self.dynamic_neighbors_reload_applied_changed
            || self.bfd_changed
            || self.dynamic_range_bfd_changed
            || self.dynamic_neighbor_limit_changed
            || self.gnmi_dialout_changed
            || self.bmp_changed
            || (self.fib_tables_changed && !self.fib_tables_requires_restart)
            || self.evpn_runtime_change_class.is_reload_applied()
            || self.interface_only_neighbors_changed
            || self.srv6_runtime_change.is_live()
            || !self.networks.is_empty()
            || self.policy_explain_changed
            || self.policy_reject_retention_changed
    }

    /// Drop the synthetic derived-cluster-id restart entry when the daemon
    /// already runs route reflection. Reflection is fixed at startup, so a
    /// transaction on a reflecting daemon is not a mode change; an explicit
    /// `[global].cluster_id` edit keeps its own entry.
    pub fn normalize_running_cluster_id(&mut self, running_cluster_id: Option<Ipv4Addr>) {
        if running_cluster_id.is_some() {
            self.clear_derived_cluster_id_entry();
        }
    }

    /// Drop the synthetic derived-cluster-id restart entry. A commit-confirm
    /// rollback restores a prior snapshot and is never a mode change.
    pub fn clear_derived_cluster_id_entry(&mut self) {
        if self
            .global_changes
            .iter()
            .any(|change| change.field == DERIVED_CLUSTER_ID_FIELD)
        {
            self.global_changes
                .retain(|change| change.field != DERIVED_CLUSTER_ID_FIELD);
            self.global_changed = !self.global_changes.is_empty();
        }
    }

    /// A running FIB reconciler takes `[[fib_tables]]` live, also if the last
    /// table was deleted before.
    pub fn normalize_running_fib(&mut self, reconciler_running: bool) {
        self.fib_tables_requires_restart &= !reconciler_running;
    }

    /// Changes that require a full daemon restart.
    pub fn has_restart_required_changes(&self) -> bool {
        self.global_changed
            || self.config_epoch_changed
            || self.ebgp_requires_policy_changed
            || self.rpki_changed
            || self.mrt_changed
            || self.evpn_runtime_change_class.is_restart_required()
            || self.apply_bum_enforcement_changed
            || self.blackhole_fib_discard_changed
            || self.static_ao_needs_restart()
            || (self.dynamic_neighbor_tcp_ao_changed && !self.live_tcp_ao_rotation())
            || self.tcp_mss_changed
            || self.unnumbered_changed
            || !self.bfd_pending.is_empty()
            || self.fib_tables_requires_restart
            || self.managed_netdevs_changed
            || self.srv6_runtime_change.is_restart_required()
            || self.security_grpc_changed
            || self.inbound_admission_changed
            || self.flowspec_changed
    }

    /// Changes detected but not applied by current SIGHUP. Always false
    /// since the policy, peer-group, and chain reload work; kept on the
    /// public surface as a stable predicate for external diff consumers.
    #[expect(
        clippy::unused_self,
        reason = "method preserved on the public surface for external --diff consumers"
    )]
    pub const fn has_informational_changes(&self) -> bool {
        false
    }

    /// Whether the candidate changes anything: live, after a restart, or in a
    /// way that SIGHUP refuses.
    pub fn has_actionable_changes(&self) -> bool {
        self.reload_refused()
            || self.has_reload_applied_changes()
            || self.has_restart_required_changes()
    }

    /// Whether any difference exists at all.
    pub fn has_any_changes(&self) -> bool {
        self.has_actionable_changes() || self.has_informational_changes()
    }

    /// Static session replacements, including bound interface-only peers.
    #[cfg(test)]
    pub fn session_reset_entries(&self) -> usize {
        self.reset_counts().0
    }

    /// The neighbors whose own edit makes a config transaction reset their
    /// session. A new policy goes to the running one.
    pub(crate) fn transaction_resets(&self) -> impl Iterator<Item = &NeighborChangeSummary> {
        let new_policy: HashSet<NeighborKey<'_>> = (self.effective_neighbor_impact.iter())
            .filter(|impact| impact.kind.is_policy_chain() && !impact.is_dynamic_range)
            .map(EffectiveNeighborImpact::key)
            .collect();
        (self.neighbors.changed.iter()).filter(move |change| {
            !change.transaction_keeps_session() && !new_policy.contains(&change.key())
        })
    }

    /// A dynamic range can have zero or many live members at commit.
    fn reset_counts(&self) -> (usize, usize) {
        let mut entries: std::collections::BTreeSet<NeighborKey<'_>> =
            if self.applied_by_transaction {
                (self.transaction_resets())
                    .map(NeighborChangeSummary::key)
                    .collect()
            } else {
                let changed = self.neighbors.changed.iter();
                (changed.filter(|change| change.resets_session))
                    .map(NeighborChangeSummary::key)
                    .collect()
            };
        let mut ranges = 0;
        for impact in &self.effective_neighbor_impact {
            let reset = if self.applied_by_transaction {
                !impact.kind.is_policy_chain()
            } else {
                impact.resets_session
            };
            if reset {
                if impact.is_dynamic_range {
                    ranges += 1;
                } else {
                    entries.insert(impact.key());
                }
            }
        }
        entries.extend(
            self.interface_only_rebinds
                .iter()
                .map(|label| (label.as_str(), None, None)),
        );
        (entries.len(), ranges)
    }

    /// Static and interface-only neighbors that the candidate adds, changes
    /// and removes. A peer-group edit does not count its members.
    fn neighbor_counts(&self) -> [usize; 3] {
        let [added, changed, removed] = self.interface_only_counts;
        [
            self.neighbors.added.len() + added,
            self.neighbors.changed.len() + changed,
            self.neighbors.removed.len() + removed,
        ]
    }

    /// Count the resets of a config transaction instead of a SIGHUP: it
    /// rebuilds every changed neighbor unless [`transaction_keeps_session`],
    /// and rebuilds or resets every inherited change that is not a pure
    /// policy move.
    pub fn expect_transaction_resets(&mut self) {
        self.applied_by_transaction = true;
        // Transactions apply the final settings, not a group step before the pin.
        for peer in &mut self.neighbors.changed {
            if peer.config_only && peer.resets_session {
                peer.resets_session = false;
                reconcile_direct_neighbor_changes(&mut peer.changes, true, false);
            }
        }
        self.set_tcp_ao_impact();
    }
}

/// Names the `[policy.definitions]` edits when a committable transaction
/// changes nothing else, so a plan names the definition instead of only its
/// section.
pub(crate) fn policy_definition_plan_note(
    diff: &ConfigDiff,
    supported_sections: &[String],
    unsupported_sections: &[String],
    restart_required_sections: &[String],
) -> String {
    let p = &diff.policy;
    let only_definitions = supported_sections.len() == 1
        && supported_sections[0] == TRANSACTION_POLICY_DEFINITIONS_SECTION
        && unsupported_sections.is_empty()
        && restart_required_sections.is_empty()
        && p.conditional_advertisements_changed.is_empty()
        && !p.route_flap_dampening_changed
        && !(p.definitions_added.is_empty()
            && p.definitions_removed.is_empty()
            && p.definitions_changed.is_empty());
    if !only_definitions {
        return String::new();
    }
    let mut parts = Vec::new();
    for (verb, names) in [
        ("added", &p.definitions_added),
        ("removed", &p.definitions_removed),
        ("changed", &p.definitions_changed),
    ] {
        for name in names {
            parts.push(format!("definition {name:?} {verb}"));
        }
    }
    format!("Policy definitions: {}.\n", parts.join(", "))
}

/// Terraform-style rollup line for the human diff: neighbor
/// add/change/remove counts, the session-reset count from
/// `ConfigDiff::reset_counts`, and whether a daemon restart is
/// required for part of the change.
pub(crate) fn plan_summary_line(diff: &ConfigDiff) -> String {
    use std::fmt::Write as _;

    if diff.reload_refused() {
        let mut line = "Plan: the reload is rejected and applies nothing".to_string();
        if diff.has_restart_required_changes() {
            line.push_str(" · daemon restart required for some changes");
        }
        return line;
    }
    let mut counts = Vec::new();
    let [added, changed, removed] = diff.neighbor_counts();
    if added > 0 {
        counts.push(format!("{added} to add"));
    }
    if changed > 0 {
        counts.push(format!("{changed} to change"));
    }
    if removed > 0 {
        counts.push(format!("{removed} to remove"));
    }
    if diff.live_tcp_ao_rotation() {
        counts.push("TCP-AO rotation".to_string());
    }
    if counts.is_empty() {
        counts.push("no neighbor changes".to_string());
    }
    let mut line = format!("Plan: {}", counts.join(", "));
    let (resets, ranges) = diff.reset_counts();
    match resets {
        // A restart-required change resets every session anyway, so a
        // "no session resets" claim would mislead.
        0 if ranges == 0 && !diff.has_restart_required_changes() => {
            line.push_str(" · no session resets expected");
        }
        0 => {}
        1 => line.push_str(" · 1 session will reset"),
        n => {
            let _ = write!(line, " · {n} sessions will reset");
        }
    }
    if !diff.applied_by_transaction {
        for peer in &diff.neighbors.changed {
            if peer.config_only && peer.resets_session {
                let label = scoped_neighbor_label(peer.key());
                let _ = write!(line, " · {label} resets at the group step");
            }
        }
    }
    if ranges != 0 {
        let noun = if ranges == 1 { "range" } else { "ranges" };
        let _ = write!(
            line,
            " · eligible sessions in {ranges} dynamic {noun} will reset"
        );
    }
    if diff.has_restart_required_changes() {
        line.push_str(" · daemon restart required for some changes");
    }
    line
}

/// Section-level v1 transaction support classification.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[expect(
    clippy::struct_field_names,
    reason = "field names mirror ConfigTransactionPlanResponse proto repeated fields"
)]
pub struct ConfigTransactionSectionClassification {
    /// Sections the v1 transaction model can commit atomically.
    pub supported_sections: Vec<String>,
    /// Hot-reloadable sections that are intentionally outside v1's commit
    /// executor set.
    pub unsupported_sections: Vec<String>,
    /// Sections that still require a daemon restart.
    pub restart_required_sections: Vec<String>,
}

impl ConfigTransactionSectionClassification {
    /// The candidate contains no differences.
    pub fn is_noop(&self) -> bool {
        self.supported_sections.is_empty()
            && self.unsupported_sections.is_empty()
            && self.restart_required_sections.is_empty()
    }

    /// The candidate is wholly inside v1's supported commit surface.
    pub fn is_committable(&self) -> bool {
        !self.supported_sections.is_empty()
            && self.unsupported_sections.is_empty()
            && self.restart_required_sections.is_empty()
    }

    /// Every section that differs.
    pub(crate) fn into_sections(self) -> Vec<String> {
        [
            self.restart_required_sections,
            self.supported_sections,
            self.unsupported_sections,
        ]
        .concat()
    }
}

/// Per-process key for the optimistic config-transaction snapshot token.
///
/// The snapshot token is a change detector handed to `sensitive_read` plan
/// callers — not a credential or a config document. But hashing the canonical
/// config *unkeyed* would turn it into an offline oracle: the serialization
/// includes secret-bearing fields (`md5_password`, `tcp_ao.key`), so a caller
/// who already knows the rest of the config could brute-force a weak secret by
/// hashing guesses and matching the returned token. A per-process random key
/// closes that — without the key a caller cannot recompute the digest for a
/// guessed secret. The full config (secrets included) is still hashed, so a
/// secret rotation invalidates a stale plan.
///
/// The key is seeded once when the peer manager is constructed and never leaves
/// the process, so tokens are **process-local**: a token does not survive a
/// daemon restart, and a client holding a pre-restart token must re-plan (apply
/// returns `FAILED_PRECONDITION` on mismatch). Plan and apply both run in this
/// process against the same peer-manager key, so they compare correctly within
/// a daemon lifetime.
#[derive(Clone)]
pub struct RuntimeSnapshotKey(std::collections::hash_map::RandomState);

impl std::fmt::Debug for RuntimeSnapshotKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the key material.
        f.write_str("RuntimeSnapshotKey(<redacted>)")
    }
}

impl RuntimeSnapshotKey {
    /// Seed a fresh per-process key from the OS RNG (via `RandomState`).
    #[must_use]
    pub fn random() -> Self {
        Self(std::collections::hash_map::RandomState::new())
    }

    /// Compact, process-local identity for a canonical hashable context.
    ///
    /// Uses the same secret per-process key material as runtime snapshot
    /// tokens, so config-controlled context fields cannot cheaply construct a
    /// collision in an unkeyed pre-hash. The fixed-width result avoids
    /// materializing large debug or serialization strings.
    pub(crate) fn digest_context<T: std::hash::Hash>(&self, context: &T) -> [u8; 8] {
        use std::hash::BuildHasher;
        self.0.hash_one(context).to_be_bytes()
    }

    /// Keyed change-detector token for `config`. Hashes the canonical TOML
    /// serialization under this key, so the token changes when any config byte
    /// relevant to a candidate changes (secrets included) but cannot be
    /// reproduced by a caller who does not hold the key.
    #[cfg(test)]
    pub fn token(&self, config: &Config) -> Result<String, String> {
        self.token_with_context(config, &[])
    }

    /// Keyed token additionally bound to a canonical live-runtime context.
    #[cfg(test)]
    pub fn token_with_context(&self, config: &Config, context: &[u8]) -> Result<String, String> {
        // The shared borrowed projection uses explicit sorted serializers for
        // every HashMap-valued config field, making this token independent of
        // insertion order without cloning the large policy/map graph.
        let normalized = canonical::render(config)
            .map_err(|error| format!("failed to serialize runtime config snapshot: {error}"))?;
        Ok(self.token_for_canonical_body(&normalized, context))
    }

    /// Keyed token rendered through the bounded canonical document path.
    pub fn token_with_context_bounded(
        &self,
        config: &mut Config,
        context: &[u8],
    ) -> Result<String, String> {
        let normalized = persisted_config_document_bounded(config)
            .map_err(|error| format!("failed to serialize runtime config snapshot: {error}"))?;
        self.token_with_normalized_document(&normalized, context)
    }

    /// Token a persisted candidate without serializing it a second time.
    ///
    /// Snapshot tokens historically hash the canonical TOML body, not the
    /// maintenance header. Reusing the verified body slice keeps a planned
    /// post-commit token identical to the next live-runtime token.
    pub(crate) fn token_with_normalized_document(
        &self,
        normalized_document: &str,
        context: &[u8],
    ) -> Result<String, String> {
        let body = normalized_document
            .strip_prefix(PERSISTED_CONFIG_HEADER)
            .and_then(|document| document.strip_prefix('\n'))
            .ok_or_else(|| {
                "normalized config document is missing the maintenance header".to_string()
            })?;
        Ok(self.token_for_canonical_body(body, context))
    }

    fn token_for_canonical_body(&self, normalized: &str, context: &[u8]) -> String {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = self.0.build_hasher();
        hasher.write(normalized.as_bytes());
        hasher.write_usize(context.len());
        hasher.write(context);
        let digest = hasher.finish();
        // The token deliberately carries no length of the normalized
        // rendering: that length varies with secret bytes (md5_password,
        // tcp_ao keys), so encoding it would leak secret length to any
        // token holder. Tokens are only equality-compared against tokens
        // minted by this same in-process key, so the keyed digest alone is
        // the change detector.
        if context.is_empty() {
            format!("kv1:{digest:016x}")
        } else {
            format!("kv2:{digest:016x}:{}", context.len())
        }
    }
}

/// Placeholder emitted in place of secret material by the effective-config
/// dump (`rbgp config effective`). `Config::validate` rejects it loudly so a
/// dumped config with secrets cannot silently boot with the placeholder as a
/// live credential.
pub const REDACTED_SECRET: &str = "<redacted>";

/// Header the daemon writes at the top of every config file it maintains.
///
/// A runtime mutation rewrites the operator's file in canonical form: the
/// comments and formatting they wrote are gone, defaults are canonicalized,
/// and selected default-empty collections may be omitted. The file itself is
/// the only place that fact is guaranteed to reach whoever opens it next, so
/// it says so.
///
/// Deliberately carries no version and no timestamp — either would change the
/// bytes on every write, defeating the applied-config history's content-hash
/// dedup and adding noise to every history diff.
pub const PERSISTED_CONFIG_HEADER: &str = "\
# This file is maintained by rustbgpd. Runtime configuration changes
# rewrite it in canonical form: comments and formatting from the
# previous file are not preserved; defaults are canonicalized and
# default-empty collections may be omitted. Keep an annotated copy
# under version control if you need one.
";

/// The exact document the daemon writes for `config`:
/// [`PERSISTED_CONFIG_HEADER`] followed by the canonical TOML rendering.
/// Persisted `HashMap` fields borrow and sort their entries during serde
/// output, so equivalent runtime maps produce byte-identical documents.
///
/// Every durable config write and every applied-config history entry goes
/// through here, so a new persist call site cannot omit the header.
///
/// The header cannot be duplicated by construction: the input is a `Config`,
/// never a document. Re-persisting a file that already carries a header
/// regenerates the whole document from the parsed struct — TOML comments do
/// not survive parsing — rather than prepending to existing text, so there is
/// no strip step for a slightly different prior header to defeat.
///
/// # Errors
///
/// Returns the TOML serialization error.
#[cfg(test)]
pub(crate) fn persisted_config_document(config: &Config) -> Result<String, toml::ser::Error> {
    Ok(format!(
        "{PERSISTED_CONFIG_HEADER}\n{}",
        canonical::render(config)?
    ))
}

/// Render the exact persisted document while bounding statement-serialization
/// memory and retaining just one header-bearing String. Reject a normalized
/// document that cannot be read back under the primary config file limit.
pub fn persisted_config_document_bounded(config: &mut Config) -> Result<String, toml::ser::Error> {
    let (document, _) = canonical::render_document_bounded(config)?;
    if document.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(<toml::ser::Error as serde::ser::Error>::custom(format!(
            "normalized config is larger than {MAX_CONFIG_FILE_BYTES} bytes"
        )));
    }
    Ok(document)
}

/// Render the legacy raw `Config` TOML shape with bounded statement chunks.
pub(crate) fn raw_config_document_bounded(config: &mut Config) -> Result<String, toml::ser::Error> {
    canonical::render_raw_bounded(config).map(|(document, _)| document)
}

impl Config {
    /// The running post-defaults config for `rbgp config effective`:
    /// a clone of this config with per-neighbor session defaults
    /// materialized (peer-group inheritance and computed defaults such
    /// as `hold_time`, `min_hold_time`, and RFC 9687 `send_hold_time` resolved to the
    /// values the daemon is using) and secret material replaced with
    /// [`REDACTED_SECRET`].
    ///
    /// Peer-group and dynamic-neighbor rows are shown as written —
    /// their values resolve per-session; static `[[neighbors]]` rows
    /// carry the resolved values. Fields whose absence *is* the
    /// effective value (`max_prefixes` unset = unlimited,
    /// `remove_private_as` unset = disabled) stay absent.
    ///
    /// The default constants below are pinned to `resolve_neighbor` by
    /// the `effective_redacted_matches_resolve_neighbor` config test,
    /// so they cannot drift silently.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one inheritance/default chain per materialized neighbor field; splitting would scatter the pins"
    )]
    pub fn effective_redacted(&self) -> Config {
        let mut effective = self.clone();

        for neighbor in effective.neighbors.all_mut() {
            // Runtime configs are validated, so referenced groups exist;
            // a dangling reference just skips inheritance here.
            let group = self.peer_group_for_neighbor(neighbor).unwrap_or(None);
            let hold_time = neighbor
                .hold_time
                .or_else(|| group.and_then(|g| g.hold_time))
                .unwrap_or(DEFAULT_HOLD_TIME);
            neighbor.hold_time = Some(hold_time);
            neighbor.min_hold_time = neighbor
                .min_hold_time
                .or_else(|| group.and_then(|g| g.min_hold_time));
            neighbor.send_hold_time = Some(
                neighbor
                    .send_hold_time
                    .or_else(|| group.and_then(|g| g.send_hold_time))
                    .unwrap_or_else(|| rustbgpd_fsm::default_send_hold_time(hold_time)),
            );
            neighbor.graceful_restart = Some(
                neighbor
                    .graceful_restart
                    .or_else(|| group.and_then(|g| g.graceful_restart))
                    .unwrap_or(true),
            );
            neighbor.gr_restart_time = Some(
                neighbor
                    .gr_restart_time
                    .or_else(|| group.and_then(|g| g.gr_restart_time))
                    .unwrap_or(120),
            );
            neighbor.gr_peer_restart_time_max = Some(
                neighbor
                    .gr_peer_restart_time_max
                    .or_else(|| group.and_then(|g| g.gr_peer_restart_time_max))
                    .unwrap_or(4095),
            );
            neighbor.gr_stale_routes_time = Some(
                neighbor
                    .gr_stale_routes_time
                    .or_else(|| group.and_then(|g| g.gr_stale_routes_time))
                    .unwrap_or(360),
            );
            // Off by default; shown only when the neighbor or its group sets it.
            neighbor.gr_eor_grace_time = neighbor
                .gr_eor_grace_time
                .or_else(|| group.and_then(|g| g.gr_eor_grace_time));
            neighbor.llgr_stale_time = Some(
                neighbor
                    .llgr_stale_time
                    .or_else(|| group.and_then(|g| g.llgr_stale_time))
                    .unwrap_or(0),
            );
            let ttl_security = neighbor
                .ttl_security
                .or_else(|| group.and_then(|g| g.ttl_security))
                .unwrap_or(false);
            neighbor.ttl_security = Some(ttl_security);
            neighbor.ttl_security_hops = ttl_security.then(|| {
                neighbor
                    .ttl_security_hops
                    .or_else(|| group.and_then(|g| g.ttl_security_hops))
                    .unwrap_or(std::num::NonZeroU8::MIN)
            });
            neighbor.max_prefixes = neighbor
                .max_prefixes
                .or_else(|| group.and_then(|g| g.max_prefixes));
            neighbor.max_prefixes_ipv4_unicast = neighbor
                .max_prefixes_ipv4_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv4_unicast));
            neighbor.max_prefixes_ipv6_unicast = neighbor
                .max_prefixes_ipv6_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv6_unicast));
            neighbor.max_prefixes_received_ipv4_unicast = neighbor
                .max_prefixes_received_ipv4_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_received_ipv4_unicast));
            neighbor.max_prefixes_received_ipv6_unicast = neighbor
                .max_prefixes_received_ipv6_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_received_ipv6_unicast));
            neighbor.max_prefixes_l3vpn_ipv4_unicast = neighbor
                .max_prefixes_l3vpn_ipv4_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_l3vpn_ipv4_unicast));
            neighbor.max_prefixes_l3vpn_ipv6_unicast = neighbor
                .max_prefixes_l3vpn_ipv6_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_l3vpn_ipv6_unicast));
            neighbor.max_prefixes_ipv4_labeled_unicast = neighbor
                .max_prefixes_ipv4_labeled_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv4_labeled_unicast));
            neighbor.max_prefixes_ipv6_labeled_unicast = neighbor
                .max_prefixes_ipv6_labeled_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv6_labeled_unicast));
            neighbor.max_prefixes_l2vpn_evpn = neighbor
                .max_prefixes_l2vpn_evpn
                .or_else(|| group.and_then(|g| g.max_prefixes_l2vpn_evpn));
            neighbor.max_prefixes_ipv4_flowspec = neighbor
                .max_prefixes_ipv4_flowspec
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv4_flowspec));
            neighbor.max_prefixes_ipv6_flowspec = neighbor
                .max_prefixes_ipv6_flowspec
                .or_else(|| group.and_then(|g| g.max_prefixes_ipv6_flowspec));
            neighbor.max_prefixes_rtc = neighbor
                .max_prefixes_rtc
                .or_else(|| group.and_then(|g| g.max_prefixes_rtc));
            neighbor.max_prefixes_linkstate = neighbor
                .max_prefixes_linkstate
                .or_else(|| group.and_then(|g| g.max_prefixes_linkstate));
            neighbor.max_prefixes_linkstate_vpn = neighbor
                .max_prefixes_linkstate_vpn
                .or_else(|| group.and_then(|g| g.max_prefixes_linkstate_vpn));
            neighbor.max_prefix_action = neighbor
                .max_prefix_action
                .clone()
                .or_else(|| group.and_then(|g| g.max_prefix_action.clone()));
            neighbor.max_prefix_warning_percent = neighbor
                .max_prefix_warning_percent
                .or_else(|| group.and_then(|g| g.max_prefix_warning_percent));
            neighbor.max_prefixes_out_ipv4_unicast = neighbor
                .max_prefixes_out_ipv4_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_out_ipv4_unicast));
            neighbor.max_prefixes_out_ipv6_unicast = neighbor
                .max_prefixes_out_ipv6_unicast
                .or_else(|| group.and_then(|g| g.max_prefixes_out_ipv6_unicast));
            neighbor.max_prefix_restart_seconds = neighbor
                .max_prefix_restart_seconds
                .or_else(|| group.and_then(|g| g.max_prefix_restart_seconds));
            neighbor.tcp_mss = neighbor
                .tcp_mss
                .or_else(|| group.and_then(|group| group.tcp_mss));
            neighbor.local_address = neighbor
                .local_address
                .clone()
                .or_else(|| group.and_then(|group| group.local_address.clone()));
            neighbor.local_asn = neighbor
                .local_asn
                .or_else(|| group.and_then(|group| group.local_asn));
            neighbor.local_asn_mode = if neighbor.local_asn.is_some() {
                Some(
                    neighbor
                        .local_asn_mode
                        .clone()
                        .or_else(|| group.and_then(|group| group.local_asn_mode.clone()))
                        .unwrap_or_else(|| "replace".to_string()),
                )
            } else {
                None
            };
            neighbor.allow_own_as = neighbor
                .allow_own_as
                .or_else(|| group.and_then(|group| group.allow_own_as));
            neighbor.as_override = neighbor
                .as_override
                .or_else(|| group.and_then(|group| group.as_override));
            neighbor.remote_port = neighbor
                .remote_port
                .or_else(|| group.and_then(|group| group.remote_port));
            neighbor.passive = neighbor
                .passive
                .or_else(|| group.and_then(|group| group.passive));
            neighbor.connect_retry_time = neighbor
                .connect_retry_time
                .or_else(|| group.and_then(|group| group.connect_retry_time));
            neighbor.route_reflector_client = Some(
                neighbor
                    .route_reflector_client
                    .or_else(|| group.and_then(|g| g.route_reflector_client))
                    .unwrap_or(false),
            );
            neighbor.route_server_client = Some(
                neighbor
                    .route_server_client
                    .or_else(|| group.and_then(|g| g.route_server_client))
                    .unwrap_or(false),
            );
            neighbor.send_non_transitive_extended_communities = Some(
                neighbor
                    .send_non_transitive_extended_communities
                    .or_else(|| group.and_then(|g| g.send_non_transitive_extended_communities))
                    .unwrap_or(false),
            );
            neighbor.per_client_best = Some(
                neighbor
                    .per_client_best
                    .or_else(|| group.and_then(|g| g.per_client_best))
                    .unwrap_or(false),
            );
            // ADR-0107: unset means no ownership enforcement, so the
            // effective value stays an honest Option (no Some-wrapping
            // of a default).
            neighbor.next_hop_ownership = neighbor
                .next_hop_ownership
                .or_else(|| group.and_then(|g| g.next_hop_ownership));
            // After route_server_client above so the derived default
            // reads the resolved value.
            neighbor.interpret_rfc1997 = Some(
                neighbor
                    .interpret_rfc1997
                    .or_else(|| group.and_then(|g| g.interpret_rfc1997))
                    .unwrap_or_else(|| neighbor.route_server_client != Some(true)),
            );
            neighbor.accept_origin_validation_state = Some(
                neighbor
                    .accept_origin_validation_state
                    .or_else(|| group.and_then(|g| g.accept_origin_validation_state))
                    .unwrap_or(false),
            );
            neighbor.retain_pre_policy = Some(
                neighbor
                    .retain_pre_policy
                    .or_else(|| group.and_then(|g| g.retain_pre_policy))
                    .unwrap_or(false),
            );
            neighbor.rs_control_communities = Some(
                neighbor
                    .rs_control_communities
                    .or_else(|| group.and_then(|g| g.rs_control_communities))
                    .unwrap_or_else(|| neighbor.route_server_client == Some(true)),
            );
            neighbor.role = neighbor.role.or_else(|| group.and_then(|g| g.role));
            if neighbor.remove_private_as.is_none() {
                neighbor.remove_private_as = group.and_then(|g| g.remove_private_as.clone());
            }
            neighbor.strict_role = Some(
                neighbor
                    .strict_role
                    .or_else(|| group.and_then(|g| g.strict_role))
                    .unwrap_or(false),
            );
            neighbor.prefix_orf_receive = Some(
                neighbor
                    .prefix_orf_receive
                    .or_else(|| group.and_then(|g| g.prefix_orf_receive))
                    .unwrap_or(false),
            );
            neighbor.disable_ipv4_unicast = Some(
                neighbor
                    .disable_ipv4_unicast
                    .or_else(|| group.and_then(|g| g.disable_ipv4_unicast))
                    .unwrap_or(false),
            );
            neighbor.link_local_next_hop = Some(
                neighbor
                    .link_local_next_hop
                    .or_else(|| group.and_then(|g| g.link_local_next_hop))
                    .unwrap_or(false),
            );
            if neighbor.required_families.is_empty()
                && let Some(group_required) = group
                    .map(|g| &g.required_families)
                    .filter(|families| !families.is_empty())
            {
                neighbor.required_families.clone_from(group_required);
            }
            if neighbor.families.is_empty() {
                if let Some(group_families) = group.map(|g| &g.families).filter(|f| !f.is_empty()) {
                    neighbor.families.clone_from(group_families);
                } else {
                    neighbor.families.push("ipv4_unicast".to_string());
                    if neighbor.family_address().is_ok_and(|addr| addr.is_ipv6()) {
                        neighbor.families.push("ipv6_unicast".to_string());
                    }
                }
            }
        }

        // Redact secret material everywhere it appears in the schema:
        // neighbor/dynamic-range tcp_ao.key, neighbor md5_password,
        // peer-group md5_password, and RPKI cache-server md5_password /
        // tcp_ao.key.
        for neighbor in effective.neighbors.all_mut() {
            if neighbor.md5_password.is_some() {
                neighbor.md5_password = Some(REDACTED_SECRET.to_string());
            }
            if let Some(tcp_ao) = &mut neighbor.tcp_ao {
                for key in &mut tcp_ao.0 {
                    key.key = REDACTED_SECRET.to_string();
                }
            }
        }
        for group in effective.peer_groups.values_mut() {
            if group.md5_password.is_some() {
                group.md5_password = Some(REDACTED_SECRET.to_string());
            }
        }
        for range in &mut effective.dynamic_neighbors {
            if let Some(tcp_ao) = &mut range.tcp_ao {
                for key in &mut tcp_ao.0 {
                    key.key = REDACTED_SECRET.to_string();
                }
            }
        }
        for server in effective
            .rpki
            .iter_mut()
            .flat_map(|rpki| rpki.cache_servers.iter_mut())
        {
            if server.md5_password.is_some() {
                server.md5_password = Some(REDACTED_SECRET.to_string());
            }
            if let Some(tcp_ao) = &mut server.tcp_ao {
                for key in &mut tcp_ao.0 {
                    key.key = REDACTED_SECRET.to_string();
                }
            }
        }

        effective
    }

    /// Deterministic TOML rendering of [`Config::effective_redacted`].
    /// Canonicalized through the shared borrowed projection exactly like the
    /// runtime snapshot token, so the output is stable across `HashMap`
    /// iteration orders without a second large config clone.
    pub fn effective_redacted_toml(&mut self) -> Result<String, String> {
        canonical::render_effective_bounded(self)
            .map(|(document, _)| document)
            .map_err(|error| format!("failed to serialize effective config: {error}"))
    }
}

/// Inbound TCP MD5 listener key for a static neighbor: the resolved
/// (peer-group-inherited) password, keyed to the exact host address.
pub(crate) fn md5_listener_key_for_neighbor(
    neighbor: &ResolvedNeighbor,
) -> Option<rustbgpd_transport::Md5ListenerKey> {
    let password = neighbor.transport_config.md5_password.as_ref()?;
    let peer = neighbor.transport_config.remote_addr.ip();
    Some(rustbgpd_transport::Md5ListenerKey {
        peer,
        prefix_len: if peer.is_ipv4() { 32 } else { 128 },
        password: password.clone(),
        vrf: neighbor.transport_config.vrf.clone(),
    })
}

/// Inbound TCP MD5 listener key for a dynamic range: the referenced peer
/// group's password, keyed to the whole prefix. Dynamic members are
/// passive-only, so the listener key is the only socket this password can
/// ever reach.
pub(crate) fn md5_listener_key_for_dynamic_range(
    range: &DynamicNeighborConfig,
    peer_groups: &HashMap<String, PeerGroupConfig>,
) -> Option<rustbgpd_transport::Md5ListenerKey> {
    // A range with direct TCP-AO never inherits group authentication
    // (validated at config load).
    if range.tcp_ao.is_some() {
        return None;
    }
    let password = peer_groups.get(&range.peer_group)?.md5_password.as_ref()?;
    let (peer, prefix_len) = effective_prefix_str(&range.prefix)?;
    Some(rustbgpd_transport::Md5ListenerKey {
        peer,
        prefix_len,
        password: password.as_str().into(),
        vrf: None,
    })
}

/// GTSM selector for a static neighbor. Entries are emitted for every
/// neighbor — including `hops: None` — so a non-GTSM static neighbor
/// inside an enforcing dynamic range keeps its own policy at accept time.
pub(crate) fn ttl_security_listener_policy_for_neighbor(
    neighbor: &ResolvedNeighbor,
) -> rustbgpd_transport::TtlSecurityListenerPolicy {
    let peer = neighbor.transport_config.remote_addr.ip();
    rustbgpd_transport::TtlSecurityListenerPolicy {
        owner: rustbgpd_transport::TcpAoListenerOwnerKind::Static,
        peer,
        prefix_len: if peer.is_ipv4() { 32 } else { 128 },
        hops: neighbor.transport_config.ttl_security_hops,
        vrf: neighbor.transport_config.vrf.clone(),
    }
}

/// GTSM selector for a dynamic range, resolved from its peer group.
pub(crate) fn ttl_security_listener_policy_for_dynamic_range(
    range: &DynamicNeighborConfig,
    peer_groups: &HashMap<String, PeerGroupConfig>,
) -> Option<rustbgpd_transport::TtlSecurityListenerPolicy> {
    let group = peer_groups.get(&range.peer_group)?;
    let (peer, prefix_len) = effective_prefix_str(&range.prefix)?;
    Some(rustbgpd_transport::TtlSecurityListenerPolicy {
        owner: rustbgpd_transport::TcpAoListenerOwnerKind::Dynamic,
        peer,
        prefix_len,
        hops: group
            .ttl_security
            .unwrap_or(false)
            .then(|| group.ttl_security_hops.unwrap_or(std::num::NonZeroU8::MIN)),
        vrf: None,
    })
}

/// The listener's inbound MD5 keys and GTSM selectors.
pub(crate) type ListenerInboundInventory = (
    Vec<rustbgpd_transport::Md5ListenerKey>,
    Vec<rustbgpd_transport::TtlSecurityListenerPolicy>,
);

/// Listener inbound MD5 keys and GTSM selectors derived from a config: the
/// inventory startup installs and SIGHUP replaces on the BGP listener. Every
/// static neighbor contributes a selector (with `hops: None` when GTSM is
/// off), so a roster change alone changes this inventory.
pub(crate) fn listener_inbound_auth_inventory(
    config: &Config,
) -> Result<ListenerInboundInventory, String> {
    let resolved = config
        .resolved_neighbors_for_comparison()
        .map_err(|error| error.to_string())?;
    let md5_keys = resolved
        .iter()
        .filter_map(md5_listener_key_for_neighbor)
        .chain(
            config
                .dynamic_neighbors
                .iter()
                .filter_map(|range| md5_listener_key_for_dynamic_range(range, &config.peer_groups)),
        )
        .collect();
    let ttl_security = resolved
        .iter()
        .map(ttl_security_listener_policy_for_neighbor)
        .chain(config.dynamic_neighbors.iter().filter_map(|range| {
            ttl_security_listener_policy_for_dynamic_range(range, &config.peer_groups)
        }))
        .collect();
    Ok((md5_keys, ttl_security))
}

/// The authentication-bearing part of a listener inventory, order-free: MD5
/// keys and enforcing GTSM selectors. A neighbor added or removed without
/// either changes the inventory but not this projection.
pub(crate) fn listener_inbound_auth_bearing(
    inventory: &ListenerInboundInventory,
) -> ListenerInboundInventory {
    let mut md5_keys = inventory.0.clone();
    md5_keys.sort_by_key(|key| (key.vrf.clone(), key.peer, key.prefix_len));
    let mut ttl_security: Vec<_> = inventory
        .1
        .iter()
        .filter(|policy| policy.hops.is_some())
        .cloned()
        .collect();
    ttl_security.sort_by_key(|policy| (policy.vrf.clone(), policy.peer, policy.prefix_len));
    (md5_keys, ttl_security)
}

/// Whether the authentication-bearing inventory changed for a selector both
/// configs cover: an existing static neighbor's MD5 password or GTSM hops, or
/// any dynamic range's. A static neighbor added or removed together with its
/// own MD5 key or GTSM selector is not an edit, because the generation route
/// installs the key before the session is added and withdraws it only after
/// the session is removed (see [`listener_inbound_auth_staged`]).
pub(crate) fn listener_inbound_auth_edited(
    old: &ListenerInboundInventory,
    new: &ListenerInboundInventory,
) -> bool {
    use rustbgpd_transport::TcpAoListenerOwnerKind::Static;

    let static_hosts = |inventory: &ListenerInboundInventory| {
        inventory
            .1
            .iter()
            .filter(|policy| policy.owner == Static)
            .map(|policy| (policy.vrf.clone(), policy.peer, policy.prefix_len))
            .collect::<std::collections::HashSet<_>>()
    };
    let (old_hosts, new_hosts) = (static_hosts(old), static_hosts(new));
    let whole_neighbor = |selector: &(Option<Arc<str>>, IpAddr, u8)| {
        old_hosts.contains(selector) != new_hosts.contains(selector)
    };
    let (old_bearing, new_bearing) = (
        listener_inbound_auth_bearing(old),
        listener_inbound_auth_bearing(new),
    );
    let md5_edited = old_bearing
        .0
        .iter()
        .filter(|key| !new_bearing.0.contains(key))
        .chain(
            new_bearing
                .0
                .iter()
                .filter(|key| !old_bearing.0.contains(key)),
        )
        .any(|key| !whole_neighbor(&(key.vrf.clone(), key.peer, key.prefix_len)));
    let gtsm_edited = old_bearing
        .1
        .iter()
        .filter(|policy| !new_bearing.1.contains(policy))
        .chain(
            new_bearing
                .1
                .iter()
                .filter(|policy| !old_bearing.1.contains(policy)),
        )
        .any(|policy| {
            policy.owner != Static
                || !whole_neighbor(&(policy.vrf.clone(), policy.peer, policy.prefix_len))
        });
    md5_edited || gtsm_edited
}

/// The listener inventory a generation installs before it touches sessions:
/// every candidate key and selector, plus each prior one the candidate drops.
/// An added neighbor's inbound authentication is then enforced before its
/// session exists, and a removed neighbor keeps its own until the generation
/// has removed the session (or re-added it during compensation). The
/// candidate wins where both carry the same selector.
pub(crate) fn listener_inbound_auth_staged(
    prior: &ListenerInboundInventory,
    candidate: &ListenerInboundInventory,
) -> ListenerInboundInventory {
    let mut staged = candidate.clone();
    staged.0.extend(
        prior
            .0
            .iter()
            .filter(|key| {
                !candidate.0.iter().any(|kept| {
                    (&kept.vrf, kept.peer, kept.prefix_len) == (&key.vrf, key.peer, key.prefix_len)
                })
            })
            .cloned(),
    );
    staged.1.extend(
        prior
            .1
            .iter()
            .filter(|policy| {
                !candidate.1.iter().any(|kept| {
                    (&kept.vrf, kept.owner, kept.peer, kept.prefix_len)
                        == (&policy.vrf, policy.owner, policy.peer, policy.prefix_len)
                })
            })
            .cloned(),
    );
    staged
}

/// The change families a SIGHUP candidate touches, as the reload coordinator
/// sees them after restart-required pinning.
///
/// [`SighupReloadFamilies::from_diff`] fills every family a [`ConfigDiff`]
/// can see. Two facts exist only at reload time and are completed by the
/// coordinator: staged dataset errors (only a live diff sees content
/// changes) and whether a TCP-AO edit compiles to a live rotation generation
/// (a diff reports the edit; pinned edits have no runtime effect).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each family is an independent reload dimension the route classifier combines"
)]
pub struct SighupReloadFamilies {
    /// Static `[[neighbors]]`, `[peer_groups]`, inline policy definitions,
    /// neighbor sets, global chains, or compiled `.rpol` content.
    pub generation: bool,
    /// BFD member attachments require the acknowledged generation executor.
    pub bfd_members: bool,
    /// Staged dataset content/error state, through unchanged live handles.
    pub datasets: bool,
    /// Dataset names, kinds, file mappings, or handle identities changed.
    pub dataset_bindings: bool,
    /// `[[dynamic_neighbors]]` ranges.
    pub dynamic_ranges: bool,
    /// `[[evpn_instances]]` / `[[evpn_ip_vrfs]]` / `[[ethernet_segments]]`.
    pub evpn_runtime: bool,
    /// `[[fib_tables]]`.
    pub fib_tables: bool,
    /// `[global] honor_graceful_shutdown` / `honor_blackhole`.
    pub honor_knobs: bool,
    /// A TCP-AO keyring edit (an ordered live rotation at reload time).
    pub tcp_ao: bool,
    /// An in-place listener inbound MD5/GTSM edit: an existing neighbor's or
    /// range's password or GTSM setting. Whole static neighbors added or
    /// removed with their own authentication are generation-class.
    pub listener_auth: bool,
    /// A `[[dynamic_neighbors]]` range present before and after changed its
    /// `bfd` (also counted in `bfd_members`).
    pub dynamic_range_bfd: bool,
    /// `[bmp]` changes live without a BGP session change. It rides the
    /// generation route when neighbors or policy change with it, and is
    /// refused beside families that cannot share that candidate atomically.
    pub bmp: bool,
}

/// The rejection reason when a range's `bfd` edit, which settles with the
/// generation, shares a reload with other `[[dynamic_neighbors]]` edits.
pub const DYNAMIC_RANGE_BFD_REJECTION: &str = "a [[dynamic_neighbors]] range's `bfd` changed \
    together with other [[dynamic_neighbors]] edits; reload the `bfd` change on its own";

impl SighupReloadFamilies {
    /// Every family a config diff can see. See the type docs for the two
    /// runtime-only completions.
    #[must_use]
    pub fn from_diff(diff: &ConfigDiff) -> Self {
        let neighbors = &diff.neighbors;
        let generation = !neighbors.added.is_empty()
            || !neighbors.removed.is_empty()
            || !neighbors.changed.is_empty()
            || !diff.peer_groups.added.is_empty()
            || !diff.peer_groups.removed.is_empty()
            || !diff.peer_groups.changed.is_empty()
            || !diff.policy.definitions_added.is_empty()
            || !diff.policy.definitions_removed.is_empty()
            || !diff.policy.definitions_changed.is_empty()
            || !diff.policy.neighbor_sets_added.is_empty()
            || !diff.policy.neighbor_sets_removed.is_empty()
            || !diff.policy.neighbor_sets_changed.is_empty()
            || diff.policy.import_chain_changed
            || diff.policy.export_chain_changed
            || !diff.policy.conditional_advertisements_changed.is_empty()
            || diff.policy.route_flap_dampening_changed
            || diff.policy.rpol_changed
            || diff.interface_only_neighbors_changed;
        Self {
            generation,
            bfd_members: diff.bfd_changed || diff.bfd_members_reload_applied_changed,
            datasets: diff.policy.dataset_contents_changed(),
            dataset_bindings: diff.policy.datasets_changed,
            dynamic_ranges: diff.dynamic_neighbors_reload_applied_changed,
            evpn_runtime: diff.managed_svd_binding_changes.is_empty()
                && !diff.evpn_actor_missing
                && (diff.evpn_instances_changed
                    || diff.evpn_ip_vrfs_changed
                    || diff.ethernet_segments_changed
                    || diff.evpn_core_isolation_changed),
            fib_tables: diff.fib_tables_changed,
            honor_knobs: diff.honor_graceful_shutdown_changed || diff.honor_blackhole_changed,
            tcp_ao: diff.live_tcp_ao_rotation(),
            listener_auth: diff.listener_inbound_auth_changed,
            dynamic_range_bfd: diff.dynamic_range_bfd_changed,
            bmp: diff.bmp_changed,
        }
    }
}

/// Which executor a SIGHUP candidate reaches after preflight.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum SighupReloadRoute {
    /// One owned runtime generation: the peer manager settles every static
    /// neighbor, peer-group, and policy effect from one resolved candidate
    /// or restores the retained prior generation.
    Generation,
    /// The sequential per-subsystem path. Each reason names the family that
    /// keeps the candidate off the compensated generation executor; an empty
    /// list means the candidate has no generation-class change at all.
    Sequential { reasons: Vec<String> },
    /// Rejected before any runtime, credential, or catalog effect. Reasons
    /// name the incompatible families.
    Rejected { reasons: Vec<String> },
}

impl SighupReloadRoute {
    /// Say which profile edits a refused reload should apply on their own.
    /// They come first: the other families may refer to a new profile.
    #[must_use]
    pub(crate) fn naming_bfd_profiles(mut self, profiles: &BfdProfileDiff) -> Self {
        if let Self::Rejected { reasons } = &mut self
            && !profiles.is_empty()
        {
            let names: Vec<_> = (profiles.added.iter())
                .chain(&profiles.changed)
                .chain(&profiles.removed)
                .map(|name| format!("{name:?}"))
                .collect();
            reasons.push(format!(
                "[[bfd_profiles]] {} (reload this edit first)",
                names.join(", ")
            ));
        }
        self
    }

    /// Say in which order to split a refused reload that loads or removes a
    /// `.rpol` policy together with the `[[fib_tables]]` entry that names it.
    #[must_use]
    pub(crate) fn naming_fib_policies(mut self, order: &[String]) -> Self {
        if let Self::Rejected { reasons } = &mut self {
            reasons.extend_from_slice(order);
        }
        self
    }

    /// One-line operator explanation, shared by `--diff`, the runtime
    /// config-diff API, and the reload log.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Generation => "generation (one owned runtime generation; a late failure \
                                 restores the prior generation)"
                .to_string(),
            Self::Sequential { reasons } if reasons.is_empty() => {
                "sequential (no generation-class change)".to_string()
            }
            Self::Sequential { reasons } => format!(
                "sequential without generation compensation ({})",
                reasons.join("; ")
            ),
            Self::Rejected { reasons } => format!(
                "rejected before any effect; reload these families on their own: {}",
                reasons.join("; ")
            ),
        }
    }
}

/// Route a SIGHUP candidate by the families it touches.
///
/// Dataset contents and dataset bindings both participate in generation
/// compensation: content moves through the stable live handles, while an
/// added or removed binding rides in the candidate config the generation
/// adopts and restores as a whole. A pure binding change is therefore a
/// generation too: the new dataset must already have loaded cleanly, a
/// removed one must no longer be declared, and the adopted candidate
/// refreshes the referencing peers. A generation-class or dataset change
/// combined with dynamic ranges, EVPN runtime, FIB tables, or the honor
/// knobs is rejected because those families do not retain and restore
/// priors. Dataset content or bindings combined with TCP-AO rotation or an
/// in-place listener inbound-auth edit is also rejected; a static neighbor
/// added or removed with its own MD5 key or GTSM selector is not such an
/// edit, and the generation stages its listener inventory around the
/// session change. Without dataset changes,
/// those authentication edits keep a generation-class candidate on the
/// sequential path unless BFD member attachments also change; BFD requires
/// its generation acknowledgement and cannot share that sequential executor.
/// Authentication changes have separate ordered protocols and cannot be
/// folded into the session reshape primitive. Candidates with no
/// generation-class or dataset change keep the sequential path.
#[must_use]
pub fn classify_sighup_reload(families: SighupReloadFamilies) -> SighupReloadRoute {
    let datasets = families.datasets || families.dataset_bindings;
    let bmp_auth_conflict = families.bmp && (families.tcp_ao || families.listener_auth);
    if !families.generation && !families.bfd_members && !datasets && !bmp_auth_conflict {
        return SighupReloadRoute::Sequential {
            reasons: Vec::new(),
        };
    }
    let mut rejected = Vec::new();
    if families.bmp && families.tcp_ao {
        rejected.push("BMP changes with TCP-AO keyring rotation".to_string());
    }
    if families.bmp && families.listener_auth {
        rejected.push("BMP changes with listener MD5/GTSM changes".to_string());
    }
    if families.bfd_members && families.tcp_ao {
        rejected.push("BFD member changes with TCP-AO keyring rotation".to_string());
    }
    if families.bfd_members && families.listener_auth {
        rejected.push("BFD member changes with listener MD5/GTSM changes".to_string());
    }
    if datasets && families.tcp_ao {
        rejected.push("dataset changes with TCP-AO keyring rotation".to_string());
    }
    if datasets && families.listener_auth {
        rejected.push("dataset changes with listener MD5/GTSM changes".to_string());
    }
    if families.dynamic_ranges {
        rejected.push(if families.dynamic_range_bfd {
            DYNAMIC_RANGE_BFD_REJECTION.to_string()
        } else {
            "[[dynamic_neighbors]]".to_string()
        });
    }
    if families.evpn_runtime {
        rejected.push("EVPN runtime tables".to_string());
    }
    if families.fib_tables {
        rejected.push("[[fib_tables]]".to_string());
    }
    if families.honor_knobs {
        rejected.push("[global] honor_graceful_shutdown / honor_blackhole".to_string());
    }
    if !rejected.is_empty() {
        return SighupReloadRoute::Rejected { reasons: rejected };
    }
    let mut sequential = Vec::new();
    if families.tcp_ao {
        sequential.push("TCP-AO keyring rotation".to_string());
    }
    if families.listener_auth {
        sequential.push("listener inbound MD5/GTSM inventory".to_string());
    }
    if sequential.is_empty() {
        SighupReloadRoute::Generation
    } else {
        SighupReloadRoute::Sequential {
            reasons: sequential,
        }
    }
}

/// The session action one static neighbor takes in a reload generation.
///
/// Policy-only movement is deliberately absent: the peer manager resolves
/// the final chains of every live peer, static and dynamic, against the
/// candidate and applies the changed ones through the rollback-capable
/// resolved-policy snapshot. These kinds cover the session table only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReloadPeerActionKind {
    /// New static neighbor.
    Add,
    /// Static neighbor no longer configured.
    Remove,
    /// The resolved session config moved on a session-bound field or the
    /// peer-group membership changed: one delete/re-add with final policies.
    Replace,
    /// Only hot-applied fields moved: applied in place, no session reset.
    HotUpdate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReloadPeerAction {
    pub(crate) key: rustbgpd_api::peer_types::PeerKey,
    pub(crate) kind: ReloadPeerActionKind,
}

/// The session action one resolved neighbor takes between two resolutions,
/// or `None` when only its policy chains (or nothing) moved.
///
/// The `[policy.explain]` / `[policy.reject_retention]` knobs ride in the
/// transport config but apply at the next session: sessions read them
/// at establishment, so they are neither a reshape nor a hot update. The
/// hot-applied set is what the peer manager updates in place: the max-prefix
/// family, the GR stale/restart timers, `local_ipv6_nexthop`,
/// `remove_private_as`, `retain_pre_policy`, the description, and the max-prefix restart
/// hold-down. A peer-group reassignment is a reshape even when the resolved
/// transport config is unchanged.
fn resolved_session_change(
    old: &ResolvedNeighbor,
    new: &ResolvedNeighbor,
) -> Option<ReloadPeerActionKind> {
    if old.peer_group != new.peer_group {
        return Some(ReloadPeerActionKind::Replace);
    }
    transport_session_change(old.transport_config.clone(), &new.transport_config, true).or_else(
        || {
            (old.admin_down != new.admin_down
                || old.label != new.label
                || old.local_address != new.local_address
                || old.max_prefix_restart_seconds != new.max_prefix_restart_seconds)
                .then_some(ReloadPeerActionKind::HotUpdate)
        },
    )
}

/// Hold the member's own settings fixed. A simultaneous member edit can
/// replace the session even when it overrides every changed group knob.
pub(crate) fn group_changes_session(old: &Config, new: &Config, member: &Neighbor) -> bool {
    let settings = |config: &Config| {
        config.resolve_neighbor_pinned_with_store(
            member,
            false,
            None,
            resolution::LinkLocalScopeMode::Retain(Some(0)),
        )
    };
    match (settings(old), settings(new)) {
        (Ok(before), Ok(after)) => resolved_session_change(&before, &after).is_some(),
        // A new group or settings incompatible with the old group cannot
        // supply the committed session under the previous configuration.
        _ => true,
    }
}

/// Take over the settings a session reads when it next starts, so that a
/// comparison does not see a session change in them.
pub(crate) fn take_next_session_settings(
    probe: &mut rustbgpd_transport::TransportConfig,
    next: &rustbgpd_transport::TransportConfig,
) {
    // Forwarding responsibility is read when the next OPEN is emitted. Its
    // snapshot/source identity is not a reason to reconfigure a session.
    probe
        .local_forwarding_state
        .clone_from(&next.local_forwarding_state);
    probe.explain_enabled = next.explain_enabled;
    probe.explain_cache_size = next.explain_cache_size;
    probe.reject_retention_enabled = next.reject_retention_enabled;
    probe.reject_retention_capacity = next.reject_retention_capacity;
    // BMP view flags are switched on live by the peer manager; a collector
    // filter change never replaces a BGP session.
    probe.bmp_rib_in_pre = next.bmp_rib_in_pre;
    probe.bmp_rib_in_post = next.bmp_rib_in_post;
    probe.bmp_rib_out = next.bmp_rib_out;
}

/// Classify the transport separately so accepted dynamic members can compare
/// the candidate with the session they still run, even after several reloads.
pub(crate) fn transport_session_change(
    mut probe: rustbgpd_transport::TransportConfig,
    next: &rustbgpd_transport::TransportConfig,
    applies_hot_knobs: bool,
) -> Option<ReloadPeerActionKind> {
    take_next_session_settings(&mut probe, next);
    let knobs_unchanged = probe == *next;
    probe.max_prefix_warning_percent = next.max_prefix_warning_percent;
    probe.gr_stale_routes_time = next.gr_stale_routes_time;
    probe.gr_peer_restart_time_max = next.gr_peer_restart_time_max;
    probe.gr_eor_grace_time = next.gr_eor_grace_time;
    // A mixed group edit skips the dynamic hot cohort. Even after a later
    // reshape restores the original session, its limits and export settings
    // can still be behind. A warning threshold alone cannot change admission.
    if applies_hot_knobs {
        rustbgpd_transport::handle::ImportLimits::from(next).apply(&mut probe);
        probe.local_ipv6_nexthop = next.local_ipv6_nexthop;
        probe.remove_private_as = next.remove_private_as;
        probe.retain_pre_policy = next.retain_pre_policy;
    }
    probe.fast_external_failover = next.fast_external_failover;
    if probe != *next {
        return Some(ReloadPeerActionKind::Replace);
    }
    (!knobs_unchanged).then_some(ReloadPeerActionKind::HotUpdate)
}

/// Derive one session action per static neighbor from the complete prior and
/// candidate configs. Both configs resolve every neighbor through its final
/// peer group, so a group reshape and an explicit member edit on the same
/// peer collapse into one `Replace` instead of two rebuilds. Neighbors whose
/// resolved session config is unchanged get no action even when their
/// policy chains moved.
pub(crate) fn plan_reload_peer_actions(
    prior: &Config,
    candidate: &Config,
) -> Result<Vec<ReloadPeerAction>, ConfigError> {
    let (mut prior_stores, mut candidate_stores) =
        (ChunkedSetStore::default(), ChunkedSetStore::default());
    plan_peer_actions(prior, candidate, false, |old, new| {
        let old = prior.resolve_neighbor_for_comparison(old, prior_stores.next_store())?;
        let new = candidate.resolve_neighbor_for_comparison(new, candidate_stores.next_store())?;
        Ok(resolved_session_change(&old, &new))
    })
}

/// [`plan_reload_peer_actions`] for a config transaction. It rebuilds what
/// [`ConfigDiff::expect_transaction_resets`] counts as a reset. An `undo`
/// accepts a missing link-local interface, as a start from the same file does.
pub(crate) fn plan_transaction_peer_actions(
    prior: &Config,
    candidate: &Config,
    undo: bool,
) -> Result<Vec<ReloadPeerAction>, ConfigError> {
    let groups = diff_peer_groups(&prior.peer_groups, &candidate.peer_groups);
    let groups = groups.affected_names();
    let mut comparison = NeighborComparison::default();
    plan_peer_actions(prior, candidate, undo, |old, new| {
        let (before, after, unchanged) = comparison.compare(prior, old, candidate, new)?;
        if unchanged {
            return Ok(None);
        }
        let chains_moved = before.import_policy != after.import_policy
            || before.export_policy != after.export_policy;
        let inherited = before.peer_group != after.peer_group
            || (after.peer_group.as_deref()).is_some_and(|name| groups.contains(name))
                && comparison.inherits_change(prior, old, candidate, new);
        let keeps = if chains_moved || inherited {
            let session_changed = before.transport_config != after.transport_config
                || before.peer_group != after.peer_group;
            effective_impact_kind(chains_moved, session_changed, &before, &after).is_policy_chain()
        } else {
            transaction_keeps_session(&describe_neighbor_changes(old, new))
        };
        Ok(if keeps {
            resolved_session_change(&before, &after)
        } else {
            Some(ReloadPeerActionKind::Replace)
        })
    })
}

fn plan_peer_actions(
    prior: &Config,
    candidate: &Config,
    undo: bool,
    mut session_change: impl FnMut(
        &Neighbor,
        &Neighbor,
    ) -> Result<Option<ReloadPeerActionKind>, ConfigError>,
) -> Result<Vec<ReloadPeerAction>, ConfigError> {
    use rustbgpd_api::peer_types::PeerKey;

    let key = |neighbor: &Neighbor| {
        PeerKey::new(
            neighbor
                .address
                .parse()
                .expect("validated neighbor address"),
            neighbor.interface.clone(),
            neighbor.vrf(),
        )
    };
    let prior_by_key: BTreeMap<PeerKey, &Neighbor> =
        prior.neighbors.iter().map(|n| (key(n), n)).collect();
    let candidate_by_key: BTreeMap<PeerKey, &Neighbor> =
        candidate.neighbors.iter().map(|n| (key(n), n)).collect();

    let mut actions = Vec::new();
    for (peer, old) in &prior_by_key {
        let Some(new) = candidate_by_key.get(peer) else {
            actions.push(ReloadPeerAction {
                key: peer.clone(),
                kind: ReloadPeerActionKind::Remove,
            });
            continue;
        };
        if let Some(kind) = session_change(old, new)? {
            if kind == ReloadPeerActionKind::Replace {
                // Fresh scope validation precedes coordinator side effects,
                // not just the later manager-owned session mutations.
                candidate.resolve_transaction_neighbor(new, undo)?;
            }
            actions.push(ReloadPeerAction {
                key: peer.clone(),
                kind,
            });
        }
    }
    for (peer, neighbor) in &candidate_by_key {
        if !prior_by_key.contains_key(peer) {
            candidate.resolve_transaction_neighbor(neighbor, undo)?;
            actions.push(ReloadPeerAction {
                key: peer.clone(),
                kind: ReloadPeerActionKind::Add,
            });
        }
    }
    Ok(actions)
}

/// Classify a validated config diff for the v1 config transaction model.
///
/// This deliberately does not mirror all SIGHUP reload-applied sections. The
/// transaction model needs an atomic executor for each section it claims; PR1
/// only exposes the validate-only planner and the safe surface that later PRs
/// will execute.
#[expect(
    clippy::too_many_lines,
    reason = "section classifier intentionally lists every diff bucket explicitly"
)]
pub fn classify_config_transaction_v1(diff: &ConfigDiff) -> ConfigTransactionSectionClassification {
    let mut class = ConfigTransactionSectionClassification::default();

    if !diff.neighbors.added.is_empty() {
        class
            .supported_sections
            .push(TRANSACTION_NEIGHBOR_ADD_SECTION.to_string());
    }
    if !diff.neighbors.removed.is_empty() {
        class
            .supported_sections
            .push(TRANSACTION_NEIGHBOR_DELETE_SECTION.to_string());
    }
    if !diff.neighbors.changed.is_empty() {
        class
            .supported_sections
            .push(TRANSACTION_NEIGHBOR_MODIFY_SECTION.to_string());
    }
    // Registered before the family and external-input guards below, which
    // read the supported sections.
    if diff.interface_only_neighbors_changed {
        class
            .supported_sections
            .push(TRANSACTION_INTERFACE_ONLY_SECTION.to_string());
    }
    if diff.dynamic_neighbors_changed && !diff.dynamic_neighbor_tcp_ao_changed {
        class
            .supported_sections
            .push(TRANSACTION_DYNAMIC_SECTION.to_string());
    }
    if diff.fib_tables_changed && !diff.fib_tables_requires_restart {
        class
            .supported_sections
            .push(TRANSACTION_FIB_SECTION.to_string());
    }
    if !diff.policy.definitions_added.is_empty()
        || !diff.policy.definitions_removed.is_empty()
        || !diff.policy.definitions_changed.is_empty()
        || !diff.policy.conditional_advertisements_changed.is_empty()
        || diff.policy.route_flap_dampening_changed
    {
        class
            .supported_sections
            .push(TRANSACTION_POLICY_DEFINITIONS_SECTION.to_string());
    }
    if !diff.policy.neighbor_sets_added.is_empty()
        || !diff.policy.neighbor_sets_removed.is_empty()
        || !diff.policy.neighbor_sets_changed.is_empty()
    {
        class
            .supported_sections
            .push(TRANSACTION_POLICY_NEIGHBOR_SETS_SECTION.to_string());
    }
    if diff.policy.import_chain_changed || diff.policy.export_chain_changed {
        class
            .supported_sections
            .push(TRANSACTION_POLICY_GLOBAL_CHAINS_SECTION.to_string());
    }
    if !diff.peer_groups.added.is_empty()
        || !diff.peer_groups.removed.is_empty()
        || !diff.peer_groups.changed.is_empty()
    {
        class
            .supported_sections
            .push(TRANSACTION_PEER_GROUP_CATALOG_SECTION.to_string());
    }
    if !diff.effective_neighbor_impact.is_empty() {
        // A live-impact transaction is committable only when every impacted
        // entry belongs to one executor family. Pure resolved-policy-chain
        // moves use the live-policy executor. Session reshapes use the peer
        // reconfigure executor: static members are reconfigured in place with
        // captured priors, and live dynamic sessions are gracefully reset
        // after persist so they re-accept under the committed config. The
        // planner admits mixed policy/session impacts only as one generation
        // (`admit_generation`).
        let all_policy_chain = diff
            .effective_neighbor_impact
            .iter()
            .all(|impact| impact.kind.is_policy_chain());
        if all_policy_chain {
            class
                .supported_sections
                .push(TRANSACTION_POLICY_LIVE_IMPACT_SECTION.to_string());
        } else if session_reshape_transaction(diff) {
            class
                .supported_sections
                .push(TRANSACTION_SESSION_RESHAPE_SECTION.to_string());
        } else if diff
            .effective_neighbor_impact
            .iter()
            .any(|impact| !impact.kind.is_policy_chain())
        {
            class
                .unsupported_sections
                .push(TRANSACTION_MIXED_IMPACT.to_string());
        }
    }
    // A direct edit that resets sessions is named like an inherited one.
    let reshape = TRANSACTION_SESSION_RESHAPE_SECTION.to_string();
    if !class.supported_sections.contains(&reshape)
        && (!diff.interface_only_rebinds.is_empty() || diff.transaction_resets().next().is_some())
    {
        class.supported_sections.push(reshape);
    }
    for (section, changed) in TRANSACTION_NEXT_SESSION_SECTIONS.into_iter().zip([
        diff.policy_explain_changed,
        diff.policy_reject_retention_changed,
    ]) {
        if changed {
            class.supported_sections.push(section.to_string());
        }
    }
    if diff.bmp_changed {
        class
            .supported_sections
            .push(TRANSACTION_BMP_SECTION.to_string());
    }
    for (section, changed) in [
        (
            TRANSACTION_VRF_SECTION,
            diff.srv6_runtime_change.vrfs.is_live(),
        ),
        (
            TRANSACTION_SRV6_SECTION,
            diff.srv6_runtime_change.srv6.is_live(),
        ),
        (
            TRANSACTION_SRV6_LOCATOR_SECTION,
            diff.srv6_runtime_change.srv6_locators.is_live(),
        ),
    ] {
        if changed {
            class.supported_sections.push(section.to_string());
        }
    }
    if !diff.networks.is_empty() {
        (class.supported_sections).push(TRANSACTION_NETWORKS_SECTION.to_string());
    }
    // Every catalog executor stages the full snapshot, so neighbors that only
    // spell out their settings need no second executor next to it.
    if (class.supported_sections.iter()).any(|s| TRANSACTION_CATALOG_SECTIONS.contains(&s.as_str()))
        && (diff.neighbors.changed.iter()).all(NeighborChangeSummary::config_only)
    {
        (class.supported_sections).retain(|s| s != TRANSACTION_NEIGHBOR_MODIFY_SECTION);
    }
    if !transaction_sections_are_one_family(&class.supported_sections) {
        class
            .unsupported_sections
            .push(TRANSACTION_MIXED_FAMILIES.to_string());
    }
    if diff.policy.rpol_changed {
        push_transaction_external_policy_inputs_reason(&mut class);
    }
    if diff.policy.datasets_changed {
        push_transaction_external_policy_inputs_reason(&mut class);
    }
    if diff.honor_graceful_shutdown_changed {
        class
            .unsupported_sections
            .push("[global].honor_graceful_shutdown".to_string());
    }
    if diff.honor_blackhole_changed {
        class
            .unsupported_sections
            .push("[global].honor_blackhole".to_string());
    }
    if diff.dynamic_neighbor_limit_changed {
        class
            .unsupported_sections
            .push("[global].dynamic_neighbor_limit (apply via SIGHUP reload)".to_string());
    }
    if diff.evpn_runtime_change_class.is_reload_applied() {
        class
            .unsupported_sections
            .push("EVPN runtime coordinator".to_string());
    }
    if diff.gnmi_dialout_changed {
        class
            .unsupported_sections
            .push("[gnmi_dialout] (apply via SIGHUP reload)".to_string());
    }

    if diff.global_changed {
        class.restart_required_sections.push("[global]".to_string());
        // Names only: the list holds section tokens that clients join and
        // split. Values are in `global_changes` and the diff text.
        class.restart_required_sections.extend(
            diff.global_changes
                .iter()
                .filter(|change| change.field != "[global]")
                .map(|change| format!("[global].{}", change.field)),
        );
    }
    if diff.config_epoch_changed {
        class
            .restart_required_sections
            .push("config_epoch".to_string());
    }
    if diff.ebgp_requires_policy_changed {
        // ADR-0112: name the RFC 8212 enforcement mode, not just `[global]`.
        // The candidate is rejected outright rather than partly adopted, so the
        // running enforcement mode stays at its startup value.
        class
            .restart_required_sections
            .push("[global].ebgp_requires_policy".to_string());
    }
    for (section, changed, fields) in [
        ("[rpki]", diff.rpki_changed, &diff.rpki_changes),
        ("[mrt]", diff.mrt_changed, &diff.mrt_changes),
    ] {
        if changed {
            class.restart_required_sections.push(section.to_string());
            class.restart_required_sections.extend(
                fields
                    .iter()
                    .filter(|change| change.field != section)
                    .map(|change| format!("{section}.{}", change.field)),
            );
        }
    }
    if diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_instances_changed {
        class
            .restart_required_sections
            .push("[[evpn_instances]]".to_string());
    }
    if diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_ip_vrfs_changed {
        class
            .restart_required_sections
            .push("[[evpn_ip_vrfs]]".to_string());
    }
    if diff.evpn_runtime_change_class.is_restart_required() && diff.ethernet_segments_changed {
        class
            .restart_required_sections
            .push("[[ethernet_segments]]".to_string());
    }
    if diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_core_isolation_changed {
        class
            .restart_required_sections
            .push("[evpn_core_isolation]".to_string());
    }
    if diff.fib_tables_requires_restart {
        class
            .restart_required_sections
            .push("[[fib_tables]] startup-from-empty".to_string());
    }
    if diff.managed_netdevs_changed {
        class
            .restart_required_sections
            .push("[managed_netdevs]".to_string());
    }
    if diff.srv6_runtime_change.vrfs.is_restart_required() {
        class
            .restart_required_sections
            .push(TRANSACTION_VRF_SECTION.to_string());
    }
    if diff.srv6_runtime_change.srv6.is_restart_required() {
        class
            .restart_required_sections
            .push(TRANSACTION_SRV6_SECTION.to_string());
    }
    if diff.srv6_runtime_change.srv6_locators.is_restart_required() {
        class
            .restart_required_sections
            .push(TRANSACTION_SRV6_LOCATOR_SECTION.to_string());
    }
    if diff.security_grpc_changed {
        class
            .restart_required_sections
            .push("[security.grpc]".to_string());
    }
    if diff.flowspec_changed {
        class
            .restart_required_sections
            .push("[flowspec]".to_string());
    }
    if diff.inbound_admission_changed {
        class
            .restart_required_sections
            .push("[inbound_admission]".to_string());
    }
    if diff.apply_bum_enforcement_changed {
        class
            .restart_required_sections
            .push("apply_bum_enforcement".to_string());
    }
    if diff.blackhole_fib_discard_changed {
        class
            .restart_required_sections
            .push("BLACKHOLE FIB discard".to_string());
    }
    if diff.neighbor_tcp_ao_pinned {
        class
            .restart_required_sections
            .extend_from_slice(&diff.neighbor_tcp_ao_held);
    } else if diff.neighbor_tcp_ao_changed {
        class
            .restart_required_sections
            .push("[[neighbors]].tcp_ao".to_string());
    }
    if diff.dynamic_neighbor_tcp_ao_changed {
        class
            .restart_required_sections
            .push("[[dynamic_neighbors]].tcp_ao".to_string());
    }
    if diff.tcp_mss_changed {
        class
            .restart_required_sections
            .push("[[neighbors]] / [peer_groups.*].tcp_mss".to_string());
    }
    if diff.unnumbered_changed {
        class
            .restart_required_sections
            .push("[global.unnumbered]".to_string());
    }
    if diff.bfd_members_changed {
        class
            .unsupported_sections
            .push("neighbor / peer-group BFD (apply via SIGHUP reload)".to_string());
    }
    // The executors refuse it: only SIGHUP updates the running listener.
    if diff.listener_auth_roster_changed {
        class
            .unsupported_sections
            .push("listener MD5/GTSM authentication (apply via SIGHUP reload)".to_string());
    }
    if diff.dynamic_range_bfd_member_changed {
        class
            .unsupported_sections
            .push("[[dynamic_neighbors]] bfd (apply via SIGHUP reload)".to_string());
    }
    // `bfd_profile_plan_note` says who uses a profile and what to do instead.
    let profiles = TRANSACTION_BFD_PROFILES_SECTION.to_string();
    if !diff.bfd_pending.is_empty() {
        class.restart_required_sections.push(profiles);
    } else if !diff.bfd_reload_again.is_empty() {
        class.unsupported_sections.push(profiles);
    } else if diff.bfd_changed {
        if class.supported_sections.is_empty()
            && !diff.bfd_members_changed
            && !diff.dynamic_range_bfd_member_changed
        {
            class.supported_sections.push(profiles);
        } else {
            class.unsupported_sections.push(profiles);
        }
    }
    fence_external_policy_inputs(&mut class, &diff.policy);
    class
}

/// Tell the operator when a planned or committed diagnostic setting is used.
pub(crate) fn next_session_note(sections: &[String]) -> String {
    let named: Vec<&str> = (sections.iter().map(String::as_str))
        .filter(|section| TRANSACTION_NEXT_SESSION_SECTIONS.contains(section))
        .collect();
    if named.is_empty() {
        return String::new();
    }
    format!(
        "{}: applies at each neighbor's next session; reset a neighbor to use it now.\n",
        named.join(", ")
    )
}

/// Which neighbors a refused mixed transaction changes, and what to do instead.
/// The section list keeps its short text: clients join and split it.
pub(crate) fn mixed_transaction_note(diff: &ConfigDiff, unsupported: &[String]) -> String {
    use std::fmt::Write as _;
    const SHOWN: usize = 10;
    if !(unsupported.iter()).any(|section| section == TRANSACTION_MIXED_FAMILIES) {
        return String::new();
    }
    let changed: Vec<(String, Vec<&str>)> = (diff.neighbors.changed.iter())
        .map(|neighbor| {
            let fields = neighbor.changes.iter().map(|change| change.field.as_ref());
            let name = scoped_neighbor_label(neighbor.key());
            (name, fields.collect())
        })
        .collect();
    let added =
        (diff.neighbors.added.iter()).map(|new| scoped_neighbor_label(new.key()) + " (added)");
    let removed = (diff.neighbors.removed.iter()).map(|old| format!("{old} (removed)"));
    let neighbors: Vec<String> = (changed.iter())
        .map(|(neighbor, fields)| format!("{neighbor} ({})", fields.join(", ")))
        .chain(added)
        .chain(removed)
        .collect();
    let mut note = String::new();
    let change = diff.srv6_runtime_change;
    if change.is_live() {
        let sections = [
            (change.vrfs, "[[vrfs]]"),
            (change.srv6, "[srv6]"),
            (change.srv6_locators, "[[srv6_locators]]"),
        ];
        note.push_str("Apply ");
        let mut separator = "";
        for (part, name) in sections {
            if part.is_live() {
                note.push_str(separator);
                note.push_str(name);
                separator = ", ";
            }
        }
        note.push_str(" separately from other runtime changes.\n");
    }
    if !neighbors.is_empty() {
        note.push_str("Neighbors in this change: ");
        note.push_str(&neighbors[..neighbors.len().min(SHOWN)].join("; "));
        if let Some(more @ 1..) = neighbors.len().checked_sub(SHOWN) {
            let _ = write!(note, "; and {more} more");
        }
        note.push('\n');
    }
    note.push_str(
        "One transaction takes neighbors, peer groups and inline policy together. Every other \
         section needs its own. Apply them one after the other, or edit the daemon's config file \
         and run `rbgp reload`.\n",
    );
    note
}

/// Why a transaction cannot take an edit to `[[bfd_profiles]]`.
pub(crate) fn bfd_profile_plan_note(diff: &ConfigDiff, unsupported: &[String]) -> String {
    use std::fmt::Write as _;
    let mut note = String::new();
    if !diff.bfd_pending.is_empty() {
        note.push_str(&bfd_profile_message(&diff.bfd_pending));
        note.push('\n');
    }
    if (unsupported.iter()).any(|section| section == TRANSACTION_BFD_PROFILES_SECTION) {
        if diff.bfd_reload_again.is_empty() {
            note.push_str(
                "Apply [[bfd_profiles]] alone in a transaction, or use SIGHUP for profile and \
                 member edits.\n",
            );
        } else {
            let _ = writeln!(
                note,
                "BFD profiles in use: {}. Move their users via SIGHUP first, then apply the profile edits.",
                bfd_profile_list(&diff.bfd_reload_again)
            );
        }
    }
    note
}

/// Says that a transaction changes only the config file, and how.
pub(crate) fn config_file_note(sections: &[String]) -> Option<String> {
    let edits: Vec<&str> = (sections.iter())
        .filter_map(|section| section.strip_prefix(TRANSACTION_CONFIG_FILE_SECTION))
        .collect();
    (!edits.is_empty()).then(|| {
        format!(
            "The running config does not change. The config file does: {}.\n",
            edits.join(", ")
        )
    })
}

/// Materialize the RFC 8212 tuple for a real v1 transaction mutation.
///
/// A caller may write the tuple in any form that has the live effective
/// values; a commit always stores the explicit form. A changed effective value
/// remains restart-required. A tuple difference alone never becomes a commit:
/// the non-tuple diff must be independently committable.
pub(crate) fn materialize_rfc8212_transaction_candidate(
    live: &Config,
    candidate: &mut Config,
    external_inputs: ExternalInputsIdentity,
    running_cluster_id: Option<Ipv4Addr>,
    fib_reconciler_running: bool,
) -> Option<ConfigDiff> {
    let live_posture = live.rfc8212_posture();
    let candidate_posture = candidate.rfc8212_posture();
    if live_posture.config_epoch_effective != candidate_posture.config_epoch_effective
        || live_posture.policy_effective != candidate_posture.policy_effective
    {
        return None;
    }

    let live_raw = (live_posture.config_epoch_raw, live_posture.policy_raw);
    let candidate_raw = (
        candidate_posture.config_epoch_raw,
        candidate_posture.policy_raw,
    );
    let canonical = (
        Some(live_posture.config_epoch_effective),
        Some(live_posture.policy_effective),
    );
    if live_raw == canonical {
        // Nothing to report: the running config already has the explicit form.
        candidate.config_epoch = canonical.0;
        candidate.global.ebgp_requires_policy = canonical.1;
        return None;
    }

    // Classify only the real mutation. Restoring the live raw tuple prevents
    // this helper from using its own representation change as authorization.
    candidate.config_epoch = live_raw.0;
    candidate.global.ebgp_requires_policy = live_raw.1;
    let mut operational_diff = diff_config(live, candidate);
    operational_diff.policy.external_inputs_identity = external_inputs;
    // Normalize the derived RR-mode entry against the running mode before
    // classifying: on a reflecting daemon, a client re-add is not a mode
    // change, and this helper must not reject the candidate for it.
    operational_diff.normalize_running_cluster_id(running_cluster_id);
    operational_diff.normalize_running_fib(fib_reconciler_running);
    let mut mutation = classify_config_transaction_v1(&operational_diff);
    candidate.config_epoch = candidate_raw.0;
    candidate.global.ebgp_requires_policy = candidate_raw.1;
    let committable = mutation.is_committable()
        || mutation.new_neighbor_catalog(&operational_diff, candidate)
        || (mutation.admit_generation(&operational_diff) && mutation.is_committable());
    if !committable {
        return None;
    }

    candidate.config_epoch = canonical.0;
    candidate.global.ebgp_requires_policy = canonical.1;
    Some(operational_diff)
}

fn session_reshape_transaction(diff: &ConfigDiff) -> bool {
    if !diff.neighbors.added.is_empty() || !diff.neighbors.removed.is_empty() {
        return false;
    }
    // A `[[dynamic_neighbors]]` record edit (range add/remove, peer-group
    // reassignment) belongs to the dynamic-neighbor executor family, and a
    // reassigned range cannot be applied to sessions accepted under the old
    // group anyway — so any record-level dynamic change keeps the impact out
    // of the reshape family. With records unchanged, a dynamic-range
    // `SessionReshape` impact is a pure peer-group field reshape, which the
    // executor commits by gracefully resetting the affected live dynamic
    // sessions (they re-accept under the committed config on reconnect).
    if diff.dynamic_neighbors_changed {
        return false;
    }
    if !diff
        .effective_neighbor_impact
        .iter()
        .all(|impact| impact.kind == EffectiveNeighborImpactKind::SessionReshape)
    {
        return false;
    }
    if diff.neighbors.changed.is_empty() {
        return true;
    }
    diff.neighbors.changed.iter().all(|neighbor| {
        neighbor.config_only()
            || diff
                .effective_neighbor_impact
                .iter()
                .any(|impact| !impact.is_dynamic_range && impact.key() == neighbor.key())
    })
}

/// A static add and its private catalog, or the inverse during a confirmed
/// undo. The section names alone do not prove ownership; the planner checks
/// the documents and the peer manager's membership before admitting the add.
pub(crate) fn neighbor_catalog_sections(sections: &[String], operation: &str) -> bool {
    let mut has_operation = false;
    let mut has_catalog = false;
    for section in sections.iter().map(String::as_str) {
        match section {
            TRANSACTION_PEER_GROUP_CATALOG_SECTION
            | TRANSACTION_POLICY_DEFINITIONS_SECTION
            | TRANSACTION_POLICY_NEIGHBOR_SETS_SECTION => has_catalog = true,
            s if s == operation => has_operation = true,
            s if rides_in_candidate_snapshot(s) => {}
            _ => return false,
        }
    }
    has_operation && has_catalog
}

impl ConfigTransactionSectionClassification {
    /// Leave every other refusal intact, including the mixed-family reason
    /// when a second check also failed.
    pub(crate) fn only_mixed_families(&self) -> bool {
        self.unsupported_sections == [TRANSACTION_MIXED_FAMILIES]
            && self.restart_required_sections.is_empty()
    }

    /// Whether a single-family executor cannot apply these sections together.
    pub(crate) fn is_mixed(&self) -> bool {
        (self.unsupported_sections.iter()).any(|section| {
            section == TRANSACTION_MIXED_FAMILIES || section == TRANSACTION_MIXED_IMPACT
        })
    }

    /// Let one generation apply a mix of neighbors, their peer groups, inline
    /// policy and own prefixes. FIB tables, dynamic ranges, BFD profiles and the `SRv6`
    /// VPN edge have owners outside a generation, so a mix with one of them
    /// stays refused, and so does every other refusal. Returns whether the mix
    /// is one that a generation applies.
    pub(crate) fn admit_generation(&mut self, diff: &ConfigDiff) -> bool {
        let together = self.supported_sections.iter().all(|section| {
            let section = section.as_str();
            TRANSACTION_CATALOG_SECTIONS.contains(&section)
                || TRANSACTION_NEXT_SESSION_SECTIONS.contains(&section)
                || matches!(
                    section,
                    TRANSACTION_NETWORKS_SECTION
                        | TRANSACTION_NEIGHBOR_ADD_SECTION
                        | TRANSACTION_NEIGHBOR_DELETE_SECTION
                        | TRANSACTION_NEIGHBOR_MODIFY_SECTION
                        | TRANSACTION_SESSION_RESHAPE_SECTION
                )
        });
        if !together || !self.is_mixed() {
            return false;
        }
        (self.unsupported_sections).retain(|section| {
            section != TRANSACTION_MIXED_FAMILIES && section != TRANSACTION_MIXED_IMPACT
        });
        // A mixed impact had no section of its own.
        for impact in &diff.effective_neighbor_impact {
            let section = if impact.kind.is_policy_chain() {
                TRANSACTION_POLICY_LIVE_IMPACT_SECTION
            } else {
                TRANSACTION_SESSION_RESHAPE_SECTION
            };
            if !(self.supported_sections.iter()).any(|known| known == section) {
                self.supported_sections.push(section.to_string());
            }
        }
        true
    }

    /// Check that the new neighbors use every addition, taking account of
    /// member overrides. The manager checks the running owners separately.
    pub(crate) fn new_neighbor_catalog(&self, diff: &ConfigDiff, candidate: &Config) -> bool {
        let policy = &diff.policy;
        if !self.only_mixed_families()
            || !neighbor_catalog_sections(
                &self.supported_sections,
                TRANSACTION_NEIGHBOR_ADD_SECTION,
            )
            || !diff.neighbors.changed.is_empty()
            || !diff.peer_groups.changed.is_empty()
            || !diff.peer_groups.removed.is_empty()
            || !policy.definitions_changed.is_empty()
            || !policy.definitions_removed.is_empty()
            || !policy.neighbor_sets_changed.is_empty()
            || !policy.neighbor_sets_removed.is_empty()
            || !policy.conditional_advertisements_changed.is_empty()
            || policy.route_flap_dampening_changed
        {
            return false;
        }
        let added: HashSet<_> = diff
            .neighbors
            .added
            .iter()
            .map(NeighborAddSummary::key)
            .collect();
        let mut groups = HashSet::new();
        let mut definitions = HashSet::new();
        let mut sets = HashSet::new();
        for peer in candidate
            .neighbors
            .iter()
            .filter(|peer| added.contains(&neighbor_key(peer)))
        {
            let group = peer.peer_group.as_ref().and_then(|name| {
                groups.insert(name);
                candidate.peer_groups.get(name)
            });
            definitions.extend(direct_policy_names(peer));
            sets.extend(inline_neighbor_sets(peer));
            if let Some(group) = group {
                if peer.import_policy_chain.is_empty() && peer.import_policy.is_empty() {
                    definitions.extend(&group.import_policy_chain);
                    sets.extend(
                        group
                            .import_policy
                            .iter()
                            .filter_map(|s| s.match_neighbor_set.as_ref()),
                    );
                }
                if peer.export_policy_chain.is_empty() && peer.export_policy.is_empty() {
                    definitions.extend(&group.export_policy_chain);
                    sets.extend(
                        group
                            .export_policy
                            .iter()
                            .filter_map(|s| s.match_neighbor_set.as_ref()),
                    );
                }
            }
        }
        for name in &policy.definitions_added {
            if !definitions.contains(name) {
                return false;
            }
            sets.extend(
                candidate.policy.definitions[name]
                    .statements
                    .iter()
                    .filter_map(|s| s.match_neighbor_set.as_ref()),
            );
        }
        diff.peer_groups
            .added
            .iter()
            .all(|name| groups.contains(name))
            && policy
                .neighbor_sets_added
                .iter()
                .all(|name| sets.contains(name))
    }
}

fn transaction_sections_are_one_family(sections: &[String]) -> bool {
    let mut has_fib = false;
    let mut has_dynamic = false;
    let mut has_static_neighbor = false;
    let mut has_catalog = false;
    let mut has_srv6 = false;
    let mut has_rider = false;
    for section in sections {
        match section.as_str() {
            TRANSACTION_FIB_SECTION => has_fib = true,
            TRANSACTION_DYNAMIC_SECTION => has_dynamic = true,
            TRANSACTION_NEIGHBOR_ADD_SECTION
            | TRANSACTION_NEIGHBOR_DELETE_SECTION
            | TRANSACTION_NEIGHBOR_MODIFY_SECTION => {
                has_static_neighbor = true;
            }
            section if TRANSACTION_CATALOG_SECTIONS.contains(&section) => has_catalog = true,
            section if TRANSACTION_SRV6_SECTIONS.contains(&section) => has_srv6 = true,
            section if rides_in_candidate_snapshot(section) => has_rider = true,
            _ => {
                // `TRANSACTION_SESSION_RESHAPE_SECTION` is a family-neutral
                // modifier: it can stem from catalog inheritance (peer-group
                // field edit) or from a direct static neighbor peer-group
                // reassignment, so the underlying changed section decides the
                // family. Unknown sections are ignored here and rejected later
                // by the apply-family dispatcher if they ever reach apply.
            }
        }
    }
    !(has_fib && has_rider)
        && u8::from(has_fib)
            + u8::from(has_dynamic)
            + u8::from(has_static_neighbor)
            + u8::from(has_catalog)
            + u8::from(has_srv6)
            <= 1
}

fn transaction_stages_full_candidate_snapshot(sections: &[String]) -> bool {
    sections
        .iter()
        .any(|section| section != TRANSACTION_FIB_SECTION)
}

/// Refuse a full candidate with unverified external policy inputs.
///
/// Every v1 executor except the targeted FIB path adopts the full
/// candidate snapshot. External policy bytes are neither staged nor
/// covered by the optimistic token, so accepting that snapshot could
/// make an unrelated neighbor/catalog mutation silently adopt policy
/// content that was never part of the transaction. A true no-op has no
/// supported family and remains a no-op; pure FIB substitutes only the
/// table set and is therefore safe with unchanged external inputs.
///
/// ADR-0130 narrows the fence to identity: when the config-transaction
/// plan path has captured the candidate's external sources and proven
/// them byte-identical to the accepted snapshot's manifest
/// (`VerifiedUnchanged`), the content the executor would adopt IS the
/// accepted content and the silent-adoption hazard cannot arise. Every
/// caller that does not verify — the gNMI Set bridge included — stays
/// `Unverified` and keeps the presence fence (#1370).
pub(crate) fn fence_external_policy_inputs(
    class: &mut ConfigTransactionSectionClassification,
    policy: &PolicyDiff,
) {
    if policy.external_inputs_present
        && policy.external_inputs_identity == ExternalInputsIdentity::Unverified
        && transaction_stages_full_candidate_snapshot(&class.supported_sections)
    {
        push_transaction_external_policy_inputs_reason(class);
    }
}

fn push_transaction_external_policy_inputs_reason(
    class: &mut ConfigTransactionSectionClassification,
) {
    if !class
        .unsupported_sections
        .iter()
        .any(|section| section == TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION)
    {
        class
            .unsupported_sections
            .push(TRANSACTION_EXTERNAL_POLICY_INPUTS_SECTION.to_string());
    }
}

/// JSON schema shared by `rustbgpd --diff --json` and the live runtime
/// config-diff API. The schema mirrors the human diff buckets:
/// reload-applied, restart-required, and informational.
pub fn config_diff_json_value(diff: &ConfigDiff) -> serde_json::Value {
    // A refused candidate applies nothing: keep the rejection reason but
    // report no applied neighbors/policy or their counts.
    let suppressed = diff.reload_refused();
    let ([added, changed, removed], (sessions, ranges)) = applied_counts(diff, suppressed);
    let rotation = diff.live_tcp_ao_rotation();
    let reload_applied = if suppressed {
        serde_json::json!({})
    } else {
        serde_json::json!({
            "neighbors": &diff.neighbors,
            "peer_groups": &diff.peer_groups,
            "peer_group_details": &diff.peer_group_details,
            "policy_definitions_added": &diff.policy.definitions_added,
            "policy_definitions_removed": &diff.policy.definitions_removed,
            "policy_definitions_changed": &diff.policy.definitions_changed,
            "neighbor_sets_added": &diff.policy.neighbor_sets_added,
            "neighbor_sets_removed": &diff.policy.neighbor_sets_removed,
            "neighbor_sets_changed": &diff.policy.neighbor_sets_changed,
            "import_chain_changed": diff.policy.import_chain_changed,
            "export_chain_changed": diff.policy.export_chain_changed,
            "conditional_advertisements_changed": &diff.policy.conditional_advertisements_changed,
            "route_flap_dampening_changed": diff.policy.route_flap_dampening_changed,
            "rpol_changed": diff.policy.rpol_changed,
            "interface_only_neighbors_changed": diff.interface_only_neighbors_changed,
            "datasets_changed": diff.policy.datasets_changed,
            "declared_datasets_count": diff.policy.declared_datasets_count,
            "honor_graceful_shutdown_changed": diff.honor_graceful_shutdown_changed,
            "honor_blackhole_changed": diff.honor_blackhole_changed,
            "neighbor_tcp_ao_changed": diff.static_ao_rotates(),
            "dynamic_neighbor_tcp_ao_changed": rotation && diff.dynamic_neighbor_tcp_ao_changed,
            "dynamic_neighbors_changed": diff.dynamic_neighbors_reload_applied_changed,
            "dynamic_neighbors_bfd_changed": diff.dynamic_range_bfd_changed,
            "bfd_profiles": &diff.bfd_profiles,
            "dynamic_neighbor_limit_changed": diff.dynamic_neighbor_limit_changed,
            "gnmi_dialout_changed": diff.gnmi_dialout_changed,
            "bmp_changed": diff.bmp_changed,
            "policy_explain_changed": diff.policy_explain_changed,
            "policy_reject_retention_changed": diff.policy_reject_retention_changed,
            "fib_tables_changed": diff.fib_tables_changed && !diff.fib_tables_requires_restart,
            "evpn_runtime_changed": diff.evpn_runtime_change_class.is_reload_applied(),
            "evpn_instances_changed": diff.evpn_runtime_change_class.is_reload_applied() && diff.evpn_instances_changed,
            "evpn_ip_vrfs_changed": diff.evpn_runtime_change_class.is_reload_applied() && diff.evpn_ip_vrfs_changed,
            "ethernet_segments_changed": diff.evpn_runtime_change_class.is_reload_applied() && diff.ethernet_segments_changed,
            "evpn_core_isolation_changed": diff.evpn_runtime_change_class.is_reload_applied() && diff.evpn_core_isolation_changed,
            "vrfs_changed": diff.srv6_runtime_change.vrfs.is_live() && diff.vrfs_changed,
            "srv6_changed": diff.srv6_runtime_change.srv6.is_live() && diff.srv6_changed,
            "srv6_locators_changed": diff.srv6_runtime_change.srv6_locators.is_live() && diff.srv6_locators_changed,
            "networks": &diff.networks,
            "effective_neighbor_impact": &diff.effective_neighbor_impact,
        })
    };
    let mut document = serde_json::json!({
        "has_actionable_changes": diff.has_actionable_changes(),
        "has_informational_changes": diff.has_informational_changes(),
        "has_any_changes": diff.has_any_changes(),
        "evpn_runtime_change_class": diff.evpn_runtime_change_class,
        "config_epoch": &diff.config_epoch,
        "ebgp_requires_policy": &diff.ebgp_requires_policy,
        "global_changes": &diff.global_changes,
        "summary": {
            "neighbors_added": added,
            "neighbors_changed": changed,
            "neighbors_removed": removed,
            "sessions_will_reset": sessions,
            "dynamic_ranges_with_resets": ranges,
            "restart_required": diff.has_restart_required_changes(),
            "declared_datasets_count": diff.policy.declared_datasets_count,
        },
        "reload_applied": reload_applied,
        "restart_required": {
            "global_changed": diff.global_changed,
            "config_epoch_changed": diff.config_epoch_changed,
            "ebgp_requires_policy_changed": diff.ebgp_requires_policy_changed,
            "rpki_changed": diff.rpki_changed,
            "mrt_changed": diff.mrt_changed,
            "evpn_instances_changed": diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_instances_changed,
            "evpn_ip_vrfs_changed": diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_ip_vrfs_changed,
            "ethernet_segments_changed": diff.evpn_runtime_change_class.is_restart_required() && diff.ethernet_segments_changed,
            "evpn_core_isolation_changed": diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_core_isolation_changed,
            "managed_netdevs_changed": diff.managed_netdevs_changed,
            "vrfs_changed": diff.srv6_runtime_change.vrfs.is_restart_required() && diff.vrfs_changed,
            "srv6_changed": diff.srv6_runtime_change.srv6.is_restart_required() && diff.srv6_changed,
            "srv6_locators_changed": diff.srv6_runtime_change.srv6_locators.is_restart_required() && diff.srv6_locators_changed,
            "security_grpc_changed": diff.security_grpc_changed,
            "inbound_admission_changed": diff.inbound_admission_changed,
            "flowspec_changed": diff.flowspec_changed,
            "fib_tables_requires_restart": diff.fib_tables_requires_restart,
            "apply_bum_enforcement_changed": diff.apply_bum_enforcement_changed,
            "blackhole_fib_discard_changed": diff.blackhole_fib_discard_changed,
            "neighbor_tcp_ao_changed": diff.static_ao_needs_restart(),
            "dynamic_neighbor_tcp_ao_changed": !rotation && diff.dynamic_neighbor_tcp_ao_changed,
            "tcp_mss_changed": diff.tcp_mss_changed,
            "unnumbered_changed": diff.unnumbered_changed,
            "bfd_changed": !diff.bfd_pending.is_empty(),
        },
        "sighup_reload": serde_json::to_value(&diff.sighup_route)
            .unwrap_or(serde_json::Value::Null),
        "informational": serde_json::Value::Object(serde_json::Map::new()),
    });
    add_diff_details(&mut document, diff);
    document
}

fn applied_counts(diff: &ConfigDiff, suppressed: bool) -> ([usize; 3], (usize, usize)) {
    if suppressed {
        ([0; 3], (0, 0))
    } else {
        (diff.neighbor_counts(), diff.reset_counts())
    }
}

fn add_diff_details(document: &mut serde_json::Value, diff: &ConfigDiff) {
    if let Some(files) = &diff.policy.files {
        document["policy_files"] = serde_json::json!(files);
        document["token_certificate_and_key_files"] = serde_json::json!("not compared");
    }
    if !diff.bfd_pending.is_empty() {
        document["restart_required"]["bfd_profiles"] = serde_json::json!(&diff.bfd_pending);
    }
    if diff.bfd_needs_another_reload() {
        document["reload_again"]["bfd_profiles"] = serde_json::json!(&diff.bfd_reload_again);
    }
    if diff.neighbor_tcp_ao_pinned {
        document["restart_required"]["neighbor_tcp_ao_held"] =
            serde_json::json!(&diff.neighbor_tcp_ao_held);
    }
    if !diff.managed_svd_binding_changes.is_empty() {
        document["restart_required"]["managed_svd_binding_changes"] =
            serde_json::json!(&diff.managed_svd_binding_changes);
    }
    if !diff.srv6_traffic_loss.is_empty() && !diff.reload_refused() {
        document["srv6_traffic_loss"] = serde_json::json!(&diff.srv6_traffic_loss);
    }
    document["rpki_changes"] = serde_json::json!(&diff.rpki_changes);
    document["bmp_changes"] = serde_json::json!(&diff.bmp_changes);
    document["mrt_changes"] = serde_json::json!(&diff.mrt_changes);
}

/// Text styling hooks for config-diff renderers.
///
/// The default style is intentionally plain so API and `rbgp`
/// clients never receive terminal escape codes. The daemon CLI can pass
/// colored markers without duplicating the section logic.
pub struct ConfigDiffTextStyle<'a> {
    pub reload_header: std::borrow::Cow<'a, str>,
    pub restart_header: std::borrow::Cow<'a, str>,
    pub add_marker: std::borrow::Cow<'a, str>,
    pub remove_marker: std::borrow::Cow<'a, str>,
    pub change_marker: std::borrow::Cow<'a, str>,
    pub restart_marker: std::borrow::Cow<'a, str>,
    pub no_changes: std::borrow::Cow<'a, str>,
}

impl Default for ConfigDiffTextStyle<'_> {
    fn default() -> Self {
        Self {
            reload_header: "Reload-applied changes:".into(),
            restart_header: "Restart-required changes:".into(),
            add_marker: "+".into(),
            remove_marker: "-".into(),
            change_marker: "~".into(),
            restart_marker: "!".into(),
            no_changes: "No changes.".into(),
        }
    }
}

/// Plain-text config diff for API/CLI clients that should not receive
/// terminal color escapes. Secret-bearing values remain redacted by
/// the underlying `ConfigDiff` change descriptions.
pub fn format_config_diff(diff: &ConfigDiff) -> String {
    format_config_diff_with_style(diff, &ConfigDiffTextStyle::default())
}

/// Shared config-diff text renderer used by `rustbgpd --diff` and the
/// live runtime config-diff API. Only markers/headings are styleable;
/// section ordering and field coverage live in one place to avoid drift.
#[expect(
    clippy::too_many_lines,
    reason = "plain renderer intentionally mirrors the human config-diff sections"
)]
pub fn format_config_diff_with_style(diff: &ConfigDiff, style: &ConfigDiffTextStyle<'_>) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let has_pg_changes = !diff.peer_groups.added.is_empty()
        || !diff.peer_groups.removed.is_empty()
        || !diff.peer_groups.changed.is_empty();
    let p = &diff.policy;
    let has_named_policy_changes = !p.definitions_added.is_empty()
        || !p.definitions_removed.is_empty()
        || !p.definitions_changed.is_empty()
        || !p.neighbor_sets_added.is_empty()
        || !p.neighbor_sets_removed.is_empty()
        || !p.neighbor_sets_changed.is_empty()
        || p.import_chain_changed
        || p.export_chain_changed
        || !p.conditional_advertisements_changed.is_empty()
        || p.route_flap_dampening_changed
        || p.rpol_changed
        || p.datasets_changed;

    if diff.has_reload_applied_changes() {
        let _ = writeln!(out, "{}\n", style.reload_header);
        let raw_neighbor_changes = !diff.neighbors.added.is_empty()
            || !diff.neighbors.removed.is_empty()
            || !diff.neighbors.changed.is_empty();
        if raw_neighbor_changes {
            out.push_str("  Neighbors:\n");
            for n in &diff.neighbors.added {
                let _ = writeln!(
                    out,
                    "    {} {} (AS {})",
                    style.add_marker,
                    scoped_neighbor_label(n.key()),
                    if n.remote_asn_mode == "external" {
                        "external".to_string()
                    } else {
                        n.remote_asn.to_string()
                    }
                );
            }
            for addr in &diff.neighbors.removed {
                let _ = writeln!(out, "    {} {addr}", style.remove_marker);
            }
            for n in &diff.neighbors.changed {
                let label = scoped_neighbor_label(n.key());
                let _ = writeln!(out, "    {} {label}:", style.change_marker);
                for change in &n.changes {
                    let _ = writeln!(out, "        {}", change.render());
                }
            }
            out.push('\n');
        }

        if has_pg_changes {
            out.push_str("  Peer groups:\n");
            for name in &diff.peer_groups.added {
                let _ = writeln!(out, "    {} {name}", style.add_marker);
            }
            for name in &diff.peer_groups.removed {
                let _ = writeln!(out, "    {} {name}", style.remove_marker);
            }
            for (name, details) in &diff.peer_group_details {
                let _ = writeln!(out, "    {} {name}:", style.change_marker);
                for change in details {
                    let _ = writeln!(out, "        {}", change.render());
                }
            }
            out.push('\n');
        }

        if has_named_policy_changes {
            out.push_str("  Policy:\n");
            for name in &p.definitions_added {
                let _ = writeln!(out, "    {} definition \"{name}\"", style.add_marker);
            }
            for name in &p.definitions_removed {
                let _ = writeln!(out, "    {} definition \"{name}\"", style.remove_marker);
            }
            for name in &p.definitions_changed {
                let _ = writeln!(out, "    {} definition \"{name}\"", style.change_marker);
            }
            for name in &p.neighbor_sets_added {
                let _ = writeln!(out, "    {} neighbor_set \"{name}\"", style.add_marker);
            }
            for name in &p.neighbor_sets_removed {
                let _ = writeln!(out, "    {} neighbor_set \"{name}\"", style.remove_marker);
            }
            for name in &p.neighbor_sets_changed {
                let _ = writeln!(out, "    {} neighbor_set \"{name}\"", style.change_marker);
            }
            if p.import_chain_changed {
                let _ = writeln!(out, "    {} import_chain", style.change_marker);
            }
            if p.export_chain_changed {
                let _ = writeln!(out, "    {} export_chain", style.change_marker);
            }
            if p.route_flap_dampening_changed {
                let _ = writeln!(
                    out,
                    "    {} route_flap_dampening (disabled-only schema)",
                    style.change_marker
                );
            }
            for name in &p.conditional_advertisements_changed {
                let _ = writeln!(
                    out,
                    "    {} conditional_advertisement \"{name}\"",
                    style.change_marker
                );
            }
            if p.rpol_changed {
                let _ = writeln!(
                    out,
                    "    {} rpol_files / rpol_roots / rpol_max_graph_bytes / require_passing_tests / .rpol graph",
                    style.change_marker
                );
            }
            if p.datasets_changed {
                let _ = writeln!(
                    out,
                    "    {} policy dataset bindings / paths",
                    style.change_marker
                );
            }
            out.push('\n');
        }

        if !diff.effective_neighbor_impact.is_empty() {
            out.push_str("  Effectively impacted neighbors (via inheritance):\n");
            for impact in &diff.effective_neighbor_impact {
                let _ = writeln!(
                    out,
                    "    {} {} [{}]:",
                    style.change_marker,
                    impact.label(),
                    impact.kind.as_str()
                );
                for reason in &impact.reasons {
                    let _ = writeln!(out, "        {reason}");
                }
            }
            out.push('\n');
        }

        let mut hot_applied_global_flags = Vec::new();
        if diff.honor_graceful_shutdown_changed {
            hot_applied_global_flags.push("honor_graceful_shutdown");
        }
        if diff.honor_blackhole_changed {
            hot_applied_global_flags.push("honor_blackhole");
        }
        if !hot_applied_global_flags.is_empty() {
            out.push_str("  Global hot-applied flags:\n");
            for flag in hot_applied_global_flags {
                let _ = writeln!(out, "    {} {flag}", style.change_marker);
            }
            out.push('\n');
        }
        if diff.fib_tables_changed && !diff.fib_tables_requires_restart {
            let _ = writeln!(
                out,
                "  {} [[fib_tables]] hot-applied to the running FIB reconciler",
                style.change_marker
            );
        }
        if diff.interface_only_neighbors_changed {
            let _ = writeln!(
                out,
                "  {} interface-only [[neighbors]] reconciled (added, removed or rebound)",
                style.change_marker
            );
        }
        if diff.live_tcp_ao_rotation() {
            for (changed, owner) in [
                (diff.static_ao_rotates(), "[[neighbors]]"),
                (
                    diff.dynamic_neighbor_tcp_ao_changed,
                    "[[dynamic_neighbors]]",
                ),
            ] {
                if changed {
                    let _ = writeln!(out, "  {} {owner}.tcp_ao rotation", style.change_marker);
                }
            }
        }
        if diff.dynamic_neighbors_reload_applied_changed {
            let _ = writeln!(
                out,
                "  {} [[dynamic_neighbors]] matcher rebuilt",
                style.change_marker
            );
        }
        for (marker, names) in [
            (&style.add_marker, &diff.bfd_profiles.added),
            (&style.change_marker, &diff.bfd_profiles.changed),
            (&style.remove_marker, &diff.bfd_profiles.removed),
        ] {
            for name in names {
                let _ = writeln!(out, "  {marker} [[bfd_profiles]] {name:?}");
            }
        }
        if diff.dynamic_range_bfd_changed {
            let _ = writeln!(
                out,
                "  {} [[dynamic_neighbors]] bfd applied to running sessions",
                style.change_marker
            );
        }
        if diff.dynamic_neighbor_limit_changed {
            let _ = writeln!(
                out,
                "  {} [global] dynamic_neighbor_limit updated",
                style.change_marker
            );
        }
        if diff.gnmi_dialout_changed {
            let _ = writeln!(
                out,
                "  {} [gnmi_dialout] targets reconciled (removed stop, added start, \
                 changed redial)",
                style.change_marker
            );
        }
        if diff.bmp_changed {
            let _ = writeln!(
                out,
                "  {} [bmp] collectors reconciled (unchanged keep their connection, changed restart)",
                style.change_marker
            );
            for change in &diff.bmp_changes {
                let _ = writeln!(out, "      {}", change.render());
            }
        }
        for (section, changed) in TRANSACTION_NEXT_SESSION_SECTIONS.into_iter().zip([
            diff.policy_explain_changed,
            diff.policy_reject_retention_changed,
        ]) {
            if changed {
                let _ = writeln!(
                    out,
                    "  {} {section} applies at each neighbor's next session",
                    style.change_marker
                );
            }
        }
        if let Some(steps) = diff.evpn_runtime_change_class.decomposed_steps() {
            let _ = writeln!(
                out,
                "  {} EVPN runtime model hot-applied through the ADR-0063 coordinator \
                 (decomposed: {steps} steps, one runtime generation each)",
                style.change_marker
            );
        } else if diff.evpn_runtime_change_class.is_reload_applied() {
            let _ = writeln!(
                out,
                "  {} EVPN runtime model hot-applied through the ADR-0063 coordinator",
                style.change_marker
            );
        }
        if diff.srv6_runtime_change.is_live() {
            let _ = writeln!(
                out,
                "  {} SRv6 VPN-edge changes hot-applied ({})",
                style.change_marker,
                diff.srv6_runtime_change.reload_sections().join(", ")
            );
        }
        for (marker, prefixes) in [
            (&style.add_marker, &diff.networks.added),
            (&style.change_marker, &diff.networks.changed),
            (&style.remove_marker, &diff.networks.removed),
        ] {
            for prefix in prefixes {
                let _ = writeln!(out, "  {marker} {TRANSACTION_NETWORKS_SECTION} {prefix}");
            }
        }
        for line in &diff.srv6_traffic_loss {
            let _ = writeln!(out, "  {} {line}", style.change_marker);
        }
    }

    let mut restart_sections = Vec::new();
    if diff.global_changed {
        restart_sections.push("[global]");
    }
    if diff.config_epoch_changed {
        restart_sections.push("config_epoch");
    }
    if diff.ebgp_requires_policy_changed {
        restart_sections
            .push("[global].ebgp_requires_policy (RFC 8212 enforcement mode; running value stays at the startup value)");
    }
    if diff.rpki_changed {
        restart_sections.push("[rpki]");
    }
    if diff.mrt_changed {
        restart_sections.push("[mrt]");
    }
    if diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_instances_changed {
        restart_sections.push("[[evpn_instances]]");
    }
    if diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_ip_vrfs_changed {
        restart_sections.push("[[evpn_ip_vrfs]]");
    }
    if diff.evpn_runtime_change_class.is_restart_required() && diff.ethernet_segments_changed {
        restart_sections.push("[[ethernet_segments]]");
    }
    if diff.evpn_runtime_change_class.is_restart_required() && diff.evpn_core_isolation_changed {
        restart_sections.push("[evpn_core_isolation]");
    }
    if diff.managed_netdevs_changed {
        restart_sections.push("[managed_netdevs]");
    }
    if diff.srv6_runtime_change.vrfs.is_restart_required() {
        restart_sections.push("[[vrfs]]");
    }
    if diff.srv6_runtime_change.srv6.is_restart_required() {
        restart_sections.push("[srv6]");
    }
    if diff.srv6_runtime_change.srv6_locators.is_restart_required() {
        restart_sections.push("[[srv6_locators]]");
    }
    if diff.security_grpc_changed {
        restart_sections.push("[security.grpc]");
    }
    if diff.flowspec_changed {
        restart_sections.push("[flowspec]");
    }
    if diff.inbound_admission_changed {
        restart_sections.push("[inbound_admission]");
    }
    if diff.fib_tables_requires_restart {
        restart_sections.push("[[fib_tables]] (start FIB from an empty config)");
    }
    if diff.apply_bum_enforcement_changed {
        restart_sections.push("apply_bum_enforcement");
    }
    if diff.blackhole_fib_discard_changed {
        restart_sections.push("BLACKHOLE FIB discard");
    }
    if diff.static_ao_needs_restart() {
        restart_sections.push("[[neighbors]].tcp_ao");
    }
    if diff.dynamic_neighbor_tcp_ao_changed && !diff.live_tcp_ao_rotation() {
        restart_sections.push("[[dynamic_neighbors]].tcp_ao");
    }
    if diff.tcp_mss_changed {
        restart_sections.push("[[neighbors]] / [peer_groups.*].tcp_mss");
    }
    if diff.unnumbered_changed {
        restart_sections.push("[global.unnumbered]");
    }
    if !diff.bfd_pending.is_empty() {
        restart_sections.push("[[bfd_profiles]]");
    }
    if !restart_sections.is_empty() {
        let _ = writeln!(out, "{}", style.restart_header);
        if diff.config_epoch_changed || diff.ebgp_requires_policy_changed {
            write_rfc8212_tuple_changes(&mut out, diff);
        }
        for section in &restart_sections {
            let _ = writeln!(out, "  {} {section} changed", style.restart_marker);
            if *section == TRANSACTION_BFD_PROFILES_SECTION {
                let _ = writeln!(out, "      {}", bfd_profile_message(&diff.bfd_pending));
            }
            if *section == "[[neighbors]].tcp_ao" && diff.neighbor_tcp_ao_pinned {
                let _ = writeln!(
                    out,
                    "      {}",
                    tcp_ao_pin_message(&diff.neighbor_tcp_ao_held)
                );
            }
            if *section == "[[evpn_instances]]" {
                for change in &diff.managed_svd_binding_changes {
                    let _ = writeln!(out, "      {change}");
                }
            }
            if diff.evpn_actor_missing
                && matches!(*section, "[[evpn_instances]]" | "[[evpn_ip_vrfs]]")
            {
                out.push_str(
                    "      the first L2VNI, the first advertise_svi_mac and the first IP-VRF \
                     need a restart; without an L2VNI, remove IP-VRFs one per reload\n",
                );
            }
            let fields: &[FieldChange] = match *section {
                "[global]" => &diff.global_changes,
                "[rpki]" => &diff.rpki_changes,
                "[mrt]" => &diff.mrt_changes,
                _ => &[],
            };
            for change in fields {
                let _ = writeln!(out, "      {}", change.render());
            }
        }
        out.push('\n');
    }

    if diff.bfd_needs_another_reload() {
        let _ = writeln!(
            out,
            "{}\n",
            bfd_reload_again_message(&diff.bfd_reload_again)
        );
    }

    let tuple_spelled_out = diff.config_epoch.is_some() || diff.ebgp_requires_policy.is_some();
    if tuple_spelled_out && !diff.config_epoch_changed && !diff.ebgp_requires_policy_changed {
        out.push_str("Informational (effective values unchanged, nothing to apply):\n");
        write_rfc8212_tuple_changes(&mut out, diff);
        out.push('\n');
    }

    // Beside changes that a transaction applies, a rejection by SIGHUP would
    // read as the verdict on them.
    let sighup_would_reject = matches!(diff.sighup_route, SighupReloadRoute::Rejected { .. });
    if diff.reload_refused() || (diff.has_reload_applied_changes() && !sighup_would_reject) {
        let _ = writeln!(
            out,
            "SIGHUP reload route: {}\n",
            diff.sighup_route.describe()
        );
    }
    if let Some(files) = &p.files {
        for path in &files.rpol_files {
            let _ = writeln!(out, "rpol file: {path:?}");
        }
        for change in &files.datasets {
            let _ = writeln!(
                out,
                "dataset {:?} ({:?}): {} added, {} removed",
                change.name, change.path, change.added, change.removed
            );
        }
        out.push_str("token, certificate and key files: not compared\n");
    } else if p.declared_datasets_count > 0 {
        let _ = writeln!(
            out,
            "datasets: contents not compared ({} declared); a reload re-reads them",
            diff.policy.declared_datasets_count
        );
    }
    if diff.has_any_changes() {
        let _ = writeln!(out, "{}", plan_summary_line(diff));
    } else if p.files.is_some() || p.declared_datasets_count == 0 {
        let _ = writeln!(out, "{}", style.no_changes);
    }
    out
}

fn format_epoch_raw(value: Option<ConfigEpoch>) -> String {
    value.map_or_else(
        || "<omitted>".to_string(),
        |epoch| epoch.value().to_string(),
    )
}

fn format_policy_raw(value: Option<bool>) -> String {
    value.map_or_else(|| "<omitted>".to_string(), |enabled| enabled.to_string())
}

const fn format_epoch_source(source: ConfigEpochSource) -> &'static str {
    match source {
        ConfigEpochSource::Omitted => "omitted",
        ConfigEpochSource::Explicit => "explicit",
    }
}

const fn format_policy_source(source: Rfc8212PolicySource) -> &'static str {
    match source {
        Rfc8212PolicySource::LegacyOmission => "legacy_omission",
        Rfc8212PolicySource::ExplicitFalse => "explicit_false",
        Rfc8212PolicySource::ExplicitTrue => "explicit_true",
        Rfc8212PolicySource::Epoch2Default => "epoch_2_default",
    }
}

fn write_rfc8212_tuple_changes(out: &mut String, diff: &ConfigDiff) {
    use std::fmt::Write as _;

    if let Some(change) = diff.config_epoch {
        let _ = writeln!(
            out,
            "config_epoch: raw={} effective={} source={} -> raw={} effective={} source={}",
            format_epoch_raw(change.before.raw),
            change.before.effective.value(),
            format_epoch_source(change.before.source),
            format_epoch_raw(change.after.raw),
            change.after.effective.value(),
            format_epoch_source(change.after.source),
        );
    }
    if let Some(change) = diff.ebgp_requires_policy {
        let _ = writeln!(
            out,
            "[global].ebgp_requires_policy: raw={} effective={} source={} -> raw={} effective={} source={}",
            format_policy_raw(change.before.raw),
            change.before.effective,
            format_policy_source(change.before.source),
            format_policy_raw(change.after.raw),
            change.after.effective,
            format_policy_source(change.after.source),
        );
    }
}

/// Render the exact tuple transition that accompanies an otherwise supported
/// transaction.
pub(crate) fn format_rfc8212_transaction_materialization(diff: &ConfigDiff) -> String {
    let mut out = String::from("Also written to the config file, with unchanged values:\n");
    write_rfc8212_tuple_changes(&mut out, diff);
    out.push_str("Route behavior is unchanged.\n");
    out
}

/// Compare two configurations as the library target can: without the reload
/// planner, no TCP-AO edit is assumed to be an ordered live rotation, so each
/// is reported under the startup pin. Daemon call sites that can run the
/// planner use [`diff_config_with`] and pass it.
pub fn diff_config(old: &Config, new: &Config) -> ConfigDiff {
    diff_config_with(old, new, |_, _| false)
}

/// Compare two full configurations and return a structured diff, with a
/// caller-supplied TCP-AO live-rotation eligibility check.
pub fn diff_config_with(
    old: &Config,
    new: &Config,
    live_rotation: impl Fn(&Config, &Config) -> bool,
) -> ConfigDiff {
    diff_config_running(old, new, EvpnActors::of(old), live_rotation)
}

/// [`diff_config_with`] for a running daemon, whose EVPN actors come from its
/// startup config and not from `old`.
#[expect(
    clippy::too_many_lines,
    reason = "one flag computation per config section, kept together with the struct literal"
)]
pub fn diff_config_running(
    old: &Config,
    new: &Config,
    evpn_actors: EvpnActors,
    live_rotation: impl Fn(&Config, &Config) -> bool,
) -> ConfigDiff {
    let new = keep_running_form(new, old);
    let new = new.as_ref();
    let old_rfc8212 = old.rfc8212_posture();
    let new_rfc8212 = new.rfc8212_posture();
    let old_epoch = Rfc8212EpochState {
        raw: old_rfc8212.config_epoch_raw,
        effective: old_rfc8212.config_epoch_effective,
        source: old_rfc8212.config_epoch_source,
    };
    let new_epoch = Rfc8212EpochState {
        raw: new_rfc8212.config_epoch_raw,
        effective: new_rfc8212.config_epoch_effective,
        source: new_rfc8212.config_epoch_source,
    };
    let old_policy = Rfc8212PolicyState {
        raw: old_rfc8212.policy_raw,
        effective: old_rfc8212.policy_effective,
        source: old_rfc8212.policy_source,
    };
    let new_policy = Rfc8212PolicyState {
        raw: new_rfc8212.policy_raw,
        effective: new_rfc8212.policy_effective,
        source: new_rfc8212.policy_source,
    };
    let config_epoch = (old_epoch != new_epoch).then_some(Rfc8212EpochChange {
        before: old_epoch,
        after: new_epoch,
    });
    let ebgp_requires_policy = (old_policy != new_policy).then_some(Rfc8212PolicyChange {
        before: old_policy,
        after: new_policy,
    });
    let neighbor_tcp_ao_changed = neighbor_tcp_ao_restart_required_changed(old, new);
    let dynamic_neighbor_tcp_ao_changed =
        dynamic_neighbor_tcp_ao_restart_required_changed(old, new);
    // Build the post-pin candidate SIGHUP executes, in the reload's pin order.
    // The raw candidate stays the source for restart-required reporting. A
    // successfully committed ordered live rotation is the one TCP-AO shape
    // SIGHUP does not pin; share that eligibility check so `--diff` routes and
    // reports the edit instead of a startup pin.
    // The planner sees the candidate after the tcp_mss pins, so a protected
    // neighbor that they keep is no longer added or removed.
    let mut reload_new = new.clone();
    pin_unreconciled_daemon_runtime_fields(&mut reload_new, old);
    let srv6_runtime_change = pin_srv6_runtime_fields(&mut reload_new, old);
    // `tcp_mss_changed` keeps the raw difference.
    pin_reload_tcp_mss(&mut reload_new, old);
    let tcp_ao_live_rotation = live_rotation(old, &reload_new);
    let tcp_mss_changed = tcp_mss_restart_required_changed(old, new);
    let static_ao_held_by_mss = tcp_ao_live_rotation
        && tcp_mss_changed
        && neighbor_tcp_ao_changed
        && neighbor_tcp_ao_restart_required_changed(new, &reload_new);
    let mut dynamic_reload_new = new.clone();
    if !tcp_ao_live_rotation {
        // `dynamic_pin_error` below reports a refusal.
        let _ = pin_dynamic_tcp_ao_startup_only(&mut dynamic_reload_new, old);
    }
    let dynamic_neighbors_reload_applied_changed =
        dynamic_ranges_changed_apart_from_bfd(old, &dynamic_reload_new);
    let (bfd_profiles, bfd_held) = BfdProfileDiff::project(old, &mut reload_new);
    let bfd_changed = !bfd_profiles.is_empty();
    let bfd_members_changed = bfd_member_attachments_changed(old, new);
    let neighbor_tcp_ao_held = if tcp_ao_live_rotation {
        Vec::new()
    } else {
        pin_tcp_ao_startup_only_runtime(&mut reload_new, old).held
    };
    // The dynamic pass also applies to the validated candidate: SIGHUP pins it
    // before validation, so a removed protected range cannot make a new
    // plaintext neighbor inside it validate here but fail on reload.
    let dynamic_pin_error = if tcp_ao_live_rotation {
        None
    } else {
        pin_dynamic_tcp_ao_startup_only(&mut reload_new, old).err()
    };
    let managed_svd_binding_changes = managed_svd_binding_changes(old, new);
    let mut evpn_runtime_change_class = if managed_svd_binding_changes.is_empty() {
        // With the pinned ASN, from which a reload derives route targets.
        classify_evpn_runtime_change(old, &reload_new)
    } else {
        EvpnRuntimeChangeClass::RestartRequired
    };
    let evpn_actor_missing = managed_svd_binding_changes.is_empty()
        && evpn_actors.missing_for(evpn_runtime_change_class, old, &reload_new);
    if evpn_actor_missing {
        evpn_runtime_change_class = EvpnRuntimeChangeClass::RestartRequired;
    }
    if evpn_runtime_change_class.is_restart_required() {
        copy_evpn_runtime_fields(&mut reload_new, old);
    }
    pin_managed_netdevs(&mut reload_new, old);
    // After the pins above, which can keep a neighbor or a range.
    let (bfd_pending, bfd_reload_again) = split_held_bfd_profiles(bfd_held, &reload_new);
    // Callers load `new` with full validation and no pin above changes a
    // credential field of a neighbor, so the credential files are not read
    // again: the peer manager compares on its own task, which must not wait
    // for a file system.
    let reload_validation_error = dynamic_pin_error
        .or_else(|| {
            reload_new
                .validate_structure()
                .err()
                .map(|e| pinned_config_error(&e))
        })
        .or_else(|| fib_table_handoff_error(&reload_new, old));
    let neighbor_diff = diff_neighbors(&old.neighbors, &reload_new.neighbors);

    let old_map: HashMap<NeighborKey<'_>, &Neighbor> =
        old.neighbors.iter().map(|n| (neighbor_key(n), n)).collect();

    // diff_neighbors deliberately ignores keyring-only edits. A live
    // rotation keeps the same owners, so compare their post-pin keys.
    let static_ao_rotation = tcp_ao_live_rotation
        && neighbor_tcp_ao_changed
        && (!static_ao_held_by_mss
            || reload_new.neighbors.iter().any(|peer| {
                old_map
                    .get(&neighbor_key(peer))
                    .is_some_and(|old| old.tcp_ao != peer.tcp_ao)
            }));

    let mut neighbors = NeighborDiffSummary {
        added: neighbor_diff
            .added
            .iter()
            .map(|n| NeighborAddSummary {
                address: n.address.clone(),
                interface: n.interface.clone(),
                vrf: n.vrf_name().map(str::to_owned),
                remote_asn: n.remote_asn.resolve(reload_new.global.asn),
                remote_asn_mode: n.remote_asn.mode(),
            })
            .collect(),
        removed: neighbor_diff
            .removed
            .iter()
            .map(ToString::to_string)
            .collect(),
        changed: neighbor_diff
            .changed
            .iter()
            .filter_map(|n| {
                old_map.get(&neighbor_key(n)).map(|old_n| {
                    let changes = describe_neighbor_changes(old_n, n);
                    NeighborChangeSummary {
                        address: n.address.clone(),
                        interface: n.interface.clone(),
                        vrf: n.vrf_name().map(str::to_owned),
                        config_only: false,
                        resets_session: changes.iter().any(FieldChange::resets_session),
                        changes,
                    }
                })
            })
            .collect(),
    };

    let peer_groups = diff_peer_groups(&old.peer_groups, &reload_new.peer_groups);
    let peer_group_details = peer_groups
        .changed
        .iter()
        .filter_map(|name| {
            let old_pg = old.peer_groups.get(name)?;
            let new_pg = reload_new.peer_groups.get(name)?;
            let mut changes = describe_peer_group_changes(old_pg, new_pg);
            if peer_group_local_address_preserves_source(old, old_pg, new_pg) {
                downgrade_same_source_local_address_changes(&mut changes);
            }
            if changes.is_empty() {
                None
            } else {
                Some((name.clone(), changes))
            }
        })
        .collect();

    let policy = diff_policy(&old.policy, &reload_new.policy);
    // A candidate loaded on its own holds its own dataset handles. A reload
    // binds the running ones, so compare the chains it would run.
    for running in old.policy.dataset_bindings.handles() {
        let bindings = &mut reload_new.policy.dataset_bindings;
        if (bindings.get(running.name())).is_some_and(|next| next.kind() == running.kind()) {
            bindings.insert(Arc::clone(running));
        }
    }
    let effective_neighbor_impact = compute_effective_neighbor_impact(
        old,
        &reload_new,
        &peer_groups,
        &policy,
        &mut neighbors.changed,
    );
    let blackhole_fib_discard_changed = old.global.install_blackhole_discard
        != new.global.install_blackhole_discard
        || old.global.allow_blackhole_broad_prefixes != new.global.allow_blackhole_broad_prefixes
        || old.global.blackhole_discard_max_active != new.global.blackhole_discard_max_active
        || old.global.blackhole_discard_install_rate_per_minute
            != new.global.blackhole_discard_install_rate_per_minute
        || old.global.blackhole_discard_install_burst != new.global.blackhole_discard_install_burst
        || ((old.global.install_blackhole_discard || new.global.install_blackhole_discard)
            && old.global.honor_blackhole != new.global.honor_blackhole);
    let (listener_inbound_auth_changed, listener_auth_roster_changed) = match (
        listener_inbound_auth_inventory(old),
        listener_inbound_auth_inventory(&reload_new),
    ) {
        (Ok(old_inventory), Ok(new_inventory)) => (
            listener_inbound_auth_edited(&old_inventory, &new_inventory),
            listener_inbound_auth_bearing(&old_inventory)
                != listener_inbound_auth_bearing(&new_inventory),
        ),
        _ => (false, false),
    };
    let mut global_changes = global_restart_required_changes(&old.global, &new.global);
    // RFC 4456: with no explicit `cluster_id`, enabling the first RR client
    // derives a new identity, but the RIB's reflection mode is fixed at
    // startup. Name only the enabling direction; removing clients is not a
    // restart event.
    if old.global.cluster_id.is_none()
        && new.global.cluster_id.is_none()
        && old.cluster_id().is_none()
        && new.cluster_id().is_some()
    {
        global_changes.push(derived_cluster_id_change());
    }
    let srv6_changed = srv6_sections_changed(old, new);
    let rpki_changes = rpki_restart_required_changes(old.rpki.as_ref(), new.rpki.as_ref());
    let bmp_changes = bmp_reload_changes(old.bmp.as_ref(), new.bmp.as_ref());
    let mrt_changes = mrt_restart_required_changes(old.mrt.as_ref(), new.mrt.as_ref());
    let srv6_traffic_loss = if reload_validation_error.is_none() {
        srv6_traffic_loss_lines_for_configs(old, &reload_new)
    } else {
        Vec::new()
    };
    let mut diff = ConfigDiff {
        neighbors,
        effective_neighbor_impact,
        peer_groups,
        peer_group_details,
        policy,
        honor_graceful_shutdown_changed: old.global.honor_graceful_shutdown
            != new.global.honor_graceful_shutdown,
        honor_blackhole_changed: old.global.honor_blackhole != reload_new.global.honor_blackhole,
        global_changed: !global_changes.is_empty(),
        global_changes,
        neighbor_tcp_ao_pinned: !neighbor_tcp_ao_held.is_empty(),
        neighbor_tcp_ao_held,
        tcp_ao_live_rotation,
        static_ao_held_by_mss,
        static_ao_rotation,
        reload_validation_error,
        config_epoch_changed: old_epoch.effective != new_epoch.effective,
        config_epoch,
        ebgp_requires_policy_changed: old_policy.effective != new_policy.effective,
        ebgp_requires_policy,
        rpki_changed: !rpki_changes.is_empty(),
        rpki_changes,
        bmp_changed: !bmp_changes.is_empty(),
        bmp_changes,
        gnmi_dialout_changed: old.gnmi_dialout != new.gnmi_dialout,
        mrt_changed: !mrt_changes.is_empty(),
        mrt_changes,
        evpn_instances_changed: evpn_instances_changed(old, new),
        evpn_ip_vrfs_changed: evpn_ip_vrfs_changed(old, new),
        ethernet_segments_changed: old.ethernet_segments != new.ethernet_segments,
        evpn_core_isolation_changed: old.evpn_core_isolation != new.evpn_core_isolation,
        evpn_actor_missing,
        managed_netdevs_changed: old.managed_netdevs != new.managed_netdevs,
        vrfs_changed: srv6_changed[0],
        srv6_changed: srv6_changed[1],
        srv6_locators_changed: srv6_changed[2],
        srv6_runtime_change,
        networks: networks::diff_networks(old, new),
        srv6_traffic_loss,
        security_grpc_changed: old.security != new.security,
        inbound_admission_changed: old.inbound_admission != new.inbound_admission,
        flowspec_changed: old.flowspec != new.flowspec,
        fib_tables_changed: fib_tables_changed(old, new),
        fib_tables_requires_restart: old.global_fib_tables().is_empty()
            && !reload_new.global_fib_tables().is_empty(),
        fib_policy_order: fib_policy_reload_order(old, new),
        dynamic_neighbors_changed: old.dynamic_neighbors != new.dynamic_neighbors,
        dynamic_neighbors_reload_applied_changed,
        dynamic_neighbor_limit_changed: old.global.dynamic_neighbor_limit
            != new.global.dynamic_neighbor_limit,
        dynamic_neighbor_tcp_ao_changed,
        apply_bum_enforcement_changed: old.apply_bum_enforcement != new.apply_bum_enforcement,
        blackhole_fib_discard_changed,
        neighbor_tcp_ao_changed,
        tcp_mss_changed,
        interface_only_neighbors_changed: interface_only_neighbors_changed(old, &reload_new),
        interface_only_rebinds: interface_only_rebinds(old, &reload_new),
        interface_only_counts: interface_only_counts(old, &reload_new),
        unnumbered_changed: unnumbered_settings_changed(old, new),
        bfd_changed,
        bfd_profiles,
        bfd_pending,
        bfd_reload_again,
        bfd_members_changed,
        bfd_members_reload_applied_changed: if tcp_mss_changed
            || (!tcp_ao_live_rotation
                && (neighbor_tcp_ao_changed || dynamic_neighbor_tcp_ao_changed))
        {
            bfd_member_attachments_changed(old, &reload_new)
        } else {
            bfd_members_changed
        },
        dynamic_range_bfd_member_changed: dynamic_range_bfd_added(old, new)
            || dynamic_range_bfd_added(new, old),
        dynamic_range_bfd_changed: dynamic_range_bfd_changed(old, new),
        policy_explain_changed: old.policy.explain != new.policy.explain,
        policy_reject_retention_changed: old.policy.reject_retention != new.policy.reject_retention,
        evpn_runtime_change_class,
        managed_svd_binding_changes,
        listener_inbound_auth_changed,
        sighup_route: SighupReloadRoute::Generation,
        applied_by_transaction: false,
        listener_auth_roster_changed,
    };
    diff.set_tcp_ao_impact();
    diff.sighup_route = match &diff.reload_validation_error {
        Some(error) => SighupReloadRoute::Rejected {
            reasons: vec![format!("reload.validate: {error}")],
        },
        None => reject_unappliable_sequential_reload(
            classify_sighup_reload(SighupReloadFamilies::from_diff(&diff)),
            old,
            &reload_new,
        )
        .naming_bfd_profiles(&diff.bfd_profiles)
        .naming_fib_policies(&diff.fib_policy_order),
    };
    if matches!(diff.sighup_route, SighupReloadRoute::Sequential { .. }) {
        for change in &mut diff.neighbors.changed {
            change.resets_session = change.changes.iter().any(FieldChange::resets_session);
        }
        expect_sequential_group_resets(&mut diff, old, &reload_new);
    } else if matches!(diff.sighup_route, SighupReloadRoute::Generation) {
        // A hot edit (e.g. description) can accompany explicit defaults.
        // The generation planner found no change to any reset-only knob.
        for neighbor in &mut diff.neighbors.changed {
            if !neighbor.resets_session {
                for field in &mut neighbor.changes {
                    if field.resets_session() {
                        field.impact = Some(ConfigFieldImpact::ConfigOnly);
                        field.annotation = Some("configuration only");
                    }
                }
            }
        }
    }
    diff
}

/// The sequential route rebuilds affected members of a non-hot group edit,
/// before it reaches their own edits.
fn expect_sequential_group_resets(diff: &mut ConfigDiff, old: &Config, new: &Config) {
    let mut comparison = NeighborComparison::default();
    let old_by_key: HashMap<_, _> = old.neighbors.iter().map(|n| (neighbor_key(n), n)).collect();
    for change in &mut diff.neighbors.changed {
        let member = old_by_key[&change.key()];
        change.resets_session |= member.peer_group.as_ref().is_some_and(|name| {
            diff.peer_groups.changed.binary_search(name).is_ok()
                && !peer_group_change_hot_applicable_in(
                    old,
                    &old.peer_groups[name],
                    &new.peer_groups[name],
                )
                && !comparison.unchanged(old, member, new, member)
        });
        if change.config_only && change.resets_session {
            for field in &mut change.changes {
                field.impact = Some(ConfigFieldImpact::SessionReset);
                field.annotation = Some("session reset: group applies before member override");
            }
        }
    }
    let groups: HashMap<_, _> = (old.neighbors.iter())
        .map(|neighbor| (neighbor_key(neighbor), neighbor.peer_group.as_ref()))
        .collect();
    let changed = &diff.peer_groups.changed;
    for impact in &mut diff.effective_neighbor_impact {
        let key = impact.key();
        if let Some(Some(name)) = groups.get(&key)
            && changed.binary_search(name).is_ok()
        {
            impact.resets_session = !peer_group_change_hot_applicable_in(
                old,
                &old.peer_groups[*name],
                &new.peer_groups[*name],
            );
        }
    }
}

/// ADR-0140 core isolation is part of the EVPN runtime commit.
pub(crate) fn copy_evpn_runtime_fields(target: &mut Config, source: &Config) {
    target.evpn_instances.clone_from(&source.evpn_instances);
    target.evpn_ip_vrfs.clone_from(&source.evpn_ip_vrfs);
    target
        .ethernet_segments
        .clone_from(&source.ethernet_segments);
    target
        .evpn_core_isolation
        .clone_from(&source.evpn_core_isolation);
}

/// Adopt the post-pin `SRv6` runtime projection. `source` must already have had
/// [`pin_srv6_runtime_fields`] applied so retained restart fields stay at the
/// running values.
pub(crate) fn copy_srv6_runtime_fields(target: &mut Config, source: &Config) {
    vrf::copy_vrfs(target, source, true);
    target.srv6.clone_from(&source.srv6);
    target.srv6_locators.clone_from(&source.srv6_locators);
}

/// Managed devices remain owned by the startup inventory across reloads.
pub(crate) fn pin_managed_netdevs(candidate: &mut Config, running: &Config) -> bool {
    if candidate.managed_netdevs == running.managed_netdevs {
        return false;
    }
    candidate
        .managed_netdevs
        .clone_from(&running.managed_netdevs);
    true
}

/// Compare both projections on the *running* SVDs. The candidate may rename
/// or omit a device, but cannot change which bridges the kernel worker owns.
pub(crate) fn managed_svd_binding_changes(live: &Config, candidate: &Config) -> Vec<String> {
    let mut changes = Vec::new();
    if live.managed_netdevs.svd_vxlans.is_empty() || !evpn_instances_changed(live, candidate) {
        return changes;
    }
    for svd in &live.managed_netdevs.svd_vxlans {
        let bindings =
            |config: &Config| validation::svd_binding_rows(config, svd).collect::<BTreeSet<_>>();
        let old = bindings(live);
        let new = bindings(candidate);
        for (action, rows) in [
            ("remove", old.difference(&new)),
            ("add", new.difference(&old)),
        ] {
            for (vlan, vni) in rows {
                changes.push(format!(
                    "managed SVD {} ({}): {action} VLAN {vlan} -> VNI {vni}",
                    svd.name, svd.bridge
                ));
            }
        }
    }
    changes
}

fn same_rows<T: PartialEq, K: Ord>(old: &[T], new: &[T], key: impl Fn(&T) -> K) -> bool {
    if old.len() != new.len() {
        return false;
    }
    let mut old_sorted: Vec<&T> = old.iter().collect();
    let mut new_sorted: Vec<&T> = new.iter().collect();
    old_sorted.sort_by_cached_key(|row| key(*row));
    new_sorted.sort_by_cached_key(|row| key(*row));
    old_sorted == new_sorted
}

/// The order that works for table policies that only one of the two configs
/// has: a table can name only a policy that is already loaded.
pub(crate) fn fib_policy_reload_order(old: &Config, new: &Config) -> Vec<String> {
    let missing = |tables: &Config, catalog: &Config| -> std::collections::BTreeSet<String> {
        (tables.fib_tables.iter())
            .filter_map(|table| table.policy.clone())
            .filter(|name| !catalog.policy.rpol.policies.contains_key(name.as_str()))
            .collect()
    };
    let added = missing(new, old)
        .into_iter()
        .map(|name| format!("load policy {name:?} first, then name it in [[fib_tables]]"));
    let removed = missing(old, new)
        .into_iter()
        .map(|name| format!("take policy {name:?} out of [[fib_tables]] first, then remove it"));
    added.chain(removed).collect()
}

/// Whether the `[[fib_tables]]` rows differ. Their order means nothing.
pub(crate) fn fib_tables_changed(old: &Config, new: &Config) -> bool {
    !same_rows(&old.global_fib_tables(), &new.global_fib_tables(), |row| {
        (row.table_id, row.metric, row.name.clone())
    })
}

/// Whether the `[[evpn_instances]]` rows differ. Their order means nothing.
pub(crate) fn evpn_instances_changed(old: &Config, new: &Config) -> bool {
    !same_rows(&old.evpn_instances, &new.evpn_instances, |row| {
        (row.vni, row.rd.clone())
    })
}

/// Whether the `[[evpn_ip_vrfs]]` rows differ. Their order means nothing.
pub(crate) fn evpn_ip_vrfs_changed(old: &Config, new: &Config) -> bool {
    !same_rows(&old.evpn_ip_vrfs, &new.evpn_ip_vrfs, |row| {
        (row.vni, row.name.clone())
    })
}

pub(crate) fn evpn_runtime_config_changed(old: &Config, new: &Config) -> bool {
    evpn_instances_changed(old, new)
        || evpn_ip_vrfs_changed(old, new)
        || old.ethernet_segments != new.ethernet_segments
        || old.evpn_core_isolation != new.evpn_core_isolation
}

pub(crate) fn classify_evpn_runtime_change(old: &Config, new: &Config) -> EvpnRuntimeChangeClass {
    if !evpn_runtime_config_changed(old, new) {
        return EvpnRuntimeChangeClass::Unchanged;
    }
    let esis = AutoLacpEsis::assume_ready(old, new);
    let Ok(current) = evpn_runtime_model_from_config(old, &esis) else {
        return EvpnRuntimeChangeClass::RestartRequired;
    };
    let Ok(candidate) = evpn_runtime_candidate_from_config(new, &esis) else {
        return EvpnRuntimeChangeClass::RestartRequired;
    };
    let plan = current.plan_candidate(&candidate);
    // ADR-0085 binding-only edits remain reload-applied when the typed domain
    // plan is a no-op so SIGHUP republishes the binding snapshot. Every
    // supported primitive plan is classified by the shared domain policy.
    if plan.is_noop() || validate_supported_plan_shape(&current, &candidate, &plan).is_ok() {
        EvpnRuntimeChangeClass::ReloadApplied
    } else if let Ok(steps) =
        crate::evpn_plan_decomposer::decompose_evpn_runtime_candidate(&current, &candidate, &plan)
    {
        // #268: a mixed shape the coordinator dispatch rejects may still
        // converge on SIGHUP as an ordered sequence of primitive steps,
        // each committing its own runtime generation.
        EvpnRuntimeChangeClass::ReloadAppliedDecomposed { steps: steps.len() }
    } else {
        EvpnRuntimeChangeClass::RestartRequired
    }
}

fn evpn_runtime_model_from_config(
    config: &Config,
    esis: &AutoLacpEsis,
) -> Result<EvpnRuntimeModel, ConfigError> {
    let instances = config.resolve_evpn_instances()?;
    let ip_vrfs = config.resolve_evpn_ip_vrfs()?;
    let ethernet_segments = config.resolve_ethernet_segments_with(esis)?;
    Ok(EvpnRuntimeModel::startup(
        instances,
        ip_vrfs,
        ethernet_segments,
    ))
}

fn evpn_runtime_candidate_from_config(
    config: &Config,
    esis: &AutoLacpEsis,
) -> Result<EvpnRuntimeCandidate, ConfigError> {
    Ok(EvpnRuntimeCandidate::new(
        config.resolve_evpn_instances()?,
        config.resolve_evpn_ip_vrfs()?,
        config.resolve_ethernet_segments_with(esis)?,
    ))
}

/// Effective BFD config for a neighbor: its own `bfd`, else its peer-group's.
fn neighbor_effective_bfd<'a>(neighbor: &'a Neighbor, config: &'a Config) -> Option<&'a BfdConfig> {
    let resolved = member_bfd(config, neighbor);
    // A disabled block (`enabled = false`) runs no session, so it is not part of
    // the effective set — this is how a neighbor overrides an inherited
    // peer-group block to turn BFD off.
    resolved.filter(|bfd| bfd.enabled)
}

fn member_bfd<'a>(config: &'a Config, neighbor: &'a Neighbor) -> Option<&'a BfdConfig> {
    neighbor.bfd.as_ref().or_else(|| {
        config
            .peer_groups
            .get(neighbor.peer_group.as_deref()?)?
            .bfd
            .as_ref()
    })
}

/// Compare attachment intent across addressed and interface-only neighbors,
/// including unused groups and disabled overrides. Add/remove and group
/// reassignment must also be rejected by transactions, whose field summaries
/// alone cannot expose inherited BFD changes.
pub(crate) fn bfd_member_attachments_changed(old: &Config, new: &Config) -> bool {
    let groups = |config: &Config| -> BTreeMap<_, _> {
        config
            .peer_groups
            .iter()
            .filter_map(|(name, group)| group.bfd.clone().map(|bfd| (name.clone(), bfd)))
            .collect()
    };
    let members = |config: &Config| -> BTreeMap<_, _> {
        config
            .neighbors
            .all()
            .filter_map(|neighbor| {
                let bfd = member_bfd(config, neighbor)?;
                Some((neighbor.identity(), (neighbor.bfd.clone(), bfd.clone())))
            })
            .collect()
    };
    groups(old) != groups(new)
        || members(old) != members(new)
        || dynamic_range_bfd_changed(old, new)
}

/// Whether a range present in both configs changed its `bfd`. That edit
/// registers, replaces or removes its running sessions' BFD sessions, so it
/// settles with the generation like any member change. Adding a range only
/// needs its socket family open before the first accept, and removing one
/// leaves its sessions running until they end: both stay on the sequential
/// route ([`dynamic_range_bfd_added`]).
pub(crate) fn dynamic_range_bfd_changed(old: &Config, new: &Config) -> bool {
    let new = dynamic_range_bfd(new);
    dynamic_range_bfd(old)
        .iter()
        .any(|(key, bfd)| new.get(key).is_some_and(|next| next != bfd))
}

/// Whether `new` adds a range, absent from `old`, that runs BFD.
pub(crate) fn dynamic_range_bfd_added(old: &Config, new: &Config) -> bool {
    let old = dynamic_range_bfd(old);
    dynamic_range_bfd(new)
        .iter()
        .any(|(key, bfd)| bfd.as_ref().is_some_and(|bfd| bfd.enabled) && !old.contains_key(key))
}

type DynamicRangeKey = (Option<(IpAddr, u8)>, String);

fn dynamic_range_bfd(config: &Config) -> BTreeMap<DynamicRangeKey, Option<BfdConfig>> {
    config
        .dynamic_neighbors
        .iter()
        .map(|range| {
            (
                (
                    effective_prefix_str(&range.prefix),
                    range.peer_group.clone(),
                ),
                range.bfd.clone(),
            )
        })
        .collect()
}

/// Whether the `[[dynamic_neighbors]]` records changed apart from their
/// `bfd`, which [`bfd_member_attachments_changed`] classifies.
pub(crate) fn dynamic_ranges_changed_apart_from_bfd(old: &Config, new: &Config) -> bool {
    let without_bfd = |config: &Config| {
        config
            .dynamic_neighbors
            .iter()
            .map(|range| DynamicNeighborConfig {
                bfd: None,
                ..range.clone()
            })
            .collect::<Vec<_>>()
    };
    without_bfd(old) != without_bfd(new)
}

/// Owned [`neighbor_key`].
pub(crate) type StaticNeighborKey = (String, Option<String>, Option<Arc<str>>);

fn static_tcp_mss(neighbor: &Neighbor, groups: &HashMap<String, PeerGroupConfig>) -> Option<u16> {
    neighbor
        .tcp_mss
        .or_else(|| groups.get(neighbor.peer_group.as_ref()?)?.tcp_mss)
}

fn effective_static_neighbor_tcp_mss(config: &Config) -> BTreeMap<StaticNeighborKey, u16> {
    config
        .neighbors
        .iter()
        .filter_map(|neighbor| {
            let tcp_mss = static_tcp_mss(neighbor, &config.peer_groups)?;
            Some((neighbor.identity(), tcp_mss))
        })
        .collect()
}

fn configured_peer_group_tcp_mss(config: &Config) -> BTreeMap<String, u16> {
    config
        .peer_groups
        .iter()
        .filter_map(|(name, group)| group.tcp_mss.map(|tcp_mss| (name.clone(), tcp_mss)))
        .collect()
}

pub(crate) fn tcp_mss_restart_required_changed(old: &Config, new: &Config) -> bool {
    static_tcp_mss_changed(old, new) || unnumbered::interface_only_tcp_mss_changed(old, new)
}

/// The startup-owned clamps of static neighbors and peer groups.
fn static_tcp_mss_changed(old: &Config, new: &Config) -> bool {
    effective_static_neighbor_tcp_mss(old) != effective_static_neighbor_tcp_mss(new)
        || configured_peer_group_tcp_mss(old) != configured_peer_group_tcp_mss(new)
}

/// Pin startup-only TCP MSS state to the live snapshot while preserving
/// unrelated neighbor and peer-group edits. Existing static neighbors keep
/// their effective clamp and peer-group source, new clamped neighbors are held
/// back, and removed clamped neighbors remain until restart. Peer-group clamp
/// additions, changes, and removals are pinned independently, including groups
/// that currently have no static members.
pub(crate) fn pin_tcp_mss_startup_only_runtime(new_config: &mut Config, current: &Config) -> bool {
    // Interface-only neighbors are pinned by `pin_interface_only_tcp_mss`.
    if !static_tcp_mss_changed(current, new_config) {
        return false;
    }

    let live_effective = effective_static_neighbor_tcp_mss(current);
    let candidate_effective = effective_static_neighbor_tcp_mss(new_config);

    for (name, group) in &mut new_config.peer_groups {
        group.tcp_mss = current
            .peer_groups
            .get(name)
            .and_then(|group| group.tcp_mss);
    }
    for (name, group) in &current.peer_groups {
        if group.tcp_mss.is_some() && !new_config.peer_groups.contains_key(name) {
            new_config.peer_groups.insert(name.clone(), group.clone());
        }
    }

    let current_by_key: BTreeMap<StaticNeighborKey, &Neighbor> = current
        .neighbors
        .iter()
        .map(|neighbor| (neighbor.identity(), neighbor))
        .collect();
    let mut pinned_peer_groups = BTreeSet::new();
    let restored_groups = &new_config.peer_groups;
    new_config.neighbors.retain_mut(|neighbor| {
        let key = neighbor.identity();
        // Moving to another group with the same clamp can lose it when
        // that group's restart-only setting is pinned above.
        let running = live_effective.get(&key).copied();
        if running == candidate_effective.get(&key).copied()
            && running == static_tcp_mss(neighbor, restored_groups)
        {
            return true;
        }
        if let Some(live) = current_by_key.get(&key) {
            neighbor.tcp_mss = live.tcp_mss;
            neighbor.peer_group.clone_from(&live.peer_group);
            pinned_peer_groups.extend(live.peer_group.iter().cloned());
            true
        } else {
            false
        }
    });

    let mut new_keys: HashSet<StaticNeighborKey> = new_config
        .neighbors
        .iter()
        .map(Neighbor::identity)
        .collect();
    for (startup_index, neighbor) in current.neighbors.iter().enumerate() {
        let key = neighbor.identity();
        if live_effective.contains_key(&key) && new_keys.insert(key) {
            pinned_peer_groups.extend(neighbor.peer_group.iter().cloned());
            let index = startup_index.min(new_config.neighbors.len());
            new_config.neighbors.insert(index, neighbor.clone());
        }
    }
    for name in pinned_peer_groups {
        if let Some(group) = current.peer_groups.get(&name) {
            new_config
                .peer_groups
                .entry(name)
                .or_insert_with(|| group.clone());
        }
    }
    true
}

/// Keep daemon-wide, startup-owned state honest across SIGHUP.
///
/// These fields have no live reconciler. Advancing any of them in the runtime
/// snapshot would make later consumers (notably a runtime-added peer resolved
/// from that snapshot) observe an identity or subsystem configuration that the
/// running daemon never adopted. Fields with dedicated pinning or hot-apply
/// paths remain owned by those paths below.
pub(crate) fn pin_unreconciled_daemon_runtime_fields(new_config: &mut Config, current: &Config) {
    new_config.global.asn = current.global.asn;
    new_config
        .global
        .router_id
        .clone_from(&current.global.router_id);
    new_config.global.listen_port = current.global.listen_port;
    new_config
        .global
        .listen_addresses
        .clone_from(&current.global.listen_addresses);
    new_config
        .global
        .cluster_id
        .clone_from(&current.global.cluster_id);
    new_config.global.worker_threads = current.global.worker_threads;
    new_config.global.multipath_relax = current.global.multipath_relax;
    new_config.global.link_bandwidth_weighted = current.global.link_bandwidth_weighted;
    new_config.global.fast_external_failover = current.global.fast_external_failover;
    new_config.global.warm_cache_checkpoint_on_shutdown =
        current.global.warm_cache_checkpoint_on_shutdown;
    new_config.global.max_as_path_length = current.global.max_as_path_length;
    new_config
        .global
        .gr_eor_replay_owners
        .clone_from(&current.global.gr_eor_replay_owners);
    new_config
        .global
        .runtime_state_dir
        .clone_from(&current.global.runtime_state_dir);
    new_config
        .global
        .telemetry
        .prometheus_addr
        .clone_from(&current.global.telemetry.prometheus_addr);
    new_config.global.telemetry.log_format = current.global.telemetry.log_format;
    new_config.global.telemetry.dataplane_readiness = current.global.telemetry.dataplane_readiness;
    new_config.flowspec = current.flowspec;
    new_config.rpki.clone_from(&current.rpki);
    new_config.mrt.clone_from(&current.mrt);
    // ADR-0142: the discovery actor takes its RA template and timing when it
    // starts. Interface-only neighbors themselves apply live.
    new_config
        .global
        .unnumbered
        .clone_from(&current.global.unnumbered);
    // `[global.next_hop_tracking]` is read once at startup. Pinning before
    // validation keeps the running watch lists, and rejects a mixed SIGHUP
    // that pairs them with an incompatible role.
    new_config
        .global
        .next_hop_tracking
        .clone_from(&current.global.next_hop_tracking);
    // The listeners and their roles are checked against each other, so they
    // stay together.
    let live = &current.global.telemetry;
    let telemetry = &mut new_config.global.telemetry;
    telemetry.grpc_tcp.clone_from(&live.grpc_tcp);
    telemetry.grpc_uds.clone_from(&live.grpc_uds);
    new_config.security.clone_from(&current.security);
    new_config
        .inbound_admission
        .clone_from(&current.inbound_admission);
    new_config.apply_bum_enforcement = current.apply_bum_enforcement;
    // `honor_blackhole` is live, except where it starts or stops the discard
    // reconciler.
    if current.global.install_blackhole_discard || new_config.global.install_blackhole_discard {
        new_config.global.honor_blackhole = current.global.honor_blackhole;
    }
    new_config.global.install_blackhole_discard = current.global.install_blackhole_discard;
    new_config.global.allow_blackhole_broad_prefixes =
        current.global.allow_blackhole_broad_prefixes;
    new_config.global.blackhole_discard_max_active = current.global.blackhole_discard_max_active;
    new_config.global.blackhole_discard_install_rate_per_minute =
        current.global.blackhole_discard_install_rate_per_minute;
    new_config.global.blackhole_discard_install_burst =
        current.global.blackhole_discard_install_burst;
    pin_rfc8212_posture_startup_only(new_config, current);
}

/// Why a file that is valid by itself is refused: a setting that waits for a
/// restart keeps its running value, and the rest of the file conflicts with it.
pub(crate) fn pinned_config_error(error: &ConfigError) -> String {
    format!(
        "{error}. This edit conflicts with the running value of a setting that waits for a \
         restart: change both with a restart"
    )
}

/// Why a reload cannot give a kernel table of the running `[[fib_tables]]` to
/// an IP-VRF. It changes EVPN first and the FIB near its end, so both would
/// write to the table, and they would stay so if a step in between fails. An
/// IP-VRF that already runs on the table does not wait for the FIB.
pub(crate) fn fib_table_handoff_error(new: &Config, running: &Config) -> Option<String> {
    new.evpn_ip_vrfs
        .iter()
        .find_map(|vrf| {
            let table = (running.fib_tables.iter()).find(|table| table.table_id == vrf.table_id)?;
            let runs = |row: &EvpnIpVrfConfig| row.name == vrf.name && row.table_id == vrf.table_id;
            if running.evpn_ip_vrfs.iter().any(runs) {
                return None;
            }
            Some(format!(
                "evpn_ip_vrfs[{}]: the running [[fib_tables]] entry {:?} still uses table_id {}. \
             Move or remove that entry in one reload and add the IP-VRF in the next one",
                vrf.name, table.name, vrf.table_id
            ))
        })
        .or_else(|| srv6_table_handoff_error(new, running))
}

/// `SRv6` releases its rows asynchronously. Do not reuse a table in either
/// direction until the old owner has drained.
fn srv6_table_handoff_error(new: &Config, running: &Config) -> Option<String> {
    fn owners(c: &Config) -> impl Iterator<Item = (u32, (&'static str, &str))> {
        c.fib_tables
            .iter()
            .filter(|v| v.vrf.is_none())
            .map(|v| (v.table_id, ("fib_tables", v.name.as_str())))
            .chain(
                c.evpn_ip_vrfs
                    .iter()
                    .map(|v| (v.table_id, ("evpn_ip_vrfs", v.name.as_str()))),
            )
            .chain(
                c.vrfs
                    .iter()
                    .map(|v| (v.table_id, ("vrfs", v.name.as_str()))),
            )
    }
    if new.vrfs.is_empty() && running.vrfs.is_empty() {
        return None;
    }
    // An independent EVPN RPC can leave both a running FIB and a different
    // IP-VRF on one table. Do not overwrite either entry in the inventory.
    let held: HashMap<_, _> = owners(running)
        .map(|(id, (section, name))| ((id, section), name))
        .collect();
    owners(new).find_map(|(id, (section, name))| {
        if held.get(&(id, section)) == Some(&name) {
            return None;
        }
        let (owner, prior) = ["fib_tables", "evpn_ip_vrfs", "vrfs"]
            .into_iter()
            .filter(|o| *o != section && (*o == "vrfs" || section == "vrfs"))
            .find_map(|o| held.get(&(id, o)).map(|prior| (o, prior)))?;
        Some(format!(
            "{section}[{name}]: the running [[{owner}]] entry {prior:?} still uses table_id {id}. \
             Move or remove that entry in one reload and add the new owner after cleanup"
        ))
    })
}

#[derive(Debug, Default, serde::Serialize)]
pub(crate) struct BfdProfileDiff {
    added: Vec<String>,
    changed: Vec<String>,
    removed: Vec<String>,
}

pub(crate) type BfdProfileUsers = BTreeMap<String, Vec<String>>;

/// What `pending_restart_required_fields` of a reload's record lists for a
/// profile edit that only needs the next reload.
pub(crate) const BFD_PROFILES_RELOAD_AGAIN: &str = "[[bfd_profiles]] (reload again, no restart)";

fn bfd_profile_list(users: &BfdProfileUsers) -> String {
    let profiles: Vec<_> = (users.iter())
        .map(|(name, peers)| format!("{name:?} used by {}", peers.join(", ")))
        .collect();
    profiles.join("; ")
}

pub(crate) fn bfd_profile_message(users: &BfdProfileUsers) -> String {
    format!(
        "BFD profiles requiring a restart: {}",
        bfd_profile_list(users)
    )
}

pub(crate) fn bfd_reload_again_message(users: &BfdProfileUsers) -> String {
    format!(
        "BFD profiles in use until this reload: {}. Reload again to apply their edits; no \
         restart is needed",
        bfd_profile_list(users)
    )
}

/// The configured users of each profile that `named` selects.
fn bfd_profile_users(config: &Config, named: impl Fn(&str) -> bool) -> BfdProfileUsers {
    let mut users = BfdProfileUsers::new();
    let mut add = |bfd: Option<&BfdConfig>, user: &dyn Fn() -> String| {
        if let Some(bfd) = bfd.filter(|bfd| named(&bfd.profile)) {
            users.entry(bfd.profile.clone()).or_default().push(user());
        }
    };
    for neighbor in config.neighbors.all() {
        add(member_bfd(config, neighbor), &|| {
            format!("neighbor {}", neighbor.label())
        });
    }
    for (name, group) in &config.peer_groups {
        add(group.bfd.as_ref(), &|| format!("peer group {name:?}"));
    }
    for range in &config.dynamic_neighbors {
        add(range.bfd.as_ref(), &|| format!("range {}", range.prefix));
    }
    for peers in users.values_mut() {
        peers.sort_unstable();
    }
    users
}

/// Split the profiles that a reload holds: those that `next`, the config it
/// runs, still uses wait for a restart. The next reload edits the others.
pub(crate) fn split_held_bfd_profiles(
    held: BfdProfileUsers,
    next: &Config,
) -> (BfdProfileUsers, BfdProfileUsers) {
    let used = bfd_profile_users(next, |name| held.contains_key(name));
    (held.into_iter()).partition(|(name, _)| used.contains_key(name))
}

impl BfdProfileDiff {
    /// Project the file onto the running catalog before combined validation.
    /// Only the unpinned delta can require a new generation.
    pub(crate) fn project(old: &Config, new: &mut Config) -> (Self, BfdProfileUsers) {
        let mut diff = Self::between(old, new);
        let held = diff.users(old);
        if !held.is_empty() {
            let mut restore: BTreeMap<_, _> = old
                .bfd_profiles
                .iter()
                .filter(|p| held.contains_key(&p.name))
                .map(|p| (p.name.as_str(), p))
                .collect();
            for profile in &mut new.bfd_profiles {
                if let Some(prior) = restore.remove(profile.name.as_str()) {
                    profile.clone_from(prior);
                }
            }
            new.bfd_profiles.extend(restore.into_values().cloned());
            diff.changed.retain(|name| !held.contains_key(name));
            diff.removed.retain(|name| !held.contains_key(name));
        }
        (diff, held)
    }

    pub(crate) fn between(old: &Config, new: &Config) -> Self {
        fn by_name(config: &Config) -> BTreeMap<&str, &BfdProfileConfig> {
            config
                .bfd_profiles
                .iter()
                .map(|p| (p.name.as_str(), p))
                .collect()
        }
        if old.bfd_profiles == new.bfd_profiles {
            return Self::default();
        }
        let old = by_name(old);
        let new = by_name(new);
        let mut diff = Self::default();
        for (name, profile) in &new {
            match old.get(name) {
                None => diff.added.push(profile.name.clone()),
                Some(prior) if prior != profile => diff.changed.push(profile.name.clone()),
                _ => {}
            }
        }
        for (name, profile) in old {
            if !new.contains_key(name) {
                diff.removed.push(profile.name.clone());
            }
        }
        diff
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }

    /// Check the running references, even if the candidate also detaches them.
    pub(crate) fn users(&self, running: &Config) -> BfdProfileUsers {
        if self.changed.is_empty() && self.removed.is_empty() {
            return BfdProfileUsers::new();
        }
        bfd_profile_users(running, |name| {
            [&self.changed, &self.removed]
                .iter()
                .any(|names| names.binary_search_by(|n| n.as_str().cmp(name)).is_ok())
        })
    }
}

/// Pin the full RFC 8212 epoch/raw/source/effective tuple to the live snapshot.
/// ADR-0112/0119 make this posture restart-required: policy resolution consults
/// it every time a peer's effective chains are recomputed, so an unpinned
/// SIGHUP could change behavior or erase source intent. A reload still reports
/// the on-disk candidate through `ConfigDiff`; the running snapshot keeps the
/// startup tuple until restart.
///
/// Returns whether the candidate carries a restart-required posture change to
/// report: a different effective epoch or boolean. A candidate that writes the
/// same effective values differently is no change. The daemon itself writes
/// both explicitly on any durable mutation, while an operator's own copy may
/// still omit them. The running tuple is retained either way.
pub(crate) fn pin_rfc8212_posture_startup_only(new_config: &mut Config, current: &Config) -> bool {
    let report = rfc8212_posture_requires_restart(new_config, current);
    new_config.config_epoch = current.config_epoch;
    new_config.global.ebgp_requires_policy = current.global.ebgp_requires_policy;
    report
}

/// Compare the effective tuple before other startup pins can restore its
/// fields. An omitted value counts with the meaning this version gives it, so
/// a file cannot change the running values by leaving one out.
pub(crate) fn rfc8212_posture_requires_restart(desired: &Config, current: &Config) -> bool {
    let live = current.rfc8212_posture();
    let candidate = desired.rfc8212_posture();
    candidate.config_epoch_effective != live.config_epoch_effective
        || candidate.policy_effective != live.policy_effective
}

fn neighbor_tcp_ao_restart_required_changed(old: &Config, new: &Config) -> bool {
    let old_by_key: HashMap<NeighborKey<'_>, &Neighbor> =
        old.neighbors.iter().map(|n| (neighbor_key(n), n)).collect();
    let new_by_key: HashMap<NeighborKey<'_>, &Neighbor> =
        new.neighbors.iter().map(|n| (neighbor_key(n), n)).collect();

    for new_neighbor in &new.neighbors {
        match old_by_key.get(&neighbor_key(new_neighbor)) {
            Some(old_neighbor) if old_neighbor.tcp_ao != new_neighbor.tcp_ao => return true,
            None if new_neighbor.tcp_ao.is_some() => return true,
            _ => {}
        }
    }

    old.neighbors.iter().any(|old_neighbor| {
        old_neighbor.tcp_ao.is_some() && !new_by_key.contains_key(&neighbor_key(old_neighbor))
    })
}

fn dynamic_neighbor_tcp_ao_restart_required_changed(old: &Config, new: &Config) -> bool {
    !protected_dynamic_ranges_equal(old, new)
}

fn protected_dynamic_ranges_equal(old: &Config, new: &Config) -> bool {
    let mut old_protected: Vec<_> = old
        .dynamic_neighbors
        .iter()
        .filter(|range| range.tcp_ao.is_some())
        .collect();
    let mut new_protected: Vec<_> = new
        .dynamic_neighbors
        .iter()
        .filter(|range| range.tcp_ao.is_some())
        .collect();
    old_protected.sort_unstable_by(|left, right| protected_dynamic_range_cmp(left, right));
    new_protected.sort_unstable_by(|left, right| protected_dynamic_range_cmp(left, right));
    old_protected.len() == new_protected.len()
        && old_protected
            .iter()
            .zip(new_protected)
            .all(|(old, new)| protected_dynamic_range_cmp(old, new).is_eq())
}

/// Order protected ranges by the startup-owned identity only: the effective
/// prefix and the keyring. Every other range field (description, peer group,
/// remote ASN, bfd) applies through its own reload path, so an edit to one is
/// not a held TCP-AO change.
fn protected_dynamic_range_cmp(
    left: &DynamicNeighborConfig,
    right: &DynamicNeighborConfig,
) -> std::cmp::Ordering {
    let left_ao = left.tcp_ao.as_ref().expect("protected range");
    let right_ao = right.tcp_ao.as_ref().expect("protected range");
    effective_prefix_str(&left.prefix)
        .cmp(&effective_prefix_str(&right.prefix))
        .then_with(|| left_ao.cmp(right_ao))
}

/// Pin dynamic TCP-AO listener state to the startup snapshot while preserving
/// disjoint unprotected range edits that the live matcher can safely apply.
pub(crate) fn pin_dynamic_tcp_ao_startup_only(
    new_config: &mut Config,
    current: &Config,
) -> Result<usize, String> {
    if protected_dynamic_ranges_equal(current, new_config) {
        return Ok(0);
    }

    let mut current_by_prefix = BTreeMap::new();
    let mut new_by_prefix = BTreeMap::new();
    for range in &new_config.dynamic_neighbors {
        if let Some(ao) = &range.tcp_ao
            && let Some(prefix) = effective_prefix_str(&range.prefix)
        {
            new_by_prefix.insert(prefix, ao);
        }
    }
    // An existing plaintext owner keeps its matcher entry while its first
    // keyring waits for restart.
    let mut protected = Vec::new();
    let mut first_keys = Vec::new();
    for live in &current.dynamic_neighbors {
        let Some(prefix) = effective_prefix_str(&live.prefix) else {
            continue;
        };
        if live.tcp_ao.is_some() {
            protected.push(prefix);
        } else if !new_by_prefix.contains_key(&prefix) {
            continue;
        } else {
            first_keys.push((prefix, &live.prefix));
        }
        current_by_prefix.insert(prefix, live);
    }
    refuse_md5_loss_under_first_keys(new_config, current, &first_keys)?;
    let affected_ranges = current_by_prefix
        .iter()
        .filter(|(prefix, live)| live.tcp_ao.as_ref() != new_by_prefix.get(*prefix).copied())
        .count()
        + new_by_prefix
            .keys()
            .filter(|prefix| !current_by_prefix.contains_key(*prefix))
            .count();

    new_config.dynamic_neighbors.retain_mut(|range| {
        let Some(prefix) = effective_prefix_str(&range.prefix) else {
            return true;
        };
        // A matching owner keeps its live keyring (including absence) and
        // the candidate's other fields. A new protected owner must wait.
        if let Some(live) = current_by_prefix.remove(&prefix) {
            range.tcp_ao.clone_from(&live.tcp_ao);
            return true;
        }
        range.tcp_ao.is_none()
            && !protected
                .iter()
                .any(|old| dynamic_prefixes_intersect(prefix, *old))
    });
    for (index, live) in current.dynamic_neighbors.iter().enumerate() {
        if live.tcp_ao.is_some()
            && let Some(prefix) = effective_prefix_str(&live.prefix)
            && current_by_prefix.contains_key(&prefix)
        {
            new_config
                .dynamic_neighbors
                .insert(index.min(new_config.dynamic_neighbors.len()), live.clone());
        }
    }
    Ok(affected_ranges)
}

/// Refuse to keep a range without its first keyring if an address in it would
/// lose TCP MD5: the range itself has MD5, or a range or static neighbor in it
/// has MD5 and leaves in the same edit. The candidate cannot carry MD5 there
/// beside TCP-AO, and the old group or its password may already be gone.
fn refuse_md5_loss_under_first_keys(
    new_config: &Config,
    current: &Config,
    first_keys: &[((IpAddr, u8), &String)],
) -> Result<(), String> {
    if first_keys.is_empty() {
        return Ok(());
    }
    let kept: HashSet<_> = new_config.neighbors.iter().map(neighbor_key).collect();
    let group_has_md5 = |name: &String| {
        (current.peer_groups.get(name)).is_some_and(|group| group.md5_password.is_some())
    };
    let ranges = (current.dynamic_neighbors.iter())
        .filter(|range| range.tcp_ao.is_none() && group_has_md5(&range.peer_group))
        .filter_map(|range| effective_prefix_str(&range.prefix));
    let hosts = (current.neighbors.iter())
        .filter(|neighbor| {
            neighbor.vrf.is_none()
                && (neighbor.md5_password.is_some()
                    || neighbor.peer_group.as_ref().is_some_and(group_has_md5))
                && !kept.contains(&neighbor_key(neighbor))
        })
        .filter_map(|neighbor| {
            let address = neighbor.address.parse::<IpAddr>().ok()?;
            Some((address, if address.is_ipv4() { 32 } else { 128 }))
        });
    for owner in ranges.chain(hosts) {
        if let Some((_, range)) =
            (first_keys.iter()).find(|(prefix, _)| dynamic_prefixes_intersect(*prefix, owner))
        {
            return Err(format!(
                "dynamic range {range}: changing {}/{} from TCP MD5 to TCP-AO requires a restart",
                owner.0, owner.1
            ));
        }
    }
    Ok(())
}

/// Return whether two validated effective IP prefixes cover any common address.
///
/// Shared by config validation, reload pinning, and runtime dynamic-range CRUD
/// so TCP-AO authentication boundaries use one intersection definition.
pub(crate) fn dynamic_prefixes_intersect(left: (IpAddr, u8), right: (IpAddr, u8)) -> bool {
    let min_len = left.1.min(right.1);
    effective_prefix(left.0, min_len).0 == effective_prefix(right.0, min_len).0
}

#[derive(Default)]
pub(crate) struct TcpAoPins {
    pub(crate) neighbors: usize,
    pub(crate) held: Vec<String>,
}

pub(crate) fn tcp_ao_pin_message(held: &[String]) -> String {
    format!("Held until restart: {}", held.join(", "))
}

/// Pin TCP-AO runtime state to the live startup snapshot.
///
/// A reload that keeps a live TCP-AO neighbor but hot-applies its inherited
/// dependencies can synthesize an invalid runtime shape, for example old
/// TCP-AO plus newly-inherited TCP MD5, or an old route-reflector client under
/// a newly edited local ASN. When any TCP-AO neighbor is pinned, pin the
/// neighbor's authentication boundary and the peer-group/policy dependency
/// graph with it. Restart-required `[global]` fields are pinned by the reload's
/// own earlier and later steps; hot-applied fields keep the candidate value.
pub(crate) fn pin_tcp_ao_startup_only_runtime(
    new_config: &mut Config,
    current: &Config,
) -> TcpAoPins {
    let current_by_key: HashMap<_, _> = current
        .neighbors
        .iter()
        .map(|neighbor| (neighbor_key(neighbor), neighbor))
        .collect();
    let new_neighbors = &mut new_config.neighbors;
    let before_len = new_neighbors.len();
    new_neighbors.retain(|neighbor| {
        neighbor.tcp_ao.is_none() || current_by_key.contains_key(&neighbor_key(neighbor))
    });
    let mut pinned = before_len - new_neighbors.len();
    let mut retained = Vec::new();
    let mut fields = BTreeSet::new();
    for (index, neighbor) in new_neighbors.iter_mut().enumerate() {
        if let Some(&current_neighbor) = current_by_key.get(&neighbor_key(neighbor))
            && current_neighbor.tcp_ao != neighbor.tcp_ao
        {
            if neighbor.md5_password != current_neighbor.md5_password {
                fields.insert("[[neighbors]].md5_password");
            }
            if neighbor.peer_group != current_neighbor.peer_group {
                fields.insert("[[neighbors]].peer_group");
            }
            if neighbor.tcp_mss != current_neighbor.tcp_mss {
                fields.insert("[[neighbors]].tcp_mss");
            }
            // Pin only the startup-owned authentication boundary. Every
            // other co-edited field (admin state, description, prefix
            // limits, GTSM, ...) keeps the candidate value and applies
            // through its own reload path.
            neighbor.tcp_ao.clone_from(&current_neighbor.tcp_ao);
            neighbor
                .md5_password
                .clone_from(&current_neighbor.md5_password);
            neighbor.peer_group.clone_from(&current_neighbor.peer_group);
            // The restored group changes the inherited clamp; keep the live
            // explicit tcp_mss too, so the effective MSS cannot rise with
            // the group (SIGHUP pins MSS before this pass).
            neighbor.tcp_mss = current_neighbor.tcp_mss;
            pinned += 1;
            retained.push((index, current_neighbor));
        }
    }

    let new_keys: HashSet<_> = new_neighbors.iter().map(neighbor_key).collect();
    let removed: Vec<_> = current
        .neighbors
        .iter()
        .filter(|neighbor| neighbor.tcp_ao.is_some() && !new_keys.contains(&neighbor_key(neighbor)))
        .collect();
    if pinned + removed.len() == 0 {
        return TcpAoPins::default();
    }
    if before_len != new_neighbors.len() || !removed.is_empty() {
        fields.insert("[[neighbors]]");
    }
    for neighbor in removed {
        retained.push((new_neighbors.len(), neighbor));
        new_neighbors.push(neighbor.clone());
        pinned += 1;
    }
    fields.insert("[[neighbors]].tcp_ao");
    let mut held = fields.into_iter().map(str::to_owned).collect::<Vec<_>>();
    pin_tcp_ao_dependency_graph(new_config, current, &retained, &mut held);
    held.sort_unstable();
    TcpAoPins {
        neighbors: pinned,
        held,
    }
}

fn pin_tcp_ao_dependency_graph(
    new_config: &mut Config,
    current: &Config,
    retained: &[(usize, &Neighbor)],
    held: &mut Vec<String>,
) {
    let mut policy_names = HashSet::new();
    let mut neighbor_set_names = HashSet::new();
    let mut peer_group_names = HashSet::new();
    let mut pin_global_import_chain = false;
    let mut pin_global_export_chain = false;

    // Intersect before combining peers: moving a policy from one pinned
    // neighbor to another must not freeze its new body. A removed neighbor
    // was restored in full, so all its roots survive.
    for &(index, live) in retained {
        let pinned_global = collect_tcp_ao_neighbor_dependency_refs(
            live,
            &new_config.neighbors[index],
            current,
            &mut policy_names,
            &mut neighbor_set_names,
            &mut peer_group_names,
        );
        pin_global_import_chain |= pinned_global.import;
        pin_global_export_chain |= pinned_global.export;
    }

    if pin_global_import_chain && new_config.policy.import_chain != current.policy.import_chain {
        held.push("[policy].import_chain".to_owned());
        new_config
            .policy
            .import_chain
            .clone_from(&current.policy.import_chain);
    }
    if pin_global_export_chain && new_config.policy.export_chain != current.policy.export_chain {
        held.push("[policy].export_chain".to_owned());
        new_config
            .policy
            .export_chain
            .clone_from(&current.policy.export_chain);
    }

    let mut processed_peer_groups = HashSet::new();
    let mut processed_policies = HashSet::new();
    let mut processed_neighbor_sets = HashSet::new();
    loop {
        let mut progressed = false;

        for name in peer_group_names
            .difference(&processed_peer_groups)
            .cloned()
            .collect::<Vec<_>>()
        {
            processed_peer_groups.insert(name.clone());
            progressed = true;
            if let Some(group) = current.peer_groups.get(&name) {
                if new_config.peer_groups.get(&name) != Some(group) {
                    held.push(format!("[peer_groups.{name}]"));
                    new_config.peer_groups.insert(name, group.clone());
                }
                collect_policy_refs_from_peer_group(
                    group,
                    &mut policy_names,
                    &mut neighbor_set_names,
                );
            }
        }

        for name in policy_names
            .difference(&processed_policies)
            .cloned()
            .collect::<Vec<_>>()
        {
            processed_policies.insert(name.clone());
            progressed = true;
            if let Some(policy) = current.policy.definitions.get(&name) {
                collect_neighbor_set_refs_from_policy(policy, &mut neighbor_set_names);
                if new_config.policy.definitions.get(&name) != Some(policy) {
                    held.push(format!("[policy.definitions.{name}]"));
                    new_config.policy.definitions.insert(name, policy.clone());
                }
            }
        }

        for name in neighbor_set_names
            .difference(&processed_neighbor_sets)
            .cloned()
            .collect::<Vec<_>>()
        {
            processed_neighbor_sets.insert(name.clone());
            progressed = true;
            if let Some(set) = current.policy.neighbor_sets.get(&name) {
                peer_group_names.extend(set.peer_groups.iter().cloned());
                if new_config.policy.neighbor_sets.get(&name) != Some(set) {
                    held.push(format!("[policy.neighbor_sets.{name}]"));
                    new_config.policy.neighbor_sets.insert(name, set.clone());
                }
            }
        }

        if !progressed {
            break;
        }
    }
}

struct PinnedGlobalPolicyChains {
    import: bool,
    export: bool,
}

fn collect_tcp_ao_neighbor_dependency_refs(
    live: &Neighbor,
    neighbor: &Neighbor,
    current: &Config,
    policy_names: &mut HashSet<String>,
    neighbor_set_names: &mut HashSet<String>,
    peer_group_names: &mut HashSet<String>,
) -> PinnedGlobalPolicyChains {
    let live_policies: HashSet<_> = direct_policy_names(live).collect();
    policy_names.extend(
        direct_policy_names(neighbor)
            .filter(|name| live_policies.contains(name))
            .cloned(),
    );
    let live_sets: HashSet<_> = inline_neighbor_sets(live).collect();
    neighbor_set_names.extend(
        inline_neighbor_sets(neighbor)
            .filter(|name| live_sets.contains(name))
            .cloned(),
    );

    // The authentication pin restores peer_group before this walk. Follow
    // the entire live group, even when the file no longer declares it.
    debug_assert_eq!(live.peer_group, neighbor.peer_group);
    let group = neighbor.peer_group.as_ref().and_then(|name| {
        peer_group_names.insert(name.clone());
        current.peer_groups.get(name)
    });

    let import = live.import_policy_chain.is_empty()
        && live.import_policy.is_empty()
        && neighbor.import_policy_chain.is_empty()
        && neighbor.import_policy.is_empty()
        && group.is_none_or(|group| {
            group.import_policy_chain.is_empty() && group.import_policy.is_empty()
        })
        && !current.policy.import_chain.is_empty();
    if import {
        policy_names.extend(current.policy.import_chain.iter().cloned());
    }

    let export = live.export_policy_chain.is_empty()
        && live.export_policy.is_empty()
        && neighbor.export_policy_chain.is_empty()
        && neighbor.export_policy.is_empty()
        && group.is_none_or(|group| {
            group.export_policy_chain.is_empty() && group.export_policy.is_empty()
        })
        && !current.policy.export_chain.is_empty();
    if export {
        policy_names.extend(current.policy.export_chain.iter().cloned());
    }

    PinnedGlobalPolicyChains { import, export }
}

fn direct_policy_names(neighbor: &Neighbor) -> impl Iterator<Item = &String> {
    neighbor
        .import_policy_chain
        .iter()
        .chain(&neighbor.export_policy_chain)
}

fn inline_neighbor_sets(neighbor: &Neighbor) -> impl Iterator<Item = &String> {
    neighbor
        .import_policy
        .iter()
        .chain(&neighbor.export_policy)
        .filter_map(|statement| statement.match_neighbor_set.as_ref())
}

fn collect_policy_refs_from_peer_group(
    group: &PeerGroupConfig,
    policy_names: &mut HashSet<String>,
    neighbor_set_names: &mut HashSet<String>,
) {
    policy_names.extend(group.import_policy_chain.iter().cloned());
    policy_names.extend(group.export_policy_chain.iter().cloned());
    collect_neighbor_set_refs_from_statements(&group.import_policy, neighbor_set_names);
    collect_neighbor_set_refs_from_statements(&group.export_policy, neighbor_set_names);
}

fn collect_neighbor_set_refs_from_policy(
    policy: &NamedPolicyConfig,
    neighbor_set_names: &mut HashSet<String>,
) {
    collect_neighbor_set_refs_from_statements(&policy.statements, neighbor_set_names);
}

fn collect_neighbor_set_refs_from_statements(
    statements: &[PolicyStatementConfig],
    neighbor_set_names: &mut HashSet<String>,
) {
    neighbor_set_names.extend(
        statements
            .iter()
            .filter_map(|statement| statement.match_neighbor_set.clone()),
    );
}

/// The restart-required `[global]` edits between two configs, one entry per
/// changed leaf field (`router_id`, `telemetry.log_format`), sorted by dotted
/// path. The SIGHUP reload ERROR and the config diff both use this one
/// comparator, so they name the same fields.
///
/// Fields that a diff or reload reports on their own terms are left out:
/// the receiver honor knobs and `dynamic_neighbor_limit` are hot-applied;
/// the BLACKHOLE FIB discard knobs (and `honor_blackhole` as part of that
/// startup gate) are reported through `blackhole_fib_discard_changed`;
/// `ebgp_requires_policy` belongs to the RFC 8212 posture tuple that
/// `pin_rfc8212_posture_startup_only` pins and `ebgp_requires_policy_changed`
/// names.
pub(crate) fn global_restart_required_changes(old: &Global, new: &Global) -> Vec<FieldChange> {
    let mut new = new.clone();
    new.honor_graceful_shutdown = old.honor_graceful_shutdown;
    new.honor_blackhole = old.honor_blackhole;
    new.install_blackhole_discard = old.install_blackhole_discard;
    new.allow_blackhole_broad_prefixes = old.allow_blackhole_broad_prefixes;
    new.blackhole_discard_max_active = old.blackhole_discard_max_active;
    new.blackhole_discard_install_rate_per_minute = old.blackhole_discard_install_rate_per_minute;
    new.blackhole_discard_install_burst = old.blackhole_discard_install_burst;
    new.dynamic_neighbor_limit = old.dynamic_neighbor_limit;
    new.ebgp_requires_policy = old.ebgp_requires_policy;
    // The runtime treats zero as unset, not as an explicit worker count.
    if old.worker_threads.unwrap_or(0) == new.worker_threads.unwrap_or(0) {
        new.worker_threads = old.worker_threads;
    }
    if *old == new {
        return Vec::new();
    }
    global_leaf_changes(&json_config_value(old), &json_config_value(&new))
}

/// Field name of the restart-required entry for a derived RFC 4456
/// cluster-id change.
pub const DERIVED_CLUSTER_ID_FIELD: &str = "cluster_id (derived)";

/// The restart-required entry for a derived RFC 4456 cluster-id change.
pub(crate) fn derived_cluster_id_change() -> FieldChange {
    FieldChange::withheld_restart_field(DERIVED_CLUSTER_ID_FIELD)
}

/// Field changes for two serialized `[global]` values whose structs differ.
/// If the leaf walk names nothing (a field the serializer skips, or a
/// serialization failure), one summarized `[global]` entry keeps the
/// restart-required report from disappearing.
fn global_leaf_changes(old: &serde_json::Value, new: &serde_json::Value) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    push_leaf_field_changes(&mut changes, "", old, new);
    if changes.is_empty() {
        changes.push(FieldChange::withheld_restart_field("[global]"));
    }
    changes
}

/// Append one `FieldChange` per differing leaf of two serialized config
/// values, naming each by its dotted TOML path. A listener's credential paths
/// stay redacted even when the entire table appears or disappears.
fn push_leaf_field_changes(
    changes: &mut Vec<FieldChange>,
    path: &str,
    old: &serde_json::Value,
    new: &serde_json::Value,
) {
    if old == new {
        return;
    }
    // A listener may be added or removed in one edit. Never render the
    // entire table: its credential paths require the same treatment as edits.
    let listener = matches!(path, "telemetry.grpc_tcp" | "telemetry.grpc_uds");
    let listener_added_or_removed = listener && old.is_object() != new.is_object();
    if listener_added_or_removed {
        // Keep the existing field token for clients matching the listener itself.
        changes.push(FieldChange::withheld_restart_field(path.to_string()));
    }
    if (old.is_object() && new.is_object()) || listener_added_or_removed {
        let keys: BTreeSet<_> = [old, new]
            .into_iter()
            .filter_map(serde_json::Value::as_object)
            .flat_map(serde_json::Map::keys)
            .collect();
        for key in keys {
            let child = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            push_leaf_field_changes(
                changes,
                &child,
                old.get(key).unwrap_or(&serde_json::Value::Null),
                new.get(key).unwrap_or(&serde_json::Value::Null),
            );
        }
        return;
    }
    if matches!(
        path,
        "telemetry.grpc_tcp.token_file"
            | "telemetry.grpc_uds.token_file"
            | "telemetry.grpc_tcp.tls_cert_file"
            | "telemetry.grpc_tcp.tls_key_file"
            | "telemetry.grpc_tcp.tls_client_ca_file"
            | "telemetry.grpc_tcp.tls_client_crl_file"
    ) {
        changes.push(FieldChange::withheld_restart_field(path.to_string()));
        return;
    }
    changes.push(FieldChange {
        field: path.to_string().into(),
        old: old.clone(),
        new: new.clone(),
        impact: Some(ConfigFieldImpact::RestartRequired),
        annotation: None,
        values_summarized: false,
    });
}

/// Network address of a `[[dynamic_neighbors]]` prefix, used only to resolve a
/// representative neighbor for effective-policy comparison. The address selects
/// the address family but does not affect import/export chain resolution, so
/// the network address of the range is a faithful stand-in.
fn dynamic_range_representative_addr(prefix: &str) -> Option<IpAddr> {
    prefix.split_once('/')?.0.parse::<IpAddr>().ok()
}

/// Attribute a neighbor's moved resolved chain to the specific changed policy
/// definition / neighbor-set / global chain responsible, appending dedup'd
/// reason strings. Called only when the resolved import/export chain actually
/// moved, so a coarse neighbor-set/global-chain edit doesn't tag every neighbor.
fn attribute_chain_move_reasons(
    reasons: &mut Vec<String>,
    old_neighbor: &Neighbor,
    new_neighbor: &Neighbor,
    new_peer_group: Option<&str>,
    new: &Config,
    policy: &PolicyDiff,
) {
    let policy_changed: HashSet<&str> = policy
        .definitions_changed
        .iter()
        .map(String::as_str)
        .chain(policy.definitions_added.iter().map(String::as_str))
        .chain(policy.definitions_removed.iter().map(String::as_str))
        .collect();
    let mut chain_refs: Vec<&str> = Vec::new();
    chain_refs.extend(new_neighbor.import_policy_chain.iter().map(String::as_str));
    chain_refs.extend(new_neighbor.export_policy_chain.iter().map(String::as_str));
    chain_refs.extend(old_neighbor.import_policy_chain.iter().map(String::as_str));
    chain_refs.extend(old_neighbor.export_policy_chain.iter().map(String::as_str));
    if let Some(pg_name) = new_peer_group
        && let Some(pg) = new.peer_groups.get(pg_name)
    {
        chain_refs.extend(pg.import_policy_chain.iter().map(String::as_str));
        chain_refs.extend(pg.export_policy_chain.iter().map(String::as_str));
    }
    for name in chain_refs {
        if policy_changed.contains(name) {
            let entry = format!("policy {name:?} changed");
            if !reasons.contains(&entry) {
                reasons.push(entry);
            }
        }
    }
    if policy.import_chain_changed || policy.export_chain_changed {
        let entry = "global import/export chain changed".to_string();
        if !reasons.contains(&entry) {
            reasons.push(entry);
        }
    }
    if !policy.neighbor_sets_added.is_empty()
        || !policy.neighbor_sets_removed.is_empty()
        || !policy.neighbor_sets_changed.is_empty()
    {
        let entry = "referenced neighbor_set changed".to_string();
        if !reasons.contains(&entry) {
            reasons.push(entry);
        }
    }
    if policy.rpol_changed {
        let entry = "rpol policy file changed".to_string();
        if !reasons.contains(&entry) {
            reasons.push(entry);
        }
    }
}

/// Reuse policy set stores across one comparison pass. A failed resolution
/// never qualifies a change for the configuration-only path.
#[derive(Default)]
pub(crate) struct NeighborComparison(ChunkedSetStore, ChunkedSetStore);

impl NeighborComparison {
    pub(crate) fn unchanged(
        &mut self,
        old: &Config,
        prior: &Neighbor,
        new: &Config,
        next: &Neighbor,
    ) -> bool {
        matches!(self.compare(old, prior, new, next), Ok((_, _, true)))
    }

    /// Whether the neighbor gets any of its change from its group or from
    /// another shared setting. Its own overrides can mask all of it. The answer
    /// is the same for the undo.
    fn inherits_change(
        &mut self,
        old: &Config,
        prior: &Neighbor,
        new: &Config,
        next: &Neighbor,
    ) -> bool {
        !(self.unchanged(old, prior, new, prior) && self.unchanged(old, next, new, next))
    }

    fn compare(
        &mut self,
        old: &Config,
        prior: &Neighbor,
        new: &Config,
        next: &Neighbor,
    ) -> Result<(ResolvedNeighbor, ResolvedNeighbor, bool), ConfigError> {
        // These settings live outside the session and its policy chains.
        fn other<'a>(cfg: &'a Config, n: &'a Neighbor) -> impl PartialEq + 'a {
            let group = n
                .peer_group
                .as_ref()
                .and_then(|name| cfg.peer_groups.get(name));
            (
                neighbor_effective_bfd(n, cfg),
                cfg.effective_conditional_advertisements(n),
                resolution::effective_outbound_limits(cfg, n),
                n.route_flap_dampening
                    .or_else(|| group.and_then(|g| g.route_flap_dampening)),
                n.log_level
                    .as_ref()
                    .or_else(|| group.and_then(|g| g.log_level.as_ref())),
            )
        }
        let mut before = old.resolve_neighbor_for_comparison(prior, self.0.next_store())?;
        let mut after = new.resolve_neighbor_for_comparison(next, self.1.next_store())?;
        retain_equivalent_policies(&before, &mut after);
        take_next_session_settings(&mut before.transport_config, &after.transport_config);
        let unchanged = before == after && other(old, prior) == other(new, next);
        Ok((before, after, unchanged))
    }
}

/// Compare policies as a reload does. An edit elsewhere in an `.rpol` file can
/// renumber the sets a policy uses; a reload then keeps the installed policy.
fn retain_equivalent_policies(before: &ResolvedNeighbor, after: &mut ResolvedNeighbor) {
    retain_installed_policy(before.import_policy.as_ref(), &mut after.import_policy);
    retain_installed_policy(before.export_policy.as_ref(), &mut after.export_policy);
}

/// Walk neighbors that exist in both configs and surface those whose
/// resolved effective config differs between old and new through a
/// reload-applied path — peer-group inheritance, named policy chain
/// edits, neighbor-set membership shifts, peer-group reassignment.
///
/// Deliberately scoped to *reload-applied* signals only: comparing
/// the full resolved `transport_config` would also flag
/// global-derived fields like `local_asn` / `local_router_id` (from
/// `[global]`), which are restart-required and shouldn't surface
/// under `--diff`'s "Reload-applied" bucket. Operators looking at
/// `effective_neighbor_impact` should be able to act on every entry
/// without restarting the daemon.
///
/// What's compared (each contributes a distinct reason string):
///
/// - **Resolved import / export policy chain.** Catches the
///   transitive cases the prior heuristic missed: a
///   `policy.definitions.foo` edit when `foo` is referenced via
///   the unchanged global `import_chain`, or via a peer-group's
///   chain whose record itself is unchanged.
/// - **Peer-group reassignment.** The neighbor moved between
///   peer-groups (its raw record changed, but the cascade is
///   surfaced here too for visibility).
/// - **Peer-group field edits.** The neighbor's peer-group is in
///   `peer_groups.changed`/`added`/`removed` and its effective settings
///   changed. An override can mask the entire group edit.
/// - **Named policy / neighbor-set / global-chain edits.**
///   Attributed to the specific name where the change was the
///   chain-reference itself; otherwise tagged as a coarse
///   `neighbor_set` or global-chain reason.
///
/// Resolved chain equality is structural and order-sensitive: both sides come
/// from the same `effective_policy_chains_for_neighbor` resolver and
/// `PolicyChain.policies` is a `Vec` whose order is policy semantics. Chains
/// that a reload would keep installed count as equal.
///
/// Resolution failure (invalid chain reference) is treated as
/// "skip" — the load path already validates the new config, so
/// failures here indicate a transient inconsistency we don't want
/// to surface as effective impact.
fn compute_effective_neighbor_impact(
    old: &Config,
    new: &Config,
    peer_groups: &PeerGroupDiff,
    policy: &PolicyDiff,
    edits: &mut [NeighborChangeSummary],
) -> Vec<EffectiveNeighborImpact> {
    let mut direct: HashMap<_, _> = edits
        .iter_mut()
        .map(|n| {
            (
                // Not `key()`, which would borrow the fields changed here.
                (n.address.as_str(), n.interface.as_deref(), n.vrf.as_deref()),
                (&mut n.changes, &mut n.resets_session, &mut n.config_only),
            )
        })
        .collect();
    let pg_changed = peer_groups.affected_names();
    let new_by_key: HashMap<NeighborKey<'_>, &Neighbor> =
        new.neighbors.iter().map(|n| (neighbor_key(n), n)).collect();

    let mut out: Vec<EffectiveNeighborImpact> = Vec::new();
    let mut comparison = NeighborComparison::default();
    for old_neighbor in &old.neighbors {
        let key = neighbor_key(old_neighbor);
        let Some(&new_neighbor) = new_by_key.get(&key) else {
            continue;
        };
        let Ok((old_resolved, new_resolved, unchanged)) =
            comparison.compare(old, old_neighbor, new, new_neighbor)
        else {
            continue;
        };
        let resets = !unchanged
            && resolved_session_change(&old_resolved, &new_resolved)
                == Some(ReloadPeerActionKind::Replace);
        if let Some((changes, resets_session, config_only)) = direct.remove(&key) {
            *config_only = unchanged;
            *resets_session = resets;
            reconcile_direct_neighbor_changes(changes, unchanged, resets);
        }
        if unchanged {
            continue;
        }

        let import_moved = old_resolved.import_policy != new_resolved.import_policy;
        let export_moved = old_resolved.export_policy != new_resolved.export_policy;
        // A non-policy resolved change (hold_time, families, md5, tcp_ao, role,
        // add_path, ...) lives in transport_config; a group reassignment changes
        // the neighbor's raw record. Either means the impact is not a pure
        // policy-chain move the live-impact executor can re-apply in place; it
        // must route through a session reconfigure instead.
        let transport_changed = old_resolved.transport_config != new_resolved.transport_config;
        let peer_group_reassigned = old_resolved.peer_group != new_resolved.peer_group;

        let mut reasons: Vec<String> = Vec::new();
        if import_moved {
            reasons.push("import policy resolved differently".to_string());
        }
        if export_moved {
            reasons.push("export policy resolved differently".to_string());
        }

        if peer_group_reassigned {
            reasons.push(format!(
                "peer_group resolved as {} (was {})",
                new_resolved.peer_group.as_deref().unwrap_or("(unset)"),
                old_resolved.peer_group.as_deref().unwrap_or("(unset)")
            ));
        } else if let Some(name) = new_resolved.peer_group.as_deref()
            && pg_changed.contains(name)
            && comparison.inherits_change(old, old_neighbor, new, new_neighbor)
        {
            reasons.push(format!("peer_group {name:?} changed"));
        }

        // Attribute moved chains to specific changed policies / sets / global
        // chain, but only when something *did* move at the resolved-chain level
        // — otherwise we'd surface every neighbor for any neighbor_set edit.
        if import_moved || export_moved {
            attribute_chain_move_reasons(
                &mut reasons,
                old_neighbor,
                new_neighbor,
                new_resolved.peer_group.as_deref(),
                new,
                policy,
            );
        }

        name_rpol_edits(
            &mut reasons,
            &old_resolved,
            &new_resolved,
            import_moved,
            export_moved,
        );

        if !reasons.is_empty() {
            let kind = effective_impact_kind(
                import_moved || export_moved,
                transport_changed || peer_group_reassigned,
                &old_resolved,
                &new_resolved,
            );
            out.push(EffectiveNeighborImpact {
                address: old_neighbor.address.clone(),
                interface: old_neighbor.interface.clone(),
                vrf: old_neighbor.vrf_name().map(str::to_owned),
                reasons,
                kind,
                is_dynamic_range: false,
                resets_session: resets,
                interface_only: None,
            });
        }
    }

    out.extend(dynamic_range_effective_impact(old, new, &pg_changed));
    out.extend(interface_only_policy_impact(old, new));

    out.sort_by(|a, b| a.address.cmp(&b.address));
    out
}

/// The live-policy executor installs chains only, so any other change needs a
/// reshape, including the settings the peer manager keeps outside the
/// transport config.
fn effective_impact_kind(
    chains_moved: bool,
    session_changed: bool,
    old: &ResolvedNeighbor,
    new: &ResolvedNeighbor,
) -> EffectiveNeighborImpactKind {
    if chains_moved
        && !session_changed
        && old.admin_down == new.admin_down
        && old.local_address == new.local_address
        && old.local_asn == new.local_asn
        && old.local_asn_mode == new.local_asn_mode
        && old.max_prefix_restart_seconds == new.max_prefix_restart_seconds
    {
        EffectiveNeighborImpactKind::PolicyChain
    } else {
        EffectiveNeighborImpactKind::SessionReshape
    }
}

/// ADR-0142: interface-only neighbors kept by the candidate whose resolved
/// policy chains move while their bind-time session settings do not. Their
/// bound peers take the new chains live, as a static neighbor's would.
fn interface_only_policy_impact(old: &Config, new: &Config) -> Vec<EffectiveNeighborImpact> {
    new.neighbors
        .interface_only()
        .iter()
        .filter_map(|new_neighbor| {
            let interface = new_neighbor.interface.as_deref()?;
            let old_neighbor = old.neighbors.interface_only_on(interface)?;
            let (old_chains, mut new_chains) = (
                old.interface_only_policy_chains(old_neighbor)?,
                new.interface_only_policy_chains(new_neighbor)?,
            );
            retain_installed_policy(old_chains.0.as_ref(), &mut new_chains.0);
            retain_installed_policy(old_chains.1.as_ref(), &mut new_chains.1);
            if old_chains == new_chains
                || old.bind_time_settings(old_neighbor) != new.bind_time_settings(new_neighbor)
            {
                return None;
            }
            let mut reasons = Vec::new();
            if old_chains.0 != new_chains.0 {
                reasons.push("import policy resolved differently".to_string());
            }
            if old_chains.1 != new_chains.1 {
                reasons.push("export policy resolved differently".to_string());
            }
            Some(EffectiveNeighborImpact {
                address: new_neighbor.label(),
                // Named by `interface_only`; this field scopes a static
                // link-local neighbor.
                interface: None,
                vrf: None,
                reasons,
                kind: EffectiveNeighborImpactKind::PolicyChain,
                is_dynamic_range: false,
                resets_session: false,
                interface_only: Some(interface.to_owned()),
            })
        })
        .collect()
}

fn name_rpol_edits(
    reasons: &mut Vec<String>,
    old: &ResolvedNeighbor,
    new: &ResolvedNeighbor,
    import_moved: bool,
    export_moved: bool,
) {
    if import_moved {
        attribute_rpol_term_changes(
            reasons,
            "import",
            old.import_policy.as_ref(),
            new.import_policy.as_ref(),
        );
    }
    if export_moved {
        attribute_rpol_term_changes(
            reasons,
            "export",
            old.export_policy.as_ref(),
            new.export_policy.as_ref(),
        );
    }
}

/// Name direct compiled term edits in a changed resolved chain only when its
/// configured calls and indexed match data still align. Structural changes
/// retain the coarse reason.
fn attribute_rpol_term_changes(
    reasons: &mut Vec<String>,
    direction: &str,
    old: Option<&PolicyChain>,
    new: Option<&PolicyChain>,
) {
    let (Some(old), Some(new)) = (old, new) else {
        return;
    };
    if !old
        .policies
        .iter()
        .map(|p| &p.name)
        .eq(new.policies.iter().map(|p| &p.name))
    {
        return;
    }
    let mut seen = HashSet::new();
    for (old, new) in old.policies.iter().zip(&new.policies) {
        let (Some(name), Some(old), Some(new)) =
            (&new.name, old.rpol.as_deref(), new.rpol.as_deref())
        else {
            continue;
        };
        // IDs in a term index these tables. A changed table can alter behavior
        // without changing the term, or renumber otherwise unchanged operands.
        if old.prefix_sets != new.prefix_sets
            || old.community_sets != new.community_sets
            || old.asn_sets != new.asn_sets
            || old.as_path_sets != new.as_path_sets
            || old.as_path_set_names != new.as_path_set_names
            || old.as_path_regexes != new.as_path_regexes
            || old.prefix_set_names != new.prefix_set_names
            || old.community_set_names != new.community_set_names
            || old.asn_set_names != new.asn_set_names
            || old.datasets != new.datasets
            || old.local_asn != new.local_asn
        {
            continue;
        }
        let ([old], [new]) = (old.policies.as_slice(), new.policies.as_slice()) else {
            continue;
        };
        if old.name != new.name
            || old.source != new.source
            || old.default_action != new.default_action
            || !old
                .terms
                .iter()
                .map(|t| &t.name)
                .eq(new.terms.iter().map(|t| &t.name))
        {
            continue;
        }
        for (old, new) in old.terms.iter().zip(&new.terms) {
            if old != new
                && let Some(term) = &new.name
                && seen.insert((name.as_str(), term.as_str()))
            {
                reasons.push(format!(
                    "{direction} rpol policy {name:?} term {term:?} changed"
                ));
            }
        }
    }
}

/// Surface `[[dynamic_neighbors]]` ranges whose resolved effective policy moves
/// between `old` and `new`.
///
/// An established session accepted into a range inherits its peer group's
/// resolved policy, and SIGHUP live-reconciles those dynamic peers on a policy /
/// peer-group / chain edit. A catalog-only transaction stages such an edit
/// without that live reconcile, so a range whose resolved import/export policy
/// moves is not actually "catalog-only" and must surface as effective impact.
///
/// Ranges are paired by prefix (the stable key); a prefix that was added or
/// removed is a `[[dynamic_neighbors]]` family edit handled by the
/// dynamic-neighbor executor, not here. For a range whose prefix is unchanged,
/// only a pure policy-chain move is `EffectiveNeighborImpactKind::PolicyChain`: a peer-group
/// reassignment or a transport/session change is reported as non-committable so
/// it routes to a reconfigure rather than a live policy refresh. (The executor
/// expands a range to its live peers by the peer's *accepted* peer group, so a
/// reassignment cannot be live-applied to already-established sessions.)
///
/// The prefix selects the address family, not an actual ORR vantage. Compare
/// the selectors: `peer_address` can vary per member even when one member's
/// address happens to match a literal vantage.
fn dynamic_range_effective_impact(
    old: &Config,
    new: &Config,
    pg_changed: &HashSet<&str>,
) -> Vec<EffectiveNeighborImpact> {
    let new_ranges: HashMap<&str, &DynamicNeighborConfig> = new
        .dynamic_neighbors
        .iter()
        .map(|dn| (dn.prefix.as_str(), dn))
        .collect();
    let mut out = Vec::new();
    for old_range in &old.dynamic_neighbors {
        let Some(new_range) = new_ranges.get(old_range.prefix.as_str()) else {
            continue;
        };
        let Some(addr) = dynamic_range_representative_addr(&old_range.prefix) else {
            continue;
        };
        let Some(old_group) = old.peer_groups.get(&old_range.peer_group) else {
            continue;
        };
        let Some(new_group) = new.peer_groups.get(&new_range.peer_group) else {
            continue;
        };
        // Both sides pass the range's own configured `remote_asn`, so the
        // accept-any sentinel already classifies the range as external and
        // nothing needs pinning here.
        let Ok((old_resolved, old_vantage)) =
            old.resolve_dynamic_range_for_comparison(addr, old_range, old_group)
        else {
            continue;
        };
        let Ok((mut new_resolved, new_vantage)) =
            new.resolve_dynamic_range_for_comparison(addr, new_range, new_group)
        else {
            continue;
        };
        retain_equivalent_policies(&old_resolved, &mut new_resolved);

        let import_moved = old_resolved.import_policy != new_resolved.import_policy;
        let export_moved = old_resolved.export_policy != new_resolved.export_policy;
        let peer_group_reassigned = old_range.peer_group != new_range.peer_group;
        // A non-policy resolved change (hold_time, families, md5, tcp_ao, role,
        // ...) lives in transport_config and cannot be live-applied by a policy
        // refresh; it needs a session reconfigure. Mirror the static-neighbor
        // classifier so a combined transport + policy edit is not mistaken for a
        // pure policy-chain move and silently committed without the reconfigure.
        let mut prior_transport = old_resolved.transport_config.clone();
        take_next_session_settings(&mut prior_transport, &new_resolved.transport_config);
        let transport_changed =
            old_vantage != new_vantage || prior_transport != new_resolved.transport_config;

        let mut reasons: Vec<String> = Vec::new();
        if import_moved {
            reasons.push("dynamic-range import policy resolved differently".to_string());
        }
        if export_moved {
            reasons.push("dynamic-range export policy resolved differently".to_string());
        }
        if peer_group_reassigned {
            reasons.push(format!(
                "dynamic-range peer_group resolved as {:?} (was {:?})",
                new_range.peer_group, old_range.peer_group
            ));
        }
        if transport_changed {
            reasons
                .push("dynamic-range transport/session settings resolved differently".to_string());
        }
        if pg_changed.contains(old_range.peer_group.as_str()) {
            reasons.push(format!("peer_group {:?} changed", old_range.peer_group));
        }
        name_rpol_edits(
            &mut reasons,
            &old_resolved,
            &new_resolved,
            import_moved,
            export_moved,
        );

        if !reasons.is_empty() {
            let kind = effective_impact_kind(
                import_moved || export_moved,
                transport_changed || peer_group_reassigned,
                &old_resolved,
                &new_resolved,
            );
            // Accepted members keep their session until they reconnect, except
            // for the purge of a changed ingress discard list.
            let purged = !peer_group_reassigned
                && normalized_discard_path_attributes(old_group.discard_path_attributes.as_ref())
                    != normalized_discard_path_attributes(
                        new_group.discard_path_attributes.as_ref(),
                    );
            out.push(EffectiveNeighborImpact::dynamic_range(
                old_range.prefix.clone(),
                reasons,
                kind,
                purged,
            ));
        }
    }
    out
}

fn peer_group_changed(old_pg: &PeerGroupConfig, new_pg: &PeerGroupConfig) -> bool {
    if old_pg == new_pg {
        return false;
    }
    if old_pg.local_asn_mode != new_pg.local_asn_mode
        && old_pg.local_asn_mode.as_deref().unwrap_or("replace")
            == new_pg.local_asn_mode.as_deref().unwrap_or("replace")
    {
        let mut normalized = old_pg.clone();
        normalized.local_asn_mode.clone_from(&new_pg.local_asn_mode);
        return normalized != *new_pg;
    }
    true
}

/// Compare two peer group maps and return names of added/removed/changed groups.
pub fn diff_peer_groups(
    old: &HashMap<String, PeerGroupConfig>,
    new: &HashMap<String, PeerGroupConfig>,
) -> PeerGroupDiff {
    let mut added = Vec::new();
    let mut changed = Vec::new();
    for (name, new_pg) in new {
        match old.get(name) {
            None => added.push(name.clone()),
            Some(old_pg) => {
                if peer_group_changed(old_pg, new_pg) {
                    changed.push(name.clone());
                }
            }
        }
    }
    added.sort();
    changed.sort();

    let mut removed: Vec<String> = old
        .keys()
        .filter(|name| !new.contains_key(*name))
        .cloned()
        .collect();
    removed.sort();

    PeerGroupDiff {
        added,
        removed,
        changed,
    }
}

/// Describe which fields changed between two `PeerGroupConfig` values.
#[expect(clippy::too_many_lines, reason = "one comparison per field")]
pub fn describe_peer_group_changes(
    old: &PeerGroupConfig,
    new: &PeerGroupConfig,
) -> Vec<FieldChange> {
    let mut changes = Vec::new();

    macro_rules! cmp_field {
        ($field:ident) => {
            if old.$field != new.$field {
                changes.push(FieldChange::new(
                    stringify!($field),
                    &old.$field,
                    &new.$field,
                ));
            }
        };
    }

    cmp_field!(admin_down);
    cmp_field!(admin_down_reason);
    cmp_field!(hold_time);
    cmp_field!(min_hold_time);
    cmp_field!(send_hold_time);
    cmp_field!(slow_peer_threshold_pct);
    cmp_field!(slow_peer_duration);
    cmp_field!(slow_peer_isolation);
    cmp_field!(fast_external_failover);
    cmp_field!(max_prefixes);
    cmp_field!(max_prefixes_ipv4_unicast);
    cmp_field!(max_prefixes_ipv6_unicast);
    cmp_field!(max_prefixes_received_ipv4_unicast);
    cmp_field!(max_prefixes_received_ipv6_unicast);
    cmp_field!(max_prefixes_l3vpn_ipv4_unicast);
    cmp_field!(max_prefixes_l3vpn_ipv6_unicast);
    cmp_field!(max_prefixes_ipv4_labeled_unicast);
    cmp_field!(max_prefixes_ipv6_labeled_unicast);
    cmp_field!(max_prefixes_l2vpn_evpn);
    cmp_field!(max_prefixes_ipv4_flowspec);
    cmp_field!(max_prefixes_ipv6_flowspec);
    cmp_field!(max_prefixes_rtc);
    cmp_field!(max_prefixes_linkstate);
    cmp_field!(max_prefixes_linkstate_vpn);
    cmp_field!(max_prefix_action);
    cmp_field!(max_prefix_warning_percent);
    cmp_field!(max_prefixes_out_ipv4_unicast);
    cmp_field!(max_prefixes_out_ipv6_unicast);
    cmp_field!(max_prefix_restart_seconds);
    cmp_field!(ttl_security);
    cmp_field!(ttl_security_hops);
    cmp_field!(tcp_mss);
    cmp_field!(families);
    cmp_field!(required_families);
    cmp_field!(graceful_restart);
    cmp_field!(gr_restart_time);
    cmp_field!(gr_peer_restart_time_max);
    cmp_field!(gr_stale_routes_time);
    cmp_field!(gr_eor_grace_time);
    cmp_field!(llgr_stale_time);
    cmp_field!(local_address);
    cmp_field!(local_asn);
    if old.local_asn_mode.as_deref().unwrap_or("replace")
        != new.local_asn_mode.as_deref().unwrap_or("replace")
    {
        changes.push(FieldChange::new(
            "local_asn_mode",
            &old.local_asn_mode,
            &new.local_asn_mode,
        ));
    }
    cmp_field!(allow_own_as);
    cmp_field!(as_override);
    cmp_field!(remote_port);
    cmp_field!(passive);
    cmp_field!(connect_retry_time);
    cmp_field!(local_ipv6_nexthop);
    cmp_field!(route_reflector_client);
    cmp_field!(orr_vantage);
    cmp_field!(route_server_client);
    cmp_field!(send_non_transitive_extended_communities);
    cmp_field!(per_client_best);
    cmp_field!(next_hop_ownership);
    cmp_field!(interpret_rfc1997);
    cmp_field!(accept_origin_validation_state);
    cmp_field!(retain_pre_policy);
    cmp_field!(rs_control_communities);
    cmp_field!(role);
    cmp_field!(strict_role);
    cmp_field!(prefix_orf_receive);
    cmp_field!(disable_ipv4_unicast);
    cmp_field!(link_local_next_hop);
    cmp_field!(remove_private_as);
    cmp_field!(discard_path_attributes);
    cmp_field!(add_path);
    cmp_field!(log_level);

    if old.md5_password != new.md5_password {
        changes.push(FieldChange::summarized("md5_password"));
    }
    if old.bfd != new.bfd {
        changes.push(FieldChange::summarized("bfd"));
    }
    if old.import_policy != new.import_policy {
        changes.push(FieldChange::summarized("import_policy"));
    }
    if old.export_policy != new.export_policy {
        changes.push(FieldChange::summarized("export_policy"));
    }
    cmp_field!(import_policy_chain);
    cmp_field!(export_policy_chain);
    cmp_field!(conditional_advertisements);
    cmp_field!(route_flap_dampening);

    changes
}

/// Copy the peer-group fields the `SetPeerGroup` API definition does not
/// carry from `source` into `target`. These fields are set only in the
/// configuration file, so an API edit keeps their configured values. The
/// destructuring is exhaustive: a new field fails to compile until it is
/// classified here as config-file-only or API-owned.
#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive destructuring classifies every peer-group field in one place"
)]
pub fn copy_peer_group_file_only_fields(target: &mut PeerGroupConfig, source: &PeerGroupConfig) {
    let PeerGroupConfig {
        admin_down,
        admin_down_reason,
        tcp_mss,
        slow_peer_threshold_pct,
        slow_peer_duration,
        slow_peer_isolation,
        fast_external_failover,
        max_prefixes_ipv4_unicast,
        max_prefixes_ipv6_unicast,
        max_prefixes_received_ipv4_unicast,
        max_prefixes_received_ipv6_unicast,
        max_prefixes_l3vpn_ipv4_unicast,
        max_prefixes_l3vpn_ipv6_unicast,
        max_prefixes_ipv4_labeled_unicast,
        max_prefixes_ipv6_labeled_unicast,
        max_prefixes_l2vpn_evpn,
        max_prefixes_ipv4_flowspec,
        max_prefixes_ipv6_flowspec,
        max_prefixes_rtc,
        max_prefixes_linkstate,
        max_prefixes_linkstate_vpn,
        max_prefix_action,
        max_prefix_warning_percent,
        max_prefixes_out_ipv4_unicast,
        max_prefixes_out_ipv6_unicast,
        bfd,
        send_non_transitive_extended_communities,
        next_hop_ownership,
        interpret_rfc1997,
        accept_origin_validation_state,
        retain_pre_policy,
        rs_control_communities,
        role,
        strict_role,
        prefix_orf_receive,
        disable_ipv4_unicast,
        link_local_next_hop,
        log_level,
        conditional_advertisements,
        route_flap_dampening,
        gr_eor_grace_time,
        // Carried by the API definition.
        hold_time: _,
        min_hold_time: _,
        send_hold_time: _,
        max_prefixes: _,
        max_prefix_restart_seconds: _,
        md5_password: _,
        ttl_security: _,
        ttl_security_hops: _,
        families: _,
        required_families: _,
        graceful_restart: _,
        gr_restart_time: _,
        gr_peer_restart_time_max: _,
        gr_stale_routes_time: _,
        llgr_stale_time: _,
        local_address: _,
        local_asn: _,
        local_asn_mode: _,
        allow_own_as: _,
        as_override: _,
        remote_port: _,
        passive: _,
        connect_retry_time: _,
        local_ipv6_nexthop: _,
        route_reflector_client: _,
        orr_vantage: _,
        route_server_client: _,
        per_client_best: _,
        remove_private_as: _,
        discard_path_attributes: _,
        add_path: _,
        import_policy: _,
        export_policy: _,
        import_policy_chain: _,
        export_policy_chain: _,
    } = source.clone();
    target.admin_down = admin_down;
    target.admin_down_reason = admin_down_reason;
    target.tcp_mss = tcp_mss;
    target.gr_eor_grace_time = gr_eor_grace_time;
    target.slow_peer_threshold_pct = slow_peer_threshold_pct;
    target.slow_peer_duration = slow_peer_duration;
    target.slow_peer_isolation = slow_peer_isolation;
    target.fast_external_failover = fast_external_failover;
    target.max_prefixes_ipv4_unicast = max_prefixes_ipv4_unicast;
    target.max_prefixes_ipv6_unicast = max_prefixes_ipv6_unicast;
    target.max_prefixes_received_ipv4_unicast = max_prefixes_received_ipv4_unicast;
    target.max_prefixes_received_ipv6_unicast = max_prefixes_received_ipv6_unicast;
    target.max_prefixes_l3vpn_ipv4_unicast = max_prefixes_l3vpn_ipv4_unicast;
    target.max_prefixes_l3vpn_ipv6_unicast = max_prefixes_l3vpn_ipv6_unicast;
    target.max_prefixes_ipv4_labeled_unicast = max_prefixes_ipv4_labeled_unicast;
    target.max_prefixes_ipv6_labeled_unicast = max_prefixes_ipv6_labeled_unicast;
    target.max_prefixes_l2vpn_evpn = max_prefixes_l2vpn_evpn;
    target.max_prefixes_ipv4_flowspec = max_prefixes_ipv4_flowspec;
    target.max_prefixes_ipv6_flowspec = max_prefixes_ipv6_flowspec;
    target.max_prefixes_rtc = max_prefixes_rtc;
    target.max_prefixes_linkstate = max_prefixes_linkstate;
    target.max_prefixes_linkstate_vpn = max_prefixes_linkstate_vpn;
    target.max_prefix_action = max_prefix_action;
    target.max_prefix_warning_percent = max_prefix_warning_percent;
    target.max_prefixes_out_ipv4_unicast = max_prefixes_out_ipv4_unicast;
    target.max_prefixes_out_ipv6_unicast = max_prefixes_out_ipv6_unicast;
    target.bfd = bfd;
    target.send_non_transitive_extended_communities = send_non_transitive_extended_communities;
    target.next_hop_ownership = next_hop_ownership;
    target.interpret_rfc1997 = interpret_rfc1997;
    target.accept_origin_validation_state = accept_origin_validation_state;
    target.retain_pre_policy = retain_pre_policy;
    target.rs_control_communities = rs_control_communities;
    target.role = role;
    target.strict_role = strict_role;
    target.prefix_orf_receive = prefix_orf_receive;
    target.disable_ipv4_unicast = disable_ipv4_unicast;
    target.link_local_next_hop = link_local_next_hop;
    target.log_level = log_level;
    target.conditional_advertisements = conditional_advertisements;
    target.route_flap_dampening = route_flap_dampening;
}

/// Names of the config-file-only fields (see
/// [`copy_peer_group_file_only_fields`]) that differ between `old` and
/// `new`. The copy is the only classification, so every field it covers is
/// compared, including any `describe_peer_group_changes` leaves out.
fn peer_group_file_only_differences(old: &PeerGroupConfig, new: &PeerGroupConfig) -> Vec<String> {
    let mut kept = new.clone();
    copy_peer_group_file_only_fields(&mut kept, old);
    if kept == *new {
        return Vec::new();
    }
    // `kept` differs from `new` only in config-file-only fields.
    match (serde_json::to_value(&kept), serde_json::to_value(new)) {
        (Ok(serde_json::Value::Object(kept)), Ok(serde_json::Value::Object(new))) => {
            // A field cleared to its omitted form is absent from `new`, so
            // compare the keys of both sides.
            let mut fields: Vec<String> = new
                .keys()
                .chain(kept.keys())
                .filter(|field| kept.get(*field) != new.get(*field))
                .cloned()
                .collect();
            fields.sort();
            fields.dedup();
            fields
        }
        _ => vec!["config-file-only fields".to_string()],
    }
}

/// Config-file-only peer-group fields a candidate adds or changes, one
/// `peer group "NAME" field, ...` entry per group. The sequential SIGHUP
/// route applies group edits as API definitions and so cannot apply these.
/// Outbound prefix maxima of a group that already exists are excluded: the
/// route applies them through its own RIB step and copies them into that
/// group. A newly added group has nothing to copy them into, so they count.
#[must_use]
pub fn peer_group_file_only_changes(
    old: &HashMap<String, PeerGroupConfig>,
    new: &HashMap<String, PeerGroupConfig>,
) -> Vec<String> {
    let mut names: Vec<&String> = new.keys().collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| {
            let group = &new[name];
            let base = old
                .get(name)
                .map_or_else(PeerGroupConfig::default, |prior| {
                    let mut prior = prior.clone();
                    prior.max_prefixes_out_ipv4_unicast = group.max_prefixes_out_ipv4_unicast;
                    prior.max_prefixes_out_ipv6_unicast = group.max_prefixes_out_ipv6_unicast;
                    prior
                });
            let fields = peer_group_file_only_differences(&base, group);
            (!fields.is_empty()).then(|| format!("peer group {name:?} {}", fields.join(", ")))
        })
        .collect()
}

/// Conditional-advertisement definitions a candidate adds, removes, or
/// changes, and effective attachment edits (direct or inherited from a peer
/// group) on neighbors it keeps or adds (ADR-0137).
/// Only the generation route commits them, so the sequential route rejects a
/// candidate that has any.
fn conditional_advertisement_changes(old: &Config, new: &Config) -> Vec<String> {
    let mut changes: Vec<String> = diff_policy(&old.policy, &new.policy)
        .conditional_advertisements_changed
        .into_iter()
        .map(|name| format!("conditional advertisement {name:?}"))
        .collect();
    let attachments = |config: &Config| {
        config
            .neighbors
            .iter()
            .filter_map(|neighbor| {
                let effective = config.effective_conditional_advertisements(neighbor);
                (!effective.is_empty()).then(|| (neighbor.identity(), effective.to_vec()))
            })
            .collect::<BTreeMap<_, _>>()
    };
    let (old_attachments, new_attachments) = (attachments(old), attachments(new));
    // A removed neighbor takes its attachments with it; only neighbors that
    // remain in the candidate carry attachment state the route must commit.
    let retained: BTreeSet<_> = new.neighbors.iter().map(Neighbor::identity).collect();
    let mut peers: Vec<_> = old_attachments
        .keys()
        .chain(new_attachments.keys())
        .filter(|peer| retained.contains(*peer))
        .filter(|peer| old_attachments.get(*peer) != new_attachments.get(*peer))
        .collect();
    peers.sort();
    peers.dedup();
    changes.extend(peers.into_iter().map(|(address, _, vrf)| {
        let neighbor = scoped_neighbor_label((address, None, vrf.as_deref()));
        format!("neighbor {neighbor} conditional_advertisements")
    }));
    changes
}

fn group_or_empty<'a>(
    config: &'a Config,
    neighbor: &Neighbor,
    empty: &'a PeerGroupConfig,
) -> &'a PeerGroupConfig {
    neighbor
        .peer_group
        .as_ref()
        .and_then(|name| config.peer_groups.get(name))
        .unwrap_or(empty)
}

/// Policy edits that may move the import chain of any peer.
fn shared_import_inputs_changed(diff: &PolicyDiff) -> bool {
    diff.import_chain_changed
        || diff.rpol_changed
        || diff.datasets_changed
        || !diff.neighbor_sets_changed.is_empty()
}

/// Whether the sequential route would run a new import policy on a session that
/// still normalizes and checks its routes by its old settings. The catalog,
/// group and neighbor steps run in that order, and a record that changes both
/// rebuilds its session once. A `shared` policy edit counts for every session;
/// a group's own policy and settings only where the neighbor sets none.
fn inbound_checks_follow_policy(
    old: &Config,
    new: &Config,
    shared: bool,
    changed: impl Fn(&String) -> bool,
) -> bool {
    let empty = PeerGroupConfig::default();
    // The values a session runs, as `resolve_neighbor` picks them. An accepted
    // dynamic member has no record of its own.
    let checks = |neighbor: Option<&Neighbor>, group: &PeerGroupConfig| {
        let discard = (neighbor.and_then(|n| n.discard_path_attributes.as_ref()))
            .or(group.discard_path_attributes.as_ref());
        let accept_origin = (neighbor.and_then(|n| n.accept_origin_validation_state))
            .or(group.accept_origin_validation_state);
        let ownership = (neighbor.and_then(|n| n.next_hop_ownership)).or(group.next_hop_ownership);
        let own_as = (neighbor.and_then(|n| n.allow_own_as)).or(group.allow_own_as);
        (
            normalized_discard_path_attributes(discard).cloned(),
            accept_origin.unwrap_or(false),
            ownership,
            own_as.unwrap_or(0),
        )
    };
    // An accepted dynamic member can outlive its range, so a group that no
    // static neighbor uses may still have some.
    let dynamic_early = old.peer_groups.iter().any(|(name, prior)| {
        (shared || prior.import_policy_chain.iter().any(&changed))
            && (new.peer_groups.get(name))
                .is_some_and(|next| checks(None, prior) != checks(None, next))
            && ((old.dynamic_neighbors.iter()).any(|range| range.peer_group == *name)
                || !(old.neighbors.iter()).any(|n| n.peer_group.as_ref() == Some(name)))
    });
    let next_by_key: HashMap<_, _> = new.neighbors.iter().map(|n| (neighbor_key(n), n)).collect();
    dynamic_early
        || old.neighbors.iter().any(|prior| {
            let before = group_or_empty(old, prior, &empty);
            // Removed groups go last, after the neighbor step.
            let staged = (prior.peer_group.as_ref())
                .and_then(|name| new.peer_groups.get(name))
                .unwrap_or(before);
            let inherits = prior.import_policy_chain.is_empty() && prior.import_policy.is_empty();
            let catalog = shared
                || prior.import_policy_chain.iter().any(&changed)
                || (inherits && before.import_policy_chain.iter().any(&changed));
            let group = inherits
                && (before.import_policy != staged.import_policy
                    || before.import_policy_chain != staged.import_policy_chain);
            // A leaving neighbor still runs through the group step.
            let at_group = checks(Some(prior), staged);
            (catalog && checks(Some(prior), before) != at_group)
                || ((catalog || group)
                    && next_by_key.get(&neighbor_key(prior)).is_some_and(|next| {
                        at_group != checks(Some(next), group_or_empty(new, next, &empty))
                    }))
        })
}

/// Sequential reload publishes the catalog, groups and neighbors in separate
/// steps. Equal final settings can hide an intermediate change (e.g. moving
/// AS stripping from a group to a member). Compare raw edits across the
/// entire candidate, without trying to prove two edits affect disjoint peers.
#[expect(
    clippy::too_many_lines,
    reason = "export-settings conflict check enumerates each Neighbor/PeerGroupConfig field"
)]
fn sequential_policy_conflict(old: &Config, new: &Config) -> Option<&'static str> {
    let diff = diff_policy(&old.policy, &new.policy);
    let mut policy = diff.has_changes();
    let mut settings = false;
    // A catalog edit can move an import chain before the group or neighbor
    // step. An export-only named definition does not affect admission.
    let changed = |name: &String| diff.definitions_changed.binary_search(name).is_ok();
    let shared = shared_import_inputs_changed(&diff) || old.policy.import_chain.iter().any(changed);
    // A leaving neighbor runs through the catalog and group steps as well.
    let mut imports = shared
        || (old.neighbors.iter())
            .flat_map(|neighbor| &neighbor.import_policy_chain)
            .any(changed);
    if inbound_checks_follow_policy(old, new, shared, changed) {
        return Some("inbound route checks");
    }
    let mut limits = false;
    // Neighbor and PeerGroupConfig share these fields in the schema. An
    // absent record has no explicit overrides or policy attachments.
    macro_rules! compare_export {
        ($a:expr, $b:expr) => {{
            let (a, b) = ($a, $b);
            policy |= a.import_policy != b.import_policy
                || a.export_policy != b.export_policy
                || a.import_policy_chain != b.import_policy_chain
                || a.export_policy_chain != b.export_policy_chain
                || a.conditional_advertisements != b.conditional_advertisements;
            settings |= a.route_server_client != b.route_server_client
                || a.rs_control_communities != b.rs_control_communities
                || a.interpret_rfc1997 != b.interpret_rfc1997
                || a.route_reflector_client != b.route_reflector_client
                || a.orr_vantage != b.orr_vantage
                || a.per_client_best != b.per_client_best
                || a.local_asn != b.local_asn
                || a.local_asn_mode != b.local_asn_mode
                || a.local_ipv6_nexthop != b.local_ipv6_nexthop
                || a.remove_private_as != b.remove_private_as
                || a.as_override != b.as_override
                || a.send_non_transitive_extended_communities
                    != b.send_non_transitive_extended_communities
                || a.role != b.role
                || a.families != b.families
                || a.disable_ipv4_unicast != b.disable_ipv4_unicast
                || a.link_local_next_hop != b.link_local_next_hop
                || a.prefix_orf_receive != b.prefix_orf_receive
                || a.add_path != b.add_path
                || a.llgr_stale_time != b.llgr_stale_time;
            if policy && settings {
                return Some("export settings");
            }
        }};
    }
    // A new or removed neighbor never takes a separate limit update.
    // Keep the conservative export check for both.
    macro_rules! compare {
        ($a:expr, $b:expr) => {{
            let (a, b) = ($a, $b);
            compare_export!(a, b);
            imports |= a.import_policy != b.import_policy
                || a.import_policy_chain != b.import_policy_chain
                || a.import_policy_chain.iter().any(changed);
            limits |= a.max_prefixes != b.max_prefixes
                || a.max_prefixes_ipv4_unicast != b.max_prefixes_ipv4_unicast
                || a.max_prefixes_ipv6_unicast != b.max_prefixes_ipv6_unicast
                || a.max_prefixes_received_ipv4_unicast != b.max_prefixes_received_ipv4_unicast
                || a.max_prefixes_received_ipv6_unicast != b.max_prefixes_received_ipv6_unicast
                || a.max_prefixes_l3vpn_ipv4_unicast != b.max_prefixes_l3vpn_ipv4_unicast
                || a.max_prefixes_l3vpn_ipv6_unicast != b.max_prefixes_l3vpn_ipv6_unicast
                || a.max_prefixes_ipv4_labeled_unicast != b.max_prefixes_ipv4_labeled_unicast
                || a.max_prefixes_ipv6_labeled_unicast != b.max_prefixes_ipv6_labeled_unicast
                || a.max_prefixes_l2vpn_evpn != b.max_prefixes_l2vpn_evpn
                || a.max_prefixes_ipv4_flowspec != b.max_prefixes_ipv4_flowspec
                || a.max_prefixes_ipv6_flowspec != b.max_prefixes_ipv6_flowspec
                || a.max_prefixes_rtc != b.max_prefixes_rtc
                || a.max_prefixes_linkstate != b.max_prefixes_linkstate
                || a.max_prefixes_linkstate_vpn != b.max_prefixes_linkstate_vpn
                || a.max_prefix_action != b.max_prefix_action;
            if imports && limits {
                return Some("inbound prefix limits");
            }
        }};
    }
    let empty = PeerGroupConfig::default();
    for (name, prior) in &old.peer_groups {
        compare!(prior, new.peer_groups.get(name).unwrap_or(&empty));
    }
    for (name, next) in &new.peer_groups {
        if !old.peer_groups.contains_key(name) {
            compare!(&empty, next);
        }
    }
    let mut previous: HashMap<_, _> = old.neighbors.iter().map(|n| (neighbor_key(n), n)).collect();
    for next in &new.neighbors {
        if let Some(prior) = previous.remove(&neighbor_key(next)) {
            settings |= prior.remote_asn != next.remote_asn;
            if prior.peer_group != next.peer_group {
                compare!(
                    group_or_empty(old, prior, &empty),
                    group_or_empty(new, next, &empty)
                );
            }
            compare!(prior, next);
        } else {
            compare_export!(&empty, next);
        }
    }
    for prior in previous.into_values() {
        compare_export!(prior, &empty);
    }
    None
}

/// Reject a sequential-route candidate whose changes cannot be applied
/// safely by independent steps. Name the families to reload separately.
#[must_use]
pub fn reject_unappliable_sequential_reload(
    route: SighupReloadRoute,
    old: &Config,
    new: &Config,
) -> SighupReloadRoute {
    let SighupReloadRoute::Sequential { reasons } = route else {
        return route;
    };
    if reasons.is_empty() {
        return SighupReloadRoute::Sequential { reasons };
    }
    // The reload pins startup-only `tcp_mss` before routing; `--diff` sees
    // the unpinned candidate, so pin a copy here to agree with it.
    let mut pinned = new.clone();
    pin_reload_tcp_mss(&mut pinned, old);
    pin_unreconciled_daemon_runtime_fields(&mut pinned, old);
    pin_srv6_runtime_fields(&mut pinned, old);
    let mut blocked = peer_group_file_only_changes(&old.peer_groups, &pinned.peer_groups);
    if interface_only_neighbors_changed(old, &pinned) {
        blocked.push("interface-only [[neighbors]]".to_string());
    }
    blocked.extend(conditional_advertisement_changes(old, &pinned));
    if old.policy.route_flap_dampening != pinned.policy.route_flap_dampening {
        blocked.push("policy.route_flap_dampening".to_string());
    }
    let families = reasons.join(", ");
    for reason in &mut blocked {
        reason.push_str(" changed together with ");
        reason.push_str(&families);
    }
    if let Some(settings) = sequential_policy_conflict(old, &pinned) {
        blocked.push(format!(
            "sequential reload changes both policy and {settings}; reload {families} \
             separately, then reload the policy and {settings} together"
        ));
    }
    if blocked.is_empty() {
        SighupReloadRoute::Sequential { reasons }
    } else {
        SighupReloadRoute::Rejected { reasons: blocked }
    }
}

/// True when every field that differs between two versions of one peer
/// group is reload-matrix `live` (hot-applied), so the group edit can be
/// applied in place to every inheriting member instead of reshaping
/// (delete + re-add) their sessions.
///
/// The peer-group sibling of [`neighbor_change_hot_applicable`], and
/// conservative on exactly the same edges: an empty change list (a
/// runtime-relevant field `describe_peer_group_changes` doesn't cover)
/// and any field whose impact class is unknown or non-`HotApplied` both
/// return `false`, keeping the reshape path as the fallback.
#[cfg(test)]
pub fn peer_group_change_hot_applicable(old: &PeerGroupConfig, new: &PeerGroupConfig) -> bool {
    let changes = describe_peer_group_changes(old, new);
    !changes.is_empty()
        && changes
            .iter()
            .all(|change| change.impact == Some(ConfigFieldImpact::HotApplied))
}

fn reconcile_direct_neighbor_changes(changes: &mut [FieldChange], unchanged: bool, resets: bool) {
    if unchanged {
        for change in changes {
            change.impact = Some(ConfigFieldImpact::ConfigOnly);
            change.annotation = Some("configuration only");
        }
    } else if !resets {
        downgrade_same_source_local_address_changes(changes);
    }
}

fn downgrade_same_source_local_address_changes(changes: &mut [FieldChange]) {
    for change in changes {
        if change.field == "local_address" {
            change.impact = Some(ConfigFieldImpact::HotApplied);
            change.annotation = Some("hot-applied");
        }
    }
}

/// True when a peer group's `local_address` change keeps the exact same
/// effective source address as `[global].listen_addresses` for every
/// inheriting member (adding or removing the address already chosen by
/// `active_source_for`).
pub(crate) fn peer_group_local_address_preserves_source(
    config: &Config,
    old: &PeerGroupConfig,
    new: &PeerGroupConfig,
) -> bool {
    if old.local_address == new.local_address {
        return true;
    }
    let parse = |value: &Option<String>| value.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
    match (parse(&old.local_address), parse(&new.local_address)) {
        (None, Some(addr)) | (Some(addr), None) => config.active_source_for(addr) == Some(addr),
        (Some(old_addr), Some(new_addr)) => old_addr == new_addr,
        (None, None) => true,
    }
}

pub(crate) fn peer_group_change_hot_applicable_in(
    config: &Config,
    old: &PeerGroupConfig,
    new: &PeerGroupConfig,
) -> bool {
    let changes = describe_peer_group_changes(old, new);
    !changes.is_empty()
        && changes.iter().all(|change| {
            change.impact == Some(ConfigFieldImpact::HotApplied)
                || (change.field == "local_address"
                    && peer_group_local_address_preserves_source(config, old, new))
        })
}

/// Compare two policy configurations.
pub fn diff_policy(old: &PolicyConfig, new: &PolicyConfig) -> PolicyDiff {
    let mut definitions_added: Vec<String> = new
        .definitions
        .keys()
        .filter(|k| !old.definitions.contains_key(*k))
        .cloned()
        .collect();
    let mut definitions_removed: Vec<String> = old
        .definitions
        .keys()
        .filter(|k| !new.definitions.contains_key(*k))
        .cloned()
        .collect();
    let mut definitions_changed: Vec<String> = new
        .definitions
        .iter()
        .filter(|(k, v)| old.definitions.get(*k).is_some_and(|old_v| old_v != *v))
        .map(|(k, _)| k.clone())
        .collect();

    let mut neighbor_sets_added: Vec<String> = new
        .neighbor_sets
        .keys()
        .filter(|k| !old.neighbor_sets.contains_key(*k))
        .cloned()
        .collect();
    let mut neighbor_sets_removed: Vec<String> = old
        .neighbor_sets
        .keys()
        .filter(|k| !new.neighbor_sets.contains_key(*k))
        .cloned()
        .collect();
    let mut neighbor_sets_changed: Vec<String> = new
        .neighbor_sets
        .iter()
        .filter(|(k, v)| old.neighbor_sets.get(*k).is_some_and(|old_v| old_v != *v))
        .map(|(k, _)| k.clone())
        .collect();

    // HashMap iteration order differs per process; keep diff output stable.
    for names in [
        &mut definitions_added,
        &mut definitions_removed,
        &mut definitions_changed,
        &mut neighbor_sets_added,
        &mut neighbor_sets_removed,
        &mut neighbor_sets_changed,
    ] {
        names.sort();
    }

    let mut conditional_advertisements_changed: Vec<String> = old
        .conditional_advertisements
        .keys()
        .chain(new.conditional_advertisements.keys())
        .filter(|name| {
            old.conditional_advertisements.get(*name) != new.conditional_advertisements.get(*name)
        })
        .cloned()
        .collect();
    conditional_advertisements_changed.sort();
    conditional_advertisements_changed.dedup();

    PolicyDiff {
        definitions_added,
        definitions_removed,
        definitions_changed,
        neighbor_sets_added,
        neighbor_sets_removed,
        neighbor_sets_changed,
        import_chain_changed: old.import_chain != new.import_chain,
        export_chain_changed: old.export_chain != new.export_chain,
        conditional_advertisements_changed,
        route_flap_dampening_changed: old.route_flap_dampening != new.route_flap_dampening,
        rpol_changed: old.rpol_files != new.rpol_files
            || old.rpol_roots != new.rpol_roots
            || old.rpol_max_graph_bytes != new.rpol_max_graph_bytes
            || old.require_passing_tests != new.require_passing_tests
            || old.rpol != new.rpol,
        datasets_changed: old.datasets != new.datasets,
        declared_datasets_count: new.datasets.len(),
        files: None,
        external_inputs_present: !old.rpol_files.is_empty()
            || !new.rpol_files.is_empty()
            || !old.datasets.is_empty()
            || !new.datasets.is_empty(),
        external_inputs_identity: ExternalInputsIdentity::Unverified,
    }
}

impl From<GrpcMaxTierConfig> for GrpcMaxTier {
    fn from(value: GrpcMaxTierConfig) -> Self {
        match value {
            GrpcMaxTierConfig::Read => Self::Read,
            GrpcMaxTierConfig::SensitiveRead => Self::SensitiveRead,
            GrpcMaxTierConfig::Mutating => Self::Mutating,
            GrpcMaxTierConfig::OperatorOnly => Self::OperatorOnly,
        }
    }
}

/// Parse one [`EvpnInstanceConfig`] entry into the runtime
/// [`EvpnInstance`] domain type.
///
/// All operator-input fields are revalidated here even though
/// `Config::validate` already touched them — `resolve_evpn_instances`
/// is called from non-load paths (gRPC `ListEvpnInstances`, future
/// SIGHUP reconcile) where the config has already passed `validate`,
/// so the second pass is cheap and protects against misuse if a caller
/// ever skips validation.
fn parse_evpn_instance(
    cfg: &EvpnInstanceConfig,
    local_asn: u32,
) -> Result<EvpnInstance, ConfigError> {
    let id = EvpnInstanceId::new(cfg.vni).map_err(|e| ConfigError::InvalidEvpnInstance {
        reason: format!("vni {}: {e}", cfg.vni),
    })?;
    let ethernet_tag = parse_evpn_service_interface(cfg)?;

    let rd =
        cfg.rd
            .parse::<RouteDistinguisher>()
            .map_err(|e| ConfigError::InvalidEvpnInstance {
                reason: format!("vni {}: invalid rd {:?}: {e}", cfg.vni, cfg.rd),
            })?;

    let mut rts: Vec<RouteTarget> =
        Vec::with_capacity(cfg.route_targets.len() + usize::from(cfg.auto_derive_route_target));
    for raw in &cfg.route_targets {
        let rt = raw
            .parse::<RouteTarget>()
            .map_err(|e| ConfigError::InvalidEvpnInstance {
                reason: format!("vni {}: invalid route_target {:?}: {e}", cfg.vni, raw),
            })?;
        rts.push(rt);
    }
    if cfg.auto_derive_route_target {
        // L2VNI / MAC-VRF: RFC 8365 §5.1.2.1 opaque VXLAN RT.
        let rt = RouteTarget::auto_derived_vxlan_l2_rfc8365(local_asn, cfg.vni).map_err(|e| {
            ConfigError::InvalidEvpnInstance {
                reason: format!(
                    "vni {}: cannot auto_derive_route_target: {e}; disable auto_derive_route_target or configure route_targets manually",
                    cfg.vni
                ),
            }
        })?;
        rts.push(rt);
    }
    if rts.is_empty() {
        return Err(ConfigError::InvalidEvpnInstance {
            reason: format!("vni {}: route_targets must not be empty", cfg.vni),
        });
    }

    let local_vtep_ip =
        cfg.local_vtep_ip
            .parse::<IpAddr>()
            .map_err(|e| ConfigError::InvalidEvpnInstance {
                reason: format!(
                    "vni {}: invalid local_vtep_ip {:?}: {e}",
                    cfg.vni, cfg.local_vtep_ip
                ),
            })?;

    if let Some(bridge) = cfg.bridge.as_deref()
        && let Err(reason) = rustbgpd_evpn::validate_kernel_ifname(bridge)
    {
        return Err(ConfigError::InvalidEvpnInstance {
            reason: format!("vni {}: invalid bridge name {bridge:?}: {reason}", cfg.vni),
        });
    }
    let bridge_vlan = cfg
        .bridge_vlan
        .map(BridgeVlan::new)
        .transpose()
        .map_err(|e| ConfigError::InvalidEvpnInstance {
            reason: format!("vni {}: {e}", cfg.vni),
        })?;
    if bridge_vlan.is_some() && cfg.bridge.is_none() {
        return Err(ConfigError::InvalidEvpnInstance {
            reason: format!("vni {}: bridge_vlan requires bridge", cfg.vni),
        });
    }

    let mut sticky_macs: BTreeSet<MacAddress> = BTreeSet::new();
    for raw in &cfg.sticky_macs {
        let mac = parse_mac_address(raw).map_err(|e| ConfigError::InvalidEvpnInstance {
            reason: format!("vni {}: invalid sticky_mac {raw:?}: {e}", cfg.vni),
        })?;
        if !sticky_macs.insert(mac) {
            return Err(ConfigError::InvalidEvpnInstance {
                reason: format!(
                    "vni {}: duplicate sticky_mac {raw:?} (sticky_macs entries must be unique within an instance)",
                    cfg.vni
                ),
            });
        }
    }

    let inst = EvpnInstance::new(
        id,
        rd,
        rts,
        local_vtep_ip,
        cfg.bridge.clone(),
        cfg.advertise_svi_mac,
    )
    .map_err(|e| ConfigError::InvalidEvpnInstance {
        reason: format!("vni {}: {e}", cfg.vni),
    })?;
    let duplicate_mac_detection =
        parse_duplicate_mac_detection(cfg.vni, &cfg.duplicate_mac_detection)?;
    let duplicate_ip_detection =
        parse_duplicate_ip_detection(cfg.vni, &cfg.duplicate_ip_detection)?;
    Ok(inst
        .with_duplicate_ip_detection(duplicate_ip_detection)
        .with_bridge_vlan(bridge_vlan)
        .with_ethernet_tag(ethernet_tag)
        .with_sticky_macs(sticky_macs)
        .with_apply_aliasing_ecmp(cfg.apply_aliasing_ecmp)
        .with_duplicate_mac_detection(duplicate_mac_detection))
}

/// ADR-0092 amendment B2/E row-level rules: the Ethernet Tag is explicit,
/// non-zero and bundle-only, and a bundle row carries no per-VNI auto-derived
/// route target. IP-VRF binding restrictions are checked by the IP-VRF
/// resolver. Returns the row's Ethernet Tag.
fn parse_evpn_service_interface(cfg: &EvpnInstanceConfig) -> Result<EthernetTagId, ConfigError> {
    let invalid = |reason: String| Err(ConfigError::InvalidEvpnInstance { reason });
    let vni = cfg.vni;
    match (cfg.service_interface, cfg.ethernet_tag) {
        (EvpnServiceInterfaceConfig::VlanBased, None) => Ok(EthernetTagId(0)),
        (EvpnServiceInterfaceConfig::VlanBased, Some(_)) => invalid(format!(
            "vni {vni}: ethernet_tag requires service_interface = \"vlan_aware_bundle\""
        )),
        (EvpnServiceInterfaceConfig::VlanAwareBundle, None) => invalid(format!(
            "vni {vni}: service_interface = \"vlan_aware_bundle\" requires ethernet_tag"
        )),
        (EvpnServiceInterfaceConfig::VlanAwareBundle, Some(tag))
            if !(1..=rustbgpd_evpn::MAX_BUNDLE_ETHERNET_TAG).contains(&tag) =>
        {
            invalid(format!(
                "vni {vni}: ethernet_tag must be in 1..={} (got {tag})",
                rustbgpd_evpn::MAX_BUNDLE_ETHERNET_TAG
            ))
        }
        (EvpnServiceInterfaceConfig::VlanAwareBundle, Some(_)) if cfg.auto_derive_route_target => {
            invalid(format!(
                "vni {vni}: auto_derive_route_target is not supported with \
                 service_interface = \"vlan_aware_bundle\"; configure the bundle's shared \
                 route_targets explicitly"
            ))
        }
        (EvpnServiceInterfaceConfig::VlanAwareBundle, Some(tag)) => Ok(EthernetTagId(tag)),
    }
}

fn parse_duplicate_ip_detection(
    vni: u32,
    cfg: &EvpnDuplicateIpDetectionConfig,
) -> Result<DuplicateIpConfig, ConfigError> {
    DuplicateIpConfig::new(
        cfg.enabled,
        std::time::Duration::from_secs(cfg.window_seconds),
        cfg.threshold,
    )
    .map_err(|e| ConfigError::InvalidEvpnInstance {
        reason: format!("vni {vni}: {e}"),
    })
}

fn parse_duplicate_mac_detection(
    vni: u32,
    cfg: &EvpnDuplicateMacDetectionConfig,
) -> Result<DuplicateMacConfig, ConfigError> {
    let action = match cfg.action {
        EvpnDuplicateMacActionConfig::Detect => DuplicateMacAction::DetectOnly,
        EvpnDuplicateMacActionConfig::SuppressLocal => DuplicateMacAction::SuppressLocal,
    };
    DuplicateMacConfig::new(
        action,
        std::time::Duration::from_secs(cfg.window_seconds),
        cfg.threshold,
        std::time::Duration::from_secs(cfg.recovery_seconds),
    )
    .map_err(|e| ConfigError::InvalidEvpnInstance {
        reason: format!("vni {vni}: {e}"),
    })
}

/// Default ADR-0085 decision 3 recovery hold-off: how long a bound
/// ES's link drain is held after carrier returns. Mirrors the RFC
/// 8584 §3 DF-wait rationale (don't attract traffic before the
/// segment re-converges); FRR ships the same concept as its EVPN-MH
/// startup/recovery delay.
pub const DEFAULT_ES_RECOVERY_DELAY_SECS: u64 = 30;

/// Upper bound for `recovery_delay_seconds` (one hour). Beyond this an
/// operator wants a manual ADR-0084 drain, not a timer.
pub const MAX_ES_RECOVERY_DELAY_SECS: u64 = 3600;

/// Resolved ADR-0085 attachment-circuit binding for one Ethernet
/// Segment: the link whose carrier drives the ES's `Link` drain
/// reason, plus the decision-3 recovery hold-off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsLinkBinding {
    /// Kernel link name (the operator contract — resolution is by
    /// name on every transition; ifindex can be reused).
    pub interface: String,
    /// Hold-off between carrier return and link-drain release.
    pub recovery_delay: std::time::Duration,
    /// `esi = "auto-lacp"`: the binding leaves while the bond has no
    /// usable LACP partner and returns under the same ESI with it.
    pub auto_lacp: bool,
    /// Which presence of the binding this is, assigned when the EVPN
    /// runtime publishes it: a new value each time the ESI's binding
    /// appears, so a removal and return that the watch coalesces still
    /// differ. Resolution leaves it 0.
    pub incarnation: u64,
}

/// ADR-0140 core-isolation input published to the hold controller on
/// every committed config advance and every applied `auto-lacp` round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CoreIsolationSnapshot {
    /// `[evpn_core_isolation]`, when present.
    pub settings: Option<EvpnCoreIsolationConfig>,
    /// Bound segments keyed by interface.
    pub bindings: BTreeMap<String, CoreIsolationBinding>,
}

/// One bound segment as the core-isolation hold sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoreIsolationBinding {
    /// The configured `esi` text (hex or `auto-lacp`), recorded in the
    /// ownership receipt.
    pub esi_text: String,
    /// The ESI this segment owns; `None` while unready or colliding.
    pub esi: Option<EthernetSegmentIdentifier>,
    /// A ready partner lost ESI ownership, unlike a bond parked by our own hold.
    pub collision: bool,
    /// This PE's Type 4 originator for the segment.
    pub originator_ip: Option<IpAddr>,
}

/// `[[ethernet_segments]].esi` value that opts a segment into RFC 7432
/// §5 type 1 ESI derivation from its `interface` bond's LACP partner.
pub const AUTO_LACP_ESI: &str = "auto-lacp";

/// Readiness snapshot for `auto-lacp` segments: bond name → the type 1
/// ESI derived from its current LACP partner. One table per daemon,
/// owned by the EVPN runtime: the probe (`evpn_auto_esi`) writes it and
/// the runtime apply resolves segments through it. A bond without a
/// ready entry is not ready.
///
/// A bond that drops out of a round keeps its last derived ESI as
/// [`AutoLacpEsi::Parked`] until it is ready again or leaves the
/// committed config, so the drain GC can tell a configured segment that
/// is not ready from one that left the config (ADR-0085 amendment,
/// 2026-11-05).
///
/// Config validation resolves against an empty table, so it never
/// depends on the live bond: an `auto-lacp` segment validates by shape
/// and resolves to no runtime segment until the probe publishes an ESI
/// and re-converges the committed config. Diff classification uses
/// [`Self::assume_ready`] instead.
#[derive(Clone, Debug, Default)]
pub(crate) struct AutoLacpEsis(Arc<std::sync::RwLock<AutoLacpEsisState>>);

#[derive(Debug, Default)]
struct AutoLacpEsisState {
    table: BTreeMap<String, AutoLacpEsi>,
    /// Each continuous membership has its own number, even before LACP is ready.
    joined: BTreeMap<String, u64>,
    last_join: u64,
}

/// One bond's entry in [`AutoLacpEsis`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutoLacpEsi {
    /// The ESI derived from the bond's current LACP partner.
    Ready(EthernetSegmentIdentifier),
    /// The bond is not ready; this was its last derived ESI.
    Parked(EthernetSegmentIdentifier),
}

impl AutoLacpEsis {
    /// A table in which every `auto-lacp` bond of `old` or `new` is ready,
    /// with a stand-in ESI per bond that is stable across both configs and
    /// distinct from their explicit ESIs. Diff classification has no live
    /// table (`rustbgpd --diff` runs off-box), so it assumes the steady
    /// state: an edit to a ready segment plans as the redefine the live
    /// apply will see. A `NotReady` segment has no runtime row, so its live
    /// apply may accept what this classifies as restart-required.
    fn assume_ready(old: &Config, new: &Config) -> Self {
        let explicit: BTreeSet<EthernetSegmentIdentifier> = old
            .ethernet_segments
            .iter()
            .chain(&new.ethernet_segments)
            .filter_map(|cfg| parse_esi(&cfg.esi).ok())
            .collect();
        let stand_ins = (1..=u16::MAX)
            .map(|key| rustbgpd_evpn::lacp_type1_esi([0x02, 0, 0, 0, 0, 0], key))
            .filter(|esi| !explicit.contains(esi));
        let mut bonds = old.auto_lacp_interfaces();
        bonds.extend(new.auto_lacp_interfaces());
        Self(Arc::new(std::sync::RwLock::new(AutoLacpEsisState {
            table: bonds
                .into_iter()
                .zip(stand_ins.map(AutoLacpEsi::Ready))
                .collect(),
            ..Default::default()
        })))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, AutoLacpEsisState> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn table(&self) -> std::sync::RwLockWriteGuard<'_, AutoLacpEsisState> {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn get(&self, interface: &str) -> Option<EthernetSegmentIdentifier> {
        match self.read().table.get(interface) {
            Some(AutoLacpEsi::Ready(esi)) => Some(*esi),
            Some(AutoLacpEsi::Parked(_)) | None => None,
        }
    }

    /// Replace the table with one complete probe round: `snapshot` holds
    /// the ready bonds, and every other bond already in the table parks
    /// its last ESI. Returns whether any bond's ready ESI changed.
    pub(crate) fn replace(&self, snapshot: BTreeMap<String, EthernetSegmentIdentifier>) -> bool {
        let mut state = self.table();
        let was_ready = state.table.iter().filter_map(|(bond, entry)| match entry {
            AutoLacpEsi::Ready(esi) => Some((bond, esi)),
            AutoLacpEsi::Parked(_) => None,
        });
        let changed = !was_ready.eq(snapshot.iter());
        for entry in state.table.values_mut() {
            if let AutoLacpEsi::Ready(esi) = *entry {
                *entry = AutoLacpEsi::Parked(esi);
            }
        }
        state.table.extend(
            snapshot
                .into_iter()
                .map(|(bond, esi)| (bond, AutoLacpEsi::Ready(esi))),
        );
        changed
    }

    /// A single cutoff suffices: any bond that rejoins gets a higher number.
    pub(crate) fn read_start(&self) -> (u64, BTreeSet<String>) {
        let state = self.read();
        (state.last_join, state.joined.keys().cloned().collect())
    }

    /// Bonds that stayed configured throughout this read.
    pub(crate) fn continuous_bonds(&self, cutoff: u64) -> BTreeSet<String> {
        self.read()
            .joined
            .iter()
            .filter(|&(_, joined)| *joined <= cutoff)
            .map(|(bond, _)| bond.clone())
            .collect()
    }

    /// Forget removed bonds and number only new arrivals.
    pub(crate) fn retain_bonds(&self, configured: &BTreeSet<String>) {
        let mut state = self.table();
        state.table.retain(|bond, _| configured.contains(bond));
        state.joined.retain(|bond, _| configured.contains(bond));
        for bond in configured {
            if !state.joined.contains_key(bond) {
                state.last_join += 1;
                let id = state.last_join;
                state.joined.insert(bond.clone(), id);
            }
        }
    }

    /// Current derived ESIs of ready bonds, collision-suppressed ones
    /// included.
    pub(crate) fn ready_esis(&self) -> BTreeSet<EthernetSegmentIdentifier> {
        self.esis(true)
    }

    /// Last derived ESIs of configured bonds that are not ready.
    pub(crate) fn parked_esis(&self) -> BTreeSet<EthernetSegmentIdentifier> {
        self.esis(false)
    }

    fn esis(&self, ready: bool) -> BTreeSet<EthernetSegmentIdentifier> {
        self.read()
            .table
            .values()
            .filter_map(|entry| match (entry, ready) {
                (AutoLacpEsi::Ready(esi), true) | (AutoLacpEsi::Parked(esi), false) => Some(*esi),
                _ => None,
            })
            .collect()
    }
}

/// Resolve a segment's ESI: the literal hex value, or for
/// [`AUTO_LACP_ESI`] the probe's current derived value (`None` while
/// the bond is not ready).
fn segment_esi(
    cfg: &EthernetSegmentConfig,
    esis: &AutoLacpEsis,
) -> Result<Option<EthernetSegmentIdentifier>, ConfigError> {
    if cfg.esi != AUTO_LACP_ESI {
        return parse_esi(&cfg.esi)
            .map(Some)
            .map_err(|e| ConfigError::InvalidEthernetSegment {
                reason: format!("esi {:?}: {e}", cfg.esi),
            });
    }
    let Some(interface) = cfg.interface.as_deref().filter(|i| !i.is_empty()) else {
        return Err(ConfigError::InvalidEthernetSegment {
            reason: format!(
                "esi {AUTO_LACP_ESI:?} requires `interface` naming the 802.3ad bond \
                 whose LACP partner identifies the segment"
            ),
        });
    };
    Ok(esis.get(interface))
}

/// Parse one [`EthernetSegmentConfig`] entry into the runtime
/// [`EthernetSegment`] domain type. Validates the ESI text form,
/// rejects Type 0 (single-homed sentinel), confirms every member
/// VNI exists in the resolved EVPN instance set, and validates the
/// ADR-0085 `interface` / `recovery_delay_seconds` binding fields.
#[expect(
    clippy::too_many_lines,
    reason = "linear ESI/member-VNI/DF-algorithm/preference/redundancy-mode/binding validation reads clearest as one sequence"
)]
fn parse_ethernet_segment(
    cfg: &EthernetSegmentConfig,
    esi: Option<EthernetSegmentIdentifier>,
    known_vnis: &BTreeSet<EvpnInstanceId>,
) -> Result<Option<EthernetSegment>, ConfigError> {
    if esi.is_some_and(|esi| esi.is_zero()) {
        return Err(ConfigError::InvalidEthernetSegment {
            reason: format!(
                "esi {:?}: Type 0 (all-zero) ESI is the single-homed sentinel; \
                 [[ethernet_segments]] entries must use a non-zero ESI",
                cfg.esi
            ),
        });
    }

    if cfg.member_vnis.is_empty() {
        return Err(ConfigError::InvalidEthernetSegment {
            reason: format!(
                "esi {:?}: member_vnis must contain at least one configured EVPN instance",
                cfg.esi
            ),
        });
    }

    let mut member_vnis: BTreeSet<EvpnInstanceId> = BTreeSet::new();
    for raw in &cfg.member_vnis {
        let id = EvpnInstanceId::new(*raw).map_err(|e| ConfigError::InvalidEthernetSegment {
            reason: format!("member_vni {raw}: {e}"),
        })?;
        if !known_vnis.contains(&id) {
            return Err(ConfigError::InvalidEthernetSegment {
                reason: format!(
                    "member_vni {raw} not declared in [[evpn_instances]] — every \
                     ES member VNI must have a matching EVPN instance"
                ),
            });
        }
        if !member_vnis.insert(id) {
            return Err(ConfigError::InvalidEthernetSegment {
                reason: format!("duplicate member_vni {raw} within ESI {:?}", cfg.esi),
            });
        }
    }

    let df_algorithm = match cfg.df_algorithm.as_str() {
        "default-modulo" => DfAlgorithm::DefaultModulo,
        "highest-random-weight" => DfAlgorithm::HighestRandomWeight,
        "highest-preference" => DfAlgorithm::HighestPreference,
        "lowest-preference" => DfAlgorithm::LowestPreference,
        "preference-based" => {
            return Err(ConfigError::InvalidEthernetSegment {
                reason: "df_algorithm `preference-based`: ambiguous RFC 9785 alias; use \
                         `highest-preference` or `lowest-preference`"
                    .to_string(),
            });
        }
        other => {
            return Err(ConfigError::InvalidEthernetSegment {
                reason: format!(
                    "df_algorithm {other:?}: must be `default-modulo`, \
                     `highest-random-weight`, `highest-preference`, or \
                     `lowest-preference`"
                ),
            });
        }
    };
    // Default-modulo and HRW never advertise or use preference. The former
    // default 32768 stays accepted for them so configs that spelled it out
    // still load; it changes nothing on the wire or in the election.
    if !matches!(
        df_algorithm,
        DfAlgorithm::HighestPreference | DfAlgorithm::LowestPreference
    ) && !matches!(cfg.df_preference, DEFAULT_DF_PREFERENCE | 32_768)
    {
        return Err(ConfigError::InvalidEthernetSegment {
            reason: format!(
                "df_preference {}: only RFC 9785 highest-/lowest-preference DF election \
                 uses preference; default-modulo and highest-random-weight accept \
                 only the default {DEFAULT_DF_PREFERENCE} or the former default 32768",
                cfg.df_preference
            ),
        });
    }
    if cfg.df_preference > u32::from(u16::MAX) {
        return Err(ConfigError::InvalidEthernetSegment {
            reason: format!(
                "df_preference {}: must be in the RFC 9785 range 0..=65535",
                cfg.df_preference
            ),
        });
    }
    if cfg.df_dont_preempt
        && !matches!(
            df_algorithm,
            DfAlgorithm::HighestPreference | DfAlgorithm::LowestPreference
        )
    {
        return Err(ConfigError::InvalidEthernetSegment {
            reason: "df_dont_preempt: RFC 9785 Don't-Preempt only applies to the \
                     highest-/lowest-preference DF algorithms; remove it or set \
                     df_algorithm to a preference algorithm"
                .to_string(),
        });
    }

    let redundancy_mode = match cfg.redundancy_mode.as_str() {
        "all-active" => RedundancyMode::AllActive,
        "single-active" => RedundancyMode::SingleActive,
        other => {
            return Err(ConfigError::InvalidEthernetSegment {
                reason: format!(
                    "redundancy_mode {other:?}: must be `all-active` or `single-active`"
                ),
            });
        }
    };

    let originator_ip =
        cfg.originator_ip
            .parse::<IpAddr>()
            .map_err(|e| ConfigError::InvalidEthernetSegment {
                reason: format!("originator_ip {:?}: {e}", cfg.originator_ip),
            })?;
    if originator_ip.is_unspecified() {
        return Err(ConfigError::InvalidEthernetSegment {
            reason: format!(
                "esi {:?}: originator_ip {originator_ip} does not identify a router; use an \
                 address of this VTEP",
                cfg.esi
            ),
        });
    }

    // ADR-0085 decision 1: the attachment-circuit binding. Validated
    // here so EVERY config path (startup, SIGHUP, runtime apply)
    // rejects a malformed binding; the resolved daemon-side map is
    // built separately by `Config::resolve_es_link_bindings` so the
    // domain type the segment actor diffs stays binding-free.
    if let Some(interface) = cfg.interface.as_deref() {
        // No kernel link can match such a name: the binding would silently
        // fail closed into a permanent drain.
        if let Err(reason) = rustbgpd_evpn::validate_kernel_ifname(interface) {
            return Err(ConfigError::InvalidEthernetSegment {
                reason: format!("esi {:?}: interface {interface:?} {reason}", cfg.esi),
            });
        }
    }
    if let Some(delay) = cfg.recovery_delay_seconds {
        if cfg.interface.is_none() {
            return Err(ConfigError::InvalidEthernetSegment {
                reason: format!(
                    "esi {:?}: recovery_delay_seconds is only meaningful with an \
                     `interface` binding (ADR-0085); remove it or bind the \
                     attachment-circuit link",
                    cfg.esi
                ),
            });
        }
        if delay > MAX_ES_RECOVERY_DELAY_SECS {
            return Err(ConfigError::InvalidEthernetSegment {
                reason: format!(
                    "esi {:?}: recovery_delay_seconds {delay} outside the supported \
                     range 0..={MAX_ES_RECOVERY_DELAY_SECS}",
                    cfg.esi
                ),
            });
        }
    }

    Ok(esi.map(|esi| EthernetSegment {
        esi,
        member_vnis,
        df_preference: cfg.df_preference,
        df_algorithm,
        df_dont_preempt: cfg.df_dont_preempt,
        redundancy_mode,
        originator_ip,
    }))
}

/// Parse one [`EvpnIpVrfConfig`] entry into the runtime [`IpVrf`]
/// domain type. Validates the VNI range, RD / RT / Router MAC /
/// device-name shape, and table id; uniqueness across
/// `[[evpn_ip_vrfs]]` and L3↔L2 VNI overlap are checked at the
/// table-build level in `resolve_evpn_ip_vrfs`.
fn parse_evpn_ip_vrf(cfg: &EvpnIpVrfConfig, local_asn: u32) -> Result<IpVrf, ConfigError> {
    if cfg.name.trim().is_empty() {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!("evpn_ip_vrfs[vni={}]: name must not be empty", cfg.vni),
        });
    }
    // Restrict the name to a safe identifier shape — operators may
    // pass these to gRPC / logging / config diffs, and an
    // unrestricted-character name complicates every downstream tool.
    if !cfg
        .name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        || !cfg
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!("name {:?}: must match ^[a-zA-Z][a-zA-Z0-9_-]*$", cfg.name),
        });
    }

    let id = IpVrfId::new(cfg.vni).map_err(|e| ConfigError::InvalidEvpnIpVrf {
        reason: format!("name {:?}: {e}", cfg.name),
    })?;

    let rd = cfg
        .rd
        .parse::<RouteDistinguisher>()
        .map_err(|e| ConfigError::InvalidEvpnIpVrf {
            reason: format!("name {:?}: invalid rd {:?}: {e}", cfg.name, cfg.rd),
        })?;

    let mut rts: Vec<RouteTarget> =
        Vec::with_capacity(cfg.route_targets.len() + usize::from(cfg.auto_derive_route_target));
    for raw in &cfg.route_targets {
        let rt = raw
            .parse::<RouteTarget>()
            .map_err(|e| ConfigError::InvalidEvpnIpVrf {
                reason: format!("name {:?}: invalid route_target {:?}: {e}", cfg.name, raw),
            })?;
        rts.push(rt);
    }
    if cfg.auto_derive_route_target {
        // L3VNI / IP-VRF: plain AS:VNI to match FRR's default tenant-VRF
        // auto-RT (the RFC 8365 opaque form is MAC-VRF-only and FRR does
        // not use it for L3VNIs, so it would not import cross-vendor).
        let rt = RouteTarget::auto_derived_ip_vrf_as_vni(local_asn, cfg.vni).map_err(|e| {
            ConfigError::InvalidEvpnIpVrf {
                reason: format!(
                    "name {:?}: cannot auto_derive_route_target: {e}; disable auto_derive_route_target or configure route_targets manually",
                    cfg.name
                ),
            }
        })?;
        rts.push(rt);
    }
    if rts.is_empty() {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!("name {:?}: route_targets must not be empty", cfg.name),
        });
    }

    let local_vtep_ip =
        cfg.local_vtep_ip
            .parse::<IpAddr>()
            .map_err(|e| ConfigError::InvalidEvpnIpVrf {
                reason: format!(
                    "name {:?}: invalid local_vtep_ip {:?}: {e}",
                    cfg.name, cfg.local_vtep_ip
                ),
            })?;

    let router_mac =
        parse_mac_address(&cfg.router_mac).map_err(|e| ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "name {:?}: invalid router_mac {:?}: {e}",
                cfg.name, cfg.router_mac
            ),
        })?;

    let (overlay_index_mode, esi_overlay_index) = parse_evpn_ip_vrf_overlay_index(cfg)?;
    let vrf = IpVrf::new(
        cfg.name.clone(),
        id,
        rd,
        rts,
        local_vtep_ip,
        router_mac,
        cfg.vrf_device.clone(),
        cfg.l3vxlan_device.clone(),
        cfg.table_id,
    )
    .map_err(|e| ConfigError::InvalidEvpnIpVrf {
        reason: e.to_string(),
    })?;

    if let Some(index) = esi_overlay_index {
        Ok(vrf.with_esi_overlay_index(index.esi, index.mac, index.l2vni))
    } else {
        Ok(vrf.with_overlay_index_mode(overlay_index_mode))
    }
}

#[derive(Debug, Clone, Copy)]
struct ParsedEsiOverlayIndex {
    esi: EthernetSegmentIdentifier,
    mac: MacAddress,
    l2vni: Option<EvpnInstanceId>,
}

fn parse_evpn_ip_vrf_overlay_index(
    cfg: &EvpnIpVrfConfig,
) -> Result<(OverlayIndexMode, Option<ParsedEsiOverlayIndex>), ConfigError> {
    let mode = match cfg.overlay_index_mode {
        OverlayIndexModeConfig::InterfaceLess => OverlayIndexMode::InterfaceLess,
        OverlayIndexModeConfig::GatewayIp => OverlayIndexMode::GatewayIp,
        OverlayIndexModeConfig::Esi => OverlayIndexMode::Esi,
    };
    let l2vni = cfg
        .overlay_index_l2vni
        .map(EvpnInstanceId::new)
        .transpose()
        .map_err(|e| ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "name {:?}: invalid overlay_index_l2vni {:?}: {e}",
                cfg.name, cfg.overlay_index_l2vni
            ),
        })?;
    let esi = cfg
        .overlay_index_esi
        .as_deref()
        .map(parse_esi)
        .transpose()
        .map_err(|e| ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "name {:?}: invalid overlay_index_esi {:?}: {e}",
                cfg.name, cfg.overlay_index_esi
            ),
        })?;
    let mac = cfg
        .overlay_index_mac
        .as_deref()
        .map(parse_mac_address)
        .transpose()
        .map_err(|e| ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "name {:?}: invalid overlay_index_mac {:?}: {e}",
                cfg.name, cfg.overlay_index_mac
            ),
        })?;

    if mode != OverlayIndexMode::Esi {
        if esi.is_some() || mac.is_some() || l2vni.is_some() {
            return Err(ConfigError::InvalidEvpnIpVrf {
                reason: format!(
                    "evpn_ip_vrfs[{}]: overlay_index_esi, overlay_index_mac, and \
                     overlay_index_l2vni are only valid when overlay_index_mode = \"esi\"",
                    cfg.name
                ),
            });
        }
        return Ok((mode, None));
    }

    let Some(esi) = esi else {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_mode = \"esi\" requires overlay_index_esi",
                cfg.name
            ),
        });
    };
    if esi == EthernetSegmentIdentifier::ZERO {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_esi must be non-zero for ESI overlay-index Type 5",
                cfg.name
            ),
        });
    }
    let Some(mac) = mac else {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_mode = \"esi\" requires overlay_index_mac",
                cfg.name
            ),
        });
    };
    if !is_unicast_nonzero_mac(mac) {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_mac must be a unicast non-zero MAC",
                cfg.name
            ),
        });
    }
    Ok((mode, Some(ParsedEsiOverlayIndex { esi, mac, l2vni })))
}

fn validate_esi_overlay_index_vrf(
    vrf: &IpVrf,
    table: &IpVrfTable,
    es_members_by_esi: &BTreeMap<EthernetSegmentIdentifier, BTreeSet<EvpnInstanceId>>,
) -> Result<(), ConfigError> {
    let esi = vrf
        .overlay_index_esi
        .ok_or_else(|| ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_mode = \"esi\" requires overlay_index_esi",
                vrf.name
            ),
        })?;
    let Some(segment_members) = es_members_by_esi.get(&esi) else {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_esi {:02x?} does not match any configured \
                 [[ethernet_segments]].esi",
                vrf.name,
                esi.octets()
            ),
        });
    };
    let linked =
        table
            .referenced_l2vnis(&vrf.name)
            .ok_or_else(|| ConfigError::InvalidEvpnIpVrf {
                reason: format!(
                    "evpn_ip_vrfs[{}]: overlay_index_mode = \"esi\" requires at least one \
                 [[evpn_instances]] with ip_vrf = {:?}",
                    vrf.name, vrf.name
                ),
            })?;
    if linked.is_empty() {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_mode = \"esi\" requires at least one \
                 [[evpn_instances]] with ip_vrf = {:?}",
                vrf.name, vrf.name
            ),
        });
    }
    let selected = if let Some(vni) = vrf.overlay_index_l2vni {
        if !linked.contains(&vni) {
            return Err(ConfigError::InvalidEvpnIpVrf {
                reason: format!(
                    "evpn_ip_vrfs[{}]: overlay_index_l2vni {} is not linked to this IP-VRF",
                    vrf.name,
                    vni.as_u32()
                ),
            });
        }
        vni
    } else if linked.len() == 1 {
        *linked.iter().next().expect("len checked")
    } else {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_mode = \"esi\" with multiple linked L2VNIs \
                 requires overlay_index_l2vni",
                vrf.name
            ),
        });
    };
    if !segment_members.contains(&selected) {
        return Err(ConfigError::InvalidEvpnIpVrf {
            reason: format!(
                "evpn_ip_vrfs[{}]: overlay_index_l2vni {} is not a member of overlay_index_esi {:02x?}",
                vrf.name,
                selected.as_u32(),
                esi.octets()
            ),
        });
    }
    Ok(())
}

fn is_unicast_nonzero_mac(mac: MacAddress) -> bool {
    let octets = mac.octets();
    octets != [0; 6] && (octets[0] & 1) == 0
}

/// Resolve the `[gnmi_dialout]` section into runtime dial-out target
/// specs. Single source of truth for the section's semantic validation:
/// `Config::validate` calls this at load (startup AND SIGHUP reload
/// preflight) so a config that loads always translates, and the daemon /
/// reload wiring reuses the same resolution to (re)apply targets.
///
/// Subscription paths and modes are validated through the api crate's
/// `build_subscription_list`, which runs the exact checks a dial-in
/// `Subscribe` request would — a path the Subscribe server would reject
/// is rejected here, at config load.
pub(crate) fn gnmi_dialout_targets(
    config: &Config,
) -> Result<Vec<rustbgpd_api::gnmi_dialout::DialoutTarget>, String> {
    use rustbgpd_api::gnmi_dialout as dialout;

    let Some(section) = config.gnmi_dialout.as_ref() else {
        return Ok(Vec::new());
    };
    let mut seen_names = HashSet::new();
    let mut targets = Vec::with_capacity(section.targets.len());
    for (i, target) in section.targets.iter().enumerate() {
        let fail = |reason: String| format!("targets[{i}]: {reason}");
        if target.name.is_empty() {
            return Err(fail("name must not be empty".to_string()));
        }
        if !seen_names.insert(target.name.as_str()) {
            return Err(fail(format!("duplicate name {:?}", target.name)));
        }
        // Validate by building and parsing the exact endpoint URI that
        // tonic will dial (DNS names allowed, IPv6 literals bracketed, port > 0).
        let endpoint =
            dialout::validate_target_endpoint(&target.address, target.tls_ca_file.is_some())
                .map_err(fail)?;
        match (&target.tls_cert_file, &target.tls_key_file) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(fail(
                    "tls_cert_file and tls_key_file must be set together".to_string(),
                ));
            }
            (Some(_), Some(_)) if target.tls_ca_file.is_none() => {
                return Err(fail(
                    "tls_cert_file/tls_key_file require tls_ca_file".to_string(),
                ));
            }
            _ => {}
        }
        if target.tls_server_name.is_some() && target.tls_ca_file.is_none() {
            return Err(fail("tls_server_name requires tls_ca_file".to_string()));
        }
        if target.sample_interval == 0 {
            return Err(fail("sample_interval must be > 0".to_string()));
        }
        if target.backoff_initial == 0 {
            return Err(fail("backoff_initial must be > 0".to_string()));
        }
        if target.backoff_max < target.backoff_initial {
            return Err(fail("backoff_max must be >= backoff_initial".to_string()));
        }
        let mode = match target.mode {
            GnmiDialoutModeConfig::Sample => dialout::DialoutMode::Sample,
            GnmiDialoutModeConfig::OnChange => dialout::DialoutMode::OnChange,
        };
        let subscriptions = dialout::build_subscription_list(
            &target.paths,
            mode,
            std::time::Duration::from_secs(target.sample_interval),
        )
        .map_err(fail)?;
        let tls = target.tls_ca_file.as_ref().map(|ca| dialout::DialoutTls {
            ca_file: PathBuf::from(ca),
            cert_file: target.tls_cert_file.as_ref().map(PathBuf::from),
            key_file: target.tls_key_file.as_ref().map(PathBuf::from),
            server_name: target.tls_server_name.clone(),
        });
        targets.push(dialout::DialoutTarget {
            name: target.name.clone(),
            endpoint,
            tls,
            subscriptions,
            backoff_initial: std::time::Duration::from_secs(target.backoff_initial),
            backoff_max: std::time::Duration::from_secs(target.backoff_max),
        });
    }
    Ok(targets)
}

/// Generous bound for the primary TOML document, independent of policy inputs.
pub(crate) const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Read the config text from the same descriptor whose target is retained.
fn read_config_text(
    path: &Path,
) -> std::io::Result<(String, rustbgpd_policy::datasets::SourceFileTarget)> {
    let (mut file, target) = open_config_file(path)?;
    let before = file.metadata()?;
    let mut bytes = Vec::new();
    rustbgpd_api::credential_file::read_bounded(&mut file, MAX_CONFIG_FILE_BYTES, &mut bytes)?;
    let after = file.metadata()?;
    rustbgpd_policy::datasets::check_unchanged_after_read(&before, &after, bytes.len())?;
    let text = String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    Ok((text, target))
}

/// Open a regular config file and retain its target authority; a FIFO never
/// blocks the open, and an oversized file is refused before any read.
fn open_config_file(
    path: &Path,
) -> std::io::Result<(std::fs::File, rustbgpd_policy::datasets::SourceFileTarget)> {
    let (file, target) = rustbgpd_policy::datasets::SourceFileTarget::open(path)?;
    if file.metadata()?.len() > MAX_CONFIG_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("larger than {MAX_CONFIG_FILE_BYTES} bytes"),
        ));
    }
    Ok((file, target))
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::auto_lacp_collision;
