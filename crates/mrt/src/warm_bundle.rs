//! Durable, fail-closed warm-checkpoint bundle storage.
//!
//! This module stops at storage and identity validation. It never restores a
//! route, mutates the RIB, runs selection, releases RFC 4724 deferral, or
//! advertises a recovered candidate. A later boot coordinator must keep all
//! recovered candidates behind that gate.
//!
//! The caller creates the bundle directory before dropping privileges, gives
//! it to the daemon user, and keeps it non-group/world-writable. [`WarmBundleDirectory::open`]
//! pins that directory as a verified file descriptor. Every subsequent read,
//! create, rename, unlink, and fsync is relative to the descriptor, so path
//! replacement and symlink races cannot redirect publication or loading.
//!
//! Publication fsyncs and renames the content-addressed MRT artifact before it
//! atomically replaces `manifest.json`, the commit point, then fsyncs the
//! directory. Any reported publication failure rolls back destination entries
//! to the exact state observed before publication. After that commit succeeds,
//! a best-effort descriptor-relative sweep removes superseded snapshots and
//! recognizable crash-leaked temporary files. Cleanup failure is logged but
//! never invalidates or rolls back the newly committed generation.

use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::Mode;
use nix::unistd::{UnlinkatFlags, geteuid, unlinkat};
use rustix::fs::{RenameFlags, renameat_with};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tracing::{debug, warn};

use crate::codec::{WarmSnapshotBudget, WarmSnapshotBudgetError};
use crate::{ReadError, SnapshotNlri, SnapshotReader};

/// On-disk format understood by this implementation. Version 2 requires
/// RFC 8050 Add-Path entry ordering and subtype assignments; version 1
/// artifacts cannot safely distinguish historical misencoded path IDs.
pub const WARM_BUNDLE_FORMAT_VERSION: u32 = 2;
/// Version of the deterministic resolved import-policy digest framing.
pub const WARM_BUNDLE_POLICY_DIGEST_VERSION: u32 = 1;
/// Fixed manifest file name within a bundle directory.
pub const WARM_BUNDLE_MANIFEST_FILE: &str = "manifest.json";
/// Maximum manifest bytes accepted before JSON parsing (8 MiB).
///
/// Compact manifests use about 250 bytes per peer/family view. This cap
/// leaves room for more than 10,000 dual-stack RR peers while bounding boot
/// allocation and rejecting unreasonable JSON before parsing.
pub const MAX_WARM_BUNDLE_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum MRT artifact bytes accepted by the loader (512 MiB).
///
/// The loader returns verified bytes as one allocation for a future restore
/// consumer. Keep that allocation operationally bounded; raising this cap
/// requires a fully streaming restore consumer rather than reusing the much
/// larger decompression-format ceiling from [`crate::reader`].
pub const MAX_WARM_BUNDLE_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

const MAX_OPAQUE_GENERATION_BYTES: usize = 128;
const MAX_PIT_VIEW_BYTES: usize = u16::MAX as usize;
const MAX_CLEANUP_CANDIDATES: usize = 65_536;
const STREAM_BUFFER_BYTES: usize = 16 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Address family represented by one cached peer view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WarmBundleFamilyV1 {
    /// IPv4 unicast (`AFI=1`, `SAFI=1`).
    Ipv4Unicast,
    /// IPv6 unicast (`AFI=2`, `SAFI=1`).
    Ipv6Unicast,
    /// L2VPN EVPN (`AFI=25`, `SAFI=70`).
    L2vpnEvpn,
}

/// Semantic route view carried by a warm checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WarmBundleViewKindV1 {
    /// Routes accepted from the peer after import-policy permit/modification.
    #[serde(
        rename = "adj-rib-in-post-import-policy",
        alias = "adj-rib-in-pre-policy"
    )]
    AdjRibInPostImportPolicy,
}

/// Exact eligible peer/family view identity bound by the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmBundleViewV1 {
    /// V1 semantic view. Loc-RIB and Adj-RIB-Out are never accepted.
    pub kind: WarmBundleViewKindV1,
    /// Configured peer address.
    pub peer: IpAddr,
    /// Configured peer ASN.
    pub peer_asn: u32,
    /// Peer BGP identifier from the `PEER_INDEX_TABLE`.
    pub peer_router_id: Ipv4Addr,
    /// Address family represented by the bundle, including an empty view.
    pub family: WarmBundleFamilyV1,
    /// Whether Add-Path receive was negotiated for this view.
    pub add_path_receive: bool,
}

/// Versioned digest of all resolved import policies covering the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmBundlePolicyDigestV1 {
    /// Canonical framing version.
    pub version: u32,
    /// Lowercase SHA-256 of the domain-separated canonical policy inventory.
    pub sha256: String,
}

/// One input to [`resolved_import_policy_digest_v1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmBundlePolicyInputV1 {
    /// View whose fully resolved policy follows.
    pub view: WarmBundleViewV1,
    /// Stable, canonical bytes of the effective policy, not a process counter.
    pub canonical_policy: Vec<u8>,
}

/// Frozen view projection used only by the V1 policy-digest framing.
///
/// Early V1 manifests mislabeled the already post-import-policy RIB view as
/// `adj-rib-in-pre-policy`. Correcting the public manifest spelling must not
/// invalidate the resolved-policy digest of already published generations, so
/// the V1 digest deliberately retains that legacy token and field order.
#[derive(Serialize)]
struct WarmBundlePolicyDigestViewV1 {
    kind: &'static str,
    peer: IpAddr,
    peer_asn: u32,
    peer_router_id: Ipv4Addr,
    family: WarmBundleFamilyV1,
    add_path_receive: bool,
}

impl From<&WarmBundleViewV1> for WarmBundlePolicyDigestViewV1 {
    fn from(view: &WarmBundleViewV1) -> Self {
        Self {
            kind: "adj-rib-in-pre-policy",
            peer: view.peer,
            peer_asn: view.peer_asn,
            peer_router_id: view.peer_router_id,
            family: view.family,
            add_path_receive: view.add_path_receive,
        }
    }
}

/// Deterministically digest strictly sorted resolved import-policy inputs.
///
/// The framing includes a domain/version prefix and length-prefixes both the
/// canonical JSON view identity and caller-produced canonical policy bytes.
/// This makes the digest stable across processes and unambiguous.
///
/// # Errors
///
/// Returns [`WarmBundleError::NonCanonicalPolicyInputs`] unless inputs are
/// strictly ordered by view and cover no view twice.
pub fn resolved_import_policy_digest_v1(
    inputs: &[WarmBundlePolicyInputV1],
) -> Result<WarmBundlePolicyDigestV1, WarmBundleError> {
    if inputs.is_empty() || inputs.windows(2).any(|pair| pair[0].view >= pair[1].view) {
        return Err(WarmBundleError::NonCanonicalPolicyInputs);
    }
    let mut digest = Sha256::new();
    digest.update(b"rustbgpd/warm-bundle/resolved-import-policy\0");
    digest.update(WARM_BUNDLE_POLICY_DIGEST_VERSION.to_be_bytes());
    for input in inputs {
        let legacy_view = WarmBundlePolicyDigestViewV1::from(&input.view);
        let view = serde_json::to_vec(&legacy_view).map_err(WarmBundleError::CorruptManifest)?;
        update_len_prefixed(&mut digest, &view);
        update_len_prefixed(&mut digest, &input.canonical_policy);
    }
    Ok(WarmBundlePolicyDigestV1 {
        version: WARM_BUNDLE_POLICY_DIGEST_VERSION,
        sha256: digest_hex(digest.finalize()),
    })
}

/// Identity and manifest-authored metadata committed with one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmBundleIdentityV1 {
    /// Opaque generation issued by the checkpoint coordinator.
    pub checkpoint_generation: String,
    /// UTC Unix seconds at which the snapshot was committed.
    pub created_at_utc_seconds: i64,
    /// Monotonic revision of the snapshot operation.
    pub snapshot_revision: u64,
    /// Local ASN at snapshot time.
    pub local_asn: u32,
    /// Local router ID, also bound to the MRT collector BGP ID.
    pub local_router_id: Ipv4Addr,
    /// Exact `PEER_INDEX_TABLE` view name/generation.
    pub peer_index_table_view: String,
    /// SHA-256 of the canonical effective configuration.
    pub config_sha256: String,
    /// Deterministic digest of all fully resolved import policies.
    pub resolved_import_policy: WarmBundlePolicyDigestV1,
    /// Strictly sorted, duplicate-free peer/family views.
    pub views: Vec<WarmBundleViewV1>,
}

/// Current boot contract derived without trusting manifest-authored metadata.
///
/// The restart marker supplies only `checkpoint_generation`; every other field
/// comes from current validated configuration and, for negotiated view fields,
/// the current session before candidate adoption. Snapshot time/revision and
/// the `PEER_INDEX_TABLE` view remain manifest-authored and are validated
/// through freshness and MRT semantic checks instead of being copied here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmBundleExpectedV1 {
    /// Exact generation referenced by the independently validated marker.
    pub checkpoint_generation: String,
    /// Current local ASN.
    pub local_asn: u32,
    /// Current local router ID.
    pub local_router_id: Ipv4Addr,
    /// SHA-256 of the current canonical effective configuration.
    pub config_sha256: String,
    /// Deterministic digest of current fully resolved import policies.
    pub resolved_import_policy: WarmBundlePolicyDigestV1,
    /// Current eligible static peer/family/session identity and Add-Path views.
    pub views: Vec<WarmBundleViewV1>,
}

/// Caller-supplied wall-clock freshness policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarmBundleFreshnessV1 {
    /// Current UTC Unix seconds, supplied by the boot coordinator.
    pub now_utc_seconds: i64,
    /// Maximum accepted checkpoint age.
    pub max_age_seconds: u64,
    /// Maximum accepted clock skew into the future.
    pub max_future_skew_seconds: u64,
}

/// Content-addressed MRT artifact descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmBundleArtifactV1 {
    /// Single path component relative to the trusted directory descriptor.
    pub path: String,
    /// Exact artifact size.
    pub size_bytes: u64,
    /// Lowercase SHA-256 of the artifact bytes.
    pub sha256: String,
}

/// Manifest schema retained under its original Rust name. The on-disk
/// `format_version` independently identifies the MRT encoding contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmBundleManifestV1 {
    /// Must equal [`WARM_BUNDLE_FORMAT_VERSION`].
    pub format_version: u32,
    /// Exact boot identity for fail-closed adoption.
    pub identity: WarmBundleIdentityV1,
    /// Integrity and path binding for the MRT artifact.
    pub snapshot: WarmBundleArtifactV1,
    /// Exact route counts aligned with sorted `identity.views`, including zero.
    pub view_route_counts: Vec<u64>,
}

/// A fully byte- and semantically-verified bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmBundleV1 {
    /// Parsed and validated manifest.
    pub manifest: WarmBundleManifestV1,
    /// Verified MRT bytes. No route has been restored or selected.
    pub snapshot: Vec<u8>,
}

/// An owner-verified, pinned bundle directory descriptor.
#[derive(Debug)]
pub struct WarmBundleDirectory {
    file: File,
    display_path: PathBuf,
}

impl WarmBundleDirectory {
    /// Open a preexisting directory without following its final symlink.
    ///
    /// The directory must be owned by the daemon's effective UID and must not
    /// be writable by group or other. This function never creates or chmods it.
    ///
    /// # Errors
    ///
    /// Returns a typed filesystem rejection or I/O error.
    pub fn open(path: &Path) -> Result<Self, WarmBundleError> {
        let fd = open(
            path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| nix_io(path, source))?;
        let file = File::from(fd);
        validate_owner_mode(&file, path, "directory", true)?;
        Ok(Self {
            file,
            display_path: path.to_path_buf(),
        })
    }

    /// Open a single child directory relative to an already pinned parent.
    ///
    /// This is used by the daemon to keep the restart marker and bundle below
    /// the same owner-verified runtime-state directory authority. `name` must
    /// be exactly one ordinary path component; the child itself is opened with
    /// `O_NOFOLLOW` and receives the same owner/mode validation as [`Self::open`].
    ///
    /// # Errors
    ///
    /// Returns a typed validation or descriptor-relative I/O error.
    pub fn open_at(
        parent: &File,
        parent_display_path: &Path,
        name: &str,
    ) -> Result<Self, WarmBundleError> {
        let component = Path::new(name);
        if component.components().count() != 1
            || component.file_name().and_then(|value| value.to_str()) != Some(name)
            || matches!(name, "" | "." | "..")
        {
            return Err(WarmBundleError::InvalidSnapshotPath {
                path: name.to_string(),
            });
        }
        let display_path = parent_display_path.join(name);
        let fd = openat(
            parent,
            name,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|source| nix_io(&display_path, source))?;
        let file = File::from(fd);
        validate_owner_mode(&file, &display_path, "directory", true)?;
        Ok(Self { file, display_path })
    }

    /// Remove only recognizable orphaned warm-bundle entries at startup.
    ///
    /// A missing manifest permits cleanup of canonical snapshot and temporary
    /// names. A present manifest must be structurally valid and remain
    /// byte-identical through the deletion guard; its selected snapshot is
    /// always preserved. Snapshot contents are never opened, hashed, decoded,
    /// or adopted by this storage-only pass.
    ///
    /// # Errors
    ///
    /// Returns an error without deleting anything when the manifest is
    /// corrupt, unsafe, oversized, or changes before deletion, or when the
    /// directory scan fails. When the directory holds more candidates than
    /// the bounded inventory, the pass removes the first cap-worth in name
    /// order and still reports the over-cap error. A durability-sync error
    /// can be reported after canonical stale entries were already removed.
    pub fn scavenge_owned_entries(&self) -> Result<WarmBundleCleanupReport, WarmBundleError> {
        scavenge_owned_entries_inner(self, FaultPoint::None)
    }
}

/// Outcome of one guarded warm-bundle cleanup pass.
#[derive(Debug)]
pub struct WarmBundleCleanupReport {
    removed: u64,
    failed: u64,
    first_failure: Option<WarmBundleError>,
}

impl WarmBundleCleanupReport {
    /// Number of canonical stale entries removed durably by the pass.
    #[must_use]
    pub const fn removed(&self) -> u64 {
        self.removed
    }

    /// Number of entry-local unlink failures skipped by the pass.
    #[must_use]
    pub const fn failed(&self) -> u64 {
        self.failed
    }

    /// First entry-local unlink failure, in deterministic bytewise name order.
    #[must_use]
    pub const fn first_failure(&self) -> Option<&WarmBundleError> {
        self.first_failure.as_ref()
    }
}

/// Warm-bundle storage or validation failure.
#[derive(Debug, Error)]
pub enum WarmBundleError {
    /// A filesystem operation failed.
    #[error("warm bundle I/O at {path}: {source}")]
    Io {
        /// Path or logical directory entry involved.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: io::Error,
    },
    /// A primary publication failure was followed by a rollback or cleanup
    /// failure. The primary error remains first and is never replaced.
    #[error("{primary}; recovery also failed: {recovery}")]
    RecoveryFailed {
        /// Error that caused publication to fail.
        primary: Box<WarmBundleError>,
        /// Later rollback or cleanup error.
        recovery: Box<WarmBundleError>,
    },
    /// A cleanup pass exceeded its bounded candidate inventory. The pass
    /// still processed the first `cap` candidates in name order, so the
    /// directory shrinks across passes.
    #[error("warm bundle cleanup found more than {cap} canonical candidates")]
    CleanupCandidateLimitExceeded {
        /// Maximum candidate count processed by one cleanup pass.
        cap: usize,
    },
    /// Directory/file ownership or permissions were unsafe.
    #[error("warm bundle {role} has unsafe owner or mode: {path}")]
    UnsafePermissions {
        /// Logical role.
        role: &'static str,
        /// Display-only path.
        path: PathBuf,
    },
    /// An opened object was not the required regular file/directory.
    #[error("warm bundle {role} has unsafe filesystem type: {path}")]
    UnsafeFileType {
        /// Logical role.
        role: &'static str,
        /// Display-only path.
        path: PathBuf,
    },
    /// A file exceeded its hard read cap.
    #[error("warm bundle {role} is {actual} bytes, exceeding the {cap}-byte cap")]
    FileTooLarge {
        /// Logical role.
        role: &'static str,
        /// Observed or declared length.
        actual: u64,
        /// Maximum accepted length.
        cap: u64,
    },
    /// A bounded artifact could not be allocated without risking process abort.
    #[error("warm bundle {role} could not reserve {requested} bytes")]
    AllocationFailed {
        /// Logical role.
        role: &'static str,
        /// Requested allocation size.
        requested: u64,
    },
    /// The coordinated shutdown budget cancelled or expired.
    #[error(transparent)]
    WarmSnapshotBudget(#[from] WarmSnapshotBudgetError),
    /// JSON was torn, malformed, or not the exact V1 shape.
    #[error("warm bundle manifest is torn or corrupt: {0}")]
    CorruptManifest(#[source] serde_json::Error),
    /// Unsupported on-disk version.
    #[error("unsupported warm bundle format version {found}; expected {expected}")]
    UnsupportedVersion {
        /// Version found.
        found: u32,
        /// Implemented version.
        expected: u32,
    },
    /// A digest field was not canonical lowercase SHA-256.
    #[error("warm bundle {field} is not a lowercase 64-character SHA-256 digest")]
    InvalidDigest {
        /// Invalid field.
        field: &'static str,
    },
    /// Policy inputs were empty, duplicate, or unsorted.
    #[error("resolved import-policy inputs must be strictly sorted and duplicate-free")]
    NonCanonicalPolicyInputs,
    /// At least one view is required.
    #[error("warm bundle identity contains no peer/family views")]
    EmptyViews,
    /// Views must be deterministic and unambiguous.
    #[error(
        "warm bundle peer/family views must be strictly sorted, duplicate-free, and identify one profile per peer/family"
    )]
    NonCanonicalViews,
    /// A view profile cannot be represented by the V1 MRT subset.
    #[error("unsupported warm bundle view profile: {reason}")]
    UnsupportedViewProfile {
        /// Why the profile is unsupported.
        reason: &'static str,
    },
    /// An opaque string was empty, oversized, or contained controls.
    #[error("warm bundle {field} is not a valid bounded opaque identifier")]
    InvalidOpaqueIdentity {
        /// Invalid field.
        field: &'static str,
    },
    /// The manifest attempted to select an unsafe artifact name.
    #[error("invalid warm bundle snapshot path {path:?}")]
    InvalidSnapshotPath {
        /// Rejected value.
        path: String,
    },
    /// Current boot identity differs from checkpoint identity.
    #[error("warm bundle {field} does not match current boot identity")]
    IdentityMismatch {
        /// Component that differed.
        field: &'static str,
    },
    /// Checkpoint is older than the caller's freshness window.
    #[error("warm bundle checkpoint is too old")]
    Expired,
    /// Checkpoint timestamp exceeds allowed future skew.
    #[error("warm bundle checkpoint timestamp is too far in the future")]
    FutureTimestamp,
    /// Artifact metadata did not match the opened file.
    #[error("warm bundle snapshot size mismatch: manifest={declared}, file={actual}")]
    SnapshotSizeMismatch {
        /// Size recorded in manifest.
        declared: u64,
        /// Size read.
        actual: u64,
    },
    /// Artifact content did not match its digest.
    #[error("warm bundle snapshot SHA-256 mismatch")]
    SnapshotHashMismatch,
    /// MRT framing or content was malformed/incomplete.
    #[error("warm bundle MRT validation failed: {0}")]
    InvalidMrt(#[source] ReadError),
    /// An EVPN NLRI was structurally framed but not semantically decodable.
    #[error("warm bundle MRT EVPN NLRI validation failed: {0}")]
    InvalidEvpnNlri(#[source] rustbgpd_wire::error::DecodeError),
    /// MRT contained a record type the recovery path would skip.
    #[error("warm bundle MRT contains {count} skipped or unknown records")]
    SkippedMrtRecords {
        /// Number skipped by [`SnapshotReader`].
        count: u64,
    },
    /// MRT decoding needed loss-tolerant recovery, which is unsuitable for a
    /// byte- and semantically-exact warm checkpoint.
    #[error(
        "warm bundle MRT recovery discarded {discarded_path_attributes} path attributes and {discarded_bgpls_nlris} BGP-LS NLRIs"
    )]
    RecoveredMrtData {
        /// Malformed path-attribute instances omitted by the reader.
        discarded_path_attributes: u64,
        /// Malformed BGP-LS NLRIs omitted from otherwise usable attributes.
        discarded_bgpls_nlris: u64,
    },
    /// MRT semantic inventory did not exactly match the manifest.
    #[error("warm bundle MRT {field} does not match the manifest")]
    MrtIdentityMismatch {
        /// Mismatched semantic field.
        field: &'static str,
    },
}

/// Atomically publish a warm-checkpoint bundle in the current format.
///
/// The directory must already be pinned by [`WarmBundleDirectory::open`].
/// The snapshot is semantically validated before any filesystem mutation.
///
/// # Errors
///
/// Returns a typed validation, MRT, or durable I/O error.
pub fn write_warm_bundle(
    directory: &WarmBundleDirectory,
    identity: WarmBundleIdentityV1,
    snapshot: &[u8],
) -> Result<WarmBundleManifestV1, WarmBundleError> {
    write_warm_bundle_inner(directory, identity, snapshot, FaultPoint::None, None)
}

/// Atomically publish a bundle while observing the shutdown work budget.
///
/// Semantic validation, hashing, chunked writes, fsync boundaries, and the
/// final manifest commit all recheck the same cancellation token and monotonic
/// deadline used by bounded MRT encoding. Cancellation before the manifest
/// rename cannot select a partial or orphan artifact.
///
/// # Errors
///
/// Returns the same errors as [`write_warm_bundle`], plus
/// [`WarmBundleError::WarmSnapshotBudget`] when shutdown cancellation or the
/// terminal deadline fires.
pub fn write_warm_bundle_bounded(
    directory: &WarmBundleDirectory,
    identity: WarmBundleIdentityV1,
    snapshot: &[u8],
    budget: &WarmSnapshotBudget,
) -> Result<WarmBundleManifestV1, WarmBundleError> {
    write_warm_bundle_inner(
        directory,
        identity,
        snapshot,
        FaultPoint::None,
        Some(budget),
    )
}

/// Load only an exact, fresh, byte- and semantically-valid bundle.
///
/// `expected` must be derived independently from current configuration and
/// checkpoint coordination, never copied from the manifest under inspection.
/// This function drains the entire [`SnapshotReader`] but restores no routes.
///
/// # Errors
///
/// Any mismatch is a cold-boot result for the caller.
pub fn load_warm_bundle(
    directory: &WarmBundleDirectory,
    expected: &WarmBundleExpectedV1,
    freshness: WarmBundleFreshnessV1,
) -> Result<WarmBundleV1, WarmBundleError> {
    validate_expected(expected)?;
    let manifest_bytes = read_entry_bounded(
        directory,
        WARM_BUNDLE_MANIFEST_FILE,
        "manifest",
        MAX_WARM_BUNDLE_MANIFEST_BYTES,
    )?;
    let manifest: WarmBundleManifestV1 =
        serde_json::from_slice(&manifest_bytes).map_err(WarmBundleError::CorruptManifest)?;
    validate_manifest(&manifest, expected, freshness)?;
    let snapshot = read_verified_snapshot(directory, &manifest.snapshot)?;
    let actual_counts = validate_snapshot_semantics(&snapshot, &manifest.identity, None)?;
    if actual_counts != manifest.view_route_counts {
        return Err(WarmBundleError::MrtIdentityMismatch {
            field: "per-view route counts",
        });
    }
    Ok(WarmBundleV1 { manifest, snapshot })
}

fn write_warm_bundle_inner(
    directory: &WarmBundleDirectory,
    identity: WarmBundleIdentityV1,
    snapshot: &[u8],
    fault: FaultPoint,
    budget: Option<&WarmSnapshotBudget>,
) -> Result<WarmBundleManifestV1, WarmBundleError> {
    if let Some(budget) = budget {
        budget.check()?;
        budget.check_growth(0, snapshot.len())?;
    }
    validate_identity(&identity)?;
    let size_bytes = u64::try_from(snapshot.len()).unwrap_or(u64::MAX);
    if size_bytes > MAX_WARM_BUNDLE_SNAPSHOT_BYTES {
        return Err(WarmBundleError::FileTooLarge {
            role: "snapshot",
            actual: size_bytes,
            cap: MAX_WARM_BUNDLE_SNAPSHOT_BYTES,
        });
    }
    let view_route_counts = validate_snapshot_semantics(snapshot, &identity, budget)?;
    let sha256 = sha256_hex_bounded(snapshot, budget)?;
    let manifest = WarmBundleManifestV1 {
        format_version: WARM_BUNDLE_FORMAT_VERSION,
        identity,
        snapshot: WarmBundleArtifactV1 {
            path: snapshot_name(&sha256),
            size_bytes,
            sha256,
        },
        view_route_counts,
    };
    let encoded = encode_manifest_bounded(&manifest, MAX_WARM_BUNDLE_MANIFEST_BYTES)?;
    let artifact_publication = write_atomic_at(
        directory,
        &manifest.snapshot.path,
        snapshot,
        AtomicRole::Artifact,
        fault,
        budget,
    )?;
    if let Err(error) = write_atomic_at(
        directory,
        WARM_BUNDLE_MANIFEST_FILE,
        &encoded,
        AtomicRole::Manifest,
        fault,
        budget,
    ) {
        if artifact_publication == AtomicPublication::Created
            && let Err(recovery) =
                remove_committed_destination(directory, &manifest.snapshot.path, fault)
        {
            return Err(recovery_failed(error, recovery));
        }
        return Err(error);
    }
    match cleanup_committed_bundle(directory, &manifest.snapshot.path, &encoded, fault, budget) {
        Ok(report) if report.failed() > 0 => {
            warn!(
                removed = report.removed(),
                failed = report.failed(),
                first_error = %report.first_failure().expect("failed cleanup has a first error"),
                current_snapshot = %manifest.snapshot.path,
                "warm bundle remains committed but some stale entries could not be removed"
            );
        }
        Ok(report) if report.removed() > 0 => {
            debug!(
                removed = report.removed(),
                current_snapshot = %manifest.snapshot.path,
                "removed superseded warm-bundle entries after commit"
            );
        }
        Ok(_) => {}
        Err(error) => {
            warn!(
                error = %error,
                current_snapshot = %manifest.snapshot.path,
                "warm bundle remains committed but post-commit cleanup is incomplete"
            );
        }
    }
    Ok(manifest)
}

/// Remove only names created by this module, after the manifest commit is
/// durable. Unknown entries are deliberately left alone. The current
/// manifest's exact content-addressed snapshot is never a cleanup candidate.
fn cleanup_committed_bundle(
    directory: &WarmBundleDirectory,
    current_snapshot: &str,
    committed_manifest: &[u8],
    #[cfg_attr(not(test), allow(unused_variables))] fault: FaultPoint,
    budget: Option<&WarmSnapshotBudget>,
) -> Result<WarmBundleCleanupReport, WarmBundleError> {
    cleanup_owned_candidates(
        directory,
        CleanupManifestGuard::Exact {
            bytes: committed_manifest,
            current_snapshot,
        },
        fault,
        budget,
    )
}

#[derive(Debug, Clone, Copy)]
enum CleanupManifestGuard<'a> {
    Missing,
    Exact {
        bytes: &'a [u8],
        current_snapshot: &'a str,
    },
}

fn scavenge_owned_entries_inner(
    directory: &WarmBundleDirectory,
    #[cfg_attr(not(test), allow(unused_variables))] fault: FaultPoint,
) -> Result<WarmBundleCleanupReport, WarmBundleError> {
    let manifest_bytes = match read_entry_bounded(
        directory,
        WARM_BUNDLE_MANIFEST_FILE,
        "manifest",
        MAX_WARM_BUNDLE_MANIFEST_BYTES,
    ) {
        Ok(bytes) => Some(bytes),
        Err(WarmBundleError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };

    match manifest_bytes.as_deref() {
        Some(bytes) => {
            let manifest: WarmBundleManifestV1 =
                serde_json::from_slice(bytes).map_err(WarmBundleError::CorruptManifest)?;
            validate_manifest_structure(&manifest)?;
            cleanup_owned_candidates(
                directory,
                CleanupManifestGuard::Exact {
                    bytes,
                    current_snapshot: &manifest.snapshot.path,
                },
                fault,
                None,
            )
        }
        None => cleanup_owned_candidates(directory, CleanupManifestGuard::Missing, fault, None),
    }
}

fn cleanup_owned_candidates(
    directory: &WarmBundleDirectory,
    guard: CleanupManifestGuard<'_>,
    #[cfg_attr(not(test), allow(unused_variables))] fault: FaultPoint,
    budget: Option<&WarmSnapshotBudget>,
) -> Result<WarmBundleCleanupReport, WarmBundleError> {
    #[cfg(test)]
    fail_if(fault, FaultPoint::CleanupScan)
        .map_err(|source| io_error(&directory.display_path, source))?;

    let current_snapshot = match guard {
        CleanupManifestGuard::Missing => None,
        CleanupManifestGuard::Exact {
            current_snapshot, ..
        } => Some(current_snapshot.as_bytes()),
    };
    let (candidates, over_cap) = collect_cleanup_candidates(directory, current_snapshot, budget)?;

    if !candidates.is_empty() {
        #[cfg(test)]
        match fault {
            FaultPoint::CleanupReplaceManifestAfterScan => std::fs::write(
                directory.display_path.join(WARM_BUNDLE_MANIFEST_FILE),
                b"changed after cleanup scan",
            )
            .map_err(|source| io_error(&directory.display_path, source))?,
            FaultPoint::CleanupCreateManifestAfterScan => std::fs::write(
                directory.display_path.join(WARM_BUNDLE_MANIFEST_FILE),
                b"appeared after cleanup scan",
            )
            .map_err(|source| io_error(&directory.display_path, source))?,
            _ => {}
        }
        verify_cleanup_manifest_guard(directory, guard, budget)?;
    }

    let mut removed = 0_u64;
    let mut failed = 0_u64;
    let mut first_failure = None;
    let mut pending_error = None;
    for name in candidates {
        #[cfg(test)]
        if removed > 0 && matches!(fault, FaultPoint::CleanupBudgetAfterFirstUnlinkAndDirSync) {
            pending_error = Some(WarmSnapshotBudgetError::Cancelled.into());
            break;
        }
        if let Some(budget) = budget
            && let Err(error) = budget.check()
        {
            pending_error = Some(error.into());
            break;
        }
        let display = directory.display_path.join(&name);

        #[cfg(test)]
        let injected_error = (fault == FaultPoint::CleanupUnlink && removed == 0 && failed == 0)
            .then(|| io::Error::other("injected cleanup unlink failure"));
        #[cfg(not(test))]
        let injected_error: Option<io::Error> = None;
        let result = injected_error.map_or_else(
            || {
                unlinkat(
                    &directory.file,
                    name.as_os_str(),
                    UnlinkatFlags::NoRemoveDir,
                )
                .map_err(errno_io)
            },
            Err,
        );
        match result {
            Ok(()) => {
                removed = removed.saturating_add(1);
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                failed = failed.saturating_add(1);
                if first_failure.is_none() {
                    first_failure = Some(io_error(&display, source));
                }
            }
        }
    }
    if pending_error.is_none()
        && let Some(budget) = budget
        && let Err(error) = budget.check()
    {
        pending_error = Some(error.into());
    }
    if removed > 0
        && let Err(sync_error) = sync_cleanup_directory(directory, fault)
    {
        return Err(match pending_error.take() {
            Some(primary) => recovery_failed(primary, sync_error),
            None => sync_error,
        });
    }
    if let Some(error) = pending_error {
        return Err(error);
    }
    if over_cap {
        // Surfaced only after this pass removed its bounded inventory, so
        // the condition stays visible while every pass makes progress.
        return Err(WarmBundleError::CleanupCandidateLimitExceeded {
            cap: MAX_CLEANUP_CANDIDATES,
        });
    }
    Ok(WarmBundleCleanupReport {
        removed,
        failed,
        first_failure,
    })
}

fn sync_cleanup_directory(
    directory: &WarmBundleDirectory,
    #[cfg_attr(not(test), allow(unused_variables))] fault: FaultPoint,
) -> Result<(), WarmBundleError> {
    #[cfg(test)]
    fail_if(fault, FaultPoint::CleanupDirSync)
        .map_err(|source| io_error(&directory.display_path, source))?;
    directory
        .file
        .sync_all()
        .map_err(|source| io_error(&directory.display_path, source))
}

fn collect_cleanup_candidates(
    directory: &WarmBundleDirectory,
    current_snapshot: Option<&[u8]>,
    budget: Option<&WarmSnapshotBudget>,
) -> Result<(Vec<OsString>, bool), WarmBundleError> {
    let cloned = directory
        .file
        .try_clone()
        .map_err(|source| io_error(&directory.display_path, source))?;
    let owned: OwnedFd = cloned.into();
    let mut entries =
        Dir::from_fd(owned).map_err(|source| nix_io(&directory.display_path, source))?;
    let mut candidates = BinaryHeap::<OsString>::new();
    let mut over_cap = false;
    for entry in entries.iter() {
        if let Some(budget) = budget {
            budget.check()?;
        }
        let entry = entry.map_err(|source| nix_io(&directory.display_path, source))?;
        let name = entry.file_name();
        let bytes = name.to_bytes();
        if current_snapshot == Some(bytes)
            || (!is_content_addressed_snapshot(bytes) && !is_atomic_temp_name(bytes))
        {
            continue;
        }
        candidates
            .try_reserve(1)
            .map_err(|_| WarmBundleError::AllocationFailed {
                role: "cleanup candidate inventory",
                requested: u64::try_from(candidates.len().saturating_add(1)).unwrap_or(u64::MAX),
            })?;
        candidates.push(OsString::from_vec(bytes.to_vec()));
        if candidates.len() > MAX_CLEANUP_CANDIDATES {
            // Keep only the first cap-worth of names: this pass still makes
            // deletion progress, so an over-cap directory shrinks across
            // passes instead of failing every future cleanup unchanged.
            candidates.pop();
            over_cap = true;
        }
    }
    Ok((candidates.into_sorted_vec(), over_cap))
}

fn verify_cleanup_manifest_guard(
    directory: &WarmBundleDirectory,
    guard: CleanupManifestGuard<'_>,
    budget: Option<&WarmSnapshotBudget>,
) -> Result<(), WarmBundleError> {
    match guard {
        CleanupManifestGuard::Exact { bytes, .. } => verify_existing_entry(
            directory,
            WARM_BUNDLE_MANIFEST_FILE,
            "manifest",
            bytes,
            budget,
        ),
        CleanupManifestGuard::Missing => match open_entry(
            directory,
            WARM_BUNDLE_MANIFEST_FILE,
            "manifest",
            OFlag::O_RDONLY,
            Mode::empty(),
        ) {
            Err(WarmBundleError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Ok(())
            }
            Ok(_) => Err(io_error(
                &directory.display_path.join(WARM_BUNDLE_MANIFEST_FILE),
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "manifest appeared during cleanup",
                ),
            )),
            Err(error) => Err(error),
        },
    }
}

fn is_content_addressed_snapshot(name: &[u8]) -> bool {
    const PREFIX: &[u8] = b"snapshot-";
    const SUFFIX: &[u8] = b".mrt";
    name.len() == PREFIX.len() + 64 + SUFFIX.len()
        && name.starts_with(PREFIX)
        && name.ends_with(SUFFIX)
        && name[PREFIX.len()..PREFIX.len() + 64]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn is_atomic_temp_name(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b".") else {
        return false;
    };
    let Some(marker) = rest.windows(5).position(|window| window == b".tmp.") else {
        return false;
    };
    let base = &rest[..marker];
    if base != WARM_BUNDLE_MANIFEST_FILE.as_bytes() && !is_content_addressed_snapshot(base) {
        return false;
    }
    let mut identifiers = rest[marker + 5..].split(|byte| *byte == b'.');
    let Some(pid) = identifiers.next() else {
        return false;
    };
    let Some(sequence) = identifiers.next() else {
        return false;
    };
    identifiers.next().is_none()
        && !pid.is_empty()
        && pid.iter().all(u8::is_ascii_digit)
        && !sequence.is_empty()
        && sequence.iter().all(u8::is_ascii_digit)
}

#[derive(Debug, Clone, Copy)]
enum ManifestWriteFailure {
    Limit { attempted: usize },
    Allocation { attempted: usize },
}

struct BoundedManifestWriter {
    bytes: Vec<u8>,
    cap: usize,
    failure: Option<ManifestWriteFailure>,
}

impl BoundedManifestWriter {
    fn new(cap: usize) -> Self {
        Self {
            bytes: Vec::new(),
            cap,
            failure: None,
        }
    }
}

impl io::Write for BoundedManifestWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let attempted = self.bytes.len().checked_add(input.len()).ok_or_else(|| {
            self.failure = Some(ManifestWriteFailure::Limit {
                attempted: usize::MAX,
            });
            io::Error::other("manifest size overflow")
        })?;
        if attempted > self.cap {
            self.failure = Some(ManifestWriteFailure::Limit { attempted });
            return Err(io::Error::other("manifest size limit exceeded"));
        }
        if attempted > self.bytes.capacity() {
            let target = attempted
                .max(self.bytes.capacity().max(4096).saturating_mul(2))
                .min(self.cap);
            if self
                .bytes
                .try_reserve_exact(target.saturating_sub(self.bytes.len()))
                .is_err()
            {
                self.failure = Some(ManifestWriteFailure::Allocation { attempted });
                return Err(io::Error::other("manifest allocation failed"));
            }
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_manifest_bounded(
    manifest: &WarmBundleManifestV1,
    cap: u64,
) -> Result<Vec<u8>, WarmBundleError> {
    let cap = usize::try_from(cap).map_err(|_| WarmBundleError::AllocationFailed {
        role: "manifest",
        requested: cap,
    })?;
    let mut writer = BoundedManifestWriter::new(cap);
    let result = serde_json::to_writer(&mut writer, manifest)
        .and_then(|()| io::Write::write_all(&mut writer, b"\n").map_err(serde_json::Error::io));
    if let Err(error) = result {
        return match writer.failure {
            Some(ManifestWriteFailure::Limit { attempted }) => Err(WarmBundleError::FileTooLarge {
                role: "manifest",
                actual: u64::try_from(attempted).unwrap_or(u64::MAX),
                cap: u64::try_from(cap).unwrap_or(u64::MAX),
            }),
            Some(ManifestWriteFailure::Allocation { attempted }) => {
                Err(WarmBundleError::AllocationFailed {
                    role: "manifest",
                    requested: u64::try_from(attempted).unwrap_or(u64::MAX),
                })
            }
            None => Err(WarmBundleError::CorruptManifest(error)),
        };
    }
    Ok(writer.bytes)
}

fn validate_manifest(
    manifest: &WarmBundleManifestV1,
    expected: &WarmBundleExpectedV1,
    freshness: WarmBundleFreshnessV1,
) -> Result<(), WarmBundleError> {
    validate_manifest_structure(manifest)?;
    compare_identity(&manifest.identity, expected)?;
    validate_freshness(manifest.identity.created_at_utc_seconds, freshness)
}

/// Validate only self-contained V1 manifest structure.
///
/// Startup scavenging uses this to prove which canonical snapshot name must be
/// preserved. It deliberately does not compare current boot identity, enforce
/// freshness, or open/hash/decode the selected snapshot.
fn validate_manifest_structure(manifest: &WarmBundleManifestV1) -> Result<(), WarmBundleError> {
    if manifest.format_version != WARM_BUNDLE_FORMAT_VERSION {
        return Err(WarmBundleError::UnsupportedVersion {
            found: manifest.format_version,
            expected: WARM_BUNDLE_FORMAT_VERSION,
        });
    }
    validate_identity(&manifest.identity)?;
    validate_digest("snapshot SHA-256", &manifest.snapshot.sha256)?;
    validate_snapshot_path(&manifest.snapshot)?;
    validate_view_route_counts(manifest)?;
    if manifest.snapshot.size_bytes > MAX_WARM_BUNDLE_SNAPSHOT_BYTES {
        return Err(WarmBundleError::FileTooLarge {
            role: "snapshot",
            actual: manifest.snapshot.size_bytes,
            cap: MAX_WARM_BUNDLE_SNAPSHOT_BYTES,
        });
    }
    Ok(())
}

fn validate_identity(identity: &WarmBundleIdentityV1) -> Result<(), WarmBundleError> {
    validate_opaque(
        "checkpoint generation",
        &identity.checkpoint_generation,
        MAX_OPAQUE_GENERATION_BYTES,
    )?;
    validate_opaque(
        "PEER_INDEX_TABLE view",
        &identity.peer_index_table_view,
        MAX_PIT_VIEW_BYTES,
    )?;
    if identity.created_at_utc_seconds < 0 {
        return Err(WarmBundleError::InvalidOpaqueIdentity {
            field: "created-at UTC seconds",
        });
    }
    validate_digest("config SHA-256", &identity.config_sha256)?;
    if identity.resolved_import_policy.version != WARM_BUNDLE_POLICY_DIGEST_VERSION {
        return Err(WarmBundleError::IdentityMismatch {
            field: "resolved import-policy digest version",
        });
    }
    validate_digest(
        "resolved import-policy SHA-256",
        &identity.resolved_import_policy.sha256,
    )?;
    validate_views(&identity.views)
}

fn validate_expected(expected: &WarmBundleExpectedV1) -> Result<(), WarmBundleError> {
    validate_opaque(
        "checkpoint generation",
        &expected.checkpoint_generation,
        MAX_OPAQUE_GENERATION_BYTES,
    )?;
    validate_digest("config SHA-256", &expected.config_sha256)?;
    if expected.resolved_import_policy.version != WARM_BUNDLE_POLICY_DIGEST_VERSION {
        return Err(WarmBundleError::IdentityMismatch {
            field: "resolved import-policy digest version",
        });
    }
    validate_digest(
        "resolved import-policy SHA-256",
        &expected.resolved_import_policy.sha256,
    )?;
    validate_views(&expected.views)
}

fn validate_views(views: &[WarmBundleViewV1]) -> Result<(), WarmBundleError> {
    if views.is_empty() {
        return Err(WarmBundleError::EmptyViews);
    }
    if views.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(WarmBundleError::NonCanonicalViews);
    }
    let mut peer_families = BTreeSet::new();
    let mut peer_identities = BTreeMap::new();
    for view in views {
        // One established session has exactly one negotiated receive profile
        // for a peer/family. Add-Path therefore cannot distinguish two views.
        if !peer_families.insert((view.peer, view.family)) {
            return Err(WarmBundleError::NonCanonicalViews);
        }
        // Static neighbors are unique by transport address in the current
        // config/RIB model; ASN and router ID cannot vary by family.
        let identity = (view.peer_asn, view.peer_router_id);
        if peer_identities
            .insert(view.peer, identity)
            .is_some_and(|prior| prior != identity)
        {
            return Err(WarmBundleError::NonCanonicalViews);
        }
    }
    if views
        .iter()
        .any(|view| view.family == WarmBundleFamilyV1::L2vpnEvpn && view.add_path_receive)
    {
        return Err(WarmBundleError::UnsupportedViewProfile {
            reason: "V1 RIB_GENERIC EVPN has no Add-Path subtype",
        });
    }
    Ok(())
}

fn compare_identity(
    actual: &WarmBundleIdentityV1,
    expected: &WarmBundleExpectedV1,
) -> Result<(), WarmBundleError> {
    macro_rules! exact {
        ($field:ident, $label:literal) => {
            if actual.$field != expected.$field {
                return Err(WarmBundleError::IdentityMismatch { field: $label });
            }
        };
    }
    exact!(checkpoint_generation, "checkpoint generation");
    exact!(local_asn, "local ASN");
    exact!(local_router_id, "local router ID");
    exact!(config_sha256, "config SHA-256");
    exact!(resolved_import_policy, "resolved import-policy digest");
    exact!(views, "peer/family views");
    Ok(())
}

fn validate_freshness(
    created: i64,
    freshness: WarmBundleFreshnessV1,
) -> Result<(), WarmBundleError> {
    let future = created.saturating_sub(freshness.now_utc_seconds);
    if future > i64::try_from(freshness.max_future_skew_seconds).unwrap_or(i64::MAX) {
        return Err(WarmBundleError::FutureTimestamp);
    }
    let age = freshness.now_utc_seconds.saturating_sub(created);
    if age > i64::try_from(freshness.max_age_seconds).unwrap_or(i64::MAX) {
        return Err(WarmBundleError::Expired);
    }
    Ok(())
}

fn validate_view_route_counts(manifest: &WarmBundleManifestV1) -> Result<(), WarmBundleError> {
    if manifest.view_route_counts.len() != manifest.identity.views.len() {
        return Err(WarmBundleError::MrtIdentityMismatch {
            field: "route-count view inventory",
        });
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass identity validation keeps every accepted MRT family under one fail-closed inventory"
)]
fn validate_snapshot_semantics(
    snapshot: &[u8],
    identity: &WarmBundleIdentityV1,
    budget: Option<&WarmSnapshotBudget>,
) -> Result<Vec<u64>, WarmBundleError> {
    if let Some(budget) = budget {
        budget.check()?;
    }
    let mut reader = SnapshotReader::new(snapshot).map_err(WarmBundleError::InvalidMrt)?;
    if reader.collector_bgp_id() != identity.local_router_id {
        return Err(WarmBundleError::MrtIdentityMismatch {
            field: "collector BGP ID",
        });
    }
    if reader.view_name() != identity.peer_index_table_view {
        return Err(WarmBundleError::MrtIdentityMismatch {
            field: "PEER_INDEX_TABLE view",
        });
    }
    let expected_peers: BTreeSet<_> = identity
        .views
        .iter()
        .map(|view| (view.peer, view.peer_asn, view.peer_router_id))
        .collect();
    let actual_peers: BTreeSet<_> = reader
        .peers()
        .iter()
        .map(|peer| (peer.peer_addr, peer.peer_asn, peer.peer_bgp_id))
        .collect();
    if actual_peers.len() != reader.peers().len() || actual_peers != expected_peers {
        return Err(WarmBundleError::MrtIdentityMismatch {
            field: "peer inventory",
        });
    }
    let expected_views: BTreeSet<_> = identity.views.iter().cloned().collect();
    let mut route_counts: BTreeMap<_, u64> = identity
        .views
        .iter()
        .cloned()
        .map(|view| (view, 0))
        .collect();
    for decoded in &mut reader {
        if let Some(budget) = budget {
            budget.check()?;
        }
        let entry = decoded.map_err(WarmBundleError::InvalidMrt)?;
        let family = match &entry.nlri {
            SnapshotNlri::Unicast(rustbgpd_wire::Prefix::V4(_)) => WarmBundleFamilyV1::Ipv4Unicast,
            SnapshotNlri::Unicast(rustbgpd_wire::Prefix::V6(_)) => WarmBundleFamilyV1::Ipv6Unicast,
            SnapshotNlri::Generic {
                afi: 25,
                safi: 70,
                nlri,
            } => {
                let routes = rustbgpd_wire::decode_evpn_nlri(nlri)
                    .map_err(WarmBundleError::InvalidEvpnNlri)?;
                rustbgpd_wire::validate_evpn_announcements(&routes)
                    .map_err(WarmBundleError::InvalidEvpnNlri)?;
                if routes.len() != 1 {
                    return Err(WarmBundleError::MrtIdentityMismatch {
                        field: "supported EVPN NLRI",
                    });
                }
                WarmBundleFamilyV1::L2vpnEvpn
            }
            SnapshotNlri::Generic { .. } => {
                return Err(WarmBundleError::MrtIdentityMismatch {
                    field: "address family",
                });
            }
        };
        if entry.link_local_next_hop.is_some() || entry.next_hop.is_some_and(is_ipv6_link_local) {
            return Err(WarmBundleError::UnsupportedViewProfile {
                reason: "V1 cannot recover a scoped or link-local next-hop identity",
            });
        }
        let view = WarmBundleViewV1 {
            kind: WarmBundleViewKindV1::AdjRibInPostImportPolicy,
            peer: entry.peer.peer_addr,
            peer_asn: entry.peer.peer_asn,
            peer_router_id: entry.peer.peer_bgp_id,
            family,
            add_path_receive: entry.add_path,
        };
        if !expected_views.contains(&view) {
            return Err(WarmBundleError::MrtIdentityMismatch {
                field: "peer/family/Add-Path view",
            });
        }
        let count = route_counts
            .get_mut(&view)
            .expect("membership checked against the same view inventory");
        *count = count
            .checked_add(1)
            .ok_or(WarmBundleError::MrtIdentityMismatch {
                field: "per-view route count overflow",
            })?;
    }
    if reader.skipped_records() != 0 {
        return Err(WarmBundleError::SkippedMrtRecords {
            count: reader.skipped_records(),
        });
    }
    let discarded_path_attributes = reader.discarded_path_attributes();
    let discarded_bgpls_nlris = reader.discarded_bgpls_nlris();
    if discarded_path_attributes != 0 || discarded_bgpls_nlris != 0 {
        return Err(WarmBundleError::RecoveredMrtData {
            discarded_path_attributes,
            discarded_bgpls_nlris,
        });
    }
    Ok(identity
        .views
        .iter()
        .map(|view| route_counts[view])
        .collect())
}

fn is_ipv6_link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(address) if address.segments()[0] & 0xffc0 == 0xfe80)
}

fn validate_snapshot_path(snapshot: &WarmBundleArtifactV1) -> Result<(), WarmBundleError> {
    if snapshot.path.contains(['/', '\\'])
        || snapshot.path == "."
        || snapshot.path == ".."
        || snapshot.path != snapshot_name(&snapshot.sha256)
    {
        return Err(WarmBundleError::InvalidSnapshotPath {
            path: snapshot.path.clone(),
        });
    }
    Ok(())
}

fn validate_opaque(field: &'static str, value: &str, max: usize) -> Result<(), WarmBundleError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        Err(WarmBundleError::InvalidOpaqueIdentity { field })
    } else {
        Ok(())
    }
}

fn validate_digest(field: &'static str, digest: &str) -> Result<(), WarmBundleError> {
    if digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(WarmBundleError::InvalidDigest { field })
    }
}

fn snapshot_name(sha256: &str) -> String {
    format!("snapshot-{sha256}.mrt")
}

fn update_len_prefixed(digest: &mut Sha256, bytes: &[u8]) {
    digest.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
    digest.update(bytes);
}

fn sha256_hex(bytes: &[u8]) -> String {
    digest_hex(Sha256::digest(bytes))
}

fn sha256_hex_bounded(
    bytes: &[u8],
    budget: Option<&WarmSnapshotBudget>,
) -> Result<String, WarmBundleError> {
    let Some(budget) = budget else {
        return Ok(sha256_hex(bytes));
    };
    let mut digest = Sha256::new();
    for chunk in bytes.chunks(STREAM_BUFFER_BYTES) {
        budget.check()?;
        digest.update(chunk);
    }
    budget.check()?;
    Ok(digest_hex(digest.finalize()))
}

fn digest_hex(digest: impl AsRef<[u8]>) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        write!(output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

fn validate_owner_mode(
    file: &File,
    path: &Path,
    role: &'static str,
    directory: bool,
) -> Result<(), WarmBundleError> {
    let metadata = file.metadata().map_err(|source| io_error(path, source))?;
    if metadata.is_dir() != directory || metadata.is_file() == directory {
        return Err(WarmBundleError::UnsafeFileType {
            role,
            path: path.to_path_buf(),
        });
    }
    if metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err(WarmBundleError::UnsafePermissions {
            role,
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn open_entry(
    directory: &WarmBundleDirectory,
    name: &str,
    role: &'static str,
    flags: OFlag,
    mode: Mode,
) -> Result<File, WarmBundleError> {
    let display = directory.display_path.join(name);
    let fd = openat(
        &directory.file,
        name,
        flags | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK,
        mode,
    )
    .map_err(|source| nix_io(&display, source))?;
    let file = File::from(fd);
    validate_owner_mode(&file, &display, role, false)?;
    Ok(file)
}

fn read_entry_bounded(
    directory: &WarmBundleDirectory,
    name: &str,
    role: &'static str,
    cap: u64,
) -> Result<Vec<u8>, WarmBundleError> {
    let display = directory.display_path.join(name);
    let file = open_entry(directory, name, role, OFlag::O_RDONLY, Mode::empty())?;
    let len = file
        .metadata()
        .map_err(|source| io_error(&display, source))?
        .len();
    if len > cap {
        return Err(WarmBundleError::FileTooLarge {
            role,
            actual: len,
            cap,
        });
    }
    let capacity = usize::try_from(len).map_err(|_| WarmBundleError::AllocationFailed {
        role,
        requested: len,
    })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| WarmBundleError::AllocationFailed {
            role,
            requested: len,
        })?;
    let mut limited = file.take(cap.saturating_add(1));
    let mut chunk = [0_u8; STREAM_BUFFER_BYTES];
    loop {
        let read = limited
            .read(&mut chunk)
            .map_err(|source| io_error(&display, source))?;
        if read == 0 {
            break;
        }
        bytes
            .try_reserve(read)
            .map_err(|_| WarmBundleError::AllocationFailed {
                role,
                requested: u64::try_from(bytes.len().saturating_add(read)).unwrap_or(u64::MAX),
            })?;
        bytes.extend_from_slice(&chunk[..read]);
    }
    let actual = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual > cap {
        return Err(WarmBundleError::FileTooLarge { role, actual, cap });
    }
    Ok(bytes)
}

fn read_verified_snapshot(
    directory: &WarmBundleDirectory,
    artifact: &WarmBundleArtifactV1,
) -> Result<Vec<u8>, WarmBundleError> {
    let role = "snapshot";
    let display = directory.display_path.join(&artifact.path);
    let mut file = open_entry(
        directory,
        &artifact.path,
        role,
        OFlag::O_RDONLY,
        Mode::empty(),
    )?;
    let metadata_len = file
        .metadata()
        .map_err(|source| io_error(&display, source))?
        .len();
    if metadata_len > MAX_WARM_BUNDLE_SNAPSHOT_BYTES {
        return Err(WarmBundleError::FileTooLarge {
            role,
            actual: metadata_len,
            cap: MAX_WARM_BUNDLE_SNAPSHOT_BYTES,
        });
    }
    if metadata_len != artifact.size_bytes {
        return Err(WarmBundleError::SnapshotSizeMismatch {
            declared: artifact.size_bytes,
            actual: metadata_len,
        });
    }

    // Reject a corrupt large or sparse file before reserving its declared size.
    let (streamed_len, streamed_sha256) =
        hash_file_bounded(&mut file, &display, role, MAX_WARM_BUNDLE_SNAPSHOT_BYTES)?;
    if streamed_len != artifact.size_bytes {
        return Err(WarmBundleError::SnapshotSizeMismatch {
            declared: artifact.size_bytes,
            actual: streamed_len,
        });
    }
    if streamed_sha256 != artifact.sha256 {
        return Err(WarmBundleError::SnapshotHashMismatch);
    }

    file.seek(SeekFrom::Start(0))
        .map_err(|source| io_error(&display, source))?;
    let snapshot = read_open_file_bounded(
        file,
        &display,
        role,
        MAX_WARM_BUNDLE_SNAPSHOT_BYTES,
        artifact.size_bytes,
    )?;
    let actual = u64::try_from(snapshot.len()).unwrap_or(u64::MAX);
    if actual != artifact.size_bytes {
        return Err(WarmBundleError::SnapshotSizeMismatch {
            declared: artifact.size_bytes,
            actual,
        });
    }
    // Recheck after the second pass so an in-place same-UID mutation between
    // hash and read cannot substitute different bytes on the pinned file.
    if sha256_hex(&snapshot) != artifact.sha256 {
        return Err(WarmBundleError::SnapshotHashMismatch);
    }
    Ok(snapshot)
}

fn hash_file_bounded(
    file: &mut File,
    display: &Path,
    role: &'static str,
    cap: u64,
) -> Result<(u64, String), WarmBundleError> {
    let mut digest = Sha256::new();
    let mut total = 0_u64;
    let mut chunk = [0_u8; STREAM_BUFFER_BYTES];
    loop {
        let read = file
            .read(&mut chunk)
            .map_err(|source| io_error(display, source))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if total > cap {
            return Err(WarmBundleError::FileTooLarge {
                role,
                actual: total,
                cap,
            });
        }
        digest.update(&chunk[..read]);
    }
    Ok((total, digest_hex(digest.finalize())))
}

fn read_open_file_bounded(
    file: File,
    display: &Path,
    role: &'static str,
    cap: u64,
    expected_len: u64,
) -> Result<Vec<u8>, WarmBundleError> {
    let capacity =
        usize::try_from(expected_len).map_err(|_| WarmBundleError::AllocationFailed {
            role,
            requested: expected_len,
        })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| WarmBundleError::AllocationFailed {
            role,
            requested: expected_len,
        })?;
    let mut limited = file.take(cap.saturating_add(1));
    let mut chunk = [0_u8; STREAM_BUFFER_BYTES];
    loop {
        let read = limited
            .read(&mut chunk)
            .map_err(|source| io_error(display, source))?;
        if read == 0 {
            break;
        }
        bytes
            .try_reserve(read)
            .map_err(|_| WarmBundleError::AllocationFailed {
                role,
                requested: u64::try_from(bytes.len().saturating_add(read)).unwrap_or(u64::MAX),
            })?;
        bytes.extend_from_slice(&chunk[..read]);
    }
    let actual = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual > cap {
        return Err(WarmBundleError::FileTooLarge { role, actual, cap });
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomicRole {
    Artifact,
    Manifest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomicPublication {
    Created,
    Reused,
    Replaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultPoint {
    None,
    #[cfg(test)]
    ArtifactWrite,
    #[cfg(test)]
    ArtifactFileSync,
    #[cfg(test)]
    ArtifactRename,
    #[cfg(test)]
    ArtifactCancelAfterFileSync,
    #[cfg(test)]
    ArtifactCancelAfterRename,
    #[cfg(test)]
    ArtifactCancelAfterDirSync,
    #[cfg(test)]
    ArtifactDirSync,
    #[cfg(test)]
    ManifestWrite,
    #[cfg(test)]
    ManifestFileSync,
    #[cfg(test)]
    ManifestRename,
    #[cfg(test)]
    ManifestCancelAfterFileSync,
    #[cfg(test)]
    ManifestCancelAfterRename,
    #[cfg(test)]
    ManifestCancelAfterDirSync,
    #[cfg(test)]
    ManifestDirSync,
    #[cfg(test)]
    CleanupScan,
    #[cfg(test)]
    CleanupUnlink,
    #[cfg(test)]
    CleanupDirSync,
    #[cfg(test)]
    CleanupReplaceManifestAfterScan,
    #[cfg(test)]
    CleanupCreateManifestAfterScan,
    #[cfg(test)]
    CleanupBudgetAfterFirstUnlinkAndDirSync,
    #[cfg(test)]
    ManifestDirSyncAndRollback,
    #[cfg(test)]
    ManifestWriteAndTempCleanup,
    #[cfg(test)]
    ManifestWriteAndArtifactCleanup,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomicBoundary {
    FileSync,
    Rename,
    DirectorySync,
}

#[cfg(test)]
fn stage(role: AtomicRole, ordinal: u8) -> FaultPoint {
    match (role, ordinal) {
        (AtomicRole::Artifact, 0) => FaultPoint::ArtifactWrite,
        (AtomicRole::Artifact, 1) => FaultPoint::ArtifactFileSync,
        (AtomicRole::Artifact, 2) => FaultPoint::ArtifactRename,
        (AtomicRole::Artifact, _) => FaultPoint::ArtifactDirSync,
        (AtomicRole::Manifest, 0) => FaultPoint::ManifestWrite,
        (AtomicRole::Manifest, 1) => FaultPoint::ManifestFileSync,
        (AtomicRole::Manifest, 2) => FaultPoint::ManifestRename,
        (AtomicRole::Manifest, _) => FaultPoint::ManifestDirSync,
    }
}

#[cfg(test)]
fn fail_if(selected: FaultPoint, current: FaultPoint) -> io::Result<()> {
    let selected_matches = selected == current
        || matches!(
            (selected, current),
            (
                FaultPoint::ManifestDirSyncAndRollback,
                FaultPoint::ManifestDirSync
            ) | (
                FaultPoint::CleanupBudgetAfterFirstUnlinkAndDirSync,
                FaultPoint::CleanupDirSync
            ) | (
                FaultPoint::ManifestWriteAndTempCleanup
                    | FaultPoint::ManifestWriteAndArtifactCleanup,
                FaultPoint::ManifestWrite
            )
        );
    if selected_matches {
        Err(io::Error::other(format!("injected failure at {current:?}")))
    } else {
        Ok(())
    }
}

#[cfg(test)]
fn cancel_at_boundary_if(
    selected: FaultPoint,
    role: AtomicRole,
    boundary: AtomicBoundary,
) -> Result<(), WarmBundleError> {
    if matches!(
        (selected, role, boundary),
        (
            FaultPoint::ArtifactCancelAfterFileSync,
            AtomicRole::Artifact,
            AtomicBoundary::FileSync
        ) | (
            FaultPoint::ArtifactCancelAfterRename,
            AtomicRole::Artifact,
            AtomicBoundary::Rename
        ) | (
            FaultPoint::ArtifactCancelAfterDirSync,
            AtomicRole::Artifact,
            AtomicBoundary::DirectorySync
        ) | (
            FaultPoint::ManifestCancelAfterFileSync,
            AtomicRole::Manifest,
            AtomicBoundary::FileSync
        ) | (
            FaultPoint::ManifestCancelAfterRename,
            AtomicRole::Manifest,
            AtomicBoundary::Rename
        ) | (
            FaultPoint::ManifestCancelAfterDirSync,
            AtomicRole::Manifest,
            AtomicBoundary::DirectorySync
        )
    ) {
        Err(WarmSnapshotBudgetError::Cancelled.into())
    } else {
        Ok(())
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "atomic staging, publication, durability, and rollback form one transaction"
)]
fn write_atomic_at(
    directory: &WarmBundleDirectory,
    name: &str,
    bytes: &[u8],
    role: AtomicRole,
    #[cfg_attr(not(test), allow(unused_variables))] fault: FaultPoint,
    budget: Option<&WarmSnapshotBudget>,
) -> Result<AtomicPublication, WarmBundleError> {
    let display = directory.display_path.join(name);
    let (temp_name, mut file) = create_temp(directory, name)?;
    let mut committed = None;
    let result = (|| -> Result<AtomicPublication, WarmBundleError> {
        if let Some(budget) = budget {
            budget.check()?;
        }
        #[cfg(test)]
        fail_if(fault, stage(role, 0)).map_err(|source| io_error(&display, source))?;
        for chunk in bytes.chunks(STREAM_BUFFER_BYTES) {
            if let Some(budget) = budget {
                budget.check()?;
            }
            file.write_all(chunk)
                .map_err(|source| io_error(&display, source))?;
        }
        if let Some(budget) = budget {
            budget.check()?;
        }
        #[cfg(test)]
        fail_if(fault, stage(role, 1)).map_err(|source| io_error(&display, source))?;
        file.sync_all()
            .map_err(|source| io_error(&display, source))?;
        #[cfg(test)]
        cancel_at_boundary_if(fault, role, AtomicBoundary::FileSync)?;
        if let Some(budget) = budget {
            budget.check()?;
        }
        drop(file);
        #[cfg(test)]
        fail_if(fault, stage(role, 2)).map_err(|source| io_error(&display, source))?;
        let publication = match role {
            AtomicRole::Artifact => match renameat_with(
                &directory.file,
                temp_name.as_str(),
                &directory.file,
                name,
                RenameFlags::NOREPLACE,
            ) {
                Ok(()) => AtomicPublication::Created,
                Err(rustix::io::Errno::EXIST) => {
                    verify_existing_entry(
                        directory,
                        name,
                        "content-addressed snapshot",
                        bytes,
                        budget,
                    )?;
                    unlinkat(
                        &directory.file,
                        temp_name.as_str(),
                        UnlinkatFlags::NoRemoveDir,
                    )
                    .map_err(errno_io)
                    .map_err(|source| io_error(&display, source))?;
                    directory
                        .file
                        .sync_all()
                        .map_err(|source| io_error(&display, source))?;
                    #[cfg(test)]
                    cancel_at_boundary_if(fault, role, AtomicBoundary::DirectorySync)?;
                    return Ok(AtomicPublication::Reused);
                }
                Err(error) => return Err(io_error(&display, io::Error::from(error))),
            },
            AtomicRole::Manifest => match renameat_with(
                &directory.file,
                temp_name.as_str(),
                &directory.file,
                name,
                RenameFlags::EXCHANGE,
            ) {
                Ok(()) => AtomicPublication::Replaced,
                Err(rustix::io::Errno::NOENT) => {
                    renameat_with(
                        &directory.file,
                        temp_name.as_str(),
                        &directory.file,
                        name,
                        RenameFlags::NOREPLACE,
                    )
                    .map_err(io::Error::from)
                    .map_err(|source| io_error(&display, source))?;
                    AtomicPublication::Created
                }
                Err(error) => return Err(io_error(&display, io::Error::from(error))),
            },
        };
        committed = Some(publication);
        #[cfg(test)]
        cancel_at_boundary_if(fault, role, AtomicBoundary::Rename)?;
        if let Some(budget) = budget {
            budget.check()?;
        }
        #[cfg(test)]
        fail_if(fault, stage(role, 3)).map_err(|source| io_error(&display, source))?;
        directory
            .file
            .sync_all()
            .map_err(|source| io_error(&display, source))?;
        #[cfg(test)]
        cancel_at_boundary_if(fault, role, AtomicBoundary::DirectorySync)?;
        if let Some(budget) = budget {
            budget.check()?;
        }
        Ok(publication)
    })();
    let publication = match result {
        Ok(publication) => publication,
        Err(error) => {
            if let Some(publication) = committed
                && let Err(rollback_error) =
                    rollback_atomic_destination(directory, name, &temp_name, publication, fault)
            {
                return Err(recovery_failed(error, rollback_error));
            }
            if let Err(cleanup_error) = remove_temporary_entry(directory, &temp_name, fault) {
                return Err(recovery_failed(error, cleanup_error));
            }
            return Err(error);
        }
    };
    if publication == AtomicPublication::Replaced {
        // The exchange left the prior complete manifest at the temporary name.
        // Its cleanup is not part of the new manifest's commit: after the new
        // directory entry has been synced, failure to remove this hidden backup
        // must not turn a successful durable commit into an error.
        let _ = unlinkat(
            &directory.file,
            temp_name.as_str(),
            UnlinkatFlags::NoRemoveDir,
        );
        let _ = directory.file.sync_all();
    }
    Ok(publication)
}

fn verify_existing_entry(
    directory: &WarmBundleDirectory,
    name: &str,
    role: &'static str,
    expected: &[u8],
    budget: Option<&WarmSnapshotBudget>,
) -> Result<(), WarmBundleError> {
    let display = directory.display_path.join(name);
    let mut file = open_entry(directory, name, role, OFlag::O_RDONLY, Mode::empty())?;
    let metadata = file
        .metadata()
        .map_err(|source| io_error(&display, source))?;
    if metadata.len() != u64::try_from(expected.len()).unwrap_or(u64::MAX) {
        return Err(io_error(
            &display,
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("existing {role} has the wrong length"),
            ),
        ));
    }
    let mut offset = 0usize;
    let mut chunk = [0u8; STREAM_BUFFER_BYTES];
    while offset < expected.len() {
        if let Some(budget) = budget {
            budget.check()?;
        }
        let read = file
            .read(&mut chunk)
            .map_err(|source| io_error(&display, source))?;
        if read == 0 || !chunk_matches_expected(expected, offset, &chunk[..read]) {
            return Err(io_error(
                &display,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("existing {role} bytes differ"),
                ),
            ));
        }
        offset += read;
    }
    Ok(())
}

/// Compare one streamed chunk against the expected bytes at `offset`.
///
/// A chunk that runs past the end of `expected` is a mismatch, not a bounds
/// violation: a same-UID writer grew the entry after its length was checked,
/// so the entry no longer matches the expected content by definition.
fn chunk_matches_expected(expected: &[u8], offset: usize, chunk: &[u8]) -> bool {
    offset
        .checked_add(chunk.len())
        .and_then(|end| expected.get(offset..end))
        == Some(chunk)
}

fn rollback_atomic_destination(
    directory: &WarmBundleDirectory,
    name: &str,
    temp_name: &str,
    publication: AtomicPublication,
    #[cfg_attr(not(test), allow(unused_variables))] fault: FaultPoint,
) -> Result<(), WarmBundleError> {
    let display = directory.display_path.join(name);
    #[cfg(test)]
    fail_if(fault, FaultPoint::ManifestDirSyncAndRollback)
        .map_err(|source| io_error(&display, source))?;
    match publication {
        AtomicPublication::Created => {
            unlinkat(&directory.file, name, UnlinkatFlags::NoRemoveDir)
                .map_err(errno_io)
                .map_err(|source| io_error(&display, source))?;
        }
        AtomicPublication::Replaced => {
            renameat_with(
                &directory.file,
                temp_name,
                &directory.file,
                name,
                RenameFlags::EXCHANGE,
            )
            .map_err(io::Error::from)
            .map_err(|source| io_error(&display, source))?;
        }
        AtomicPublication::Reused => return Ok(()),
    }
    directory
        .file
        .sync_all()
        .map_err(|source| io_error(&display, source))?;
    Ok(())
}

fn remove_committed_destination(
    directory: &WarmBundleDirectory,
    name: &str,
    #[cfg_attr(not(test), allow(unused_variables))] fault: FaultPoint,
) -> Result<(), WarmBundleError> {
    let display = directory.display_path.join(name);
    #[cfg(test)]
    fail_if(fault, FaultPoint::ManifestWriteAndArtifactCleanup)
        .map_err(|source| io_error(&display, source))?;
    match unlinkat(&directory.file, name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => {}
        Err(error) => return Err(io_error(&display, errno_io(error))),
    }
    directory
        .file
        .sync_all()
        .map_err(|source| io_error(&display, source))
}

fn remove_temporary_entry(
    directory: &WarmBundleDirectory,
    name: &str,
    #[cfg_attr(not(test), allow(unused_variables))] fault: FaultPoint,
) -> Result<(), WarmBundleError> {
    let display = directory.display_path.join(name);
    #[cfg(test)]
    fail_if(fault, FaultPoint::ManifestWriteAndTempCleanup)
        .map_err(|source| io_error(&display, source))?;
    match unlinkat(&directory.file, name, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => {}
        Err(error) => return Err(io_error(&display, errno_io(error))),
    }
    directory
        .file
        .sync_all()
        .map_err(|source| io_error(&display, source))
}

fn create_temp(
    directory: &WarmBundleDirectory,
    name: &str,
) -> Result<(String, File), WarmBundleError> {
    for _ in 0..128 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp = format!(".{name}.tmp.{}.{}", std::process::id(), sequence);
        match open_entry(
            directory,
            &temp,
            "temporary file",
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
            Mode::from_bits_truncate(0o600),
        ) {
            Ok(file) => return Ok((temp, file)),
            Err(WarmBundleError::Io { source, .. })
                if source.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io_error(
        &directory.display_path,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate an unused atomic temp entry",
        ),
    ))
}

fn errno_io(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

fn nix_io(path: &Path, error: nix::errno::Errno) -> WarmBundleError {
    io_error(path, errno_io(error))
}

fn io_error(path: &Path, source: io::Error) -> WarmBundleError {
    WarmBundleError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn recovery_failed(primary: WarmBundleError, recovery: WarmBundleError) -> WarmBundleError {
    WarmBundleError::RecoveryFailed {
        primary: Box::new(primary),
        recovery: Box::new(recovery),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::fs::OpenOptions;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NOW: i64 = 1_800_000_000;

    fn v4_view(peer: u8, add_path: bool) -> WarmBundleViewV1 {
        WarmBundleViewV1 {
            kind: WarmBundleViewKindV1::AdjRibInPostImportPolicy,
            peer: IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer)),
            peer_asn: 64_500 + u32::from(peer),
            peer_router_id: Ipv4Addr::new(10, 0, 0, peer),
            family: WarmBundleFamilyV1::Ipv4Unicast,
            add_path_receive: add_path,
        }
    }

    fn v6_view(peer: u8, add_path: bool) -> WarmBundleViewV1 {
        WarmBundleViewV1 {
            family: WarmBundleFamilyV1::Ipv6Unicast,
            ..v4_view(peer, add_path)
        }
    }

    fn identity_with(mut views: Vec<WarmBundleViewV1>) -> WarmBundleIdentityV1 {
        views.sort();
        WarmBundleIdentityV1 {
            checkpoint_generation: "boot-41".to_string(),
            created_at_utc_seconds: NOW,
            snapshot_revision: 41,
            local_asn: 64_500,
            local_router_id: Ipv4Addr::new(10, 255, 0, 1),
            peer_index_table_view: "warm-generation-41".to_string(),
            config_sha256: SHA.to_string(),
            resolved_import_policy: WarmBundlePolicyDigestV1 {
                version: WARM_BUNDLE_POLICY_DIGEST_VERSION,
                sha256: SHA.to_string(),
            },
            views,
        }
    }

    fn identity() -> WarmBundleIdentityV1 {
        identity_with(vec![v4_view(1, false), v6_view(2, true)])
    }

    fn expected(identity: &WarmBundleIdentityV1) -> WarmBundleExpectedV1 {
        WarmBundleExpectedV1 {
            checkpoint_generation: identity.checkpoint_generation.clone(),
            local_asn: identity.local_asn,
            local_router_id: identity.local_router_id,
            config_sha256: identity.config_sha256.clone(),
            resolved_import_policy: identity.resolved_import_policy.clone(),
            views: identity.views.clone(),
        }
    }

    fn freshness() -> WarmBundleFreshnessV1 {
        WarmBundleFreshnessV1 {
            now_utc_seconds: NOW + 10,
            max_age_seconds: 60,
            max_future_skew_seconds: 5,
        }
    }

    fn opened(dir: &tempfile::TempDir) -> WarmBundleDirectory {
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        WarmBundleDirectory::open(dir.path()).unwrap()
    }

    fn directory_image(dir: &tempfile::TempDir) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect()
    }

    fn assert_recovery_error_order(
        error: WarmBundleError,
        primary_fragment: &str,
        recovery_fragment: &str,
    ) {
        let display = error.to_string();
        let WarmBundleError::RecoveryFailed { primary, recovery } = error else {
            panic!("expected compound recovery error, got {display}");
        };
        assert!(primary.to_string().contains(primary_fragment), "{display}");
        assert!(
            recovery.to_string().contains(recovery_fragment),
            "{display}"
        );
        assert!(
            display.find(primary_fragment).unwrap() < display.find(recovery_fragment).unwrap(),
            "primary error must remain first: {display}"
        );
    }

    #[test]
    fn cancelled_bounded_writer_publishes_no_artifact_or_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let snapshot = valid_snapshot(&id);
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::new(AtomicBool::new(true)),
            usize::try_from(MAX_WARM_BUNDLE_SNAPSHOT_BYTES).unwrap(),
        );

        assert!(matches!(
            write_warm_bundle_bounded(&dir, id, &snapshot, &budget),
            Err(WarmBundleError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::Cancelled
            ))
        ));
        assert_eq!(
            fs::read_dir(temp.path()).unwrap().count(),
            0,
            "cancelled writer must not publish an artifact, manifest, or temp file"
        );
    }

    #[test]
    fn oversized_bounded_writer_publishes_no_artifact_or_manifest() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let snapshot = valid_snapshot(&id);
        let cap = snapshot.len() - 1;
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::new(AtomicBool::new(false)),
            cap,
        );

        assert!(matches!(
            write_warm_bundle_bounded(&dir, id, &snapshot, &budget),
            Err(WarmBundleError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::SizeLimitExceeded { attempted, cap: actual_cap }
            )) if attempted == snapshot.len() && actual_cap == cap
        ));
        assert_eq!(
            fs::read_dir(temp.path()).unwrap().count(),
            0,
            "oversized writer input must not publish an artifact, manifest, or temp file"
        );
    }

    #[test]
    fn manifest_serialization_stops_at_the_eight_mib_cap() {
        let mut id = identity();
        id.views = (0..=u16::MAX)
            .map(|suffix| WarmBundleViewV1 {
                kind: WarmBundleViewKindV1::AdjRibInPostImportPolicy,
                peer: IpAddr::V6(Ipv6Addr::from(
                    0x2001_0db8_0000_0000_0000_0000_0000_0000u128 + u128::from(suffix),
                )),
                peer_asn: 64_500,
                peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
                family: WarmBundleFamilyV1::Ipv4Unicast,
                add_path_receive: false,
            })
            .collect();
        let manifest = WarmBundleManifestV1 {
            format_version: WARM_BUNDLE_FORMAT_VERSION,
            snapshot: WarmBundleArtifactV1 {
                path: snapshot_name(SHA),
                size_bytes: 0,
                sha256: SHA.to_string(),
            },
            view_route_counts: vec![0; id.views.len()],
            identity: id,
        };

        assert!(matches!(
            encode_manifest_bounded(&manifest, MAX_WARM_BUNDLE_MANIFEST_BYTES),
            Err(WarmBundleError::FileTooLarge {
                role: "manifest",
                actual,
                cap: MAX_WARM_BUNDLE_MANIFEST_BYTES,
            }) if actual > MAX_WARM_BUNDLE_MANIFEST_BYTES
        ));
    }

    fn record(output: &mut Vec<u8>, subtype: u16, payload: &[u8]) {
        output.extend_from_slice(&u32::try_from(NOW).unwrap().to_be_bytes());
        output.extend_from_slice(&13_u16.to_be_bytes());
        output.extend_from_slice(&subtype.to_be_bytes());
        output.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        output.extend_from_slice(payload);
    }

    fn valid_snapshot(identity: &WarmBundleIdentityV1) -> Vec<u8> {
        let peers: Vec<_> = identity
            .views
            .iter()
            .map(|view| (view.peer, view.peer_asn, view.peer_router_id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut pit = Vec::new();
        pit.extend_from_slice(&identity.local_router_id.octets());
        pit.extend_from_slice(
            &u16::try_from(identity.peer_index_table_view.len())
                .unwrap()
                .to_be_bytes(),
        );
        pit.extend_from_slice(identity.peer_index_table_view.as_bytes());
        pit.extend_from_slice(&u16::try_from(peers.len()).unwrap().to_be_bytes());
        for (peer, asn, router_id) in &peers {
            let peer_type = if peer.is_ipv6() { 3_u8 } else { 2_u8 };
            pit.push(peer_type);
            pit.extend_from_slice(&router_id.octets());
            match peer {
                IpAddr::V4(addr) => pit.extend_from_slice(&addr.octets()),
                IpAddr::V6(addr) => pit.extend_from_slice(&addr.octets()),
            }
            pit.extend_from_slice(&asn.to_be_bytes());
        }
        let mut output = Vec::new();
        record(&mut output, 1, &pit);
        for (sequence, view) in identity.views.iter().enumerate() {
            let peer_index =
                u16::try_from(peers.iter().position(|peer| peer.0 == view.peer).unwrap()).unwrap();
            let mut payload = Vec::new();
            payload.extend_from_slice(&u32::try_from(sequence).unwrap().to_be_bytes());
            let subtype = match view.family {
                WarmBundleFamilyV1::Ipv4Unicast => {
                    payload.push(24);
                    payload.extend_from_slice(&[203, 0, u8::try_from(sequence % 256).unwrap()]);
                    if view.add_path_receive { 8 } else { 2 }
                }
                WarmBundleFamilyV1::Ipv6Unicast => {
                    payload.push(48);
                    payload.extend_from_slice(&Ipv6Addr::LOCALHOST.octets()[..6]);
                    if view.add_path_receive { 10 } else { 4 }
                }
                WarmBundleFamilyV1::L2vpnEvpn => {
                    payload.extend_from_slice(&25_u16.to_be_bytes());
                    payload.push(70);
                    // Valid Type 3 IMET: RD(8), Ethernet Tag(4), IPv4 length,
                    // and originator address.
                    payload.extend_from_slice(&[3, 17]);
                    payload.extend_from_slice(&[0; 12]);
                    payload.push(32);
                    payload.extend_from_slice(&[192, 0, 2, 1]);
                    6
                }
            };
            payload.extend_from_slice(&1_u16.to_be_bytes());
            payload.extend_from_slice(&peer_index.to_be_bytes());
            payload.extend_from_slice(&u32::try_from(NOW).unwrap().to_be_bytes());
            if view.add_path_receive {
                payload.extend_from_slice(&u32::try_from(sequence + 1).unwrap().to_be_bytes());
            }
            payload.extend_from_slice(&0_u16.to_be_bytes());
            record(&mut output, subtype, &payload);
        }
        output
    }

    fn last_record_offset(snapshot: &[u8]) -> usize {
        let mut offset = 0;
        let mut last = 0;
        while offset < snapshot.len() {
            last = offset;
            let payload_len =
                u32::from_be_bytes(snapshot[offset + 8..offset + 12].try_into().unwrap());
            offset += 12 + usize::try_from(payload_len).unwrap();
        }
        assert_eq!(offset, snapshot.len());
        last
    }

    fn without_last_record(mut snapshot: Vec<u8>) -> Vec<u8> {
        let last = last_record_offset(&snapshot);
        snapshot.truncate(last);
        snapshot
    }

    fn with_unscoped_link_local_next_hop(mut snapshot: Vec<u8>) -> Vec<u8> {
        let record_offset = last_record_offset(&snapshot);
        let payload_len = u32::from_be_bytes(
            snapshot[record_offset + 8..record_offset + 12]
                .try_into()
                .unwrap(),
        );
        let mut attributes = vec![0x80, 14, 17, 16];
        attributes.extend_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
        let attr_len_offset = snapshot.len() - 2;
        snapshot[attr_len_offset..]
            .copy_from_slice(&u16::try_from(attributes.len()).unwrap().to_be_bytes());
        snapshot[record_offset + 8..record_offset + 12].copy_from_slice(
            &(payload_len + u32::try_from(attributes.len()).unwrap()).to_be_bytes(),
        );
        snapshot.extend_from_slice(&attributes);
        snapshot
    }

    fn recovered_attributes() -> Vec<u8> {
        let mut attributes = vec![
            rustbgpd_wire::constants::attr_flags::TRANSITIVE,
            rustbgpd_wire::constants::attr_type::ATOMIC_AGGREGATE,
            1,
            0,
        ];
        let mut nlri = Vec::new();
        nlri.extend_from_slice(&1_u16.to_be_bytes());
        nlri.extend_from_slice(&19_u16.to_be_bytes());
        nlri.push(3);
        nlri.extend_from_slice(&7_u64.to_be_bytes());
        nlri.extend_from_slice(&515_u16.to_be_bytes());
        nlri.extend_from_slice(&1_u16.to_be_bytes());
        nlri.push(1);
        nlri.extend_from_slice(&256_u16.to_be_bytes());
        nlri.extend_from_slice(&1_u16.to_be_bytes());
        nlri.push(1);
        let mut value = Vec::new();
        value.extend_from_slice(&(rustbgpd_wire::Afi::BgpLs as u16).to_be_bytes());
        value.push(rustbgpd_wire::Safi::BgpLs as u8);
        value.extend_from_slice(&nlri);
        attributes.extend_from_slice(&[
            rustbgpd_wire::constants::attr_flags::OPTIONAL,
            rustbgpd_wire::constants::attr_type::MP_UNREACH_NLRI,
            u8::try_from(value.len()).unwrap(),
        ]);
        attributes.extend_from_slice(&value);
        attributes
    }

    fn with_recovered_attributes(mut snapshot: Vec<u8>) -> Vec<u8> {
        let record_offset = last_record_offset(&snapshot);
        let payload_len = u32::from_be_bytes(
            snapshot[record_offset + 8..record_offset + 12]
                .try_into()
                .unwrap(),
        );
        let attributes = recovered_attributes();
        let attr_len_offset = snapshot.len() - 2;
        assert_eq!(&snapshot[attr_len_offset..], &[0, 0]);
        snapshot[attr_len_offset..]
            .copy_from_slice(&u16::try_from(attributes.len()).unwrap().to_be_bytes());
        snapshot[record_offset + 8..record_offset + 12].copy_from_slice(
            &(payload_len + u32::try_from(attributes.len()).unwrap()).to_be_bytes(),
        );
        snapshot.extend_from_slice(&attributes);
        snapshot
    }

    fn with_invalid_pit_utf8(identity: &WarmBundleIdentityV1) -> (WarmBundleIdentityV1, Vec<u8>) {
        let mut invalid_identity = identity.clone();
        let suffix = invalid_identity.peer_index_table_view[1..].to_string();
        invalid_identity.peer_index_table_view = format!("\u{fffd}{suffix}");
        let mut snapshot = valid_snapshot(identity);
        // Common header (12) + collector ID (4) + view length (2).
        snapshot[18] = 0xff;
        (invalid_identity, snapshot)
    }

    fn install_raw_bundle(
        temp: &tempfile::TempDir,
        identity: WarmBundleIdentityV1,
        snapshot: &[u8],
        view_route_counts: Vec<u64>,
    ) {
        let sha256 = sha256_hex(snapshot);
        let artifact = WarmBundleArtifactV1 {
            path: snapshot_name(&sha256),
            size_bytes: u64::try_from(snapshot.len()).unwrap(),
            sha256,
        };
        let artifact_path = temp.path().join(&artifact.path);
        fs::write(&artifact_path, snapshot).unwrap();
        fs::set_permissions(&artifact_path, fs::Permissions::from_mode(0o600)).unwrap();
        let manifest = WarmBundleManifestV1 {
            format_version: WARM_BUNDLE_FORMAT_VERSION,
            identity,
            snapshot: artifact,
            view_route_counts,
        };
        let manifest_path = temp.path().join(WARM_BUNDLE_MANIFEST_FILE);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn publish(dir: &WarmBundleDirectory, identity: &WarmBundleIdentityV1) {
        write_warm_bundle(dir, identity.clone(), &valid_snapshot(identity)).unwrap();
    }

    fn rewrite_manifest(temp: &tempfile::TempDir, mutate: impl FnOnce(&mut WarmBundleManifestV1)) {
        let path = temp.path().join(WARM_BUNDLE_MANIFEST_FILE);
        let mut manifest: WarmBundleManifestV1 =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        mutate(&mut manifest);
        fs::write(path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    }

    /// The v0.75.0 release published this bundle at coordinated shutdown
    /// (one Established IPv4 view, no routes; its GR marker carries the same
    /// generation). Startup scavenging must keep it and the full reader must
    /// accept it; the same manifest at format version 3 must be refused by
    /// both without touching the files.
    #[test]
    fn released_v075_bundle_loads_and_future_format_is_refused() {
        let released = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/state/v0.75.0/warm-bundle-v1");
        let temp = tempfile::tempdir().unwrap();
        let mut names = Vec::new();
        for entry in fs::read_dir(released).unwrap() {
            let entry = entry.unwrap();
            let path = temp.path().join(entry.file_name());
            fs::copy(entry.path(), &path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            names.push(entry.file_name());
        }
        names.sort();
        let dir = opened(&temp);
        let listing = || {
            let mut listed: Vec<_> = fs::read_dir(temp.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            listed.sort();
            listed
        };

        assert_eq!(dir.scavenge_owned_entries().unwrap().removed(), 0);
        assert_eq!(listing(), names);
        let manifest: WarmBundleManifestV1 =
            serde_json::from_slice(&fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap())
                .unwrap();
        let identity = &manifest.identity;
        assert_eq!(
            identity.checkpoint_generation,
            "0a75aa2867384f0891a21a3bba339918"
        );
        assert_eq!(
            (identity.local_asn, identity.local_router_id),
            (65_001, Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(
            identity.views,
            [WarmBundleViewV1 {
                kind: WarmBundleViewKindV1::AdjRibInPostImportPolicy,
                peer: "192.0.2.3".parse().unwrap(),
                peer_asn: 65_002,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 3),
                family: WarmBundleFamilyV1::Ipv4Unicast,
                add_path_receive: false,
            }]
        );
        let freshness = WarmBundleFreshnessV1 {
            now_utc_seconds: identity.created_at_utc_seconds + 10,
            max_age_seconds: 60,
            max_future_skew_seconds: 5,
        };
        let loaded = load_warm_bundle(&dir, &expected(identity), freshness).unwrap();
        assert_eq!(loaded.manifest, manifest);
        assert_eq!(loaded.manifest.view_route_counts, [0]);

        rewrite_manifest(&temp, |manifest| manifest.format_version = 3);
        let future = fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap();
        assert!(matches!(
            load_warm_bundle(&dir, &expected(identity), freshness),
            Err(WarmBundleError::UnsupportedVersion { found: 3, .. })
        ));
        assert!(matches!(
            dir.scavenge_owned_entries(),
            Err(WarmBundleError::UnsupportedVersion { found: 3, .. })
        ));
        assert_eq!(listing(), names);
        assert_eq!(
            fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap(),
            future
        );
    }

    #[test]
    fn released_v087_v089_v090_bundles_load_with_route_and_refuse_format_3() {
        for version in ["0.87.0", "0.89.1", "0.90.4"] {
            let released = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "../../tests/fixtures/state/v{version}/warm-bundle-v1"
            ));
            let temp = tempfile::tempdir().unwrap();
            let mut names = Vec::new();
            for entry in fs::read_dir(released).unwrap() {
                let entry = entry.unwrap();
                let path = temp.path().join(entry.file_name());
                fs::copy(entry.path(), &path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                names.push(entry.file_name());
            }
            names.sort();
            let dir = opened(&temp);
            let listing = || {
                let mut listed: Vec<_> = fs::read_dir(temp.path())
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                listed.sort();
                listed
            };
            assert_eq!(
                dir.scavenge_owned_entries().unwrap().removed(),
                0,
                "{version}"
            );
            assert_eq!(listing(), names, "{version}");
            let manifest: WarmBundleManifestV1 = serde_json::from_slice(
                &fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap(),
            )
            .unwrap();
            assert_eq!(manifest.format_version, 2, "{version}");
            let freshness = WarmBundleFreshnessV1 {
                now_utc_seconds: manifest.identity.created_at_utc_seconds + 10,
                max_age_seconds: 60,
                max_future_skew_seconds: 5,
            };
            let loaded = load_warm_bundle(&dir, &expected(&manifest.identity), freshness).unwrap();
            assert_eq!(loaded.manifest, manifest, "{version}");
            assert_eq!(loaded.manifest.view_route_counts, [1], "{version}");

            rewrite_manifest(&temp, |manifest| manifest.format_version = 3);
            let future = fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap();
            assert!(matches!(
                load_warm_bundle(&dir, &expected(&manifest.identity), freshness),
                Err(WarmBundleError::UnsupportedVersion { found: 3, .. })
            ));
            assert!(matches!(
                dir.scavenge_owned_entries(),
                Err(WarmBundleError::UnsupportedVersion { found: 3, .. })
            ));
            assert_eq!(listing(), names, "{version}");
            assert_eq!(
                fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap(),
                future,
                "{version}"
            );
        }
    }

    fn wait_for_warm_pipe<T: Send + 'static>(
        fifo: &Path,
        label: &str,
        run: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        use std::os::unix::fs::OpenOptionsExt as _;

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = tx.send(run());
        });
        let Ok(value) = rx.recv_timeout(Duration::from_secs(10)) else {
            let _ = fs::OpenOptions::new()
                .write(true)
                .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
                .open(fifo);
            let _ = worker.join();
            panic!("{label} blocked on a named pipe");
        };
        value
    }

    #[test]
    fn named_pipe_manifest_is_refused_without_blocking() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let manifest = temp.path().join(WARM_BUNDLE_MANIFEST_FILE);
        nix::unistd::mkfifo(&manifest, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).unwrap();
        let inode = fs::symlink_metadata(&manifest).unwrap().ino();
        let root = temp.path().to_path_buf();
        let id = identity_with(vec![v4_view(1, false)]);
        let result = wait_for_warm_pipe(&manifest, "warm manifest", move || {
            let dir = WarmBundleDirectory::open(&root).unwrap();
            load_warm_bundle(&dir, &expected(&id), freshness()).map(|_| ())
        });
        let error = result.expect_err("named pipe accepted as a warm manifest");
        assert!(
            matches!(error, WarmBundleError::UnsafeFileType { .. }),
            "{error}"
        );
        let metadata = fs::symlink_metadata(&manifest).unwrap();
        assert!(metadata.file_type().is_fifo());
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.mode() & 0o7777, 0o600);
    }

    #[test]
    fn named_pipe_snapshot_is_refused_without_blocking() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let id = identity_with(vec![v4_view(1, false)]);
        let snapshot = snapshot_name(SHA);
        let manifest = WarmBundleManifestV1 {
            format_version: WARM_BUNDLE_FORMAT_VERSION,
            identity: id.clone(),
            snapshot: WarmBundleArtifactV1 {
                path: snapshot.clone(),
                size_bytes: 115,
                sha256: SHA.to_string(),
            },
            view_route_counts: vec![1],
        };
        let manifest_path = temp.path().join(WARM_BUNDLE_MANIFEST_FILE);
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        let snapshot_path = temp.path().join(&snapshot);
        nix::unistd::mkfifo(
            &snapshot_path,
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        fs::set_permissions(&snapshot_path, fs::Permissions::from_mode(0o600)).unwrap();
        let inode = fs::symlink_metadata(&snapshot_path).unwrap().ino();
        let root = temp.path().to_path_buf();
        let result = wait_for_warm_pipe(&snapshot_path, "warm snapshot", move || {
            let dir = WarmBundleDirectory::open(&root).unwrap();
            load_warm_bundle(&dir, &expected(&id), freshness()).map(|_| ())
        });
        let error = result.expect_err("named pipe accepted as a warm snapshot");
        assert!(
            matches!(error, WarmBundleError::UnsafeFileType { .. }),
            "{error}"
        );
        let metadata = fs::symlink_metadata(&snapshot_path).unwrap();
        assert!(metadata.file_type().is_fifo());
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.mode() & 0o7777, 0o600);
    }

    #[test]
    fn historical_v1_addpath_is_rejected_before_ambiguous_decoding() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity_with(vec![v4_view(1, true)]);
        let mut corrected = valid_snapshot(&id);
        // /24 record: common header + sequence + prefix length/address + count.
        let entry = last_record_offset(&corrected) + 12 + 4 + 1 + 3 + 2;
        corrected[entry + 6..entry + 10].fill(0); // negotiated Add-Path ID zero
        let manifest = write_warm_bundle(&dir, id.clone(), &corrected).unwrap();
        assert_eq!(manifest.format_version, 2);
        let loaded = load_warm_bundle(&dir, &expected(&id), freshness()).unwrap();
        let row = SnapshotReader::new(&loaded.snapshot)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(row.path_id, 0);
        assert_eq!(row.originated_time, u32::try_from(NOW).unwrap());
        assert!(row.add_path);

        // Historical writer order: path ID zero, peer index zero, originated time.
        let mut historical = corrected.clone();
        historical[entry..entry + 6].fill(0);
        historical[entry + 6..entry + 10]
            .copy_from_slice(&u32::try_from(NOW).unwrap().to_be_bytes());
        let row = SnapshotReader::new(&historical)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(row.peer_index, 0);
        assert_eq!(row.originated_time, 0);
        assert_eq!(row.path_id, u32::try_from(NOW).unwrap());
        // Even all existing semantic checks would accept the swapped metadata.
        assert_eq!(
            validate_snapshot_semantics(&historical, &id, None).unwrap(),
            vec![1]
        );
        install_raw_bundle(&temp, id.clone(), &historical, vec![1]);
        rewrite_manifest(&temp, |manifest| manifest.format_version = 1);
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::UnsupportedVersion {
                found: 1,
                expected: 2
            })
        ));
        // The version fence precedes opening or decoding the snapshot.
        let snapshot_sha = sha256_hex(&historical);
        fs::remove_file(temp.path().join(snapshot_name(&snapshot_sha))).unwrap();
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::UnsupportedVersion {
                found: 1,
                expected: 2
            })
        ));
    }

    #[test]
    fn v1_legacy_bundles_are_also_invalidated_and_new_publication_recovers() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity_with(vec![v4_view(1, false)]);
        publish(&dir, &id);
        rewrite_manifest(&temp, |manifest| manifest.format_version = 1);
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::UnsupportedVersion {
                found: 1,
                expected: 2
            })
        ));
        publish(&dir, &id);
        let loaded = load_warm_bundle(&dir, &expected(&id), freshness()).unwrap();
        assert_eq!(loaded.manifest.format_version, 2);
        assert_eq!(loaded.snapshot, valid_snapshot(&id));
    }

    #[test]
    fn roundtrip_drains_and_semantically_validates_mrt() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        publish(&dir, &id);
        let loaded = load_warm_bundle(&dir, &expected(&id), freshness()).unwrap();
        assert_eq!(loaded.manifest.identity, id);
        assert_eq!(loaded.snapshot, valid_snapshot(&id));
    }

    #[test]
    fn public_write_and_load_reject_invalid_pit_utf8() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let (invalid_identity, invalid_snapshot) = with_invalid_pit_utf8(&identity());
        assert!(matches!(
            write_warm_bundle(&dir, invalid_identity.clone(), &invalid_snapshot),
            Err(WarmBundleError::InvalidMrt(ReadError::Malformed { .. }))
        ));

        install_raw_bundle(
            &temp,
            invalid_identity.clone(),
            &invalid_snapshot,
            vec![1, 1],
        );
        let error = load_warm_bundle(&dir, &expected(&invalid_identity), freshness()).unwrap_err();
        assert!(
            matches!(
                error,
                WarmBundleError::InvalidMrt(ReadError::Malformed { .. })
            ),
            "{error:?}"
        );
    }

    #[test]
    fn public_write_and_load_reject_recovered_snapshot_with_exact_counts() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let recovered = with_recovered_attributes(valid_snapshot(&id));
        assert!(matches!(
            write_warm_bundle(&dir, id.clone(), &recovered),
            Err(WarmBundleError::RecoveredMrtData {
                discarded_path_attributes: 1,
                discarded_bgpls_nlris: 1,
            })
        ));

        install_raw_bundle(&temp, id.clone(), &recovered, vec![1, 1]);
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::RecoveredMrtData {
                discarded_path_attributes: 1,
                discarded_bgpls_nlris: 1,
            })
        ));
    }

    #[test]
    fn public_write_and_load_reject_impossible_view_profiles() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let valid = identity();
        let valid_snapshot = valid_snapshot(&valid);

        let mut dual_add_path = valid.clone();
        let mut conflicting = dual_add_path.views[0].clone();
        conflicting.add_path_receive = !conflicting.add_path_receive;
        dual_add_path.views.push(conflicting);
        dual_add_path.views.sort();
        assert!(matches!(
            write_warm_bundle(&dir, dual_add_path, &valid_snapshot),
            Err(WarmBundleError::NonCanonicalViews)
        ));

        publish(&dir, &valid);
        rewrite_manifest(&temp, |manifest| {
            let mut conflicting = manifest.identity.views[0].clone();
            conflicting.add_path_receive = !conflicting.add_path_receive;
            manifest.identity.views.push(conflicting);
            manifest.identity.views.sort();
            manifest.view_route_counts.push(0);
        });
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&valid), freshness()),
            Err(WarmBundleError::NonCanonicalViews)
        ));

        let mut inconsistent_peer = valid;
        inconsistent_peer.views[1].peer = inconsistent_peer.views[0].peer;
        inconsistent_peer.views[1].peer_asn += 1;
        inconsistent_peer.views.sort();
        assert!(matches!(
            write_warm_bundle(&dir, inconsistent_peer, &valid_snapshot),
            Err(WarmBundleError::NonCanonicalViews)
        ));
    }

    #[test]
    fn explicit_zero_route_view_roundtrips_and_count_tampering_fails() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity_with(vec![v4_view(1, false), v6_view(1, true)]);
        let snapshot = without_last_record(valid_snapshot(&id));
        let manifest = write_warm_bundle(&dir, id.clone(), &snapshot).unwrap();
        assert_eq!(manifest.view_route_counts.len(), 2);
        assert_eq!(manifest.view_route_counts[0], 1);
        assert_eq!(manifest.view_route_counts[1], 0);
        assert!(load_warm_bundle(&dir, &expected(&id), freshness()).is_ok());

        rewrite_manifest(&temp, |manifest| {
            manifest.view_route_counts[1] = 1;
        });
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::MrtIdentityMismatch {
                field: "per-view route counts"
            })
        ));
    }

    #[test]
    fn smet_warm_admission_preserves_valid_bundle_after_invalid_flags() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let identity = identity_with(vec![WarmBundleViewV1 {
            family: WarmBundleFamilyV1::L2vpnEvpn,
            ..v4_view(1, false)
        }]);
        let mut snapshot = valid_snapshot(&identity);
        let record_offset = last_record_offset(&snapshot);
        let nlri_offset = record_offset + 12 + 7;
        let route = rustbgpd_wire::EvpnRoute::Smet(rustbgpd_wire::EvpnSmet {
            rd: "65000:100".parse().unwrap(),
            ethernet_tag: rustbgpd_wire::EthernetTagId(100),
            source_ip: Some("2001:db8::1".parse().unwrap()),
            group_ip: Some("ff3e::2".parse().unwrap()),
            originator_ip: "192.0.2.1".parse().unwrap(),
            flags: 0xf2,
        });
        let mut nlri = Vec::new();
        rustbgpd_wire::encode_evpn_nlri(std::slice::from_ref(&route), &mut nlri).unwrap();
        snapshot.splice(nlri_offset..nlri_offset + 19, nlri.clone());
        let record_len = u32::try_from(snapshot.len() - record_offset - 12).unwrap();
        snapshot[record_offset + 8..record_offset + 12].copy_from_slice(&record_len.to_be_bytes());
        let manifest = write_warm_bundle(&dir, identity.clone(), &snapshot).unwrap();
        assert_eq!(manifest.view_route_counts, vec![1]);
        let loaded = load_warm_bundle(&dir, &expected(&identity), freshness()).unwrap();
        assert_eq!(loaded.snapshot, snapshot);
        let entry = SnapshotReader::new(&loaded.snapshot)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let SnapshotNlri::Generic {
            afi: 25,
            safi: 70,
            nlri: decoded,
        } = entry.nlri
        else {
            panic!("EVPN RIB_GENERIC")
        };
        assert_eq!(decoded, nlri);
        assert_eq!(
            rustbgpd_wire::decode_evpn_nlri(&decoded).unwrap(),
            vec![route]
        );

        snapshot[nlri_offset + nlri.len() - 1] = 0xf1;
        assert!(matches!(
            write_warm_bundle(&dir, identity.clone(), &snapshot),
            Err(WarmBundleError::InvalidEvpnNlri(_))
        ));
        let still_valid = load_warm_bundle(&dir, &expected(&identity), freshness()).unwrap();
        assert_eq!(still_valid.manifest, manifest);
        assert_eq!(still_valid.snapshot, loaded.snapshot);

        // A matching digest is insufficient at boot: snapshot semantics are
        // validated again independently of the writer's admission check.
        install_raw_bundle(&temp, identity.clone(), &snapshot, vec![1]);
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&identity), freshness()),
            Err(WarmBundleError::InvalidEvpnNlri(_))
        ));
    }

    #[test]
    fn malformed_evpn_and_unscoped_link_local_next_hops_are_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);

        let evpn_id = identity_with(vec![WarmBundleViewV1 {
            family: WarmBundleFamilyV1::L2vpnEvpn,
            ..v4_view(1, false)
        }]);
        let valid_evpn = valid_snapshot(&evpn_id);
        assert!(write_warm_bundle(&dir, evpn_id.clone(), &valid_evpn).is_ok());
        let mut malformed_evpn = valid_evpn;
        let record_offset = last_record_offset(&malformed_evpn);
        // Replace valid Type 3 with Type 2 while retaining the 17-byte body;
        // Type 2 requires at least 25 bytes and must fail semantic decoding.
        malformed_evpn[record_offset + 12 + 7] = 2;
        assert!(matches!(
            write_warm_bundle(&dir, evpn_id, &malformed_evpn),
            Err(WarmBundleError::InvalidEvpnNlri(_))
        ));

        let v6_id = identity_with(vec![v6_view(1, false)]);
        let link_local = with_unscoped_link_local_next_hop(valid_snapshot(&v6_id));
        assert!(matches!(
            write_warm_bundle(&dir, v6_id, &link_local),
            Err(WarmBundleError::UnsupportedViewProfile { .. })
        ));
    }

    #[test]
    fn policy_digest_is_versioned_deterministic_and_order_sensitive() {
        let inputs = vec![
            WarmBundlePolicyInputV1 {
                view: v4_view(1, false),
                canonical_policy: b"permit prefix 192.0.2.0/24".to_vec(),
            },
            WarmBundlePolicyInputV1 {
                view: v6_view(2, true),
                canonical_policy: b"deny default".to_vec(),
            },
        ];
        let first = resolved_import_policy_digest_v1(&inputs).unwrap();
        assert_eq!(first, resolved_import_policy_digest_v1(&inputs).unwrap());
        assert_eq!(first.version, WARM_BUNDLE_POLICY_DIGEST_VERSION);
        assert_eq!(
            first.sha256, "d1fc11acac8c70d6e22ab9c88b535e9e327c9c2c1b98639436eb2cf87bec622b",
            "the corrected public view spelling must not change digest-v1 framing"
        );
        let mut reversed = inputs;
        reversed.reverse();
        assert!(matches!(
            resolved_import_policy_digest_v1(&reversed),
            Err(WarmBundleError::NonCanonicalPolicyInputs)
        ));
    }

    #[test]
    fn legacy_pre_policy_manifest_tag_loads_and_reserializes_truthfully() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        publish(&dir, &id);
        let path = temp.path().join(WARM_BUNDLE_MANIFEST_FILE);
        let current = fs::read_to_string(&path).unwrap();
        assert!(current.contains("adj-rib-in-post-import-policy"));
        assert!(!current.contains("adj-rib-in-pre-policy"));

        let legacy = current.replace("adj-rib-in-post-import-policy", "adj-rib-in-pre-policy");
        fs::write(&path, legacy).unwrap();
        let loaded = load_warm_bundle(&dir, &expected(&id), freshness()).unwrap();
        let reserialized = serde_json::to_string(&loaded.manifest).unwrap();
        assert!(reserialized.contains("adj-rib-in-post-import-policy"));
        assert!(!reserialized.contains("adj-rib-in-pre-policy"));
    }

    #[test]
    fn identity_and_freshness_mismatches_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        publish(&dir, &id);
        let mut wrong = expected(&id);
        wrong.local_asn += 1;
        assert!(matches!(
            load_warm_bundle(&dir, &wrong, freshness()),
            Err(WarmBundleError::IdentityMismatch { field: "local ASN" })
        ));
        assert!(matches!(
            load_warm_bundle(
                &dir,
                &expected(&id),
                WarmBundleFreshnessV1 {
                    now_utc_seconds: NOW + 61,
                    ..freshness()
                }
            ),
            Err(WarmBundleError::Expired)
        ));
        assert!(matches!(
            load_warm_bundle(
                &dir,
                &expected(&id),
                WarmBundleFreshnessV1 {
                    now_utc_seconds: NOW - 6,
                    ..freshness()
                }
            ),
            Err(WarmBundleError::FutureTimestamp)
        ));
    }

    #[test]
    fn independently_derived_identity_components_compare_exactly() {
        let actual = identity();
        let base = expected(&actual);
        let mut cases: Vec<(WarmBundleExpectedV1, &'static str)> = Vec::new();
        let mut changed = base.clone();
        changed.checkpoint_generation.push_str("-other");
        cases.push((changed, "checkpoint generation"));
        let mut changed = base.clone();
        changed.local_asn += 1;
        cases.push((changed, "local ASN"));
        let mut changed = base.clone();
        changed.local_router_id = Ipv4Addr::new(10, 255, 0, 2);
        cases.push((changed, "local router ID"));
        let mut changed = base.clone();
        changed.config_sha256 = "f".repeat(64);
        cases.push((changed, "config SHA-256"));
        let mut changed = base.clone();
        changed.resolved_import_policy.sha256 = "f".repeat(64);
        cases.push((changed, "resolved import-policy digest"));
        let mut changed = base.clone();
        changed.views[0].add_path_receive = !changed.views[0].add_path_receive;
        changed.views.sort();
        cases.push((changed, "peer/family views"));

        for (expected, field) in cases {
            assert!(matches!(
                compare_identity(&actual, &expected),
                Err(WarmBundleError::IdentityMismatch { field: found }) if found == field
            ));
        }

        let mut manifest_authored = actual;
        manifest_authored.created_at_utc_seconds += 1;
        manifest_authored.snapshot_revision += 1;
        manifest_authored.peer_index_table_view.push_str("-other");
        assert!(compare_identity(&manifest_authored, &base).is_ok());
    }

    #[test]
    fn load_uses_marker_and_current_contract_without_copying_manifest_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let baseline = identity();
        let current = expected(&baseline);
        let mut authored = baseline;
        authored.created_at_utc_seconds = NOW - 5;
        authored.snapshot_revision = 7_003;
        authored.peer_index_table_view = "writer-owned-pit-generation".to_string();
        publish(&dir, &authored);
        assert!(load_warm_bundle(&dir, &current, freshness()).is_ok());
    }

    #[test]
    fn malformed_manifest_version_path_size_and_digest_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        publish(&dir, &id);
        let path = temp.path().join(WARM_BUNDLE_MANIFEST_FILE);
        fs::write(&path, br#"{"format_version":1,"unknown":true}"#).unwrap();
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::CorruptManifest(_))
        ));

        publish(&dir, &id);
        rewrite_manifest(&temp, |manifest| manifest.format_version = 3);
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::UnsupportedVersion { found: 3, .. })
        ));

        publish(&dir, &id);
        rewrite_manifest(&temp, |manifest| {
            manifest.view_route_counts.pop();
        });
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::MrtIdentityMismatch {
                field: "route-count view inventory"
            })
        ));

        publish(&dir, &id);
        rewrite_manifest(&temp, |manifest| {
            manifest.snapshot.path = "../outside.mrt".to_string();
        });
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::InvalidSnapshotPath { .. })
        ));

        publish(&dir, &id);
        rewrite_manifest(&temp, |manifest| manifest.snapshot.size_bytes += 1);
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::SnapshotSizeMismatch { .. })
        ));

        publish(&dir, &id);
        let manifest: WarmBundleManifestV1 =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let artifact = temp.path().join(manifest.snapshot.path);
        let mut bytes = fs::read(&artifact).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(artifact, bytes).unwrap();
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::SnapshotHashMismatch)
        ));
    }

    #[test]
    fn invalid_identity_and_hard_read_caps_fail_before_adoption() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let snapshot = valid_snapshot(&id);
        let mut empty = id.clone();
        empty.views.clear();
        assert!(matches!(
            write_warm_bundle(&dir, empty, &snapshot),
            Err(WarmBundleError::EmptyViews)
        ));
        let mut unsorted = id.clone();
        unsorted.views.reverse();
        assert!(matches!(
            write_warm_bundle(&dir, unsorted, &snapshot),
            Err(WarmBundleError::NonCanonicalViews)
        ));

        publish(&dir, &id);
        let manifest: WarmBundleManifestV1 =
            serde_json::from_slice(&fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap())
                .unwrap();
        let artifact = temp.path().join(manifest.snapshot.path);
        OpenOptions::new()
            .write(true)
            .open(artifact)
            .unwrap()
            .set_len(MAX_WARM_BUNDLE_SNAPSHOT_BYTES + 1)
            .unwrap();
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::FileTooLarge {
                role: "snapshot",
                ..
            })
        ));
    }

    #[test]
    fn impossible_snapshot_reservation_is_a_typed_cold_boot_error() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("empty");
        fs::write(&path, []).unwrap();
        let file = File::open(&path).unwrap();
        assert!(matches!(
            read_open_file_bounded(file, &path, "snapshot", u64::MAX, u64::MAX),
            Err(WarmBundleError::AllocationFailed {
                role: "snapshot",
                requested: u64::MAX
            })
        ));
    }

    #[test]
    fn malformed_skipped_incomplete_and_wrong_semantics_are_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        for snapshot in [vec![0_u8; 3], valid_snapshot(&id)[..20].to_vec()] {
            assert!(matches!(
                write_warm_bundle(&dir, id.clone(), &snapshot),
                Err(WarmBundleError::InvalidMrt(_))
            ));
        }
        let mut skipped = valid_snapshot(&id);
        let mut unknown = Vec::new();
        record(&mut unknown, 99, &[]);
        skipped.extend_from_slice(&unknown);
        assert!(matches!(
            write_warm_bundle(&dir, id.clone(), &skipped),
            Err(WarmBundleError::SkippedMrtRecords { .. })
        ));
        let mut wrong_addpath = id.clone();
        wrong_addpath.views[0].add_path_receive = true;
        wrong_addpath.views.sort();
        assert!(matches!(
            write_warm_bundle(&dir, wrong_addpath, &valid_snapshot(&id)),
            Err(WarmBundleError::MrtIdentityMismatch { .. })
        ));

        let mut wrong_collector = id.clone();
        wrong_collector.local_router_id = Ipv4Addr::new(10, 255, 0, 2);
        assert!(matches!(
            write_warm_bundle(&dir, wrong_collector, &valid_snapshot(&id)),
            Err(WarmBundleError::MrtIdentityMismatch {
                field: "collector BGP ID"
            })
        ));
        let mut wrong_pit_view = id.clone();
        wrong_pit_view.peer_index_table_view.push_str("-other");
        assert!(matches!(
            write_warm_bundle(&dir, wrong_pit_view, &valid_snapshot(&id)),
            Err(WarmBundleError::MrtIdentityMismatch {
                field: "PEER_INDEX_TABLE view"
            })
        ));
        let mut wrong_peer = id.clone();
        wrong_peer.views[0].peer_asn += 1;
        wrong_peer.views.sort();
        assert!(matches!(
            write_warm_bundle(&dir, wrong_peer, &valid_snapshot(&id)),
            Err(WarmBundleError::MrtIdentityMismatch {
                field: "peer inventory"
            })
        ));
        let mut wrong_family = id.clone();
        wrong_family.views[0].family = WarmBundleFamilyV1::L2vpnEvpn;
        wrong_family.views.sort();
        assert!(matches!(
            write_warm_bundle(&dir, wrong_family, &valid_snapshot(&id)),
            Err(WarmBundleError::MrtIdentityMismatch { .. })
        ));
    }

    #[test]
    fn every_atomic_failure_rolls_back_exact_destination_state() {
        for fault in [
            FaultPoint::ArtifactWrite,
            FaultPoint::ArtifactFileSync,
            FaultPoint::ArtifactRename,
            FaultPoint::ArtifactCancelAfterFileSync,
            FaultPoint::ArtifactCancelAfterRename,
            FaultPoint::ArtifactCancelAfterDirSync,
            FaultPoint::ArtifactDirSync,
            FaultPoint::ManifestWrite,
            FaultPoint::ManifestFileSync,
            FaultPoint::ManifestRename,
            FaultPoint::ManifestCancelAfterFileSync,
            FaultPoint::ManifestCancelAfterRename,
            FaultPoint::ManifestCancelAfterDirSync,
            FaultPoint::ManifestDirSync,
        ] {
            let temp = tempfile::tempdir().unwrap();
            let dir = opened(&temp);
            let old = identity();
            publish(&dir, &old);
            let before = directory_image(&temp);
            let mut next = old.clone();
            next.checkpoint_generation = "boot-42".to_string();
            next.peer_index_table_view = "boot-42".to_string();
            next.snapshot_revision += 1;
            next.created_at_utc_seconds += 1;
            let result =
                write_warm_bundle_inner(&dir, next.clone(), &valid_snapshot(&next), fault, None);
            assert!(result.is_err(), "{fault:?}");
            assert_eq!(directory_image(&temp), before, "{fault:?}");
            assert!(
                load_warm_bundle(&dir, &expected(&old), freshness()).is_ok(),
                "{fault:?}"
            );

            let empty = tempfile::tempdir().unwrap();
            let empty_dir = opened(&empty);
            let first = identity();
            let result = write_warm_bundle_inner(
                &empty_dir,
                first.clone(),
                &valid_snapshot(&first),
                fault,
                None,
            );
            assert!(result.is_err(), "first publication at {fault:?}");
            assert_eq!(
                directory_image(&empty),
                BTreeMap::new(),
                "first publication at {fault:?}"
            );
        }
    }

    #[test]
    fn successful_commit_prunes_only_superseded_snapshots_and_crash_temps() {
        // Exercise event fields too: successful cleanup has no first failure.
        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let old = identity();
        let old_manifest = write_warm_bundle(&dir, old.clone(), &valid_snapshot(&old)).unwrap();
        let leaked_manifest = ".manifest.json.tmp.123.7";
        let leaked_snapshot = format!(".{}.tmp.123.8", old_manifest.snapshot.path);
        fs::write(temp.path().join(leaked_manifest), b"torn manifest").unwrap();
        fs::write(temp.path().join(&leaked_snapshot), b"torn snapshot").unwrap();
        let unknown_snapshot = format!("{}.backup", old_manifest.snapshot.path);
        fs::write(temp.path().join(&unknown_snapshot), b"operator-owned").unwrap();
        let malformed_temp = ".manifest.json.tmp.not-a-pid.9";
        fs::write(temp.path().join(malformed_temp), b"operator-owned").unwrap();

        let mut next = old;
        next.checkpoint_generation = "boot-42".to_string();
        next.peer_index_table_view = "warm-generation-42".to_string();
        next.snapshot_revision += 1;
        next.created_at_utc_seconds += 1;
        let next_snapshot = valid_snapshot(&next);
        let current_temp = format!(".{}.tmp.123.9", snapshot_name(&sha256_hex(&next_snapshot)));
        fs::write(temp.path().join(&current_temp), b"torn current snapshot").unwrap();
        let current = write_warm_bundle(&dir, next.clone(), &next_snapshot).unwrap();

        assert!(!temp.path().join(old_manifest.snapshot.path).exists());
        assert!(!temp.path().join(leaked_manifest).exists());
        assert!(!temp.path().join(leaked_snapshot).exists());
        assert!(!temp.path().join(current_temp).exists());
        assert!(temp.path().join(unknown_snapshot).is_file());
        assert!(temp.path().join(malformed_temp).is_file());
        assert!(temp.path().join(&current.snapshot.path).is_file());
        assert!(temp.path().join(WARM_BUNDLE_MANIFEST_FILE).is_file());
        assert!(load_warm_bundle(&dir, &expected(&next), freshness()).is_ok());
    }

    #[test]
    fn boot_scavenge_without_manifest_removes_only_canonical_owned_names() {
        use std::os::unix::ffi::OsStringExt as _;

        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let snapshot = snapshot_name(SHA);
        let snapshot_temp = format!(".{snapshot}.tmp.12.1");
        let manifest_temp = ".manifest.json.tmp.12.2";
        fs::write(temp.path().join(&snapshot), b"orphan").unwrap();
        fs::write(temp.path().join(&snapshot_temp), b"orphan").unwrap();
        fs::write(temp.path().join(manifest_temp), b"orphan").unwrap();
        fs::write(temp.path().join("snapshot-not-a-digest.mrt"), b"operator").unwrap();
        fs::write(
            temp.path().join(OsString::from_vec(b"notes-\xff".to_vec())),
            b"operator",
        )
        .unwrap();

        let report = dir.scavenge_owned_entries().unwrap();
        assert_eq!(report.removed(), 3);
        assert_eq!(report.failed(), 0);
        assert!(report.first_failure().is_none());
        assert!(!temp.path().join(snapshot).exists());
        assert!(!temp.path().join(snapshot_temp).exists());
        assert!(!temp.path().join(manifest_temp).exists());
        assert!(temp.path().join("snapshot-not-a-digest.mrt").is_file());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
    }

    #[test]
    fn boot_scavenge_preserves_selected_snapshot_without_opening_it() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let current = write_warm_bundle(&dir, id.clone(), &valid_snapshot(&id)).unwrap();
        fs::write(
            temp.path().join(&current.snapshot.path),
            b"corrupt but selected",
        )
        .unwrap();
        let stale = snapshot_name(SHA);
        assert_ne!(stale, current.snapshot.path);
        fs::write(temp.path().join(&stale), b"stale").unwrap();

        let report = dir.scavenge_owned_entries().unwrap();
        assert_eq!(report.removed(), 1);
        assert_eq!(report.failed(), 0);
        assert_eq!(
            fs::read(temp.path().join(&current.snapshot.path)).unwrap(),
            b"corrupt but selected"
        );
        assert!(!temp.path().join(stale).exists());
    }

    #[test]
    fn boot_scavenge_invalid_or_unsafe_manifest_deletes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let stale = snapshot_name(SHA);
        fs::write(temp.path().join(&stale), b"stale").unwrap();
        fs::write(temp.path().join(WARM_BUNDLE_MANIFEST_FILE), b"not json").unwrap();
        assert!(dir.scavenge_owned_entries().is_err());
        assert!(temp.path().join(&stale).is_file());

        fs::remove_file(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap();
        let target = temp.path().join("manifest-target");
        fs::write(&target, b"{}").unwrap();
        symlink(&target, temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap();
        assert!(dir.scavenge_owned_entries().is_err());
        assert!(temp.path().join(&stale).is_file());
    }

    #[test]
    fn over_cap_scavenge_shrinks_the_directory_across_passes() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let extra = 3;
        for index in 0..MAX_CLEANUP_CANDIDATES + extra {
            fs::write(temp.path().join(format!("snapshot-{index:064x}.mrt")), b"").unwrap();
        }

        let error = dir.scavenge_owned_entries().unwrap_err();
        assert!(matches!(
            error,
            WarmBundleError::CleanupCandidateLimitExceeded {
                cap: MAX_CLEANUP_CANDIDATES,
            }
        ));
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), extra);
        for index in MAX_CLEANUP_CANDIDATES..MAX_CLEANUP_CANDIDATES + extra {
            // The first cap-worth in name order was removed; only the
            // largest names survive to the next pass.
            assert!(
                temp.path()
                    .join(format!("snapshot-{index:064x}.mrt"))
                    .is_file()
            );
        }

        let report = dir.scavenge_owned_entries().unwrap();
        assert_eq!(report.removed(), extra as u64);
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[test]
    fn chunk_compare_treats_a_grown_entry_as_a_mismatch() {
        // A same-UID writer can grow an entry between the length check and a
        // later read; an oversized chunk must compare as a mismatch instead
        // of indexing past the expected bytes.
        assert!(chunk_matches_expected(b"abcd", 0, b"abcd"));
        assert!(chunk_matches_expected(b"abcd", 2, b"cd"));
        assert!(!chunk_matches_expected(b"abcd", 2, b"cx"));
        assert!(!chunk_matches_expected(b"abcd", 2, b"cde"));
        assert!(!chunk_matches_expected(b"abcd", 4, b"e"));
        assert!(!chunk_matches_expected(b"abcd", usize::MAX, b"e"));
    }

    #[test]
    fn boot_scavenge_rechecks_present_and_missing_manifest_after_scan() {
        let present = tempfile::tempdir().unwrap();
        let present_dir = opened(&present);
        let id = identity();
        let current = write_warm_bundle(&present_dir, id.clone(), &valid_snapshot(&id)).unwrap();
        let stale = snapshot_name(SHA);
        assert_ne!(stale, current.snapshot.path);
        fs::write(present.path().join(&stale), b"stale").unwrap();
        assert!(
            scavenge_owned_entries_inner(
                &present_dir,
                FaultPoint::CleanupReplaceManifestAfterScan,
            )
            .is_err()
        );
        assert!(present.path().join(&stale).is_file());

        let missing = tempfile::tempdir().unwrap();
        let missing_dir = opened(&missing);
        fs::write(missing.path().join(&stale), b"stale").unwrap();
        assert!(
            scavenge_owned_entries_inner(&missing_dir, FaultPoint::CleanupCreateManifestAfterScan,)
                .is_err()
        );
        assert!(missing.path().join(stale).is_file());
    }

    #[test]
    fn cleanup_continues_after_entry_failure_in_bytewise_name_order() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let current = write_warm_bundle(&dir, id.clone(), &valid_snapshot(&id)).unwrap();
        let obstruction = ".manifest.json.tmp.321.9";
        fs::create_dir(temp.path().join(obstruction)).unwrap();
        let stale = snapshot_name(SHA);
        assert_ne!(stale, current.snapshot.path);
        fs::write(temp.path().join(&stale), b"stale").unwrap();

        let report = dir.scavenge_owned_entries().unwrap();
        assert_eq!(report.removed(), 1);
        assert_eq!(report.failed(), 1);
        assert!(
            report
                .first_failure()
                .is_some_and(|error| error.to_string().contains(obstruction))
        );
        assert!(temp.path().join(obstruction).is_dir());
        assert!(!temp.path().join(stale).exists());
        assert!(temp.path().join(current.snapshot.path).is_file());
    }

    #[test]
    fn cleanup_sync_failure_is_reported_after_partial_success() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let current = write_warm_bundle(&dir, id.clone(), &valid_snapshot(&id)).unwrap();
        fs::create_dir(temp.path().join(".manifest.json.tmp.321.9")).unwrap();
        let stale = snapshot_name(SHA);
        assert_ne!(stale, current.snapshot.path);
        fs::write(temp.path().join(&stale), b"stale").unwrap();

        assert!(
            scavenge_owned_entries_inner(&dir, FaultPoint::CleanupDirSync).is_err(),
            "a failed durability sync is a whole-pass error"
        );
        assert!(!temp.path().join(stale).exists());
        assert!(temp.path().join(current.snapshot.path).is_file());
    }

    #[test]
    fn cleanup_budget_expiry_after_unlink_still_attempts_durability_sync() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let current = write_warm_bundle(&dir, id.clone(), &valid_snapshot(&id)).unwrap();
        let first =
            snapshot_name("0000000000000000000000000000000000000000000000000000000000000000");
        let second =
            snapshot_name("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        assert_ne!(first, current.snapshot.path);
        assert_ne!(second, current.snapshot.path);
        fs::write(temp.path().join(&first), b"first stale").unwrap();
        fs::write(temp.path().join(&second), b"second stale").unwrap();

        let error =
            scavenge_owned_entries_inner(&dir, FaultPoint::CleanupBudgetAfterFirstUnlinkAndDirSync)
                .unwrap_err();
        let WarmBundleError::RecoveryFailed { primary, recovery } = error else {
            panic!("budget expiry plus sync failure must retain both errors");
        };
        assert!(matches!(
            *primary,
            WarmBundleError::WarmSnapshotBudget(WarmSnapshotBudgetError::Cancelled)
        ));
        assert!(recovery.to_string().contains("CleanupDirSync"));
        assert!(!temp.path().join(first).exists());
        assert!(temp.path().join(second).is_file());
        assert!(temp.path().join(current.snapshot.path).is_file());
    }

    #[test]
    fn failed_boot_scavenge_does_not_poison_later_publication() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        fs::write(
            temp.path().join(WARM_BUNDLE_MANIFEST_FILE),
            b"corrupt prior manifest",
        )
        .unwrap();
        assert!(dir.scavenge_owned_entries().is_err());

        let id = identity();
        let manifest = write_warm_bundle(&dir, id.clone(), &valid_snapshot(&id)).unwrap();
        assert!(temp.path().join(manifest.snapshot.path).is_file());
        assert!(load_warm_bundle(&dir, &expected(&id), freshness()).is_ok());
    }

    #[test]
    fn publication_preserves_primary_error_across_every_recovery_failure() {
        let temp_cleanup = tempfile::tempdir().unwrap();
        let temp_cleanup_dir = opened(&temp_cleanup);
        let first = identity();
        let error = write_warm_bundle_inner(
            &temp_cleanup_dir,
            first.clone(),
            &valid_snapshot(&first),
            FaultPoint::ManifestWriteAndTempCleanup,
            None,
        )
        .unwrap_err();
        assert_recovery_error_order(error, "ManifestWrite", "ManifestWriteAndTempCleanup");

        let artifact_cleanup = tempfile::tempdir().unwrap();
        let artifact_cleanup_dir = opened(&artifact_cleanup);
        let second = identity();
        let error = write_warm_bundle_inner(
            &artifact_cleanup_dir,
            second.clone(),
            &valid_snapshot(&second),
            FaultPoint::ManifestWriteAndArtifactCleanup,
            None,
        )
        .unwrap_err();
        assert_recovery_error_order(error, "ManifestWrite", "ManifestWriteAndArtifactCleanup");

        let rollback = tempfile::tempdir().unwrap();
        let rollback_dir = opened(&rollback);
        let old = identity();
        publish(&rollback_dir, &old);
        let mut next = old;
        next.checkpoint_generation = "boot-42".to_string();
        next.peer_index_table_view = "warm-generation-42".to_string();
        next.snapshot_revision += 1;
        next.created_at_utc_seconds += 1;
        let error = write_warm_bundle_inner(
            &rollback_dir,
            next.clone(),
            &valid_snapshot(&next),
            FaultPoint::ManifestDirSyncAndRollback,
            None,
        )
        .unwrap_err();
        assert_recovery_error_order(error, "ManifestDirSync", "ManifestDirSyncAndRollback");
        assert!(
            fs::read_dir(rollback.path()).unwrap().any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".manifest.json.tmp.")),
            "failed manifest rollback must retain the prior manifest temp"
        );
    }

    #[test]
    fn cleanup_refuses_a_changed_manifest_before_unlinking_any_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let current = write_warm_bundle(&dir, id.clone(), &valid_snapshot(&id)).unwrap();
        let stale = snapshot_name(SHA);
        assert_ne!(stale, current.snapshot.path);
        fs::write(temp.path().join(&stale), b"stale").unwrap();
        let mut expected_manifest = fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap();
        expected_manifest[0] ^= 1;

        assert!(
            cleanup_committed_bundle(
                &dir,
                &current.snapshot.path,
                &expected_manifest,
                FaultPoint::None,
                None,
            )
            .is_err()
        );
        assert!(temp.path().join(&stale).is_file());
        assert!(temp.path().join(&current.snapshot.path).is_file());
        assert!(load_warm_bundle(&dir, &expected(&id), freshness()).is_ok());
    }

    #[test]
    fn postcommit_cleanup_faults_never_roll_back_the_current_generation() {
        for fault in [
            FaultPoint::CleanupScan,
            FaultPoint::CleanupUnlink,
            FaultPoint::CleanupDirSync,
        ] {
            let temp = tempfile::tempdir().unwrap();
            let dir = opened(&temp);
            let old = identity();
            publish(&dir, &old);
            let mut next = old;
            next.checkpoint_generation = "boot-42".to_string();
            next.peer_index_table_view = "warm-generation-42".to_string();
            next.snapshot_revision += 1;
            next.created_at_utc_seconds += 1;

            let manifest =
                write_warm_bundle_inner(&dir, next.clone(), &valid_snapshot(&next), fault, None)
                    .unwrap();

            assert!(
                temp.path().join(&manifest.snapshot.path).is_file(),
                "{fault:?}"
            );
            assert!(
                load_warm_bundle(&dir, &expected(&next), freshness()).is_ok(),
                "{fault:?}"
            );
        }
    }

    #[test]
    fn adversarial_cleanup_entry_cannot_invalidate_the_committed_generation() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let old = identity();
        publish(&dir, &old);
        let obstructing_temp = temp.path().join(".manifest.json.tmp.321.9");
        fs::create_dir(&obstructing_temp).unwrap();
        let unknown = temp.path().join("snapshot-not-a-digest.mrt");
        fs::write(&unknown, b"operator-owned").unwrap();

        let mut next = old;
        next.checkpoint_generation = "boot-42".to_string();
        next.peer_index_table_view = "warm-generation-42".to_string();
        next.snapshot_revision += 1;
        next.created_at_utc_seconds += 1;
        let manifest = write_warm_bundle(&dir, next.clone(), &valid_snapshot(&next)).unwrap();

        assert!(obstructing_temp.is_dir());
        assert!(unknown.is_file());
        assert!(temp.path().join(&manifest.snapshot.path).is_file());
        assert!(load_warm_bundle(&dir, &expected(&next), freshness()).is_ok());
    }

    #[test]
    fn cleanup_name_matching_is_narrow_and_canonical() {
        assert!(is_content_addressed_snapshot(
            format!("snapshot-{SHA}.mrt").as_bytes()
        ));
        assert!(!is_content_addressed_snapshot(
            format!("snapshot-{}.mrt", SHA.to_ascii_uppercase()).as_bytes()
        ));
        assert!(!is_content_addressed_snapshot(
            format!("snapshot-{SHA}.mrt.backup").as_bytes()
        ));
        assert!(is_atomic_temp_name(b".manifest.json.tmp.12.34"));
        assert!(is_atomic_temp_name(
            format!(".snapshot-{SHA}.mrt.tmp.12.34").as_bytes()
        ));
        assert!(!is_atomic_temp_name(b".manifest.json.tmp.nope.34"));
        assert!(!is_atomic_temp_name(b".manifest.json.tmp.12.34.extra"));
        assert!(!is_atomic_temp_name(b".notes.tmp.12.34"));
    }

    #[test]
    fn directory_symlinks_permissions_and_path_replacement_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = root.path().join("link");
        symlink(&real, &link).unwrap();
        assert!(WarmBundleDirectory::open(&link).is_err());

        fs::set_permissions(&real, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            WarmBundleDirectory::open(&real),
            Err(WarmBundleError::UnsafePermissions {
                role: "directory",
                ..
            })
        ));
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = WarmBundleDirectory::open(&real).unwrap();
        let moved = root.path().join("moved");
        fs::rename(&real, &moved).unwrap();
        let attacker = root.path().join("attacker");
        fs::create_dir(&attacker).unwrap();
        symlink(&attacker, &real).unwrap();
        let id = identity();
        publish(&dir, &id);
        assert!(moved.join(WARM_BUNDLE_MANIFEST_FILE).is_file());
        assert!(!attacker.join(WARM_BUNDLE_MANIFEST_FILE).exists());
    }

    #[test]
    fn artifact_and_manifest_symlinks_or_unsafe_modes_are_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        publish(&dir, &id);
        let manifest_path = temp.path().join(WARM_BUNDLE_MANIFEST_FILE);
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            load_warm_bundle(&dir, &expected(&id), freshness()),
            Err(WarmBundleError::UnsafePermissions {
                role: "manifest",
                ..
            })
        ));
        fs::remove_file(&manifest_path).unwrap();
        symlink("outside", &manifest_path).unwrap();
        assert!(load_warm_bundle(&dir, &expected(&id), freshness()).is_err());

        fs::remove_file(&manifest_path).unwrap();
        publish(&dir, &id);
        let manifest: WarmBundleManifestV1 =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        let artifact_path = temp.path().join(manifest.snapshot.path);
        fs::remove_file(&artifact_path).unwrap();
        fs::write(temp.path().join("outside"), b"not the snapshot").unwrap();
        symlink("outside", &artifact_path).unwrap();
        assert!(load_warm_bundle(&dir, &expected(&id), freshness()).is_err());
    }

    #[test]
    fn compact_manifest_handles_256_peer_dual_stack_inventory() {
        let mut views = Vec::new();
        for peer in 0_u16..256 {
            let octet = u8::try_from(peer % 254 + 1).unwrap();
            let subnet = u8::try_from(peer / 254).unwrap();
            let mut v4 = v4_view(octet, peer % 2 == 0);
            v4.peer = IpAddr::V4(Ipv4Addr::new(192, 0, subnet, octet));
            v4.peer_asn = 65_000 + u32::from(peer);
            v4.peer_router_id = Ipv4Addr::new(10, 0, subnet, octet);
            let mut v6 = v4.clone();
            v6.family = WarmBundleFamilyV1::Ipv6Unicast;
            views.extend([v4, v6]);
        }
        let id = identity_with(views);
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let manifest = write_warm_bundle(&dir, id.clone(), &valid_snapshot(&id)).unwrap();
        let bytes = fs::read(temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap();
        assert!(bytes.len() < 256 * 1024, "{}", bytes.len());
        assert_eq!(manifest.identity.views.len(), 512);
        assert!(load_warm_bundle(&dir, &expected(&id), freshness()).is_ok());
    }

    #[test]
    fn warm_bundle_limits_and_validation_boundaries() {
        assert_eq!(MAX_WARM_BUNDLE_MANIFEST_BYTES, 8 * 1024 * 1024);
        assert_eq!(MAX_WARM_BUNDLE_SNAPSHOT_BYTES, 512 * 1024 * 1024);
        assert_eq!(MAX_OPAQUE_GENERATION_BYTES, 128);
        assert_eq!(MAX_PIT_VIEW_BYTES, 65_535);
        assert_eq!(STREAM_BUFFER_BYTES, 16 * 1024);

        let id = identity();
        assert!(validate_identity(&id).is_ok());
        let mut zero = id.clone();
        zero.created_at_utc_seconds = 0;
        assert!(validate_identity(&zero).is_ok());
        let mut negative = id.clone();
        negative.created_at_utc_seconds = -1;
        assert!(matches!(
            validate_identity(&negative),
            Err(WarmBundleError::InvalidOpaqueIdentity { .. })
        ));

        assert!(validate_opaque("field", "abcd", 4).is_ok());
        for value in ["", "abcde", "ab\ncd"] {
            assert!(matches!(
                validate_opaque("field", value, 4),
                Err(WarmBundleError::InvalidOpaqueIdentity { .. })
            ));
        }
        assert!(validate_digest("digest", SHA).is_ok());
        for bad in [
            "a".repeat(63),
            "A".repeat(64),
            format!("{SHA}g"),
            String::new(),
        ] {
            assert!(matches!(
                validate_digest("digest", &bad),
                Err(WarmBundleError::InvalidDigest { .. })
            ));
        }
        let valid_artifact = WarmBundleArtifactV1 {
            path: snapshot_name(SHA),
            size_bytes: MAX_WARM_BUNDLE_SNAPSHOT_BYTES,
            sha256: SHA.to_string(),
        };
        assert!(validate_snapshot_path(&valid_artifact).is_ok());
        for bad in [".", "..", "a/b", "a\\b", "snapshot-wrong.mrt"] {
            let mut artifact = valid_artifact.clone();
            artifact.path = bad.to_string();
            assert!(
                matches!(
                    validate_snapshot_path(&artifact),
                    Err(WarmBundleError::InvalidSnapshotPath { .. })
                ),
                "{bad}"
            );
        }
        let mut manifest = WarmBundleManifestV1 {
            format_version: WARM_BUNDLE_FORMAT_VERSION,
            identity: id.clone(),
            snapshot: valid_artifact,
            view_route_counts: vec![0; id.views.len()],
        };
        assert!(validate_manifest_structure(&manifest).is_ok());
        manifest.snapshot.size_bytes += 1;
        assert!(matches!(
            validate_manifest_structure(&manifest),
            Err(WarmBundleError::FileTooLarge {
                role: "snapshot",
                ..
            })
        ));

        let mut expected_empty = expected(&id);
        expected_empty.views.clear();
        assert!(matches!(
            validate_expected(&expected_empty),
            Err(WarmBundleError::EmptyViews)
        ));
        let mut expected_opaque = expected(&id);
        expected_opaque.checkpoint_generation.clear();
        assert!(matches!(
            validate_expected(&expected_opaque),
            Err(WarmBundleError::InvalidOpaqueIdentity { .. })
        ));

        let freshness = WarmBundleFreshnessV1 {
            now_utc_seconds: NOW,
            max_age_seconds: 60,
            max_future_skew_seconds: 5,
        };
        assert!(validate_freshness(NOW + 5, freshness).is_ok());
        assert!(matches!(
            validate_freshness(NOW + 6, freshness),
            Err(WarmBundleError::FutureTimestamp)
        ));
        assert!(validate_freshness(NOW - 60, freshness).is_ok());
        assert!(matches!(
            validate_freshness(NOW - 61, freshness),
            Err(WarmBundleError::Expired)
        ));
        assert!(is_ipv6_link_local("fe80::1".parse().unwrap()));
        assert!(!is_ipv6_link_local("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn warm_bundle_descriptor_and_temp_entry_guards() {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};

        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let fd_flags =
            |file: &File| FdFlag::from_bits_truncate(fcntl(file, FcntlArg::F_GETFD).unwrap());
        assert!(fd_flags(&dir.file).contains(FdFlag::FD_CLOEXEC));
        let child = temp.path().join("child");
        fs::create_dir(&child).unwrap();
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700)).unwrap();
        let child_dir = WarmBundleDirectory::open_at(&dir.file, temp.path(), "child").unwrap();
        assert!(fd_flags(&child_dir.file).contains(FdFlag::FD_CLOEXEC));
        for bad in ["", ".", "..", "a/b", "a/"] {
            assert!(matches!(
                WarmBundleDirectory::open_at(&dir.file, temp.path(), bad),
                Err(WarmBundleError::InvalidSnapshotPath { .. })
            ));
        }
        let file_path = temp.path().join("artifact");
        fs::write(&file_path, b"abcd").unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();
        let entry =
            open_entry(&dir, "artifact", "artifact", OFlag::O_RDONLY, Mode::empty()).unwrap();
        assert!(fd_flags(&entry).contains(FdFlag::FD_CLOEXEC));

        let fifo = temp.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let fd =
            nix::fcntl::open(&fifo, OFlag::O_RDONLY | OFlag::O_NONBLOCK, Mode::empty()).unwrap();
        assert!(matches!(
            validate_owner_mode(&File::from(fd), &fifo, "fifo", false),
            Err(WarmBundleError::UnsafeFileType { .. })
        ));

        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let error = create_temp(&dir, "manifest.json").unwrap_err();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        match error {
            WarmBundleError::Io { source, .. } => {
                assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
            }
            other => panic!("unexpected create_temp error: {other}"),
        }
    }

    #[test]
    fn bounded_helpers_accept_exact_caps_and_reject_overflow() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        fs::write(temp.path().join("artifact"), b"abcd").unwrap();
        fs::set_permissions(
            temp.path().join("artifact"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(read_entry_bounded(&dir, "artifact", "artifact", 4).is_ok());
        assert!(matches!(
            read_entry_bounded(&dir, "artifact", "artifact", 3),
            Err(WarmBundleError::FileTooLarge { .. })
        ));

        let path = temp.path().join("hash");
        fs::write(&path, b"abcd").unwrap();
        let mut file = File::open(&path).unwrap();
        assert_eq!(
            hash_file_bounded(&mut file, &path, "snapshot", 4)
                .unwrap()
                .0,
            4
        );
        let mut file = File::open(&path).unwrap();
        assert!(matches!(
            hash_file_bounded(&mut file, &path, "snapshot", 3),
            Err(WarmBundleError::FileTooLarge { .. })
        ));
        assert_eq!(
            read_open_file_bounded(File::open(&path).unwrap(), &path, "snapshot", 4, 4).unwrap(),
            b"abcd"
        );
        assert!(matches!(
            read_open_file_bounded(File::open(&path).unwrap(), &path, "snapshot", 3, 4),
            Err(WarmBundleError::FileTooLarge { .. })
        ));

        let mut writer = BoundedManifestWriter::new(5);
        writer.write_all(b"12345").unwrap();
        assert!(writer.write(b"x").is_err());
    }

    #[test]
    fn cleanup_unlink_fault_marks_first_candidate_and_empty_cleanup_skips_sync() {
        let empty = tempfile::tempdir().unwrap();
        let empty_dir = opened(&empty);
        assert_eq!(
            scavenge_owned_entries_inner(&empty_dir, FaultPoint::CleanupDirSync)
                .unwrap()
                .removed(),
            0
        );

        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let current = write_warm_bundle(&dir, id.clone(), &valid_snapshot(&id)).unwrap();
        let first = snapshot_name(&"0".repeat(64));
        let second = snapshot_name(&"f".repeat(64));
        assert_ne!(first, current.snapshot.path);
        assert_ne!(second, current.snapshot.path);
        fs::write(temp.path().join(&first), b"first").unwrap();
        fs::write(temp.path().join(&second), b"second").unwrap();
        let report = scavenge_owned_entries_inner(&dir, FaultPoint::CleanupUnlink).unwrap();
        assert_eq!(report.removed(), 1);
        assert_eq!(report.failed(), 1);
        assert!(
            report
                .first_failure()
                .is_some_and(|error| error.to_string().contains(&first))
        );
        assert!(temp.path().join(&first).exists());
        assert!(!temp.path().join(&second).exists());
    }

    #[test]
    fn recovered_snapshot_with_only_one_counter_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let full = recovered_attributes();
        for attributes in [full[..4].to_vec(), full[4..].to_vec()] {
            let mut snapshot = valid_snapshot(&id);
            let record_offset = last_record_offset(&snapshot);
            let payload_len = u32::from_be_bytes(
                snapshot[record_offset + 8..record_offset + 12]
                    .try_into()
                    .unwrap(),
            );
            let attr_len_offset = snapshot.len() - 2;
            assert_eq!(&snapshot[attr_len_offset..], &[0, 0]);
            snapshot[attr_len_offset..]
                .copy_from_slice(&u16::try_from(attributes.len()).unwrap().to_be_bytes());
            snapshot[record_offset + 8..record_offset + 12].copy_from_slice(
                &(payload_len + u32::try_from(attributes.len()).unwrap()).to_be_bytes(),
            );
            snapshot.extend_from_slice(&attributes);
            assert!(matches!(
                write_warm_bundle(&dir, id.clone(), &snapshot),
                Err(WarmBundleError::RecoveredMrtData { .. })
            ));
        }
    }

    #[test]
    fn scavenge_does_not_treat_unsafe_manifest_as_missing() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let target = temp.path().join("manifest-target");
        fs::write(&target, b"{}").unwrap();
        symlink(&target, temp.path().join(WARM_BUNDLE_MANIFEST_FILE)).unwrap();
        assert!(scavenge_owned_entries_inner(&dir, FaultPoint::None).is_err());

        let stale = snapshot_name(SHA);
        fs::write(temp.path().join(&stale), b"stale").unwrap();
        assert!(scavenge_owned_entries_inner(&dir, FaultPoint::None).is_err());
        assert!(temp.path().join(&stale).is_file());

        assert!(
            cleanup_owned_candidates(&dir, CleanupManifestGuard::Missing, FaultPoint::None, None)
                .is_err()
        );
        assert!(temp.path().join(&stale).is_file());
    }

    #[test]
    fn replacing_a_manifest_leaves_no_temporary_backup() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let first = identity();
        write_warm_bundle(&dir, first.clone(), &valid_snapshot(&first)).unwrap();
        let mut second = first.clone();
        second.checkpoint_generation = "boot-42".to_string();
        write_warm_bundle(&dir, second.clone(), &valid_snapshot(&second)).unwrap();
        let leftovers: Vec<_> = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp entries: {leftovers:?}");
    }

    #[test]
    fn validation_rejects_wrong_policy_version_and_evpn_add_path() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let id = identity();
        let snapshot = valid_snapshot(&id);

        let mut wrong_version = id.clone();
        wrong_version.resolved_import_policy.version = WARM_BUNDLE_POLICY_DIGEST_VERSION + 1;
        let err = write_warm_bundle(&dir, wrong_version, &snapshot).unwrap_err();
        assert!(matches!(
            err,
            WarmBundleError::IdentityMismatch {
                field: "resolved import-policy digest version"
            }
        ));

        let mut wrong_expected = expected(&id);
        wrong_expected.resolved_import_policy.version = WARM_BUNDLE_POLICY_DIGEST_VERSION + 1;
        let err = load_warm_bundle(&dir, &wrong_expected, freshness()).unwrap_err();
        assert!(matches!(
            err,
            WarmBundleError::IdentityMismatch {
                field: "resolved import-policy digest version"
            }
        ));

        let evpn_add_path = identity_with(vec![WarmBundleViewV1 {
            family: WarmBundleFamilyV1::L2vpnEvpn,
            add_path_receive: true,
            ..v4_view(1, false)
        }]);
        let err = write_warm_bundle(&dir, evpn_add_path.clone(), &valid_snapshot(&evpn_add_path))
            .unwrap_err();
        assert!(matches!(
            err,
            WarmBundleError::UnsupportedViewProfile {
                reason: "V1 RIB_GENERIC EVPN has no Add-Path subtype"
            }
        ));
        let err = load_warm_bundle(&dir, &expected(&evpn_add_path), freshness()).unwrap_err();
        assert!(matches!(
            err,
            WarmBundleError::UnsupportedViewProfile {
                reason: "V1 RIB_GENERIC EVPN has no Add-Path subtype"
            }
        ));
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[test]
    fn snapshot_semantics_rejects_evpn_nlri_without_supported_route() {
        let id = identity_with(vec![WarmBundleViewV1 {
            family: WarmBundleFamilyV1::L2vpnEvpn,
            ..v4_view(1, false)
        }]);
        let mut snapshot = valid_snapshot(&id);
        let record_offset = last_record_offset(&snapshot);
        snapshot[record_offset + 12 + 7] = 99;
        let err = validate_snapshot_semantics(&snapshot, &id, None).unwrap_err();
        assert!(matches!(
            err,
            WarmBundleError::MrtIdentityMismatch {
                field: "supported EVPN NLRI"
            }
        ));

        let temp = tempfile::tempdir().unwrap();
        let dir = opened(&temp);
        let err = write_warm_bundle(&dir, id, &snapshot).unwrap_err();
        assert!(matches!(
            err,
            WarmBundleError::MrtIdentityMismatch {
                field: "supported EVPN NLRI"
            }
        ));
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[test]
    fn rollback_skips_reused_publication_and_maps_descriptor_failure() {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let directory = WarmBundleDirectory {
            file: File::from(OwnedFd::from(stream)),
            display_path: PathBuf::from("/virtual/bundle"),
        };
        let expected_name = PathBuf::from("/virtual/bundle/name");

        assert!(
            rollback_atomic_destination(
                &directory,
                "name",
                "temp",
                AtomicPublication::Reused,
                FaultPoint::None,
            )
            .is_ok()
        );
        let err = rollback_atomic_destination(
            &directory,
            "name",
            "temp",
            AtomicPublication::Created,
            FaultPoint::None,
        )
        .unwrap_err();
        assert!(matches!(err, WarmBundleError::Io { path, .. } if path == expected_name));
        let err = remove_committed_destination(&directory, "name", FaultPoint::None).unwrap_err();
        assert!(matches!(err, WarmBundleError::Io { path, .. } if path == expected_name));
        let err = remove_temporary_entry(&directory, "temp", FaultPoint::None).unwrap_err();
        assert!(
            matches!(err, WarmBundleError::Io { path, .. } if path == Path::new("/virtual/bundle/temp"))
        );
    }
}
