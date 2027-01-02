//! rustbgpd-transport — BGP peer TCP connection management
//!
//! Tokio-based read/write loops, session runtime, bounded channels.
//! This is the only crate that owns BGP peer TCP session I/O —
//! `bmp`, `rpki`, `api`, and `mrt` each run their own async tasks
//! for their respective collector / RTR / gRPC / dump-writer I/O.

#![deny(unsafe_code)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]

pub mod config;
pub mod error;
mod fast_hash;
pub mod framing;
pub mod handle;
mod import_rollback;
pub mod link;
pub mod listener;
pub(crate) mod session;
#[allow(
    unsafe_code,
    reason = "Linux BGP socket options require raw libc ABI calls and records"
)]
mod socket_opts;
pub mod timer;

// Authoritative export encoding plus inbound attribute handling exposed ONLY
// for the off-by-default microbenches. Not part of the normal public API.
#[cfg(feature = "bench-internals")]
pub use session::bench_outbound::{OutboundEncodeBench, OutboundGroupBench};
#[cfg(feature = "bench-internals")]
pub use session::export::{
    FanoutBenchExportSnapshotEvidence, fanout_bench_add_path_export_encoder,
    fanout_bench_export_encoder, fanout_bench_export_snapshot_evidence,
    fanout_bench_route_server_export_encoder,
};
#[cfg(feature = "bench-internals")]
pub use session::inbound::{ImportAttrMemo, RouteAttrBundle, materialize_attrs};
#[cfg(feature = "bench-internals")]
pub struct ExplainSnapshotBenchCache(session::import_decision_cache::ImportDecisionCache);

#[cfg(feature = "bench-internals")]
impl ExplainSnapshotBenchCache {
    /// Build the real bounded import-decision cache for the explain benchmark.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self(session::import_decision_cache::ImportDecisionCache::with_capacity(capacity))
    }

    /// Exercise the real import-decision insertion seam.
    pub fn insert(&mut self, key: ImportDecisionKey, decision: CachedDecision) {
        self.0.insert(key, decision);
    }
}

pub use config::{
    DEFAULT_MAX_AS_PATH_LENGTH, DEFAULT_SLOW_PEER_DURATION_SECS, DEFAULT_SLOW_PEER_THRESHOLD_PCT,
    FamilyPrefixLimits, ForwardingStateSource, LocalForwardingState, MaxPrefixAction,
    NeighborCounters, PrefixLimitFamily, RemovePrivateAs, RibPeerSlot, SessionOptions,
    TCP_AO_MAX_INSPECT_KEYS, TcpAoAlgorithm, TcpAoConfig, TcpAoKeyring, TcpAoRotationGeneration,
    TcpAoRotationOperation, TcpAoRotationOwner, TcpAoRotationPhase, TcpAoRotationStatus,
    TcpAoSessionDeletion, TcpAoSessionGeneration, TcpAoSessionSelection, TransportAuthSecret,
    TransportConfig,
};
pub use error::TransportError;
pub use handle::PeerRuntimeConfigUpdate;
pub use handle::{
    CommandTicket, ImportPolicyInstall, ImportPolicyTermHits, ImportRevalidation,
    NegotiatedGracefulRestartState, NegotiatedSessionState, OwedImportRefresh, PeerCommand,
    PeerCommandError, PeerHandle, PeerSessionState, PeerShutdownError, PolicyRejectCounts,
    PrePolicyRouteCounts, PreparedRestartClose, RefreshAnswer, SessionEndRetention,
    SessionIdentity, SessionLifecycleNotification, SessionNotification,
    SessionNotificationDirection, SessionNotificationEvent, SessionNotificationReceiver,
    SessionNotificationSender, SessionQueryOutcome, SessionRole, SessionTaskExitNotice,
    StateQueryOutcome, ValidationDelta, WarmCheckpointSessionState, session_notification_channel,
};
pub use import_rollback::ImportRollbackTeardown;
pub use link::{InterfaceAddress, LinkDown, LinkDownCause, LinkSnapshot, LinkState, LinkStateFeed};
pub use listener::{
    AcceptedConnection, BgpListener, LearnedTtlSecuritySelector, ListenerSocketOptions,
    Md5ListenerKey, TcpAoListenerGeneration, TcpAoListenerHandle, TcpAoListenerKey,
    TcpAoListenerOwnerKind, TtlSecurityListenerPolicy, VrfListeners,
};
// ADR-0073: import-decision explain types crossing into the api +
// binary layers (PeerManagerCommand reply, PolicyService mapping).
pub use session::import_decision_cache::{
    AllPathMatchLimitExceeded, CachedDecision, CachedOutcome, CachedPolicyContext,
    ImportDecisionKey, ImportExplainReply, LookupResult, ResolvedMatch,
};
// Recorded UPDATEs through the import path, for the offline check.
pub use session::offline::{OfflineImport, OfflineUpdate};
// LAN-472: rejected-route retention types crossing into the api +
// binary layers (PeerManagerCommand reply, PolicyService mapping).
pub use session::rejected_routes::{RejectedRouteEntry, RejectedRoutesReply};
// Pre-policy retention read types, for the same two layers.
pub use session::inbound::prepend_local_asn_to_route_attrs;
pub use session::pre_policy::{
    PRE_POLICY_MAX_PAGE_SIZE, PrePolicyAction, PrePolicyFamily, PrePolicyGap, PrePolicyNextHopSelf,
    PrePolicyPage, PrePolicyReader, PrePolicyRoute, PrePolicyVersion,
};
pub use session::{connect_authenticated, preflight_authenticated_dial};
pub use socket_opts::{
    TcpAoInfoSnapshot, TcpAoKeyState, TcpAoSupport, clear_gtsm_v6, probe_tcp_ao_support, set_gtsm,
    set_tcp_md5sig,
};
