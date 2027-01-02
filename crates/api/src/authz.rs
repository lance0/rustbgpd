//! Static gRPC authorization inventory.
//!
//! ADR-0064 uses this table as the code-level source of truth for
//! method risk tiers. Runtime authorization enforces per-listener
//! `max_tier` ceilings in `authz_runtime` (backed by handler-level
//! read-only checks in `server.rs`), and ADR-0064 per-principal role
//! ceilings — unconditionally: the pre-v0.24.0 "legacy" mode that
//! skipped role ceilings was removed. Typed config accepts only `tier`.

use std::sync::Arc;

/// Authorization tier assigned to one gRPC method.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AuthTier {
    /// Pure liveness / health read with no topology disclosure.
    Read,
    /// Read-only, but exposes topology, routes, policy, metrics, or live state.
    SensitiveRead,
    /// Per-object or reversible daemon state change.
    Mutating,
    /// Process-wide, network-wide, dataplane-injection, or other high-blast-radius operation.
    OperatorOnly,
}

impl AuthTier {
    /// Stable lower-case label used by docs, JSON, and tests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::SensitiveRead => "sensitive_read",
            Self::Mutating => "mutating",
            Self::OperatorOnly => "operator_only",
        }
    }

    /// Whether a listener capped at this tier is read-only: its ceiling is
    /// below `Mutating`, so mutating handlers refuse the call themselves.
    #[must_use]
    pub const fn is_read_only_ceiling(self) -> bool {
        matches!(self, Self::Read | Self::SensitiveRead)
    }
}

/// Request extension set by the authorization layer: the highest tier the
/// caller may use on this listener, the lower of its role ceiling and the
/// listener's `max_tier`. A handler that widens what a request may touch
/// for operators reads it; a request without it is treated as below
/// `operator_only`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerTier(pub AuthTier);

impl CallerTier {
    /// Whether `extensions` carry `operator_only` authority.
    #[must_use]
    pub fn is_operator(extensions: &tonic::Extensions) -> bool {
        extensions
            .get::<Self>()
            .is_some_and(|tier| tier.0 == AuthTier::OperatorOnly)
    }
}

/// Request extension set by the authorization layer: the exact principal
/// label it resolved for this admitted call.
///
/// The layer attaches it only to mutating and operator-only RPCs, which may
/// record the label in the configuration history, so reads pay no copy.
/// Handlers must take the label from here — never from request fields,
/// metadata, or the caller-supplied role.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedPrincipal(Arc<str>);

impl ResolvedPrincipal {
    /// Build the extension from a resolved principal label.
    #[must_use]
    pub fn new(principal: &str) -> Self {
        Self(Arc::from(principal))
    }

    /// The exact resolved principal label.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The label attached to `extensions`, shared without copying the text.
    #[must_use]
    pub fn from_extensions(extensions: &tonic::Extensions) -> Option<Arc<str>> {
        extensions
            .get::<Self>()
            .map(|principal| Arc::clone(&principal.0))
    }
}

/// ADR-0064 role assigned to an authenticated gRPC principal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalRole {
    /// Read-only observer. Can use `read` and `sensitive_read` RPCs.
    Observer,
    /// Automation role. Can use read RPCs plus reversible mutating RPCs.
    Automation,
    /// Operator role. Can use the full gRPC surface.
    Operator,
}

impl PrincipalRole {
    /// Maximum method tier permitted by this role.
    #[must_use]
    pub const fn max_tier(self) -> AuthTier {
        match self {
            Self::Observer => AuthTier::SensitiveRead,
            Self::Automation => AuthTier::Mutating,
            Self::Operator => AuthTier::OperatorOnly,
        }
    }

    /// Stable lower-case label used by structured logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observer => "observer",
            Self::Automation => "automation",
            Self::Operator => "operator",
        }
    }
}

/// Reserved implicit principal granted to clients of an owner-only UDS
/// listener that declares no `principal`. The socket's filesystem
/// permissions are the authentication; config validation rejects this
/// name in `[security.grpc.roles]` and listener `principal` fields so
/// the implicit identity can never be confused with a declared one.
pub const LOCAL_OPERATOR_PRINCIPAL: &str = "local-operator";

/// True when a UDS socket mode grants no group/world access
/// (the 0600/0700 class), i.e. only the socket owner can connect.
#[must_use]
#[expect(
    clippy::verbose_bit_mask,
    reason = "the permission-bit mask is clearer than trailing_zeros() here"
)]
pub const fn uds_mode_is_owner_only(mode: u32) -> bool {
    mode & 0o077 == 0
}

/// Static authorization metadata for one generated gRPC method path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrpcMethodAuthz {
    /// Fully-qualified HTTP/2 path as seen by tonic's router.
    pub path: &'static str,
    /// Fully-qualified service name, e.g. `rustbgpd.v1.RibService`.
    pub service: &'static str,
    /// Method name without the service prefix.
    pub method: &'static str,
    /// Risk tier for this method.
    pub tier: AuthTier,
}

const fn method(
    service: &'static str,
    name: &'static str,
    path: &'static str,
    tier: AuthTier,
) -> GrpcMethodAuthz {
    GrpcMethodAuthz {
        path,
        service,
        method: name,
        tier,
    }
}

/// Complete gRPC method inventory for the daemon's generated gRPC protos.
pub const METHODS: &[GrpcMethodAuthz] = &[
    method(
        "gnmi.gNMI",
        "Capabilities",
        "/gnmi.gNMI/Capabilities",
        AuthTier::SensitiveRead,
    ),
    method(
        "gnmi.gNMI",
        "Get",
        "/gnmi.gNMI/Get",
        AuthTier::SensitiveRead,
    ),
    method("gnmi.gNMI", "Set", "/gnmi.gNMI/Set", AuthTier::OperatorOnly),
    method(
        "gnmi.gNMI",
        "Subscribe",
        "/gnmi.gNMI/Subscribe",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.GlobalService",
        "GetGlobal",
        "/rustbgpd.v1.GlobalService/GetGlobal",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "DiffRuntimeConfig",
        "/rustbgpd.v1.ConfigService/DiffRuntimeConfig",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "PlanConfigTransaction",
        "/rustbgpd.v1.ConfigService/PlanConfigTransaction",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "StreamPlanConfigTransaction",
        "/rustbgpd.v1.ConfigService/StreamPlanConfigTransaction",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "StreamApplyConfigTransaction",
        "/rustbgpd.v1.ConfigService/StreamApplyConfigTransaction",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "ApplyConfigTransaction",
        "/rustbgpd.v1.ConfigService/ApplyConfigTransaction",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "ConfirmConfigTransaction",
        "/rustbgpd.v1.ConfigService/ConfirmConfigTransaction",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "AbortConfigTransaction",
        "/rustbgpd.v1.ConfigService/AbortConfigTransaction",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "GetConfigTransactionStatus",
        "/rustbgpd.v1.ConfigService/GetConfigTransactionStatus",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "GetLastSighupReload",
        "/rustbgpd.v1.ConfigService/GetLastSighupReload",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "GetEffectiveConfig",
        "/rustbgpd.v1.ConfigService/GetEffectiveConfig",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "PreviewConfigRollback",
        "/rustbgpd.v1.ConfigService/PreviewConfigRollback",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "ListConfigHistory",
        "/rustbgpd.v1.ConfigService/ListConfigHistory",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.ConfigService",
        "RollbackConfigTransaction",
        "/rustbgpd.v1.ConfigService/RollbackConfigTransaction",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "AddNeighbor",
        "/rustbgpd.v1.NeighborService/AddNeighbor",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "DeleteNeighbor",
        "/rustbgpd.v1.NeighborService/DeleteNeighbor",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "ListNeighbors",
        "/rustbgpd.v1.NeighborService/ListNeighbors",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "GetNeighborState",
        "/rustbgpd.v1.NeighborService/GetNeighborState",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "EnableNeighbor",
        "/rustbgpd.v1.NeighborService/EnableNeighbor",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "DisableNeighbor",
        "/rustbgpd.v1.NeighborService/DisableNeighbor",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "SoftResetIn",
        "/rustbgpd.v1.NeighborService/SoftResetIn",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "RefreshOutbound",
        "/rustbgpd.v1.NeighborService/RefreshOutbound",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "ReplayOutbound",
        "/rustbgpd.v1.NeighborService/ReplayOutbound",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "ResetNeighbor",
        "/rustbgpd.v1.NeighborService/ResetNeighbor",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "ListDynamicNeighbors",
        "/rustbgpd.v1.NeighborService/ListDynamicNeighbors",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "AddDynamicNeighbor",
        "/rustbgpd.v1.NeighborService/AddDynamicNeighbor",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "DeleteDynamicNeighbor",
        "/rustbgpd.v1.NeighborService/DeleteDynamicNeighbor",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.NeighborService",
        "SetGracefulShutdown",
        "/rustbgpd.v1.NeighborService/SetGracefulShutdown",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ListPolicies",
        "/rustbgpd.v1.PolicyService/ListPolicies",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "GetPolicy",
        "/rustbgpd.v1.PolicyService/GetPolicy",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "SetPolicy",
        "/rustbgpd.v1.PolicyService/SetPolicy",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "DeletePolicy",
        "/rustbgpd.v1.PolicyService/DeletePolicy",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ListNeighborSets",
        "/rustbgpd.v1.PolicyService/ListNeighborSets",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "GetNeighborSet",
        "/rustbgpd.v1.PolicyService/GetNeighborSet",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "SetNeighborSet",
        "/rustbgpd.v1.PolicyService/SetNeighborSet",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "DeleteNeighborSet",
        "/rustbgpd.v1.PolicyService/DeleteNeighborSet",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "GetGlobalPolicyChains",
        "/rustbgpd.v1.PolicyService/GetGlobalPolicyChains",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "SetGlobalImportChain",
        "/rustbgpd.v1.PolicyService/SetGlobalImportChain",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "SetGlobalExportChain",
        "/rustbgpd.v1.PolicyService/SetGlobalExportChain",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ClearGlobalImportChain",
        "/rustbgpd.v1.PolicyService/ClearGlobalImportChain",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ClearGlobalExportChain",
        "/rustbgpd.v1.PolicyService/ClearGlobalExportChain",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "GetNeighborPolicyChains",
        "/rustbgpd.v1.PolicyService/GetNeighborPolicyChains",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "SetNeighborImportChain",
        "/rustbgpd.v1.PolicyService/SetNeighborImportChain",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "SetNeighborExportChain",
        "/rustbgpd.v1.PolicyService/SetNeighborExportChain",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ClearNeighborImportChain",
        "/rustbgpd.v1.PolicyService/ClearNeighborImportChain",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ExplainImportPolicy",
        "/rustbgpd.v1.PolicyService/ExplainImportPolicy",
        AuthTier::SensitiveRead,
    ),
    // LAN-472: same tier as ExplainImportPolicy — it reads the same
    // per-session import diagnostic state, enumerated instead of by
    // point lookup.
    method(
        "rustbgpd.v1.PolicyService",
        "ListRejectedRoutes",
        "/rustbgpd.v1.PolicyService/ListRejectedRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ListPrePolicyRoutes",
        "/rustbgpd.v1.PolicyService/ListPrePolicyRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "TestPolicy",
        "/rustbgpd.v1.PolicyService/TestPolicy",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ComparePolicy",
        "/rustbgpd.v1.PolicyService/ComparePolicy",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "GetPolicyStats",
        "/rustbgpd.v1.PolicyService/GetPolicyStats",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "GetValidationPolicyPosture",
        "/rustbgpd.v1.PolicyService/GetValidationPolicyPosture",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ListConditionalAdvertisements",
        "/rustbgpd.v1.PolicyService/ListConditionalAdvertisements",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PolicyService",
        "ClearNeighborExportChain",
        "/rustbgpd.v1.PolicyService/ClearNeighborExportChain",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.PeerGroupService",
        "ListPeerGroups",
        "/rustbgpd.v1.PeerGroupService/ListPeerGroups",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PeerGroupService",
        "GetPeerGroup",
        "/rustbgpd.v1.PeerGroupService/GetPeerGroup",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.PeerGroupService",
        "SetPeerGroup",
        "/rustbgpd.v1.PeerGroupService/SetPeerGroup",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PeerGroupService",
        "DeletePeerGroup",
        "/rustbgpd.v1.PeerGroupService/DeletePeerGroup",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.PeerGroupService",
        "SetNeighborPeerGroup",
        "/rustbgpd.v1.PeerGroupService/SetNeighborPeerGroup",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.PeerGroupService",
        "ClearNeighborPeerGroup",
        "/rustbgpd.v1.PeerGroupService/ClearNeighborPeerGroup",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListReceivedRoutes",
        "/rustbgpd.v1.RibService/ListReceivedRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListBestRoutes",
        "/rustbgpd.v1.RibService/ListBestRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListAdvertisedRoutes",
        "/rustbgpd.v1.RibService/ListAdvertisedRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ExplainAdvertisedRoute",
        "/rustbgpd.v1.RibService/ExplainAdvertisedRoute",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ExplainBestPath",
        "/rustbgpd.v1.RibService/ExplainBestPath",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "LookupBestPath",
        "/rustbgpd.v1.RibService/LookupBestPath",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListBlackholeDiscards",
        "/rustbgpd.v1.RibService/ListBlackholeDiscards",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListFibRoutes",
        "/rustbgpd.v1.RibService/ListFibRoutes",
        AuthTier::SensitiveRead,
    ),
    // ADR-0074: SetFibTable/DeleteFibTable program the kernel FIB via the
    // ADR-0061 reconciler, but stay `Mutating` on purpose — they are
    // validated, coordinator-serialized, persisted config-surface mutations
    // (the unicast sibling of dynamic-neighbor CRUD), not operator-authored
    // route injection. The decision is pinned in
    // method_lookup_returns_expected_tiers below; do not flip it to "fix" the
    // kernel-dataplane guardrail.
    method(
        "rustbgpd.v1.RibService",
        "SetFibTable",
        "/rustbgpd.v1.RibService/SetFibTable",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.RibService",
        "DeleteFibTable",
        "/rustbgpd.v1.RibService/DeleteFibTable",
        AuthTier::Mutating,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListFibTables",
        "/rustbgpd.v1.RibService/ListFibTables",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListRouteEvents",
        "/rustbgpd.v1.RibService/ListRouteEvents",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListFlowSpecRoutes",
        "/rustbgpd.v1.RibService/ListFlowSpecRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListReceivedEvpnRoutes",
        "/rustbgpd.v1.RibService/ListReceivedEvpnRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListAdvertisedEvpnRoutes",
        "/rustbgpd.v1.RibService/ListAdvertisedEvpnRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ExplainEvpnRoute",
        "/rustbgpd.v1.RibService/ExplainEvpnRoute",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListVpnRibRoutes",
        "/rustbgpd.v1.RibService/ListVpnRibRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListLabeledRibRoutes",
        "/rustbgpd.v1.RibService/ListLabeledRibRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListRtcRibRoutes",
        "/rustbgpd.v1.RibService/ListRtcRibRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListBgpLsRibRoutes",
        "/rustbgpd.v1.RibService/ListBgpLsRibRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListBestEvpnRoutes",
        "/rustbgpd.v1.RibService/ListBestEvpnRoutes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListOrrTopologyNodes",
        "/rustbgpd.v1.RibService/ListOrrTopologyNodes",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListOrrTopologyLinks",
        "/rustbgpd.v1.RibService/ListOrrTopologyLinks",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListOrrStatus",
        "/rustbgpd.v1.RibService/ListOrrStatus",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RibService",
        "ListNextHops",
        "/rustbgpd.v1.RibService/ListNextHops",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.BfdService",
        "GetBfdSessions",
        "/rustbgpd.v1.BfdService/GetBfdSessions",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.BmpService",
        "ListCollectors",
        "/rustbgpd.v1.BmpService/ListCollectors",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RpkiService",
        "ValidateRouteOrigin",
        "/rustbgpd.v1.RpkiService/ValidateRouteOrigin",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RpkiService",
        "LookupAspa",
        "/rustbgpd.v1.RpkiService/LookupAspa",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RpkiService",
        "VerifyAsPath",
        "/rustbgpd.v1.RpkiService/VerifyAsPath",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RpkiService",
        "ListCaches",
        "/rustbgpd.v1.RpkiService/ListCaches",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.RpkiService",
        "ListVrps",
        "/rustbgpd.v1.RpkiService/ListVrps",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EventService",
        "WatchEvents",
        "/rustbgpd.v1.EventService/WatchEvents",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EventService",
        "ListEvpnEvents",
        "/rustbgpd.v1.EventService/ListEvpnEvents",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EventService",
        "ListSessionEvents",
        "/rustbgpd.v1.EventService/ListSessionEvents",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EventService",
        "ListPolicyEvents",
        "/rustbgpd.v1.EventService/ListPolicyEvents",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "AddPath",
        "/rustbgpd.v1.InjectionService/AddPath",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "DeletePath",
        "/rustbgpd.v1.InjectionService/DeletePath",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "ListPathExportDispositions",
        "/rustbgpd.v1.InjectionService/ListPathExportDispositions",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "BatchListPathExportDispositions",
        "/rustbgpd.v1.InjectionService/BatchListPathExportDispositions",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "ListFlowSpecExportDispositions",
        "/rustbgpd.v1.InjectionService/ListFlowSpecExportDispositions",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "BatchListFlowSpecExportDispositions",
        "/rustbgpd.v1.InjectionService/BatchListFlowSpecExportDispositions",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "AddFlowSpec",
        "/rustbgpd.v1.InjectionService/AddFlowSpec",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "DeleteFlowSpec",
        "/rustbgpd.v1.InjectionService/DeleteFlowSpec",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "AddLeasedPath",
        "/rustbgpd.v1.InjectionService/AddLeasedPath",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "AddLeasedFlowSpec",
        "/rustbgpd.v1.InjectionService/AddLeasedFlowSpec",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "RenewLease",
        "/rustbgpd.v1.InjectionService/RenewLease",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "IssueMutationWindow",
        "/rustbgpd.v1.InjectionService/IssueMutationWindow",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "AddGuardedFlowSpec",
        "/rustbgpd.v1.InjectionService/AddGuardedFlowSpec",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "DeleteGuardedFlowSpec",
        "/rustbgpd.v1.InjectionService/DeleteGuardedFlowSpec",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "RenewGuardedLease",
        "/rustbgpd.v1.InjectionService/RenewGuardedLease",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "ListInjectionLeases",
        "/rustbgpd.v1.InjectionService/ListInjectionLeases",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "ListLeasedKeys",
        "/rustbgpd.v1.InjectionService/ListLeasedKeys",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "MarkReplayComplete",
        "/rustbgpd.v1.InjectionService/MarkReplayComplete",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "AddEvpnRoute",
        "/rustbgpd.v1.InjectionService/AddEvpnRoute",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.InjectionService",
        "DeleteEvpnRoute",
        "/rustbgpd.v1.InjectionService/DeleteEvpnRoute",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ControlService",
        "Shutdown",
        "/rustbgpd.v1.ControlService/Shutdown",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ControlService",
        "PrepareRestart",
        "/rustbgpd.v1.ControlService/PrepareRestart",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.ControlService",
        "CheckLiveness",
        "/rustbgpd.v1.ControlService/CheckLiveness",
        AuthTier::Read,
    ),
    method(
        "rustbgpd.v1.ControlService",
        "GetHealth",
        "/rustbgpd.v1.ControlService/GetHealth",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.ControlService",
        "GetMetrics",
        "/rustbgpd.v1.ControlService/GetMetrics",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.ControlService",
        "TriggerMrtDump",
        "/rustbgpd.v1.ControlService/TriggerMrtDump",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "GetEvpnRuntime",
        "/rustbgpd.v1.EvpnService/GetEvpnRuntime",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "ListEvpnInstances",
        "/rustbgpd.v1.EvpnService/ListEvpnInstances",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "ListEvpnNexthops",
        "/rustbgpd.v1.EvpnService/ListEvpnNexthops",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "ListEthernetSegments",
        "/rustbgpd.v1.EvpnService/ListEthernetSegments",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "ListIpVrfs",
        "/rustbgpd.v1.EvpnService/ListIpVrfs",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "ListManagedNetdevs",
        "/rustbgpd.v1.EvpnService/ListManagedNetdevs",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "GetIpVrf",
        "/rustbgpd.v1.EvpnService/GetIpVrf",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "ListDuplicateMacQuarantines",
        "/rustbgpd.v1.EvpnService/ListDuplicateMacQuarantines",
        AuthTier::SensitiveRead,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "ClearDuplicateMacQuarantine",
        "/rustbgpd.v1.EvpnService/ClearDuplicateMacQuarantine",
        AuthTier::Mutating,
    ),
    // ADR-0084: SetEthernetSegmentDrain is `operator_only` on purpose —
    // draining an ES withdraws its Type 4/EAD routes and the member
    // VNIs' local Type 2 routes, redirecting live customer traffic to
    // the remote PEs' backup path. That is traffic-impacting
    // origination control (a step above ClearDuplicateMacQuarantine's
    // per-key, restorative `Mutating` clear), in the same blast-radius
    // class as SetGracefulShutdown.
    method(
        "rustbgpd.v1.EvpnService",
        "SetEthernetSegmentDrain",
        "/rustbgpd.v1.EvpnService/SetEthernetSegmentDrain",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.EvpnService",
        "ApplyEvpnRuntime",
        "/rustbgpd.v1.EvpnService/ApplyEvpnRuntime",
        AuthTier::OperatorOnly,
    ),
    method(
        "rustbgpd.v1.VrfService",
        "ListVrfs",
        "/rustbgpd.v1.VrfService/ListVrfs",
        AuthTier::SensitiveRead,
    ),
];

/// Paths of removed RPCs, matching `grpc.retired_methods` in
/// `docs/reference/v1-stable-surface.json`. They are not in [`METHODS`], so
/// without this list the layer would rank them `operator_only` and an
/// observer or capped listener would see `PERMISSION_DENIED` instead of the
/// server's `UNIMPLEMENTED`. The layer lets any authenticated, mapped caller
/// through; every other unknown path stays `operator_only`.
pub const RETIRED_METHOD_PATHS: [&str; 7] = [
    "/rustbgpd.v1.RibService/ListBgpLsRoutes",
    "/rustbgpd.v1.RibService/ListEvpnRoutes",
    "/rustbgpd.v1.RibService/ListLabeledRoutes",
    "/rustbgpd.v1.RibService/ListRtcRoutes",
    "/rustbgpd.v1.RibService/ListTopologyLinks",
    "/rustbgpd.v1.RibService/ListTopologyNodes",
    "/rustbgpd.v1.RibService/ListVpnRoutes",
];

/// Find authorization metadata by full tonic method path.
#[must_use]
pub fn method_authz(path: &str) -> Option<&'static GrpcMethodAuthz> {
    METHODS.iter().find(|method| method.path == path)
}

/// Count methods with a given authorization tier.
#[must_use]
pub fn method_count_by_tier(tier: AuthTier) -> usize {
    METHODS.iter().filter(|method| method.tier == tier).count()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{AuthTier, METHODS, RETIRED_METHOD_PATHS, method_authz, method_count_by_tier};
    use serde_json::json;

    const RUSTBGPD_PROTO: &str = include_str!("../../../proto/rustbgpd.proto");
    const GNMI_PROTO: &str =
        include_str!("../../../proto/github.com/openconfig/gnmi/proto/gnmi/gnmi.proto");
    const INVENTORY_JSON: &str = include_str!("../../../docs/reference/grpc-method-inventory.json");
    const INVENTORY_MD: &str = include_str!("../../../docs/reference/grpc-method-inventory.md");
    const STABLE_SURFACE_JSON: &str =
        include_str!("../../../docs/reference/v1-stable-surface.json");
    const READ_TOTAL: &str = "| `read` | 1 | 0.7% |";
    const SENSITIVE_TOTAL: &str = "| `sensitive_read` | 79 | 57.2% |";
    const AUTHZ_SOURCE_PATH: &str = "crates/api/src/authz.rs";
    const PRIMARY_PROTO_PATH: &str = "proto/rustbgpd.proto";
    const ADDITIONAL_PROTO_PATHS: &[&str] =
        &["proto/github.com/openconfig/gnmi/proto/gnmi/gnmi.proto"];

    fn proto_package_from(proto: &str) -> String {
        proto
            .lines()
            .find_map(|raw| {
                raw.trim()
                    .strip_prefix("package ")
                    .map(|package| package.trim_end_matches(';').to_string())
            })
            .expect("proto package declaration missing")
    }

    fn proto_methods_from(proto: &str) -> BTreeSet<String> {
        let package = proto_package_from(proto);
        let mut service = None::<String>;
        let mut service_depth = 0i32;
        let mut methods = BTreeSet::new();
        for raw in proto.lines() {
            let line = raw.trim();
            if service.is_none()
                && let Some(rest) = line.strip_prefix("service ")
            {
                service = rest
                    .split_whitespace()
                    .next()
                    .map(|name| format!("{package}.{name}"));
                service_depth = brace_delta(line);
                continue;
            }
            if let Some(service_name) = service.as_deref() {
                if let Some(rest) = line.strip_prefix("rpc ")
                    && let Some(name) = rest.split('(').next()
                {
                    methods.insert(format!("/{service_name}/{}", name.trim()));
                }
                service_depth += brace_delta(line);
                if service_depth <= 0 {
                    service = None;
                    service_depth = 0;
                }
            }
        }
        methods
    }

    fn proto_methods() -> BTreeSet<String> {
        let mut methods = proto_methods_from(RUSTBGPD_PROTO);
        methods.extend(proto_methods_from(GNMI_PROTO));
        methods
    }

    fn expected_inventory_json() -> serde_json::Value {
        let methods = METHODS
            .iter()
            .map(|method| {
                json!({
                    "service": method.service,
                    "method": method.method,
                    "path": method.path,
                    "tier": method.tier.as_str(),
                })
            })
            .collect::<Vec<_>>();

        json!({
            "schema_version": 1,
            "package": proto_package_from(RUSTBGPD_PROTO),
            "source": AUTHZ_SOURCE_PATH,
            "proto": PRIMARY_PROTO_PATH,
            "additional_protos": ADDITIONAL_PROTO_PATHS,
            "method_count": METHODS.len(),
            "tier_counts": {
                "read": method_count_by_tier(AuthTier::Read),
                "sensitive_read": method_count_by_tier(AuthTier::SensitiveRead),
                "mutating": method_count_by_tier(AuthTier::Mutating),
                "operator_only": method_count_by_tier(AuthTier::OperatorOnly),
            },
            "methods": methods,
        })
    }

    /// Strip markdown code ticks and emphasis from one table cell.
    fn cell_text(cell: &str) -> String {
        cell.replace(['`', '*'], "").trim().to_owned()
    }

    /// One documented row: `(method path, tier)`.
    type InventoryRow = (String, String);
    /// One `### Service (N RPCs)` heading: `(service, claimed, listed)`.
    type ServiceHeading = (String, usize, usize);

    /// Per-service table rows of `docs/reference/grpc-method-inventory.md`, plus the
    /// claimed and listed RPC count of every per-service heading.
    fn markdown_inventory() -> (BTreeSet<InventoryRow>, Vec<ServiceHeading>) {
        let mut rows = BTreeSet::new();
        let mut headings = Vec::new();
        let mut section: Option<ServiceHeading> = None;
        for line in INVENTORY_MD.lines() {
            if let Some(rest) = line.strip_prefix("### ") {
                headings.extend(section.take());
                let (name, claimed) = rest
                    .split_once(" (")
                    .expect("per-service heading states its RPC count");
                let claimed = claimed
                    .split_whitespace()
                    .next()
                    .and_then(|count| count.parse().ok())
                    .expect("per-service heading states its RPC count");
                let service = if name.contains('.') {
                    name.to_owned()
                } else {
                    format!("rustbgpd.v1.{name}")
                };
                section = Some((service, claimed, 0));
                continue;
            }
            if line.starts_with("## ") {
                headings.extend(section.take());
                continue;
            }
            let Some((service, _, listed)) = section.as_mut() else {
                continue;
            };
            if !line.starts_with("| `") {
                continue;
            }
            let mut cells = line.split('|').skip(1).map(cell_text);
            let method = cells.next().expect("inventory row has a method cell");
            let method = method.strip_suffix(" (stream)").unwrap_or(&method);
            let tier = cells.next().expect("inventory row has a tier cell");
            *listed += 1;
            assert!(
                rows.insert((format!("/{service}/{method}"), tier)),
                "duplicate inventory row for {service}/{method}"
            );
        }
        headings.extend(section);
        (rows, headings)
    }

    /// The `## Totals` table of `docs/reference/grpc-method-inventory.md`, keyed by tier
    /// label plus the `Total` row.
    fn markdown_totals(markdown: &str) -> Result<BTreeMap<String, (usize, f64)>, &'static str> {
        let mut totals = BTreeMap::new();
        let mut in_totals = false;
        for line in markdown.lines() {
            if line.starts_with("## ") {
                in_totals = line == "## Totals";
                continue;
            }
            if !in_totals || !line.starts_with('|') {
                continue;
            }
            if matches!(line, "| Tier | Count | % |" | "|------|------:|--:|") {
                continue;
            }
            let row = line
                .strip_prefix('|')
                .and_then(|row| row.strip_suffix('|'))
                .ok_or("invalid totals row")?;
            let mut cells = row.split('|').map(cell_text);
            let (Some(label), Some(count), Some(percent), None) =
                (cells.next(), cells.next(), cells.next(), cells.next())
            else {
                return Err("invalid percentage");
            };
            if label.is_empty() {
                return Err("invalid totals row");
            }
            let count = count.parse().map_err(|_| "invalid count")?;
            let percent = percent
                .strip_suffix('%')
                .and_then(|percent| percent.parse::<f64>().ok())
                .filter(|percent| percent.is_finite())
                .ok_or("invalid percentage")?;
            if totals.insert(label.clone(), (count, percent)).is_some() {
                return Err("duplicate totals row");
            }
        }
        Ok(totals)
    }

    fn verify_markdown_totals(
        markdown: &str,
        expected: &BTreeMap<String, usize>,
        method_count: usize,
    ) -> Result<(), &'static str> {
        let totals = markdown_totals(markdown)?;
        let counts: BTreeMap<_, _> = totals.iter().map(|(l, (c, _))| (l.clone(), *c)).collect();
        if counts != *expected {
            return Err("counts mismatch");
        }
        for (label, count) in expected {
            let count = f64::from(u32::try_from(*count).expect("tier count fits u32"));
            let total = f64::from(u32::try_from(method_count).expect("method count fits u32"));
            if (totals[label].1 - 100.0 * count / total).abs() > 0.050_000_001 {
                return Err("percentage mismatch");
            }
        }
        Ok(())
    }

    fn fixture_totals() -> BTreeMap<String, usize> {
        let totals = markdown_totals(INVENTORY_MD).expect("fixture totals parse");
        totals
            .into_iter()
            .map(|(label, (count, _))| (label, count))
            .collect()
    }

    fn brace_delta(line: &str) -> i32 {
        let opens = i32::try_from(line.chars().filter(|ch| *ch == '{').count())
            .expect("proto line has more than i32::MAX opening braces");
        let closes = i32::try_from(line.chars().filter(|ch| *ch == '}').count())
            .expect("proto line has more than i32::MAX closing braces");
        opens - closes
    }

    #[test]
    fn rollback_preview_is_sensitive_read() {
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/PreviewConfigRollback").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
    }

    #[test]
    fn method_matrix_covers_every_proto_rpc_once() {
        let proto_methods = proto_methods();
        let matrix_methods = METHODS
            .iter()
            .map(|method| method.path.to_string())
            .collect::<BTreeSet<_>>();

        assert_eq!(matrix_methods, proto_methods);
        assert_eq!(METHODS.len(), 138);
    }

    #[test]
    fn proto_method_parser_handles_annotated_rpc_blocks() {
        let proto = r#"
            syntax = "proto3";
            package rustbgpd.v1;
            service DemoService {
              rpc First (FirstRequest) returns (FirstResponse) {
                option deprecated = true;
              }
              rpc Second (SecondRequest) returns (SecondResponse);
            }
        "#;
        let methods = proto_methods_from(proto);
        assert_eq!(
            methods,
            BTreeSet::from([
                "/rustbgpd.v1.DemoService/First".to_string(),
                "/rustbgpd.v1.DemoService/Second".to_string(),
            ])
        );
    }

    #[test]
    fn method_matrix_paths_match_service_and_method_fields() {
        for method in METHODS {
            assert_eq!(
                method.path,
                format!("/{}/{}", method.service, method.method),
                "path mismatch for {}.{}",
                method.service,
                method.method
            );
        }
    }

    #[test]
    fn retired_paths_match_the_inventory_and_left_the_matrix() {
        let surface = serde_json::from_str::<serde_json::Value>(STABLE_SURFACE_JSON)
            .expect("stable surface parses");
        let listed = surface["grpc"]["retired_methods"]
            .as_array()
            .expect("grpc.retired_methods")
            .iter()
            .map(|name| format!("/rustbgpd.v1.{}", name.as_str().unwrap().replace('.', "/")))
            .collect::<Vec<_>>();
        assert_eq!(listed, RETIRED_METHOD_PATHS);
        for path in RETIRED_METHOD_PATHS {
            assert!(method_authz(path).is_none(), "{path} is still served");
        }
    }

    #[test]
    fn method_matrix_tier_counts_match_inventory() {
        assert_eq!(method_count_by_tier(AuthTier::Read), 1);
        assert_eq!(method_count_by_tier(AuthTier::SensitiveRead), 79);
        assert_eq!(method_count_by_tier(AuthTier::Mutating), 21);
        assert_eq!(method_count_by_tier(AuthTier::OperatorOnly), 37);
    }

    /// ADR-0141 §8: renewal shares the adds' tier, so an `automation`
    /// principal can neither inject leased state nor keep it alive; only
    /// the listing is a sensitive read.
    #[test]
    fn injection_lease_methods_keep_the_injection_tier() {
        for method in [
            "AddLeasedPath",
            "AddLeasedFlowSpec",
            "RenewLease",
            "IssueMutationWindow",
            "AddGuardedFlowSpec",
            "DeleteGuardedFlowSpec",
            "RenewGuardedLease",
        ] {
            assert_eq!(
                method_authz(&format!("/rustbgpd.v1.InjectionService/{method}"))
                    .map(|method| method.tier),
                Some(AuthTier::OperatorOnly),
                "{method}"
            );
        }
        assert_eq!(
            method_authz("/rustbgpd.v1.InjectionService/ListInjectionLeases")
                .map(|method| method.tier),
            Some(AuthTier::SensitiveRead)
        );
        // The per-owner key listing discloses what the lease listing does,
        // plus the keys: the same read tier.
        assert_eq!(
            method_authz("/rustbgpd.v1.InjectionService/ListLeasedKeys").map(|method| method.tier),
            Some(AuthTier::SensitiveRead)
        );
    }

    /// The export read-back exposes per-peer policy outcomes, the same
    /// disclosure as `ExplainAdvertisedRoute`, and mutates nothing.
    #[test]
    fn path_export_dispositions_are_a_sensitive_read() {
        for method in [
            "ListPathExportDispositions",
            "BatchListPathExportDispositions",
            "ListFlowSpecExportDispositions",
            "BatchListFlowSpecExportDispositions",
        ] {
            let path = format!("/rustbgpd.v1.InjectionService/{method}");
            assert_eq!(
                method_authz(&path).map(|method| method.tier),
                method_authz("/rustbgpd.v1.RibService/ExplainAdvertisedRoute")
                    .map(|method| method.tier),
            );
            assert_eq!(
                method_authz(&path).map(|method| method.tier),
                Some(AuthTier::SensitiveRead),
                "{method}"
            );
        }
    }

    #[test]
    fn evpn_peer_route_views_are_sensitive_reads() {
        for method in ["ListReceivedEvpnRoutes", "ListAdvertisedEvpnRoutes"] {
            assert_eq!(
                method_authz(&format!("/rustbgpd.v1.RibService/{method}"))
                    .map(|method| method.tier),
                Some(AuthTier::SensitiveRead),
            );
        }
    }

    #[test]
    fn evpn_explain_is_sensitive_read() {
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ExplainEvpnRoute").map(|method| method.tier),
            Some(AuthTier::SensitiveRead),
        );
    }

    #[test]
    fn validation_policy_posture_is_sensitive_read() {
        assert_eq!(
            method_authz("/rustbgpd.v1.PolicyService/GetValidationPolicyPosture").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
    }

    #[test]
    fn aspa_diagnostics_are_sensitive_reads() {
        for method in ["LookupAspa", "VerifyAsPath"] {
            assert_eq!(
                method_authz(&format!("/rustbgpd.v1.RpkiService/{method}"))
                    .map(|method| method.tier),
                Some(AuthTier::SensitiveRead)
            );
        }
    }

    #[test]
    fn route_origin_validation_is_sensitive_read() {
        assert_eq!(
            method_authz("/rustbgpd.v1.RpkiService/ValidateRouteOrigin").map(|method| method.tier),
            Some(AuthTier::SensitiveRead)
        );
    }

    #[test]
    fn replay_outbound_is_mutating() {
        assert_eq!(
            method_authz("/rustbgpd.v1.NeighborService/ReplayOutbound").map(|method| method.tier),
            Some(AuthTier::Mutating)
        );
    }

    #[test]
    fn reset_neighbor_is_mutating_like_disable_neighbor() {
        let reset = method_authz("/rustbgpd.v1.NeighborService/ResetNeighbor").map(|m| m.tier);
        assert_eq!(reset, Some(AuthTier::Mutating));
        assert_eq!(
            reset,
            method_authz("/rustbgpd.v1.NeighborService/DisableNeighbor").map(|m| m.tier)
        );
    }

    #[test]
    fn rpki_cache_inventory_is_sensitive_read() {
        assert_eq!(
            method_authz("/rustbgpd.v1.RpkiService/ListCaches").map(|method| method.tier),
            Some(AuthTier::SensitiveRead)
        );
    }

    #[test]
    fn rpki_vrp_listing_is_sensitive_read() {
        assert_eq!(
            method_authz("/rustbgpd.v1.RpkiService/ListVrps").map(|method| method.tier),
            Some(AuthTier::SensitiveRead)
        );
    }

    #[test]
    fn duplicate_mac_quarantine_listing_is_sensitive_read() {
        assert_eq!(
            method_authz("/rustbgpd.v1.EvpnService/ListDuplicateMacQuarantines")
                .map(|method| method.tier),
            Some(AuthTier::SensitiveRead)
        );
    }

    #[test]
    fn vrf_listing_is_sensitive_read() {
        assert_eq!(
            method_authz("/rustbgpd.v1.VrfService/ListVrfs").map(|method| method.tier),
            Some(AuthTier::SensitiveRead)
        );
    }

    #[test]
    fn machine_readable_inventory_matches_method_matrix() {
        let actual = serde_json::from_str::<serde_json::Value>(INVENTORY_JSON)
            .expect("docs/reference/grpc-method-inventory.json must be valid JSON");
        assert_eq!(actual, expected_inventory_json());
    }

    /// `docs/reference/grpc-method-inventory.md` is external-review evidence, so it is
    /// fenced to the generated export by set equality in both directions: an
    /// RPC missing from the prose and a stale row surviving in it both fail
    /// here, as does a per-service heading or totals count that stops matching
    /// the rows underneath it.
    #[test]
    fn markdown_inventory_matches_machine_readable_export() {
        assert!(
            INVENTORY_MD.contains(
                "| `DeletePolicy` | `mutating` | Per-name. Returns `NOT_FOUND` if absent and `FAILED_PRECONDITION` if still referenced; the request does nothing. |"
            ),
            "DeletePolicy documents its shipped absent and in-use rejection contract"
        );

        let export = serde_json::from_str::<serde_json::Value>(INVENTORY_JSON)
            .expect("docs/reference/grpc-method-inventory.json must be valid JSON");
        let exported = export["methods"]
            .as_array()
            .expect("export lists methods")
            .iter()
            .map(|method| {
                (
                    method["path"].as_str().expect("method path").to_owned(),
                    method["tier"].as_str().expect("method tier").to_owned(),
                )
            })
            .collect::<BTreeSet<_>>();
        let method_count = usize::try_from(
            export["method_count"]
                .as_u64()
                .expect("export method_count"),
        )
        .expect("method count fits usize");

        let (documented, headings) = markdown_inventory();
        let missing = exported.difference(&documented).collect::<Vec<_>>();
        assert!(
            missing.is_empty(),
            "RPCs absent from the tables: {missing:?}"
        );
        let stale = documented.difference(&exported).collect::<Vec<_>>();
        assert!(stale.is_empty(), "rows absent from the export: {stale:?}");
        assert_eq!(documented.len(), method_count);

        for (service, claimed, listed) in headings {
            assert_eq!(
                claimed, listed,
                "{service} heading claims {claimed} RPCs but lists {listed} rows"
            );
        }

        let mut expected_totals = export["tier_counts"]
            .as_object()
            .expect("export tier_counts")
            .iter()
            .map(|(tier, count)| {
                (
                    tier.clone(),
                    usize::try_from(count.as_u64().expect("tier count"))
                        .expect("tier count fits usize"),
                )
            })
            .collect::<BTreeMap<_, _>>();
        expected_totals.insert("Total".to_owned(), method_count);
        verify_markdown_totals(INVENTORY_MD, &expected_totals, method_count)
            .expect("Markdown totals match the machine-readable export");
    }

    #[test]
    fn markdown_totals_rejects_stale_percentage() {
        let stale = INVENTORY_MD.replace(SENSITIVE_TOTAL, "| `sensitive_read` | 79 | 57.0% |");
        assert_eq!(
            verify_markdown_totals(&stale, &fixture_totals(), METHODS.len()),
            Err("percentage mismatch")
        );
    }

    #[test]
    fn markdown_totals_accepts_half_step_rounding() {
        let markdown = "## Totals\n| Tier | Count | % |\n| `read` | 3 | 18.7% |";
        let expected = BTreeMap::from([("read".to_owned(), 3)]);
        assert_eq!(verify_markdown_totals(markdown, &expected, 16), Ok(()));
    }

    #[test]
    fn markdown_totals_rejects_malformed_or_missing_percentage() {
        for replacement in ["| `read` | 0 | nope |", "| `read` | 0 |"] {
            let malformed = INVENTORY_MD.replace(READ_TOTAL, replacement);
            assert_eq!(markdown_totals(&malformed), Err("invalid percentage"));
        }
    }

    #[test]
    fn markdown_totals_rejects_nonfinite_or_duplicate_rows() {
        let nonfinite = INVENTORY_MD.replace(READ_TOTAL, "| `read` | 0 | NaN% |");
        assert_eq!(markdown_totals(&nonfinite), Err("invalid percentage"));
        let duplicate = INVENTORY_MD.replace(READ_TOTAL, &format!("{READ_TOTAL}\n{READ_TOTAL}"));
        assert_eq!(markdown_totals(&duplicate), Err("duplicate totals row"));
    }

    #[test]
    fn markdown_totals_rejects_invalid_row_shapes() {
        for row in "| |0|0%|\n|read||0%|\n|read|x|0%|\n|read|0|0%\n|read|0|0%|x|".lines() {
            assert!(markdown_totals(&format!("## Totals\n{row}")).is_err());
        }
        let extra = INVENTORY_MD.replace(READ_TOTAL, &format!("{READ_TOTAL}\n|x|0|0%|"));
        assert_eq!(
            verify_markdown_totals(&extra, &fixture_totals(), METHODS.len()),
            Err("counts mismatch")
        );
    }

    #[test]
    fn markdown_totals_rejects_malformed_extra_row() {
        let markdown = INVENTORY_MD.replace(READ_TOTAL, &format!("{READ_TOTAL}\n|x|bad|0%|"));
        assert_eq!(markdown_totals(&markdown), Err("invalid count"));
    }

    #[test]
    fn markdown_totals_preserves_count_fence() {
        let stale = INVENTORY_MD.replace(SENSITIVE_TOTAL, "| `sensitive_read` | 61 | 58.1% |");
        assert_eq!(
            verify_markdown_totals(&stale, &fixture_totals(), METHODS.len()),
            Err("counts mismatch")
        );
    }

    #[test]
    fn paged_family_route_reads_require_sensitive_read() {
        for method in [
            "ListVpnRibRoutes",
            "ListLabeledRibRoutes",
            "ListRtcRibRoutes",
            "ListBgpLsRibRoutes",
            "ListOrrTopologyNodes",
            "ListOrrTopologyLinks",
            "ListBestEvpnRoutes",
        ] {
            let path = format!("/rustbgpd.v1.RibService/{method}");
            assert_eq!(
                method_authz(&path).map(|entry| entry.tier),
                Some(AuthTier::SensitiveRead),
                "{method} exposes route topology and must require sensitive_read",
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one assertion per pinned tier decision; splitting would scatter the pins"
    )]
    fn method_lookup_returns_expected_tiers() {
        assert_eq!(
            method_authz("/rustbgpd.v1.ControlService/GetHealth").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListBestRoutes").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListBgpLsRibRoutes").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListVpnRibRoutes").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListLabeledRibRoutes").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListRtcRibRoutes").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListOrrTopologyNodes").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListOrrTopologyLinks").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListOrrStatus").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.NeighborService/AddNeighbor").map(|m| m.tier),
            Some(AuthTier::Mutating)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/PlanConfigTransaction").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/StreamPlanConfigTransaction").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/StreamApplyConfigTransaction").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/ApplyConfigTransaction").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/ConfirmConfigTransaction").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/AbortConfigTransaction").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/GetConfigTransactionStatus").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/GetLastSighupReload").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        // The effective-config dump discloses the whole config (peer lists,
        // policy, topology) but never secret material — the peer manager
        // redacts before the document reaches the service. Read-only
        // full-config disclosure pins at sensitive_read, never read.
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/GetEffectiveConfig").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        // History listing is metadata-only (timestamps, hashes, count
        // summaries), but it still discloses config-change cadence and
        // identity facts — full-config-adjacent reads pin at sensitive_read.
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/ListConfigHistory").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        // Rollback IS an apply: it routes a retained snapshot through the
        // same transaction executor, so it carries the same tier as
        // ApplyConfigTransaction.
        assert_eq!(
            method_authz("/rustbgpd.v1.ConfigService/RollbackConfigTransaction").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.EvpnService/GetEvpnRuntime").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        // DELIBERATE PIN: ClearDuplicateMacQuarantine is the third `Mutating`
        // method that touches the kernel dataplane (alongside SetFibTable and
        // DeleteFibTable). Clearing a quarantined MAC allows the EVPN
        // supervisor to re-project remote-MAC intent and reinstall FDB entries
        // via the reconciler (the same indirect pattern as SetFibTable).
        // It stays `Mutating` on purpose: it is a restorative, per-key clear,
        // not operator-authored traffic steering or arbitrary injection. See the
        // dataplane-programming RPC guardrail in docs/project/release-checklist.md.
        assert_eq!(
            method_authz("/rustbgpd.v1.EvpnService/ClearDuplicateMacQuarantine").map(|m| m.tier),
            Some(AuthTier::Mutating)
        );
        // DELIBERATE PIN (ADR-0084): SetEthernetSegmentDrain is
        // `operator_only` — an ES drain withdraws live origination state
        // and redirects customer traffic onto remote PEs' backup paths.
        // Do not lower it to `Mutating` to make automation easier; if an
        // automation role ever needs drains, decide that via an ADR-0084
        // update, not by editing this assertion.
        assert_eq!(
            method_authz("/rustbgpd.v1.EvpnService/SetEthernetSegmentDrain").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        // DELIBERATE PIN: ApplyEvpnRuntime widened past ADR-0063 v1 single-add
        // to full multi-object deletes, redefines, atomic tenant teardown,
        // decomposed multi-step commits, Ethernet Segment removal/rebinding
        // (matching SetEthernetSegmentDrain's blast radius), and
        // [evpn_core_isolation] updates that can admin-down CE interfaces.
        // Pin it at `OperatorOnly` alongside SetEthernetSegmentDrain.
        assert_eq!(
            method_authz("/rustbgpd.v1.EvpnService/ApplyEvpnRuntime").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        // DELIBERATE PIN (ADR-0074): SetFibTable/DeleteFibTable program the
        // kernel FIB via the ADR-0061 reconciler — two of the three `Mutating`
        // methods that touch the kernel dataplane. They stay `Mutating` on
        // purpose: validated,
        // coordinator-serialized, persisted config-surface mutations (the
        // unicast sibling of dynamic-neighbor CRUD) that back-fill
        // already-learned routes, not operator-authored injection.
        // `operator_only` would force FIB automation to over-grant Operator
        // credentials. A dedicated `dataplane_mutating` tier was considered and
        // rejected (no ADR-0064 role maps to it). If scope widens past
        // back-filling learned routes, change the tier via an ADR-0074 update
        // — not by editing these assertions. See the dataplane-programming
        // guardrail in
        // docs/project/release-checklist.md.
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/SetFibTable").map(|m| m.tier),
            Some(AuthTier::Mutating)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/DeleteFibTable").map(|m| m.tier),
            Some(AuthTier::Mutating)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.RibService/ListFibTables").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ControlService/Shutdown").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/rustbgpd.v1.ControlService/PrepareRestart").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert_eq!(
            method_authz("/gnmi.gNMI/Capabilities").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/gnmi.gNMI/Get").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/gnmi.gNMI/Subscribe").map(|m| m.tier),
            Some(AuthTier::SensitiveRead)
        );
        assert_eq!(
            method_authz("/gnmi.gNMI/Set").map(|m| m.tier),
            Some(AuthTier::OperatorOnly)
        );
        assert!(method_authz("/rustbgpd.v1.Nope/Missing").is_none());
    }
}
