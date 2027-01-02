# gRPC API Reference

> **Document class: REFERENCE.**

This reference documents rustbgpd's gRPC API.
rustbgpd exposes fourteen native `rustbgpd.v1` gRPC services (Global, Config,
Neighbor, Policy, PeerGroup, Rib, BFD, BMP, RPKI, Event, Injection, Control,
Evpn, Vrf) plus the
`gnmi.gNMI` OpenConfig service over one or more configured listeners. The
gNMI surface is telemetry (`Capabilities` / `Get` / `Subscribe`) plus an
`operator_only` `Set` subset — transaction-backed create/update/delete for static
numbered BGP neighbors, peer-group catalog entries, dynamic-neighbor prefixes,
and the commit-confirmed extension through ADR-0076. Unsupported `Set` paths
return `UNIMPLEMENTED`. The default listener is a local Unix domain socket at
`<runtime_state_dir>/grpc.sock` (default `/var/lib/rustbgpd/grpc.sock`).

For same-host administration, prefer UDS:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -unix /var/lib/rustbgpd/grpc.sock rustbgpd.v1.GlobalService/GetGlobal
```

Run this in a source checkout. From a release archive, use
`-import-path share/proto -proto rustbgpd.proto`.

grpcurl 1.9.2 and 1.9.3 ignore `-unix` when dialing. On those versions,
replace `-unix /var/lib/rustbgpd/grpc.sock` with
`unix:///var/lib/rustbgpd/grpc.sock`, or upgrade to 1.9.4.

The remaining examples below use
[grpcurl](https://github.com/fullstorydev/grpcurl) against an explicit local
TCP listener for readability. Those examples require `grpc_tcp` to be
enabled, and under the default tier authorization a TCP listener must
authenticate — bearer token plus a role-mapped `principal`, or native mTLS:

```toml
[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
token_file = "/etc/rustbgpd/grpc.token"
principal = "automation.example"

[security.grpc.roles]
"automation.example" = "operator"
```

For readability the examples omit the accompanying
`-H "authorization: Bearer <token>"` metadata header. A failed authentication
is an HTTP 200 answer, so `curl` still exits 0: read `grpc-status` (16) and
`grpc-message` in its headers.

The proto definition lives at `proto/rustbgpd.proto`. Each tagged release
also publishes that file as a release asset; see
[pinning the proto to a release](#pinning-the-proto-to-a-release).

For worked clients in general-purpose languages — stub generation, mTLS with
composed bearer-token call credentials, per-call deadlines, and the
authorization tiers each call needs — see
[`examples/python-client/`](../../examples/python-client/README.md). The
[`examples/api-go/`](../../examples/api-go/README.md) examples include a
read-only client and a controller that shows leased and guarded writes,
renewal from `lease_remaining_ms`, read-back after a lost reply, replay after a
restart, and clean removal on Ctrl-C.

The project-wide API remains alpha outside the explicit native-gRPC methods
listed in the narrow [v1 route-server / route-reflector / controller contract](v1-stable-contract.md).
That machine inventory pins method names, streaming modes, and top-level
request/response messages and their reachable fields, subject to the
[listed exclusions and RR-only scopes](v1-stable-surface.json). A method's
presence on this page does not make it v1-stable.

## Pinning the proto to a release

A controller that generates stubs should pin them to the daemon release it
targets instead of hand-vendoring a copy that drifts. Each tagged release
publishes the exact tagged `proto/rustbgpd.proto` as the `rustbgpd.proto`
asset, with `rustbgpd.proto.sha256` beside it:

```bash
TAG=vX.Y.Z  # the rustbgpd release you target
base=https://github.com/lance0/rustbgpd/releases/download/$TAG
curl -fsSLO "$base/rustbgpd.proto" &&
  curl -fsSLO "$base/rustbgpd.proto.sha256" &&
  sha256sum -c rustbgpd.proto.sha256 &&
  python -m grpc_tools.protoc -I . --python_out=. --grpc_python_out=. rustbgpd.proto
```

Each command runs only if the previous one succeeded, so a failed download or
a checksum mismatch never regenerates stubs.

The proto names its Go package, so Go needs no `-M` option:

```bash
protoc -I . --go_out=. --go-grpc_out=. rustbgpd.proto
```

Commit the tag, and the checksum if you like, next to the generated code.
Moving to a new release means changing `TAG`, verifying again and
regenerating. A release that predates the asset has none; take its file with
`git show $TAG:proto/rustbgpd.proto` from a clone instead.

Publishing the file does not promote anything into v1. Alpha messages, fields
and RPCs in it stay alpha; the
[v1 contract](v1-stable-contract.md) still defines the stable subset.

## Client connection guidance

Open one gRPC channel per daemon endpoint and reuse it for unary and streaming
calls. A TCP or Unix connection carries at most 128 RPCs at once, long-lived
streams included; open a second channel only if they leave no room for ordinary
calls. Extra channels do not raise the daemon-wide
[WatchEvents limit](#watch-unified-events) or the per-listener gNMI
`Subscribe` limit.

Set a deadline on every unary call. General RIB reads have no server-side
timeout and can wait behind a policy-transition fence without one (see
[Operator-read deadlines](#operator-read-deadlines)).

For long-lived streams over TCP, enable HTTP/2 keepalive with a 30-second
interval and a 20-second timeout, matching the daemon's TCP listener.

Over a Unix socket (`unix:///...`), some gRPC versions, such as Python's
`grpcio` 1.83, send the socket path as the HTTP/2 `:authority`. The daemon
resets such a call, and the client reports `INTERNAL` with `RST_STREAM` error
code 1. Set the channel's default authority to a host name:
`("grpc.default_authority", "localhost")` in Python,
`GRPC_ARG_DEFAULT_AUTHORITY` in C++. Go needs no setting.

## Service overview

| Service | RPCs | Purpose |
|---------|------|---------|
| `GlobalService` | `GetGlobal` | Daemon identity |
| `ConfigService` | `DiffRuntimeConfig`, `PlanConfigTransaction`, `StreamPlanConfigTransaction`, `StreamApplyConfigTransaction`, `ApplyConfigTransaction`, `ConfirmConfigTransaction`, `AbortConfigTransaction`, `GetConfigTransactionStatus`, `GetLastSighupReload`, `GetEffectiveConfig`, `ListConfigHistory`, `PreviewConfigRollback`, `RollbackConfigTransaction` | Candidate-vs-live config diff, effective running config with defaults resolved (selected default-empty policy lists omitted) and secrets redacted, plus the v1 config-transaction lifecycle: validate/plan, commit/apply (incl. commit-confirmed), confirm, abort, status, and the bounded recorded config history with Junos-style `rollback N` through the same transaction executor; outside-v1 reads include the latest SIGHUP receipt, while streams provide bounded large-candidate plan and apply ingress |
| `NeighborService` | `AddNeighbor`, `DeleteNeighbor`, `ListNeighbors`, `GetNeighborState`, `EnableNeighbor`, `DisableNeighbor`, `SoftResetIn`, `RefreshOutbound`, `ReplayOutbound`, `ResetNeighbor`, `SetGracefulShutdown`, `AddDynamicNeighbor`, `DeleteDynamicNeighbor`, `ListDynamicNeighbors` | Peer lifecycle, inbound soft reset, single-peer outbound re-advertisement, administrative session reset, RFC 8326 graceful-shutdown toggle, and dynamic-neighbor CRUD — `AddDynamicNeighbor` / `DeleteDynamicNeighbor` add and remove `[[dynamic_neighbors]]` prefix ranges at runtime (queued to the config file), `ListDynamicNeighbors` for visibility |
| `PolicyService` | `ListPolicies`, `GetPolicy`, `SetPolicy`, `DeletePolicy`, `ListNeighborSets`, `GetNeighborSet`, `SetNeighborSet`, `DeleteNeighborSet`, `GetGlobalPolicyChains`, `GetNeighborPolicyChains`, `SetGlobalImportChain`, `SetGlobalExportChain`, `ClearGlobalImportChain`, `ClearGlobalExportChain`, `SetNeighborImportChain`, `SetNeighborExportChain`, `ClearNeighborImportChain`, `ClearNeighborExportChain`, `ExplainImportPolicy`, `ListRejectedRoutes`, `ListPrePolicyRoutes`, `TestPolicy`, `ComparePolicy`, `GetPolicyStats`, `GetValidationPolicyPosture`, `ListConditionalAdvertisements` | Named policy CRUD, neighbor sets, global/per-neighbor chain attachment, import-policy diagnostics, read-only candidate-policy dry runs, live counters, bounded invalid-validation disposition posture, and conditional-advertisement state |
| `PeerGroupService` | `ListPeerGroups`, `GetPeerGroup`, `SetPeerGroup`, `DeletePeerGroup`, `SetNeighborPeerGroup`, `ClearNeighborPeerGroup` | Peer-group CRUD and neighbor membership assignment |
| `RibService` | `ListReceivedRoutes`, `ListBestRoutes`, `ListAdvertisedRoutes`, `ExplainAdvertisedRoute`, `ExplainBestPath`, `LookupBestPath`, `ListFlowSpecRoutes`, `ListNextHops`, `ListReceivedEvpnRoutes`, `ListAdvertisedEvpnRoutes`, `ExplainEvpnRoute`, `ListOrrTopologyNodes`, `ListOrrTopologyLinks`, `ListOrrStatus`, `ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes`, `ListBgpLsRibRoutes`, `ListBestEvpnRoutes`, `ListBlackholeDiscards`, `ListFibRoutes`, `ListFibTables`, `SetFibTable`, `DeleteFibTable`, `ListRouteEvents` | Query-only RIB route surfaces (incl. EVPN, BGP-LS, VPNv4/v6, RT-Constrain, and labeled-unicast), the RFC 9107 ORR / BGP-LS topology read surface (`ListOrrTopologyNodes` / `ListOrrTopologyLinks` / `ListOrrStatus`), BLACKHOLE discard status, paginated FIB status, runtime FIB-table CRUD, exact explain plus outside-v1 global LPM, and recent route-event history; live route streaming is owned by `EventService.WatchEvents` |
| `BfdService` | `GetBfdSessions` | BFD session inspection (single-hop and multihop) for configured static neighbors, interface-only bindings and dynamic-range sessions |
| `BmpService` | `ListCollectors` | Configured BMP collectors with connection state and last error |
| `RpkiService` | `ValidateRouteOrigin`, `ListCaches`, `ListVrps`, `LookupAspa`, `VerifyAsPath` | Bounded point validation, configured RTR-cache accepted-epoch inventory, and paged effective VRP table listing, plus the outside-v1 ASPA diagnostics: a bounded merged-provider lookup for one customer ASN and a literal AS_PATH verification with an explicit local role and neighbor ASN |
| `EventService` | `WatchEvents`, `ListEvpnEvents`, `ListSessionEvents`, `ListPolicyEvents` | Unified live stream for route, session lifecycle, BGP NOTIFICATION metadata, policy mutation, EVPN route events, BFD session events, and FIB / BLACKHOLE dataplane status-row summary events, with `stream_lagged` warnings for bounded-source backpressure; plus bounded after-the-fact EVPN, session-lifecycle, and policy-mutation history. Per-MAC EVPN dataplane categories remain follow-up work |
| `InjectionService` | `AddPath`, `DeletePath`, `ListPathExportDispositions`, `BatchListPathExportDispositions`, `ListFlowSpecExportDispositions`, `BatchListFlowSpecExportDispositions`, `AddFlowSpec`, `DeleteFlowSpec`, `AddLeasedPath`, `AddLeasedFlowSpec`, `RenewLease`, `ListInjectionLeases`, `ListLeasedKeys`, `IssueMutationWindow`, `AddGuardedFlowSpec`, `DeleteGuardedFlowSpec`, `RenewGuardedLease`, `MarkReplayComplete`, `AddEvpnRoute`, `DeleteEvpnRoute` | Programmatic route, FlowSpec, and EVPN injection, with optional owner leases, guarded FlowSpec mutations and a controller replay-complete signal |
| `ControlService` | `CheckLiveness`, `GetHealth`, `GetMetrics`, `Shutdown`, `PrepareRestart`, `TriggerMrtDump` | Health, metrics, lifecycle, MRT dumps |
| `EvpnService` | `GetEvpnRuntime`, `ListEvpnInstances`, `ListEvpnNexthops`, `ListEthernetSegments`, `ListIpVrfs`, `ListManagedNetdevs`, `GetIpVrf`, `ListDuplicateMacQuarantines`, `ClearDuplicateMacQuarantine`, `SetEthernetSegmentDrain`, `ApplyEvpnRuntime` | Local EVPN VTEP instance state, ADR-0059 FDB-nexthop ownership, ADR-0083/0085 Ethernet Segment multi-homing diagnose state, symmetric IRB (Type-5 / L3VNI) IP-VRF readiness / route counters, ADR-0091 managed-netdev lifecycle/status, duplicate-MAC quarantine status and clear, ADR-0084 Ethernet Segment drain for access-circuit maintenance, and ADR-0063 runtime model status / apply |
| `VrfService` | `ListVrfs` | Alpha read-only status for configured `[[vrfs]]`: name, table id, RD, device, export/import Route Targets, locator, assigned SID functions and behavior, assigned SRv6 SIDs, readiness and reason, announced route count, imported/installed/waiting/rejected route counts, and waiting/rejected reason count maps |
| `gnmi.gNMI` | `Capabilities`, `Get`, `Set`, `Subscribe` | OpenConfig BGP telemetry subset (`Get` / `Subscribe`) plus a transaction-backed `Set` subset (static numbered-neighbor create/update/delete, peer-group config, and dynamic-neighbor-prefix entries, with commit-confirmed via ADR-0076; unsupported paths `UNIMPLEMENTED`; see [gNMI](gnmi.md)); served on UDS and mTLS TCP listeners |

### Access tiers

Authorized listeners enforce one tier per RPC. The table below lists every
native `rustbgpd.v1` RPC and every `gnmi.gNMI` RPC once with its exact tier
token: `read`, `sensitive_read`, `mutating`, or `operator_only`. The
[method inventory](grpc-method-inventory.md) is the expanded source form,
`grpc-method-inventory.json` is its machine-readable export, and
`crates/api/src/authz.rs` is the source of truth. `proto/rustbgpd_dialout.proto`
defines the collector-side `GnmiDialout/Publish` service that the daemon calls
as a client; rustbgpd does not serve it on a listener and it has no listener
tier.

| Service | `read` | `sensitive_read` | `mutating` | `operator_only` |
|---------|--------|------------------|------------|-----------------|
| `GlobalService` | — | `GetGlobal` | — | — |
| `ConfigService` | — | `GetConfigTransactionStatus`, `GetLastSighupReload`, `GetEffectiveConfig`, `PreviewConfigRollback`, `ListConfigHistory` | — | `DiffRuntimeConfig`, `PlanConfigTransaction`, `StreamPlanConfigTransaction`, `StreamApplyConfigTransaction`, `ApplyConfigTransaction`, `ConfirmConfigTransaction`, `AbortConfigTransaction`, `RollbackConfigTransaction` |
| `NeighborService` | — | `ListNeighbors`, `GetNeighborState`, `ListDynamicNeighbors` | `AddNeighbor`, `DeleteNeighbor`, `EnableNeighbor`, `DisableNeighbor`, `SoftResetIn`, `RefreshOutbound`, `ReplayOutbound`, `ResetNeighbor`, `AddDynamicNeighbor`, `DeleteDynamicNeighbor` | `SetGracefulShutdown` |
| `PolicyService` | — | `ListPolicies`, `GetPolicy`, `ListNeighborSets`, `GetNeighborSet`, `GetGlobalPolicyChains`, `GetNeighborPolicyChains`, `ExplainImportPolicy`, `ListRejectedRoutes`, `ListPrePolicyRoutes`, `TestPolicy`, `ComparePolicy`, `GetPolicyStats`, `GetValidationPolicyPosture`, `ListConditionalAdvertisements` | `DeletePolicy`, `DeleteNeighborSet`, `SetNeighborImportChain`, `SetNeighborExportChain`, `ClearNeighborImportChain`, `ClearNeighborExportChain` | `SetPolicy`, `SetNeighborSet`, `SetGlobalImportChain`, `SetGlobalExportChain`, `ClearGlobalImportChain`, `ClearGlobalExportChain` |
| `PeerGroupService` | — | `ListPeerGroups`, `GetPeerGroup` | `SetNeighborPeerGroup`, `ClearNeighborPeerGroup` | `SetPeerGroup`, `DeletePeerGroup` |
| `RibService` | — | `ListReceivedRoutes`, `ListBestRoutes`, `ListAdvertisedRoutes`, `ExplainAdvertisedRoute`, `ExplainBestPath`, `LookupBestPath`, `ListNextHops`, `ListBlackholeDiscards`, `ListFibRoutes`, `ListFibTables`, `ListRouteEvents`, `ListFlowSpecRoutes`, `ListReceivedEvpnRoutes`, `ListAdvertisedEvpnRoutes`, `ExplainEvpnRoute`, `ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes`, `ListBgpLsRibRoutes`, `ListBestEvpnRoutes`, `ListOrrTopologyNodes`, `ListOrrTopologyLinks`, `ListOrrStatus` | `SetFibTable`, `DeleteFibTable` | — |
| `BfdService` | — | `GetBfdSessions` | — | — |
| `BmpService` | — | `ListCollectors` | — | — |
| `RpkiService` | — | `ValidateRouteOrigin`, `LookupAspa`, `VerifyAsPath`, `ListCaches`, `ListVrps` | — | — |
| `EventService` | — | `WatchEvents`, `ListEvpnEvents`, `ListSessionEvents`, `ListPolicyEvents` | — | — |
| `InjectionService` | — | `ListPathExportDispositions`, `BatchListPathExportDispositions`, `ListFlowSpecExportDispositions`, `BatchListFlowSpecExportDispositions`, `ListInjectionLeases`, `ListLeasedKeys` | — | `AddPath`, `DeletePath`, `AddFlowSpec`, `DeleteFlowSpec`, `AddLeasedPath`, `AddLeasedFlowSpec`, `RenewLease`, `IssueMutationWindow`, `AddGuardedFlowSpec`, `DeleteGuardedFlowSpec`, `RenewGuardedLease`, `MarkReplayComplete`, `AddEvpnRoute`, `DeleteEvpnRoute` |
| `ControlService` | `CheckLiveness` | `GetHealth`, `GetMetrics` | — | `Shutdown`, `PrepareRestart`, `TriggerMrtDump` |
| `EvpnService` | — | `GetEvpnRuntime`, `ListEvpnInstances`, `ListEvpnNexthops`, `ListEthernetSegments`, `ListIpVrfs`, `ListManagedNetdevs`, `GetIpVrf`, `ListDuplicateMacQuarantines` | `ClearDuplicateMacQuarantine` | `SetEthernetSegmentDrain`, `ApplyEvpnRuntime` |
| `VrfService` | — | `ListVrfs` | — | — |
| `gnmi.gNMI` | — | `Capabilities`, `Get`, `Subscribe` | — | `Set` |

## Authentication and TLS

The daemon supports three deployment patterns for the gRPC surface:

| Pattern | Config | Auth |
|---------|--------|------|
| Unix domain socket | `[global.telemetry.grpc_uds]` with `path` + `mode` | File-system permissions on the socket path |
| Plaintext TCP + bearer token | `[global.telemetry.grpc_tcp]` with `address`, `token_file` and a role-mapped `principal` | Bearer token in the `authorization: Bearer <value>` metadata header on each RPC |
| **mTLS TCP** | `[global.telemetry.grpc_tcp]` with `tls_cert_file` + `tls_key_file` + `tls_client_ca_file` | Client certificate signed by the configured CA |

The mTLS path is the recommended default for any non-loopback gRPC
listener. All three TLS fields are required together; partial
configuration is rejected at `Config::load`. There is no
"TLS-without-mTLS" half-mode by design — when TLS is enabled the
daemon presents the server certificate, requires every client to
present a certificate signed by `tls_client_ca_file`, and rejects
unverified clients at the TLS layer before any gRPC handler runs.

Config loading checks file readability and PEM framing. Both `--check` and
`--check --strict` also run startup credential staging: they parse the server
certificate, private key, and client CA bundle and check the cert/key match
without binding listeners. After staging replacement files at the configured
paths, run `rustbgpd --check --strict /etc/rustbgpd/config.toml` before SIGHUP
or restart. This checks the files at that moment; it does not prove client
trust or hostname matching, or cover subsequent file changes. A positive
`tls_expiry_warning_seconds` adds expiry warnings from that staged generation;
the default `0` disables those warnings. See
[native gRPC certificate expiry](operations.md#native-grpc-certificate-expiry)
for metrics, successful-client metadata logs, and bundle-date limits.

Native mTLS negotiates TLS 1.3 only, with the `X25519MLKEM768` hybrid
key-exchange group preferred and P-384 as the only classical group; protocol
versions, groups and cipher suites have no configuration overrides. A TLS
1.2-only client, or one that supports neither group, fails the handshake. See
[TLS protocol and key exchange](security.md#grpc-tls-protocol-and-key-exchange)
for client behavior and certificate guidance.
A client whose certificate is trusted can complete TLS without a mapped
principal, but its RPCs receive `PERMISSION_DENIED` from role authorization.

Valid credential bytes behind unchanged TLS paths rotate on SIGHUP.
Adding or removing TLS, changing a configured TLS path, or changing TLS/auth
mode remains **restart-required**; runtime config pins that drift to the live
values until the daemon is restarted.

Native gNMI is available on the local UDS listener and on TCP listeners only
when mTLS is configured. Plaintext or bearer-token-only TCP listeners serve the
native `rustbgpd.v1` API but do not register `gnmi.gNMI`. See
[gnmi.md](gnmi.md) for the operator-facing OpenConfig path list and `gnmic`
examples.

```bash
# mTLS client example with grpcurl
grpcurl \
  -cacert /etc/rustbgpd/server-ca.pem \
  -cert /etc/operator/client.pem -key /etc/operator/client.key \
  -import-path . -proto proto/rustbgpd.proto \
  rustbgpd.example.net:50051 \
  rustbgpd.v1.GlobalService/GetGlobal
```

```bash
# mTLS gNMI client example with gnmic
gnmic \
  --address rustbgpd.example.net:50051 \
  --tls-ca /etc/rustbgpd/server-ca.pem \
  --tls-cert /etc/operator/client.pem \
  --tls-key /etc/operator/client.key \
  --tls-server-name rustbgpd.example.net \
  capabilities
```

A listener with `max_tier = "sensitive_read"` rejects `mutating` and
`operator_only` RPCs (neighbor add/delete, route injection, policy changes,
peer-group changes, shutdown, MRT trigger) with `PERMISSION_DENIED`. Use this
on a dedicated monitoring listener that exposes the read surface
without the mutating or operator-only control plane.

Each configured listener sets its own `max_tier`; omitting it serves every
tier. A listener capped at `sensitive_read` allows query and watch RPCs but
rejects every `mutating` and `operator_only` RPC with `PERMISSION_DENIED`.
`read` is a liveness-only
ceiling: the only `read`-tier method is `ControlService/CheckLiveness`, so
monitoring clients that query or watch daemon state need `sensitive_read`.

### Listener Access Matrix

A listener ceiling is a listener-level authorization boundary. It does not
create per-user roles. The lower of the listener and principal ceilings wins.
An `observer` can call through `sensitive_read`, `automation` through
`mutating`, and `operator` through `operator_only`. Two mTLS clients on the
same listener can therefore have different permissions. A bearer listener
uses one configured principal for all clients. If a listener is capped at
`sensitive_read`, use a separate listener with a higher `max_tier` for writes.

`docs/reference/grpc-method-inventory.md`, `docs/reference/grpc-method-inventory.json`, and
`crates/api/src/authz.rs` classify every RPC into `read`, `sensitive_read`,
`mutating`, or `operator_only` for ADR-0064. The JSON file is the
machine-readable export for auditors and generated clients; the Rust `authz`
tests verify it against the source-of-truth matrix. The runtime records tier
decisions for every RPC via structured `grpc_authz` logs and
`bgp_grpc_authz_decisions_total{tier,result,authn,listener_max_tier}`, where
`tier` is the method's tier and `listener_max_tier` is the serving listener's
`max_tier` ceiling. Listener `max_tier` caps are always enforced. The same runtime layer also enforces the
authenticated principal's configured role ceiling before the handler runs —
unconditionally: `"tier"` has been the default since v0.24.0 and is the only
mode since v0.63.0. The former `"legacy"` migration mode (roles recorded as
audit context but never enforced) was removed; a config that still sets it is
rejected at boot, `--check`, and reload with the ordinary unknown-value error.
Forwarded calls emit result-aware labels such as `result="handler_ok"` or
`result="handler_invalid_argument"` after the handler returns. Rejected calls use
bounded pre-handler labels: `result="listener_tier_denied"` means the method was
rejected before the handler ran, and `result="authn_failed"` means an over-cap
bearer-token request failed authentication before tier details were disclosed.
Tier-mode denials use `result="principal_unmapped"` when the authenticated
principal has no role entry and `result="role_tier_denied"` when the principal's
role is below the method tier.

For dispatched calls, [gRPC metrics by method](operations.md#grpc-calls-by-method)
track time to response headers and the number of calls in flight. A streaming
RPC stays in flight after headers, until the response body ends or is dropped.

Credential-bearing request summaries are masked before entering `grpc_authz`
logs; `DiffRuntimeConfigRequest.candidate_toml`,
`PlanConfigTransactionRequest.candidate_toml`, and
`ApplyConfigTransactionRequest.candidate_toml` are always summarized as
redacted metadata. `StreamPlanConfigTransaction` logs only framing version,
bounded counts, token presence, and outcome; `StreamApplyConfigTransaction`
adds expected-token, confirm-handle, client request ID, and comment presence — never
candidate bytes, digest, plan token, path, or spool name. Transaction apply comments are not logged verbatim, and
`SetPeerGroup` logs MD5 state without the MD5 value.
Operators declare `[security.grpc.roles]` and set explicit listener
`principal` labels for bearer-token TCP and explicitly named UDS listeners;
those labels are the principal strings looked up in `[security.grpc.roles]`.
An owner-only UDS without a principal retains its implicit `local-operator`
role even when a bearer token is required. Token-protected UDS listeners use
`authn="bearer_token"`; permissions-only UDS listeners use `uds` for an explicit
principal or `uds_owner` for the implicit identity. Their parent directories
must meet the [UDS path requirements](security.md#unix-socket-path-integrity).
Native mTLS listeners derive the audit principal from the client certificate
using ADR-0064 precedence: `rustbgpd:` URI SAN, then email SAN, then Subject
CN. A value longer than 256 bytes or with embedded control characters is
skipped and the next one in that order is used. A certificate with no usable
value becomes `mtls-unresolved`, which cannot be mapped in
`[security.grpc.roles]` and is therefore denied.

Tier enforcement is the default since v0.24.0 and mandatory since v0.63.0.
When upgrading from an older release, stage `[security.grpc.roles]` plus
explicit listener principals and validate the candidate config with
`rustbgpd --check`. The implicit default UDS listener needs no staging: it is
owner-only, so its clients are authorized as the implicit
`local-operator` principal at operator tier without a roles entry — a config
whose only management surface is a local socket needs no `[security.grpc]`
block at all. Only group/world-accessible UDS sockets require an explicit
`principal` mapped in `[security.grpc.roles]`.
`enforcement = "legacy"` was removed in v0.63.0 and from the typed schema in
v0.65; the retired value gets the ordinary unknown-value error. Earlier
editions of this document projected a two-minor/90-day
compatibility floor (approximately 2026-10-09) as the earliest *eligibility*
for removal; that guidance is superseded. The removal landed earlier as an
explicit owner decision under the project's pre-1.0 alpha stability posture
(see `README`/`ROADMAP` on version stability), taken once the implicit
`local-operator` identity removed the migration burden for local-only
deployments: for them the migration is deleting the `[security.grpc]` block.
A stuck operator keeps a named-principal setup working with three lines —
`enforcement = "tier"` plus a `[security.grpc.roles]` entry mapping the
listener's `principal`. The error for `legacy` itself has no migration text.
Once that value is removed, a listener that still lacks a principal or role
entry is rejected with a message that includes the TOML to add.
[`docs/reference/security.md`](security.md) covers deployment hardening for this surface,
and [ADR-0064](../adr/0064-grpc-authorization.md) records the tier model itself and
which of its slices remain open.
Operational collection, retention, query examples, and resource-abuse guardrails
for `grpc_authz` logs and the related Prometheus metrics live in
[`docs/reference/operations.md`](operations.md#grpc-authorization-audit-and-resource-guardrails).

| Service | Read-only RPCs (`read`/`sensitive_read`) | RPCs above `sensitive_read` rejected on its ceiling (`mutating` and `operator_only`) |
|---------|----------------|---------------------------------------|
| `GlobalService` | `GetGlobal` | — |
| `ConfigService` | `GetConfigTransactionStatus`, `GetLastSighupReload`, `GetEffectiveConfig`, `ListConfigHistory`, `PreviewConfigRollback` | `DiffRuntimeConfig`, `PlanConfigTransaction`, `StreamPlanConfigTransaction` (operator-only: they compare candidate TOML with the live config, including its secrets), `StreamApplyConfigTransaction`, `ApplyConfigTransaction` (see the [transaction overlay](reload-matrix.md#transaction-overlay) for supported combinations), `ConfirmConfigTransaction`, `AbortConfigTransaction`, `RollbackConfigTransaction` |
| `NeighborService` | `ListNeighbors`, `GetNeighborState`, `ListDynamicNeighbors` | `AddNeighbor`, `DeleteNeighbor`, `EnableNeighbor`, `DisableNeighbor`, `SoftResetIn`, `RefreshOutbound`, `ReplayOutbound`, `ResetNeighbor`, `AddDynamicNeighbor`, `DeleteDynamicNeighbor`, `SetGracefulShutdown` |
| `PolicyService` | `ListPolicies`, `GetPolicy`, `ListNeighborSets`, `GetNeighborSet`, `GetGlobalPolicyChains`, `GetNeighborPolicyChains`, `ExplainImportPolicy`, `ListRejectedRoutes`, `ListPrePolicyRoutes`, `TestPolicy`, `ComparePolicy`, `GetPolicyStats`, `GetValidationPolicyPosture`, `ListConditionalAdvertisements` | `SetPolicy`, `DeletePolicy`, `SetNeighborSet`, `DeleteNeighborSet`, `SetGlobalImportChain`, `SetGlobalExportChain`, `ClearGlobalImportChain`, `ClearGlobalExportChain`, `SetNeighborImportChain`, `SetNeighborExportChain`, `ClearNeighborImportChain`, `ClearNeighborExportChain` |
| `PeerGroupService` | `ListPeerGroups`, `GetPeerGroup` | `SetPeerGroup`, `DeletePeerGroup`, `SetNeighborPeerGroup`, `ClearNeighborPeerGroup` |
| `RibService` | All read/list/explain RPCs (incl. `ListFibTables`) | `SetFibTable`, `DeleteFibTable` |
| `EventService` | All RPCs | None |
| `EvpnService` | `GetEvpnRuntime`, `ListEvpnInstances`, `ListEvpnNexthops`, `ListEthernetSegments`, `ListIpVrfs`, `ListManagedNetdevs`, `GetIpVrf`, `ListDuplicateMacQuarantines` | `ClearDuplicateMacQuarantine`, `SetEthernetSegmentDrain`, `ApplyEvpnRuntime` |
| `VrfService` | `ListVrfs` | None |
| `BfdService` | `GetBfdSessions` | None |
| `BmpService` | `ListCollectors` | None |
| `RpkiService` | `ValidateRouteOrigin`, `ListCaches`, `ListVrps`, `LookupAspa`, `VerifyAsPath` | None |
| `gnmi.gNMI` | `Capabilities`, `Get`, `Subscribe` | `Set` (operator-only; transaction-backed OpenConfig subset — static numbered-neighbor `neighbor-address`/`peer-as`/`description`/`peer-group` create/update/delete, peer-group catalog entries, dynamic-neighbor prefixes, and the commit-confirmed extension via ADR-0076; unsupported paths return `UNIMPLEMENTED`) |
| `InjectionService` | `ListInjectionLeases`, `ListLeasedKeys`, `ListPathExportDispositions`, `BatchListPathExportDispositions`, `ListFlowSpecExportDispositions`, `BatchListFlowSpecExportDispositions` | `AddPath`, `DeletePath`, `AddFlowSpec`, `DeleteFlowSpec`, `AddLeasedPath`, `AddLeasedFlowSpec`, `RenewLease`, `IssueMutationWindow`, `AddGuardedFlowSpec`, `DeleteGuardedFlowSpec`, `RenewGuardedLease`, `MarkReplayComplete`, `AddEvpnRoute`, `DeleteEvpnRoute` |
| `ControlService` | `CheckLiveness`, `GetHealth`, `GetMetrics` | `Shutdown`, `PrepareRestart`, `TriggerMrtDump` |

## Error Taxonomy

The API uses gRPC status codes consistently across services:

| Code | Meaning | What to do |
|------|---------|------------|
| `UNAUTHENTICATED` | Listener authentication failed: missing bearer token, non-ASCII authorization metadata, or a token mismatch | Fix the credentials; do not retry unchanged |
| `PERMISSION_DENIED` | The request reached a read-only listener but called a mutating RPC, the RPC method tier exceeds the listener `max_tier` ceiling, the principal is unmapped in tier mode, or the principal's role is below the method tier | Have an operator change the listener tier or `[security.grpc.roles]`; do not retry unchanged |
| `INVALID_ARGUMENT` | Invalid request data or filters. A daemon restart can also invalidate a page token. | If you passed back a nonempty `next_page_token` with unchanged filters, discard partial results and restart with an empty token. If the first page fails with this code, fix the request before retrying. |
| `NOT_FOUND` | A named or targeted resource does not exist: peer, policy, neighbor set, peer group, IP-VRF, route-event target, or injected route. On `ExplainAdvertisedRoute`, a configured neighbor whose session is not Established also returns `NOT_FOUND` (`peer not registered for outbound updates`). On `ExplainBestPath`, the `google.rpc.ErrorInfo` reason is `PEER_NOT_REGISTERED` for an unregistered scoped peer or `NO_PATHS` when the requested view has no candidate for the prefix | Fix the request. For a repeated delete, the object is already gone. For `ExplainAdvertisedRoute`, `GetNeighborState` tells an unknown neighbor from one that is down. For `ExplainBestPath`, check the global view and whether import policy denied the route (`rbgp rib received PEER --rejected`) |
| `ALREADY_EXISTS` | A create request targets an existing resource, such as duplicate neighbor creation or an exact-duplicate dynamic-neighbor range | The existing object can have other settings: read it before you treat the call as done |
| `FAILED_PRECONDITION` | The request is valid but the daemon is not in a state where it can complete it, such as MRT export being disabled, a policy object still being referenced, a stale config-transaction token, no pending transaction to confirm, or a lease that is no longer live | The code alone is not enough. Where the error carries `google.rpc.ErrorInfo` (`domain: "rustbgpd"`), act on its `reason`; the [InjectionService](#injectionservice) rules explain each one. For a stale snapshot token, the daemon restarted or another change came first. Add such a change to your [candidate's source](#configservice), or the candidate undoes it. Then plan again and check the listed changes before you apply. Otherwise the message names what must change first; do not retry unchanged unless the method's section below lists the condition as transient |
| `ABORTED` | A listing or policy dry run lost its consistency check, or a later `PrepareRestart` or cancel superseded this call. | For `WALK_INVALIDATED` (the routes, policy, dataset, session or lease changed, or the daemon restarted), discard partial results and restart the walk. On unicast route lists, `live_paging` allows table changes. For `PrepareRestart`, check who changed the preparation. |
| `RESOURCE_EXHAUSTED` | A bounded limit is reached: a streamed config plan or apply is busy (one operator waiter is allowed), a candidate chunk is over 1 MiB or the candidate is over 384 MiB or cannot be allocated, a gNMI render would exceed 65,536 leaf updates or 64 `Subscribe` streams are in use, all `WatchEvents` slots are in use, both policy dry-run slots are in use, an all-path import-policy explain has more than 4,096 matches, or an injection lease or mutation-window limit is reached (see limits below). The refused request changed nothing. | Make the request smaller, close unused streams, name a `path_id` for the explain, or wait for leases or windows to expire. Then retry with backoff |
| `DEADLINE_EXCEEDED` | A bounded actor or session read, or the client's own deadline, expired; this does not mean the targeted runtime state is absent | Retry a read. After a change the outcome is unknown: read the state back first. `DisableNeighbor` with the trailing metadata `rustbgpd-neighbor-outcome: disabled` took effect; do not repeat it |
| `UNAVAILABLE` | A required actor or session task exited, or a required actor, command channel, or persistence queue is unavailable, closed, or back-pressured; or the daemon is starting and has not registered its configured neighbors yet. Clients can also report it when they cannot connect | Retry a read with backoff. After a change the outcome can be unknown: read the state back first. Check certificate requirements and TLS compatibility if handshakes keep failing. `GetHealth` with `ErrorInfo` reason `DAEMON_SHUTTING_DOWN` or `RUNTIME_CONFIG_RECOVERY_FENCE` stays so until the daemon restarts |
| `UNIMPLEMENTED` | The RPC is reserved in the protobuf but runtime support has not shipped yet, the connected daemon predates the RPC, or a gNMI path or extension is outside the supported subset | Do not retry; compare the daemon version with the one the client was built for |
| `INTERNAL` | An internal daemon actor, metrics encoder, or RIB boundary failed unexpectedly after the request passed validation | Read the daemon log. After a change, read the state back first; do not retry blindly |

A missing Unix socket or failed TLS handshake does not produce a daemon
gRPC status. Client libraries can report these failures as `INTERNAL` or
`UNAVAILABLE`. Check the transport error before attributing `INTERNAL` to a
daemon failure.

An error message over 1.5 KiB is shortened, because clients limit the size of
response headers. `... [truncated] ...` marks where the middle part is missing.
For a config error, the start gives the line and column and the end gives the
cause; look at that line in your file.

`PlanConfigTransaction`, `ApplyConfigTransaction` (including their streamed
forms), `ConfirmConfigTransaction`, `AbortConfigTransaction`,
`RollbackConfigTransaction` and `PreviewConfigRollback` return a
`google.rpc.ErrorInfo` detail in `grpc-status-details-bin` for service
errors. Match `domain = "rustbgpd"` and `reason`, not the message. The
detail repeats the status message. A rejected plan in a successful response
is not an RPC error: plan and apply, unary or streamed, then return gRPC
`OK` with `status = CONFIG_TRANSACTION_PLAN_STATUS_REJECTED` and change
nothing. Check `status` after every call.

| Reason | Client action |
|---|---|
| `CONFIG_REPLAN_REQUIRED` | Get the current snapshot and plan again. The snapshot, typed candidate or stream binding changed, or the plan token expired or was consumed. |
| `CONFIG_INVALID_REQUEST` | Correct the request, candidate, confirmation settings or history selection. Do not drop confirmation automatically. |
| `CONFIG_TRANSACTION_PENDING` | Check the transaction ID and deadline. While the deadline is zero, wait for apply to finish. If the transaction is yours and the confirmation window is open, confirm or abort it. Otherwise wait for its owner or rollback. Confirm and abort return this reason when another ID is pending: do not take over that ID. |
| `CONFIG_NO_PENDING_TRANSACTION` | Stop retrying confirm or abort. Check status to find out how the transaction ended. This is not proof of confirmation. |
| `CONFIG_RETRY_LATER` | Back off before retrying; the request left no lasting change. If it keeps failing, act as for `CONFIG_OPERATOR_REQUIRED`. A streamed apply consumes its token at handoff, so a retry may need a new plan. Check the compensation trailer below. |
| `CONFIG_OPERATOR_REQUIRED` | Check the daemon, storage, external files and runtime preconditions before resubmitting. |
| `CONFIG_OUTCOME_UNKNOWN` | Check status, history and running state before resubmitting. The operation may still be running or need recovery. |
| `CONFIG_ACCESS_DENIED` | Use an authenticated listener that is not read-only and a principal authorized for the operation. A refusal by role or listener tier is `PERMISSION_DENIED` without `ErrorInfo`. |
| `WALK_INVALIDATED` | On `ABORTED` from a paged listing or policy dry run, discard partial results and restart at the first page. |

For these `RESOURCE_EXHAUSTED` refusals, injection calls and `WatchEvents`
return a `rustbgpd` `google.rpc.ErrorInfo` with the decimal limit in
`metadata["limit"]`. No mutation or subscription took effect. The gNMI,
policy dry-run and import-policy explain limits carry no reason.

| Reason | Limit | Client action |
|---|---:|---|
| `LEASE_OWNER_LIMIT` | 64 | Wait for a live injection lease to expire before adding a new owner. |
| `LEASE_KEY_LIMIT` | 16,384 | Release keys held by this owner. Unicast and FlowSpec share the allowance, including keys awaiting expiry. |
| `OWNER_WINDOW_LIMIT` | 64 | Reuse a live mutation window for this owner or wait for one to expire. |
| `GLOBAL_WINDOW_LIMIT` | 4,096 | Wait for a mutation window to expire across the daemon. This reason takes precedence when both window limits apply. |
| `WATCH_EVENTS_STREAM_LIMIT` | At least 64 by default | Close an unused `WatchEvents` stream on any listener. |

Older daemons, transport failures and lost replies may provide no reason.
Neither does a request that the daemon refuses before `ConfigService` sees it:
failed authentication, a role or listener tier that is too low
(`PERMISSION_DENIED`), a daemon that is still registering its neighbors
(`UNAVAILABLE`), or a unary request over the 4 MiB message limit
(`OUT_OF_RANGE`). A missing reply does not establish whether a write took
effect.
Later releases can add reasons. When the reason is absent or unknown to the
client, check status before resubmitting.

A neighbor, dynamic-neighbor, peer-group or policy change, or
`EnableNeighbor`, that a config transaction blocks returns the same reasons,
normally `CONFIG_TRANSACTION_PENDING`. Its other errors have no reason. gNMI
`Set`, the FIB-table changes, and the status, history and diff reads of
`ConfigService` report the status code and message only.

For neighbor, peer-group, and policy runtime-config mutations, and for
`SetFibTable`, `DeleteFibTable`, `ApplyConfigTransaction`, `RollbackConfigTransaction`,
`AbortConfigTransaction`, and gNMI `Set`, a failure after transient runtime
changes whose forward effects are fully compensated preserves the original
gRPC status code and appends the original message after this exact prefix:
`runtime effects were fully compensated; retry may repeat transient runtime changes:`.
When an original message is present, exactly one ASCII space separates it from
that prefix; an empty original message adds no trailing space.
Their trailing metadata also includes
`rustbgpd-runtime-config-outcome: fully-compensated`. The staged persistent
candidate is discarded, so the runtime and TOML remain at their prior state.
The marker is a retry warning: repeating the request can repeat those transient
runtime changes even though the reported attempt left no final-state change.
For a config transaction, those changes are a static neighbor added, deleted
(its peer receives a Cease) or replaced and then restored, a dynamic peer
disconnected for a static neighbor that then failed to start, a peer-group
reshape whose replaced sessions were restored, live policy chains re-evaluated
and then restored, conditional advertisements installed and then restored, or
`[[fib_tables]]` written to the kernel and then replaced back. A transaction
that failed before any of these returns the bare code. A staged config
snapshot that moved conditional-advertisement gates and restored them still
counts as a transient change and carries the marker. The same gate install and
restore on a refused `SetNeighborPeerGroup` also carries the marker.
For `ApplyEvpnRuntime`, see its [failure status table](#applyevpnruntime-failure-status).

Policy, peer-group, neighbor and dynamic-neighbor catalog mutations, and
`SetFibTable` / `DeleteFibTable`, also use a settlement fence. If an actor
reply is lost or its effect cannot be proven, or a post-runtime publication
or commit is ambiguous, the daemon returns no gRPC status: the caller sees a
closed connection or its own deadline, and the daemon exits 70. Runtime and
disk state may differ until restart.

### Error answers by service

Service sections list errors specific to their methods. The tables leave out
what every method can return:

- `UNAUTHENTICATED` for failed authentication, `PERMISSION_DENIED` for
  insufficient access, `OUT_OF_RANGE` for a request message over 4 MiB.
- `INVALID_ARGUMENT` for a malformed name, neighbor selector, filter or
  `page_token`, and `NOT_FOUND` for an object that does not exist.
- `UNAVAILABLE` when a required component has stopped. During initial
  neighbor registration the daemon also refuses Neighbor, Policy, PeerGroup
  and FIB-table writes, gNMI `Set`, and config apply, confirm, abort and
  rollback before dispatch. This startup check does not block diff, plan,
  injection, EVPN runtime or Control RPCs.
- `DEADLINE_EXCEEDED` when a read misses its [budget](#operator-read-deadlines).

The changes of `NeighborService`, `PolicyService` and `PeerGroupService` that
the config file keeps, and `SetFibTable` and `DeleteFibTable`, add these. In
each case the running state is as before, and the fully-compensated marker says
whether it changed for a moment:

- `FAILED_PRECONDITION` when a config transaction is pending. Confirm or abort
  it, or wait for its rollback.
- `FAILED_PRECONDITION` with `config persistence failed:` when the config file
  cannot be written. The message gives the cause.
- `UNAVAILABLE` when the persistence queue is busy or the daemon is stopping.

### Operator-read deadlines

Read budgets depend on the operation; there is no server-wide read timeout.

| Read path | Existing backend wait budget |
|-----------|------------------------------|
| Peer-manager operator reads | 2 s per request to the peer manager, including channel admission and reply |
| `ListNeighbors` / `GetNeighborState` RIB summaries | A separate 2 s covering both RIB summary admission and reply, after the peer-manager read; this is not one 2 s end-to-end RPC budget. managed sessions still return if the RIB times out or is unavailable. A lookup that has no managed session needs the RIB to find a retention-only row |
| `GetPolicyStats` | One absolute 2 s deadline shared by peer validation, export, import and dataset waits; no stage resets it. Every stage reads a published roster (peer manager or RIB manager) and waits only for a Pending session publication or a busy counter or dataset error lock |
| `GetHealth` | One 200 ms internal core-probe budget shared by peer-manager and RIB snapshot queries; a missed deadline returns `UNAVAILABLE` and other snapshot failures return `INTERNAL` |
| General RIB listing and RIB explain reads | No fixed server-side timeout in the shared RIB read helper; callers set their own deadlines and cancel abandoned reads |

General RIB reads can wait behind policy-transition consistency fences. A raw
gRPC caller with no deadline can remain waiting for that fence to clear. The
CLI bounds ordinary unary reads, including these RIB reads, at 30 s; methods
with separate documented budgets retain those allowances. Custom clients
should supply their own deadline.
Cancellation releases the waiting reply and is checked by actor work; it does
not preempt a synchronous work unit already executing. Route work retains
priority. These backend budgets do not promise end-to-end response latency,
including synchronous response construction, transport and client scheduling.
The separate measured end-to-end [soak acceptance gates](../soaks/soak-acceptance-gates.md)
remain unchanged.

### Scoped neighbor identity

An IPv6 link-local neighbor (`fe80::/10`) is identified by its address and its
interface, because one link-local address can exist on several links
(RFC 4007). Numbered neighbors are identified by address alone, exactly as
before.

**Responses.** A `peer_address` that names the source or target neighbor of a
route, route event, export disposition, explanation, dataplane row, BFD session
or policy statistics row stays a bare IP literal.
A sibling interface field carries the scope, and the pair identifies the
neighbor; the interface is empty for a numbered neighbor:

| Message | Interface fields |
|---------|------------------|
| `Route` (received, best, advertised and explain rows) | `peer_interface` |
| `RouteEvent` | `peer_interface`, `previous_peer_interface`, `target_peer_interface` |
| `EvpnRouteEvent` | `peer_interface`, `previous_peer_interface` |
| `EvpnRouteEntry` (listed, explained and event rows), `ExplainEvpnExport` | `peer_interface` |
| `VpnRouteEntry`, `LabeledRouteEntry`, `RtcRouteEntry`, `BgpLsRouteEntry`, `FlowSpecRouteEntry` | `peer_interface` |
| `ExplainEvpnRouteResponse` | `received_from_interface` (beside `received_from`) |
| `ExplainSrv6Argument` | `scope_peer_interface` (beside `scope_peer`) |
| `RouteSourceIdentity` | `peer_interface` |
| `ExplainAdvertisedRouteResponse` | `peer_interface` (target), `route_peer_interface` (selected route's source) |
| `OrrExplainCandidate` | `peer_interface` |
| `ExplainBestPathResponse` | `peer_interface` |
| `PathExportDispositionEntry` | `peer_interface` |
| `ExplainImportPolicyResponse`, `ImportExplainMatch`, `ListRejectedRoutesResponse`, `ListPrePolicyRoutesResponse` | `peer_interface` |
| `SessionEvent`, `NotificationEvent`, `PolicyEvent` | `peer_interface` |
| `FibRouteStatus`, `BlackholeDiscard`, `DataplaneRouteEvent` | `peer_interface` |
| `BfdSession`, `BfdSessionEvent` | `peer_interface` |
| `PolicyChainStats` | `peer_interface` (empty on the `global` row) |
| `TestPolicyDiff`, `TestPolicyRejectedRoute`, `ComparePolicyRoute` | `peer_interface` (beside `peer`) |
| `TcpAoKeyState` | `peer_interface` (the owning neighbor's interface for a link-local key address) |

`OrrVantageStatusEntry.peers` is a list of peer strings rather than a
`peer_address` field, so it carries the scope inside the string: a link-local
peer appears as `fe80::1%eth0` and a numbered peer as its bare address.

Route rows and route events report the interface recorded when the route was
learned or the event was recorded, not the current neighbor inventory. The
daemon stores up to 65,535 session contexts per process, including the default.
A context is a combination of neighbor ASN, local role and interface. The
daemon reuses known combinations even when the table is full.

On the first overflow the daemon logs `route source context table is full`.
Routes from new combinations then report an empty `peer_interface`, so scoped
selectors miss affected link-local routes. Affected eBGP unicast paths also
keep their stored `aspa_state` when ASPA data changes. A stale verdict can
affect policy matching and, with `[rpki] rank_by_validation`, best-path
selection. Restart the daemon to clear the table and learn the routes again.
Routes retained across a Graceful Restart and the history of a deleted
neighbor keep the interface they had. A `BgpEvent` envelope's
`peer_address`, `previous_peer_address` and `target_peer_address` are bare IP
literals in every category; the interfaces are in its payload (`RouteEvent`,
`SessionEvent`, `NotificationEvent`, `PolicyEvent`, `BfdSessionEvent`,
`DataplaneRouteEvent` or `EvpnRouteEvent`) and are not repeated on the envelope.
Session, notification, policy and BFD events and BFD sessions report the
interface of the neighbor they name. FIB and blackhole rows, FIB route events and
`TestPolicy` and `ComparePolicy` samples take the interface recorded with the
route they describe, and FIB owned state keeps it across a daemon restart.
`PolicyChainStats` rows
report the interface of the neighbor whose chain they count. Export rows
keep the address and interface from the published export roster, so a later
address change cannot relabel a captured counter.

In a unicast `RouteEvent`, a withdrawal has an empty `peer_address`;
`previous_peer_address` and `path_id` identify the withdrawn best path. On a
best-path change, `path_id` identifies the new winner.

EVPN route events retain both peers' interfaces when recorded, including after
a neighbor moves or is deleted. Scoped event filters match that recorded
identity; dataplane and BFD filters use the interface in their payload.
EVPN, VPN, labeled, RTC, BGP-LS and FlowSpec route rows, EVPN explanations and
the source neighbor in a VPN or labeled `ExplainAdvertisedRoute` report the
neighbor's address and interface as of the RIB read that built the reply.
The rows in an EVPN route event carry the event's recorded pair.

**Selectors.** Every request field that selects a neighbor by address requires
the scope of a link-local address: `fe80::1%eth0` in the address field, or the
bare address plus the request's structured interface field where it has one
(the `NeighborService` requests and `RouteSourceIdentity.peer_interface`).

| Selector | Result |
|----------|--------|
| `192.0.2.1`, `2001:db8::1` | Unchanged |
| `fe80::1%eth0`, or `fe80::1` with interface `eth0` | Selects the neighbor on `eth0` |
| `fe80::1` with no interface | `INVALID_ARGUMENT`; the message names the scoped neighbors configured on that address |
| `192.0.2.1%eth0`, `2001:db8::1%eth0`, or a numbered address with an interface | `INVALID_ARGUMENT`: a scope is valid only on a link-local address |
| `fe80::1%`, a name over 15 bytes, `.`/`..`, a name containing `/`, whitespace or control, or `fe80::1%eth0` with interface `eth1` | `INVALID_ARGUMENT` |
| `fe80::1%eth1` when the configured neighbor on `fe80::1` uses `eth0` | `NOT_FOUND`, naming the configured scope |

The structured interface field trims leading and trailing whitespace before
validation, so `fe80::1` with interface `" eth0 "` selects `eth0`. An inline
scope is not trimmed: `fe80::1%eth 0` or `"fe80::1% eth0"` is
`INVALID_ARGUMENT`.

A bare link-local selector is refused however many neighbors use the address,
so adding a second neighbor never changes what an existing selector means.
RFC 4007 §11.6 lets an implementation assume a default zone for an address
written without one; rustbgpd deliberately does not. Requiring the scope is
this API's contract, not a standards requirement.

The scope is part of a page token's identity. A token issued for
`fe80::1%eth0` is refused for `fe80::1%eth1` or for a numbered selector.

History reads (`ListRouteEvents`, `ListSessionEvents`, `ListPolicyEvents` and
`ListEvpnEvents`) validate the selector's syntax and explicit link-local scope,
then match recorded event identities. The selected neighbor need not remain
in the current roster, even when another interface now uses its address.

### Neighbors in a VRF

Alpha. Two route tables can have a neighbor at the same address, so a neighbor
[in a VRF](configuration.md#bgp-neighbors-in-a-vrf) is named by its address and
the optional `vrf` field beside it. Address strings never contain the VRF.

- **Requests.** `GetNeighborState`, `EnableNeighbor`, `DisableNeighbor`,
  `SoftResetIn`, `RefreshOutbound`, `ResetNeighbor` and `SetGracefulShutdown`
  act on the neighbor of that VRF. The `ListRoutes` family,
  `ExplainAdvertisedRoute`, `ExplainBestPath`, `LookupBestPath` and `ListFibRoutes` read its
  route table. Without `vrf` they mean the global table, and a neighbor in a VRF
  is never selected instead. A VRF without a route table is `NOT_FOUND`.
- **Responses.** `NeighborConfig`, `SessionEvent`, `NotificationEvent` and
  `PolicyEvent` name the VRF. `ListNeighbors` returns the neighbors of every
  table. Key rows by VRF as well as address and interface. An unfiltered
  `WatchEvents` can include those VRF events; filtering by `neighbor_address`
  selects the global peer.
- **Not covered.** `AddNeighbor` refuses `vrf`, `DeleteNeighbor` and
  `ReplayOutbound` have no such field, and a neighbor comparison inside a VRF is
  refused. Route events, per-term policy hit counters and export dispositions
  leave these neighbors out.

Before sending a VRF request, verify that the daemon understands `vrf`.
An older daemon can ignore the field and act on the global neighbor at
the same address. `rbgp` checks support first. Do not retry without `vrf`.

---

## gnmi.gNMI

OpenConfig BGP telemetry surface (ADR-0070). The supported subset is
deliberately narrow: `Capabilities`, `Get`, and `Subscribe` (`ONCE`, `POLL`,
`STREAM SAMPLE`, and `STREAM ON_CHANGE` — the last is scoped to the neighbor
session-state leaf and follows the live session-event stream) for global and neighbor `state` under the
default network instance. `Set` is `operator_only` and supports the first durable
config subset: static, numbered BGP neighbor create/update/delete for
`neighbor-address`, `peer-as`, `description`, and `peer-group`, peer-group
catalog entries, and dynamic-neighbor prefixes, plus graceful-restart config
leaves. Supported Set edits are
translated into full candidate TOML and fed through `PlanConfigTransaction` /
`ApplyConfigTransaction`; the standard gNMI commit-confirmed extension maps to
the same confirm / abort lifecycle as native config transactions. Unsupported
paths return `UNIMPLEMENTED` instead of bypassing the transaction model. See
[gnmi.md](gnmi.md) for the full `ON_CHANGE` v1 scope (initial sync,
reconnect-no-replay, lag → `DATA_LOSS`) and Set path matrix.

`Get` and `Subscribe` accept at most 16 paths per request (`INVALID_ARGUMENT`
beyond). A `Get`, or a `Subscribe` snapshot or tick, whose paths would render
more than 65,536 leaf updates returns `RESOURCE_EXHAUSTED` before rendering; a
stream whose roster grows past the bound ends with that status. See
[gnmi.md](gnmi.md#supported-rpcs) for how paths are counted.

Network gNMI is served only on mTLS TCP listeners. The UDS listener also exposes
the service as a local-only extension.

For the full supported path list, setup guidance, troubleshooting table, and
tested `gnmic` commands, see [gnmi.md](gnmi.md).

```bash
gnmic \
  --address rustbgpd.example.net:50051 \
  --tls-ca /etc/rustbgpd/server-ca.pem \
  --tls-cert /etc/operator/client.pem \
  --tls-key /etc/operator/client.key \
  --tls-server-name rustbgpd.example.net \
  get \
  --encoding json_ietf \
  --type STATE \
  --path '/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/global/state'
```

---

## GlobalService

Daemon identity and configuration.

| RPC | Description |
|-----|-------------|
| `GetGlobal` | Returns ASN, router ID, configured listen port, BGP sockets bound at startup, host TCP-AO capability probe status and detail, and the Unix-epoch-seconds timestamp of the last successfully accepted full policy generation |

`bound_listeners` lists socket addresses such as `0.0.0.0:179` and
`[::]:179`. It records successful startup binds, not current reachability.
An empty list means the information is unavailable, as on older daemons.

```bash
# Get daemon identity
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.GlobalService/GetGlobal
```

`policy_generation_loaded_timestamp_seconds` is the Unix epoch second at which
the daemon last accepted a complete policy generation — initial load, SIGHUP, a
config transaction, or a successful runtime policy catalog edit or rpol sync.
It is `0` until the first generation is accepted, and a rejected load never
advances it (the prior generation stays live and the timestamp freezes), so a
caller can check freshness. Two changes in one second can share a timestamp,
and another writer can advance it. Do not use it as a receipt for a particular
write. It is the same value the
`bgp_policy_generation_loaded_timestamp_seconds` Prometheus gauge exports; see
"Policy artifact freshness" in [`operations.md`](operations.md) for the staleness
alert expressions.

`tcp_ao_support` is a read-only Linux capability probe for RFC 5925 TCP-AO. It
reports whether the host kernel accepts the TCP-AO socket primitive that
rustbgpd uses for static-neighbor and dynamic-prefix startup key installation.
If a `tcp_ao` key is configured on a host where the primitive fails,
listener setup aborts startup, and active-open setup rejects that connect
attempt without falling back to unauthenticated TCP. Dynamic-range keys are
config-file-only: runtime range CRUD rejects protected ranges and overlaps.
SIGHUP can append a non-preferred successor. A later SIGHUP can select it and
deprecate its predecessor, and a still later one can delete deprecated keys
that are neither Current nor RNext. Each reload performs only one of these
steps. Key edits or reordering and protected-owner CRUD require a restart, and
no RPC exposes key rotation.
`tcp_ao_detail` carries human-readable probe detail alongside it, populated only
when `tcp_ao_support` is `TCP_AO_SUPPORT_UNSUPPORTED` or
`TCP_AO_SUPPORT_PROBE_FAILED`, and empty otherwise.

### NeighborState fields returned by NeighborService

`GetGlobal` does not return these fields. Read them with `ListNeighbors`
or `GetNeighborState`. On a managed peer, `graceful_shutdown_advertise_intent`
reports the local RFC 8326 setting, not whether a peer received the update.
An absent field is not an explicit `false`.

`NeighborState.authentication` reports the effective protected transport as
`PLAINTEXT`, `MD5`, or `TCP_AO`. For direct dynamic-prefix TCP-AO sessions,
that identity comes from the validated accepted socket rather than a synthesized
per-neighbor key configuration. When socket inspection succeeds for a connected
TCP-AO session, `NeighborState.tcp_ao` contains current/RNext KeyIDs,
Linux verification/error counters, and an ordered `keys` inventory. Each key
row is deliberately redacted: it contains only peer/prefix, directional IDs,
algorithm, current/RNext and local rollover flags, optional Linux VRF
L3-master ifindex, and per-key counters. The VRF ifindex is not an IPv6
link-local scope ID; absence means the MKT is VRF-unbound, not default-VRF
bound. The inventory never contains key material, key length, a hash, or a
fingerprint. The daemon
refreshes `TCP_AO_INFO` and `TCP_AO_GET_KEYS` from the live socket for each
neighbor state query, publishes them only as one internally consistent result,
and clears it on disconnect or inspection failure; it never serves an older healthy snapshot as
a fallback. The counters are cumulative for the lifetime of that TCP socket,
so any non-zero error counter keeps the socket `DEGRADED` until reconnect.
`NeighborState.tcp_ao_health` is `NOT_APPLICABLE` for plaintext and MD5 peers,
`UNAVAILABLE` when TCP-AO protects the session but there is no socket snapshot
(including disconnect, inspection failure, or persistent INFO/inventory
inconsistency), `HEALTHY` when the published snapshot has both current/RNext
key-validity flags mapped to a nonempty, internally consistent live inventory,
neither active key is deprecated, and no error counters, and `DEGRADED` when
either key-validity flag is absent, an active key is deprecated, or any bad,
key-not-found, unsigned-required, or dropped-ICMP counter is non-zero. An
inconsistent INFO/inventory pair is never published as degraded state.

For TCP-AO peers, `NeighborState.tcp_ao_desired_generation`,
`tcp_ao_applied_generation`, `tcp_ao_rotation_phase`, and
`tcp_ao_rotation_error` expose the secret-free ordered-rotation state. A phase
of `add_only_failed` retains the prior selectable keys and is retryable with
another SIGHUP. During `add_only`, protected accepts may carry either the
globally applied generation or the exactly proved desired generation. During
`add_only_failed`, only the applied generation may enter the peer manager;
fully installed but uncommitted children remain fail-closed. A partial listener
mutation may reject affected passive accepts until retry or restart.
During `selecting` and `awaiting_peer`, the applied or exactly adjacent desired
generation may enter; `selection_failed` admits only the applied generation.
`awaiting_peer` is a one-shot result, not actor polling: the next identical
SIGHUP re-observes the same generation. Selection sets only local RNext, never
Linux Current, and predecessor deprecation metadata commits only after the
whole affected session cohort has observed verified successor traffic beyond its
per-socket pre-selection baseline.
During `deleting`, the applied or exactly adjacent desired generation may
enter; a desired-generation accept is projected from the coordinator's retained
immutable survivor inventory. `delete_failed` admits only the applied
generation. Deletion removes only deprecated MKTs that are neither Current nor
RNext; an ambiguous partial session mutation discards the complete changed
cohort before the failure is exposed.

`authentication` is part of the v1 contract. The TCP-AO inspection and
rotation fields (`tcp_ao`, `tcp_ao_health`, the two generation fields,
`tcp_ao_rotation_phase` and `tcp_ao_rotation_error`) follow the alpha TCP-AO
lifecycle and are explicitly unstable.

| `NeighborState` field | What it counts or reports |
|---|---|
| `messages_received`, `messages_sent` | Total OPEN, KEEPALIVE, UPDATE, NOTIFICATION and ROUTE-REFRESH messages in each direction. Sent counts frames admitted to the writer, except periodic KEEPALIVEs, which count write attempts. Neither is a delivery receipt. |
| `updates_received`, `updates_sent` | UPDATE messages, not prefixes; includes End-of-RIB. Received counts decoded UPDATEs in Established, before route processing. A decoded UPDATE before Established counts toward `messages_received` only. Sent counts writer admission. |
| `notifications_received`, `notifications_sent` | Decoded incoming and writer-admitted outgoing NOTIFICATION messages, regardless of error code or subcode. |
| `role_negotiated` | True when the accepted OPEN and local configuration advertise compatible BGP Roles. This can already be true in OpenConfirm. False when either role or the session observation is missing. |

The counters start at zero per neighbor, survive session replacement and reconfiguration, and reset on neighbor deletion or daemon restart. A stale managed row still reports the neighbor's counters. An unbound interface-only row reports its saved totals if any, otherwise zero. A `retention_only` row reports zero because the RIB has no message counters for it.

`NeighborState.effective_distribution_mode` reports the live RIB selection
surface. When multiple mechanisms apply, its primary-label precedence is
`ADD_PATH` > `PER_CLIENT_BEST` > `ORR` > `SINGLE_BEST`. It is `UNKNOWN` when the
peer has no active outbound registration; `UNSPECIFIED` remains the
backward-compatible value returned by older servers. This field is independent
of the diagnostic `update_group` label, which is explicitly unstable: its
`group:N` identifier is process-local and its private-path reasons may change.
It reports only one reason. For example, `policy_peer_context` takes
precedence over `per_client_best`, and `add_path_send` over
`conditional_advertisement`.
Compare membership with `update_group_comparison`
(`rbgp neighbor ADDR --compare NEIGHBOR`). A peer eligible for both per-client-best
and ORR reports `PER_CLIENT_BEST` because it is the primary label; that value
does not mean its configured ORR vantage is inactive.

In `UpdateGroupComparison`, `primary_membership` describes the requested neighbor and `comparison_membership` describes the neighbor selected by `compare_address` and `compare_interface`. Each comes from that peer's RIB membership, independently of the other peer's state. Without a comparison request, or if the RIB summary is unavailable in a partial response, the comparison message is absent. `compare_interface` requires a nonempty `compare_address`; a request that sets only `compare_interface` returns `INVALID_ARGUMENT`, including for an unbound interface-only neighbor.

The protobuf enum names share the prefix `UPDATE_GROUP_COMPARISON_MEMBERSHIP_`:

| Suffix | Meaning |
|---|---|
| `UNSPECIFIED` | Wire default (0); the daemon does not select it. |
| `UNKNOWN` | No update-group membership entry for this peer. |
| `GROUPED` | Assigned to a group; two `GROUPED` peers need not share the same group. |
| `SLOW_PEER` | Isolated on the per-peer path because its transport is slow. |
| `POLICY_PEER_CONTEXT` | The export policy needs peer-specific context. |
| `ADD_PATH_SEND` | Negotiated Add-Path send requires per-target selection. |
| `PER_CLIENT_BEST` | Per-client best is active and either no unicast family is sendable or VPNv4, VPNv6 or RT-Constrain is sendable. |
| `ORR_VANTAGE` | The peer has an ORR vantage. |
| `ORF_INSTALLED` | ORF-receive was negotiated or a per-peer filter is installed; negotiation alone suffices. |
| `CONDITIONAL_ADVERTISEMENT` | Conditional advertisements attached to the peer need per-peer state. |
| `SOLE_NEIGHBOR` | The neighbor was the only possible one when its session was set up, and it keeps its own export table. |

When several private-path reasons apply, the daemon reports the first one in the order shown, starting with `SLOW_PEER`.

`NeighborState.selection_deferral` is empty on a cold start. During a planned,
marker-backed RFC 4724 restart it reports one row per frozen address-family
gate: its canonical `family` label (for example `ipv4_unicast`; empty from an
older daemon) alongside the numeric `afi`/`safi`, whether the gate is active,
this peer's waiter state and stamped session, the process-wide blocking-waiter
count, and remaining time. `waiter_session_id` is a process-local stamp and is
explicitly unstable. Dormant rows have `active: false`, no release reason
and zero remaining time; they are not holding selection. Released rows are
retained for the daemon lifetime with reason `all_eor`, `collision_refresh`,
`all_excluded`, or `timer`, so an operator can distinguish complete convergence from timer-driven
release. Only eligible sessions re-established since restart hold selection;
a configured neighbor that stays down does not. See the
[startup selection amendment](../adr/0141-injection-owner-lease.md#amendment-wait-for-re-established-gr-peers-2026-10-27).

| `SelectionDeferralFamilyState` field | Meaning |
|---|---|
| `waiter_state` | This peer in this family: `not_in_roster`; `awaiting_session` (no session, or a session not yet classified); `awaiting_eor` (waiting for End-of-RIB); `awaiting_refresh` (waiting for a collision survivor's enhanced refresh to complete); `satisfied` (completion received); `excluded` (session need not satisfy this gate). Released rows keep the last state. |
| `blocking_waiters` | Number of peers in this family with an unclassified session, an outstanding EoR, or an outstanding collision refresh. An `awaiting_session` peer counts only if `waiter_session_id` is present. Zero after release. |
| `remaining_millis` | Whole milliseconds until the original startup deadline for an armed gate, rounded down and never negative; zero when dormant or released. Zero alone does not prove release. |
| `release_reason` | Empty until release. `all_eor`: no blockers remain and at least one waiter was satisfied; `collision_refresh`: a completed collision refresh cleared the last blocker; `timer`: an armed gate reached its deadline; `all_excluded`: no waiter remained satisfied when blockers cleared, or the deadline passed without the gate arming. |

`NeighborState.paths_limits` is sorted by numeric AFI then SAFI. Optional
`effective_send_limit` is presence-aware: presence means active, with zero
unlimited and non-zero finite; absence means inactive.

`NeighborState.slow_peer` is `true` while the peer is flagged slow: its
outbound frame or byte backlog has stayed at or above the configured
threshold for the configured duration (`slow_peer_threshold_pct` /
`slow_peer_duration` in the neighbor config). It clears when both backlogs
fall below their thresholds and on session teardown, and mirrors the
`bgp_peer_slow{peer}` gauge. See
[Slow peers (detection and isolation)](operations.md#slow-peers-detection-and-isolation)
for interpretation.

`NeighborState.bmp_identity_excluded` is `true` while the neighbor's session
reports nothing to BMP: another BMP-monitored neighbor held its link-local
address when it was admitted, and every collector sets
`on_identity_conflict = "exclude"`. It lasts for the session's peer and
mirrors `bgp_bmp_identity_excluded_neighbors`; see the configuration
reference's BMP identity conflicts.

`NeighborState.rejected_routes_retained` is the actor-authoritative size of
that exact peer session's bounded retained-reject store. Presence distinguishes
a current fresh snapshot, including an explicit zero, from an older daemon or a
stale peer-session query; clients must not turn absence into zero. Inventory
consumers can therefore obtain every peer's count in one `ListNeighbors`
request without scanning routes or issuing `ListRejectedRoutes` per peer.

`NeighborState.reconnect_in_seconds` is the whole-second wait, rounded up,
until this session's next automatic reconnect attempt while it sits in Idle
after an unplanned teardown; `0` means no reconnect is pending. Each response
recomputes it from the live timer, so it is a sample rather than a countdown
a client can decrement. Consecutive NOTIFICATION-driven returns to Idle
lengthen the wait from the peer's connect-retry base up to a fixed ceiling,
so a rising value distinguishes a peer that keeps failing the OPEN exchange
from one waiting out an ordinary retry. Presence is explicit: a current
daemon always sends the field, including the zero, so absence means only that
the daemon predates it and must never be read as "no reconnect pending".
`rbgp neighbor` omits the field rather than rendering the zero.

`NeighborState.negotiation_available` and `negotiated_session` expose the
actor-authoritative capability outcome of the current Established session:
hold time, cached local IP address, negotiated keepalive cadence, remote
router ID, four-octet AS, negotiated families,
graceful-restart coverage, the peer's Route Refresh / Enhanced Route
Refresh / Extended Message capabilities, and the resulting outbound
message-size ceiling. Presence of `negotiation_available` distinguishes an
older daemon that does not expose negotiation state from a current daemon
reporting no Established session; `negotiated_session` is absent while the
session is down, during OpenConfirm, or when the actor query is stale. The
scalars inside it are optional so genuinely negotiated false/zero values
stay distinct from fields an older daemon never sent during a rolling
upgrade. `local_address` is copied from the Established session's cached
export profile; it is never substituted with the remote peer address or
queried from the socket during an API request. `keepalive_interval_seconds`
is the negotiated send cadence and remains present as zero when negotiated
hold time is zero. Both fields and the enclosing negotiated state are absent
for down or stale responses; older daemons may send the enclosing state while
omitting these two additive fields. Neither field is a live countdown.

`NegotiatedSessionState.ipv6_unicast_withheld` is true when the family was
negotiated but the session has no usable next hop for IPv6 unicast export.
Older daemons omit it. A zero sent count alone does not prove suppression.
For this case `ExplainAdvertisedRoute` keeps `family_not_sendable` and names
`local_ipv6_nexthop` in the family gate and the reason.

| `NegotiatedSessionState` field | Value while Established |
|---|---|
| `hold_time_seconds` | Smaller of the two OPEN Hold Times in seconds. If either proposes zero, the Hold Timer and periodic KEEPALIVEs are disabled. |
| `remote_router_id` | The peer's nonzero BGP Identifier from OPEN, in dotted-decimal notation; not the connection address. |
| `peer_route_refresh`, `peer_enhanced_route_refresh` | Whether the peer's OPEN advertised Route Refresh (RFC 2918) and Enhanced Route Refresh (RFC 7313), respectively. Checked independently; neither flag describes a refresh in progress. |
| `peer_extended_message`, `outbound_max_message_bytes` | Whether the peer advertised Extended Messages (RFC 8654), and the resulting send ceiling: 65535 bytes if true, 4096 otherwise. This is not the receive limit. |

`NegotiatedGracefulRestartState.peer_families` lists the families in the last GR capability in the peer's OPEN that were negotiated and that rustbgpd can retain. It is sorted by numeric AFI/SAFI; the forwarding-state bit does not filter it. Possible names are `ipv4_unicast`, `ipv6_unicast`, `ipv4_labeled_unicast`, `ipv6_labeled_unicast`, `ipv4_flowspec`, `ipv6_flowspec`, `l3vpn_ipv4_unicast`, `l3vpn_ipv6_unicast`, `l3vpn_ipv4_flowspec`, `l3vpn_ipv6_flowspec`, `l2vpn_evpn`, `linkstate`, `linkstate_vpn`, and `rtc`. If none qualify, the entire `graceful_restart` message is absent. Otherwise `peer_restart_time_seconds` is the peer's advertised 0–4095 seconds, before any local cap; zero is present. Both fields describe the peer's offer even when local GR help is disabled.

`notification_graceful_restart` is the RFC 8538 result: both sides advertised
notification support. It is independent of the families the neighbor itself
can preserve, so a helper-only neighbor that advertises the N bit without GR
families reports true while `graceful_restart` is absent. A current daemon
always sends it while the negotiated session exists; absence means an older
daemon.

`NeighborState.rfc8212_import_policy` and `rfc8212_export_policy` report
the RFC 8212 explicit-policy status of each direction (ADR-0112); a
one-sided configuration is never collapsed into a single "policy present"
answer. `PRESENT` means enforcement applies and explicit operator policy is
installed. `MISSING` means enforcement applies and the reserved internal
deny is installed on that direction of this peer — no route crosses it, in
any negotiated family. `NOT_REQUIRED` covers process-wide disabled
enforcement and iBGP sessions. Clients must render `UNSPECIFIED` (a daemon
that predates the field) and any unrecognized future value as "unknown",
never as `NOT_REQUIRED`.

`NeighborState.inbound_prefix_limits` reports ADR-0108 inbound max-prefix
capacity, one `InboundPrefixLimitState` per finite configured bound in
enforcement order. Each row has:

- `family`: `aggregate` for the neighbor-wide `max_prefixes`, or the bound's
  canonical family label such as `ipv4_unicast`, `l3vpn_ipv4_unicast` or
  `l2vpn_evpn`.
- `stage`: `accepted` for a bound counted after import policy, or `received`
  for the `max_prefixes_received_*` bounds counted before it. Only the unicast
  families have a `received` row.

`family` and `stage` are the labels of the `bgp_max_prefix_*` metrics, so a
row joins its series directly. Each row also carries the session actor's
`usage` for that bound, the configured `limit`, the
saturating `headroom`, a `blocking` flag for an open
`max_prefix_action = "block"` episode, and the stable `reason`
`inbound_prefix_limit_reached` while blocking. Unlike the outbound sibling,
a bound that is not configured has no row at all, so the list is empty for
a peer with no finite inbound bound — and equally empty from a daemon that
does not expose the field and from a stale peer-session snapshot. Absence is
therefore never proof that no bound is configured. Counts come from the
session actor's O(1) enforcement accounting, never from the RIB, whose rows
carry different Add-Path and lifecycle semantics. These rows are the only
inbound limit and headroom report; `prefixes_received_ipv4` and
`prefixes_received_ipv6` remain the unconditional per-family counts.

`NeighborState.gr_retention` reports RFC 4724 / RFC 9494 helper-side
stale-route retention, one `GracefulRestartRetentionState` per family the RIB
tracks in a GR or LLGR phase: the `family` label, the `phase`
(`gr_restart` while the session is down and the restart timer runs,
`gr_awaiting_eor` after re-establishment until End-of-RIB, or `llgr`), the
`remaining_seconds` until the RIB's next retention deadline for that family,
and the `stale_routes` count. The RIB reads all of it in the same actor turn
as the rest of the neighbor snapshot, so the rows are present while the
session is down. Phase and deadline are lookups, and the count comes from
per-family counters the RIB maintains as routes are marked stale,
re-advertised, withdrawn and swept, so `ListNeighbors` and `GetNeighborState`
both report `stale_routes` without scanning received routes. The count can be
zero while End-of-RIB is still awaited after every stale route was
re-advertised.
Read an empty list as "nothing retained" only if `gr_retention_available`
is true. It is false on partial pages and absent on older daemons or for an
unbound interface with no RIB identity.

A dynamic neighbor leaves the neighbor inventory when its session goes idle,
but the RIB can still retain its routes. Both RPCs still return a row for it
while they are retained, with `retention_only` present and true: the row
carries `config.address`, `config.remote_asn` (the ASN the RIB last recorded,
0 if unknown), state `SESSION_STATE_IDLE`, and the RIB-owned fields including
`gr_retention`; every other configuration and session field is its default.
`ListNeighbors` merges these rows into address order; `GetNeighborState`
returns one only for an address without an interface or comparison peer.
Route reads for that address, such as `ListReceivedRoutes`, return the retained
routes too, and `TestPolicy` on its input evaluates them. Once the neighbor has connected again it has an ordinary row, which
shows the retention also while its OPEN is still to come.
The row disappears when retention ends. The neighbor keeps its RIB identity
and its `dynamic_neighbor_limit` slot until then (longer when it may still
hold our routes as our helper), so a reconnect from the address returns as an
ordinary row for the same neighbor. A neighbor kept only while it may hold
our routes has no row. `retention_only` is absent on ordinary rows and from
older daemons, which return no row for such a peer. An incomplete
`ListNeighbors` page omits these rows and their `total_count` contribution;
see [Partial neighbor listing](#partial-neighbor-listing).

`outbound_resync_pending` is true while the peer missed outbound delivery and
waits for the RIB's full export resync, while the RIB sends an export-policy
change to it in pages, while an export-policy re-evaluation after a dataset
change is settling, or while a restart hold keeps routes that it was sent
before an export-policy or dataset change; `outbound_dirty_seconds` is the
whole seconds that this has been pending and is present only while it is.
`update_group_recovery_fallback` names the update-group recovery fallback cause
recorded for the current session (`peer_limit`, `daemon_limit`,
`allocation_failure` or `missing_proof`) and is empty otherwise.
`rtc_memberships_received` is set while the session has negotiated `rtc`
(RFC 4684). Zero means that the neighbor asked for no route target, or that
import policy denied its memberships: it is sent no VPN or EVPN route although
the session is Established. It is absent from older daemons and while
`rib_status` is not `AVAILABLE`.
`prefixes_sent` counts only advertised IPv4 and IPv6 unicast paths, while
`prefixes_received` counts every family. `prefixes_sent_by_family`
has the sent count of each family with a route, in AFI/SAFI order, including the
unicast ones; each `FamilyRouteCount` row carries `family` and `count`. The list
is empty while `rib_status` is not `AVAILABLE` and from older daemons.
`prefixes_sent_pending` is true while that count differs from what
the peer is known to hold. The peer is then a grouped member awaiting
resync, and the count is the update group's desired count, or its resync still
owes withdrawals for routes that the count leaves out. During the same window,
`ListAdvertisedRoutes` for that peer returns `FAILED_PRECONDITION` if it has no
admitted baseline or such withdrawals are owed. Otherwise it reads the
baseline. While a paged export-policy reload is building, a member still in its
initial replay reports the `prefixes_sent` it had when the build started, which
can be lower than the routes already sent, with `prefixes_sent_pending` false.
The two optional booleans are absent from an older daemon. Both
`update_group_recovery_fallback` and `prefixes_sent_pending` are update-group
diagnostics and explicitly unstable. See
[Update-group recovery fallback](operations.md#update-group-recovery-fallback).

`NeighborState.max_prefix_action` is the effective current disposition of a
crossed inbound bound, not a straight echo of the `max_prefix_action`
configuration key. `block` and `warning` mirror the configured value.
Configured `shutdown` reports `restart` whenever a timed
`max_prefix_restart_seconds` is configured, and `shutdown` otherwise. While a
max-prefix violation holds the peer down, the field describes that stop
instead, even if the key was changed since: `restart` while a hold-down
deadline is pending, `shutdown` once the latch is indefinite. The
companion `max_prefix_restart_remaining_millis` is present only while a
hold-down is counting down. The field is a plain string: an empty value is a
daemon that predates it, and clients must render an unrecognized value as
unknown rather than mapping it back onto a configuration key.

`NeighborState.outbound_prefix_limits` reports ADR-0113 outbound unicast
capacity, one `OutboundPrefixLimitState` per family: the `family` name
(`ipv4_unicast` / `ipv6_unicast`), `usage` — distinct prefixes currently
admitted into this peer's advertised state, post-policy, post-OTC, and
post-exact-export, agreeing with advertised-route queries and never the
shared update-group table's count — the optional configured `limit`
(absence means unlimited, never zero), the saturating `headroom` (absent
while the family is unlimited or usage is unknown), a `blocking` flag for
an open blocking episode, and the stable `reason`
`outbound_prefix_limit_reached` while
blocking. The list is empty from a daemon that does not expose it and from
a peer with no outbound registration; a registered peer always reports
both unicast families.

During incomplete admission recovery, unavailable proof can make the
admitted unique-prefix usage unknown. `usage = 18446744073709551615`
(`UINT64_MAX`) is that unknown sentinel, not a prefix count. `headroom` is
absent until usage is known again; a present `limit` remains the configured
maximum, and `blocking` still describes the actual blocking episode. The
CLI preserves the numeric sentinel in JSON and renders `unknown` in text
and the TUI. Route/path and stale counts remain exact; the unknown sentinel
applies only to distinct-prefix capacity. Recovery restores ordinary usage
and headroom reporting.

`NeighborState.effective_posture` is a read-only snapshot of the resolved
running neighbor posture: NEXT_HOP ownership enforcement, RFC 1997
interpretation, RFC 8097 Origin Validation State acceptance, route-server
control-community handling, and the optional ORR vantage. The containing
message is always present from a current daemon, so
explicit `false` remains distinguishable from an older daemon that omitted the
field. Clients must render an absent message, `UNSPECIFIED`, and unrecognized
future ownership modes as unknown rather than disabled.

---

## ConfigService

Live runtime config diagnostics and transaction planning. Diff / plan
callers submit candidate TOML and receive only redacted diff / plan
output; `GetEffectiveConfig` is the one deliberate full-document export
— it returns the effective running config as normalized TOML with
defaults resolved (selected default-empty policy lists may be omitted) and
secret material replaced with `<redacted>` before it leaves the daemon
(`rbgp config effective`). Do not use this output as a candidate: it sets
every resolved default on each neighbor, so the plan modifies neighbors you did
not touch and they stop following their peer group. A `<redacted>` secret
is refused. Edit a copy of the daemon's config file, or the source you render
it from. To add one neighbor using existing groups and policies,
`NeighborService.AddNeighbor` is enough; with new groups, policies or neighbor
sets, use a config transaction. The two shipped
full-document consumers (`rbgp config effective` and `rbgp doctor`) accept
at most 384 MiB of TOML plus its protobuf envelope. The CLI accepts up to
64 MiB per diff, plan, rollback preview, apply or rollback receipt, status
or abort response. These receive limits do not raise the request limits.

| RPC | Description |
|-----|-------------|
| `DiffRuntimeConfig` | `operator_only` tier. Validate candidate TOML and compare it against the daemon's live runtime config snapshot, including compiled dataset contents and changed `.rpol` files (`rbgp config diff`); a missing or invalid dataset or `.rpol` file fails as in a reload |
| `PlanConfigTransaction` | `operator_only` tier. Validate candidate TOML, return a runtime snapshot token, and classify v1 transaction support without mutating daemon state |
| `StreamPlanConfigTransaction` | Outside-v1 authenticated operator stream for plan-only candidates larger than the unary ceiling; returns the unchanged plan plus an optional ephemeral plan token |
| `StreamApplyConfigTransaction` | Outside-v1 authenticated operator stream that consumes an exact streamed-plan binding and invokes the existing transaction executor |
| `ApplyConfigTransaction` | `operator_only` commit entry point for ADR-0076 config transactions. See the [transaction overlay](reload-matrix.md#transaction-overlay) for supported combinations, including new static neighbors with their groups and policies. |
| `ConfirmConfigTransaction` | Confirm a pending confirmed transaction before its timer expires |
| `AbortConfigTransaction` | Abort a pending confirmed transaction and roll back immediately |
| `GetConfigTransactionStatus` | Return redacted confirmed-transaction lifecycle state |
| `GetLastSighupReload` | Outside-v1, read-only latest process-local SIGHUP outcome, bounded typed effect receipt and names of fields observed to require a restart (`record.pending_restart_required_fields`); changed `[policy.explain]` and `[policy.reject_retention]` values need no restart and appear as applied `policy.explain.sync` operations, a changed `[[networks]]` as `networks.apply` (`rbgp config last-reload`); empty before the first settled reload; `failure_detail` is the load error when the config file itself did not load, as `path:line:column: message` that never quotes the file, with a quoted value shown as `"..."`; `started_monotonic_micros` stamps the reload's start on the daemon host's `CLOCK_MONOTONIC`, which `rbgp reload` uses to recognize the reload that followed its signal. A `complete` outcome also carries live RIB-side outbound `convergence` (`applied`, `converging` with pending peers and oldest age, or `converged` when no RIB outbound resync is pending; not confirmation that peers received the view) |
| `GetEffectiveConfig` | Return the effective running config as normalized TOML — defaults resolved, selected default-empty policy lists omitted, secrets redacted (`rbgp config effective`) |
| `ListConfigHistory` | `sensitive_read`. List up to twenty config history rows, newest at index 0, with the timestamp, principal when recorded, normalized-TOML SHA-256, config-source SHA-256 over that digest and the accepted rpol/dataset roster, provenance status and one-line summary. Never returns config documents (`rbgp config history`). Payloads are `RECORDED`; snapshots above 10 MiB are `METADATA_ONLY` with `normalized_toml_bytes` and `metadata_only_reason`. Corrupt or duplicate-sequence rows are `UNREADABLE` with neither digests nor principal. Retired TOML files are ignored and retained. |
| `PreviewConfigRollback` | Outside-v1 read-only rollback plan for a retained payload (`rbgp config diff --history N`). Requires index 1 or higher and the same source-provenance checks as rollback. Returns the unchanged redacted `ConfigTransactionPlanResponse`; missing, metadata-only, unreadable, and source-mismatched rows fail without mutation. Available at `sensitive_read` tier. |
| `RollbackConfigTransaction` | Restore a provenance-verified payload through the same transaction executor as apply — same plan/impact classification and receipts (`rbgp config rollback N`). Metadata-only rows return `FAILED_PRECONDITION` before payload/source access, planning, confirm authority, or mutation; index zero remains `INVALID_ARGUMENT`. Unreadable rows and provenance mismatches fail closed before planning or mutation. |

`GetLastSighupReload` returns `record` fields. `applied_total` and
`unapplied_total` count every applied and unapplied effect. `applied` and
`unapplied` carry at most 32 effects each, and `applied_omitted` and
`unapplied_omitted` count the entries left out. Regenerate clients from the
current proto to use these total-field names; `rbgp --json config last-reload`
keeps its previous count-key names.

**Error answers.** The transaction methods carry a reason from the
[table above](#error-taxonomy). `DiffRuntimeConfig`, `GetEffectiveConfig` and the
status and history reads return a code and message only. Besides
[those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `INVALID_ARGUMENT` | diff | The candidate does not load. |
| `INVALID_ARGUMENT` `CONFIG_INVALID_REQUEST` | plan, apply | Both reject an invalid candidate or request. Only apply requires a nonempty `expected_runtime_snapshot_token` and checks confirmation settings. |
| `FAILED_PRECONDITION` `CONFIG_REPLAN_REQUIRED` | plan, apply | The running configuration or the plan changed since the token was issued. Read it again and plan again. |
| `FAILED_PRECONDITION` `CONFIG_TRANSACTION_PENDING` | apply, confirm, abort, rollback | Another confirmed transaction waits or is being applied. For rollback, this check precedes reading history or source files. |
| `FAILED_PRECONDITION` `CONFIG_NO_PENDING_TRANSACTION` | confirm, abort | Nothing waits. `GetConfigTransactionStatus` says how the last one ended. |
| `FAILED_PRECONDITION` `CONFIG_OPERATOR_REQUIRED` | apply, confirm, abort, rollback | The daemon cannot make this change in its present state. The message names what to fix. |
| `UNAVAILABLE` `CONFIG_RETRY_LATER` | plan, apply, confirm, abort, rollback | The peer manager, the RIB or the persistence queue was busy, or the daemon is stopping. Retry. |
| `DEADLINE_EXCEEDED` `CONFIG_RETRY_LATER` | unary plan | The peer manager did not answer within 30 minutes. Planning changes nothing. |
| `DEADLINE_EXCEEDED` `CONFIG_RETRY_LATER` | unary apply, confirm, abort, rollback | The operation waited 10 minutes for the configuration coordinator. It never acquired ownership or started the change. |
| `DEADLINE_EXCEEDED` or `INTERNAL` `CONFIG_OUTCOME_UNKNOWN` | `StreamApplyConfigTransaction` | The daemon had already taken the plan token, and the apply can still commit. Read the status first. |
| `RESOURCE_EXHAUSTED` `CONFIG_RETRY_LATER` | streamed plan and apply | Another operator uses the slot. Retry. |
| `RESOURCE_EXHAUSTED` `CONFIG_INVALID_REQUEST` | streamed plan and apply | A chunk is over 1 MiB or the candidate over 384 MiB. |
| `INTERNAL` `CONFIG_OPERATOR_REQUIRED` | plan, apply, confirm, abort, rollback | The daemon log has the fault. After a failed abort, the status is `ABORT_FAILED`; the candidate stays live unless a rollback fence requires supervised recovery (the status's human advice says which). |

**Lost reply:** check running state before retrying. For a confirmed change,
also check `GetConfigTransactionStatus`. It is not a receipt for ordinary
applies or every past ID.

- **Apply:** the token checks state, not whether the call ran. While the
  change remains, the stale token fails with `FAILED_PRECONDITION`. A fresh
  plan with no effective change returns `NOOP`. Rollback can restore the
  token, so retrying can reapply the change.
- **Confirm or abort:** with nothing pending, both return `FAILED_PRECONDITION`.
  Use a fresh `confirm_id` per deployment so a delayed call cannot settle a
  later change.
- **Rollback:** a successful write can move the history indexes. Find the target
  entry again before each rollback.

After a restart, `GetConfigTransactionStatus` starts at `NONE` with an empty
`confirm_id` whether the daemon confirmed the change or reverted it at boot.
Plan the original candidate again with `PlanConfigTransaction`. `NOOP` means
no change is needed now, not that your confirmation succeeded. Another writer
could have set the same values. `COMMITTABLE` can include unrelated edits
you would undo. Compare the fields you manage in `GetEffectiveConfig`
(secrets are redacted), resolve conflicts and plan against current state
before applying again.

Rollback preview is an as-of plan: it reserves neither a history index nor a
future commit. It captures the bounded retained envelope under the existing
config coordinator, then releases it before external-source loading or planner
actor waits. At planner entry, a nonblocking coordinator check rejects an
unsettled baseline with retryable `UNAVAILABLE`; it releases the permit before
RIB waits. It uses the existing config planning budgets: up to ten minutes
for coordinator acquisition within the thirty-minute operation deadline.
Cancellation ends the read request; it creates no mutation owner, confirm
authority, history row, or recovery journal. An older server returns
`UNIMPLEMENTED`, with no fallback to a mutation RPC.

`ConfigHistoryEntry.principal` is the authenticated caller of the transaction
or other saved change that produced the row. An empty string means boot, SIGHUP
or automatic rollback. Absence means the caller was not recorded, as in rows of
older versions, or the row is unreadable.
`rbgp --json config history` preserves those as `""` and `null`, respectively.
A manual rollback or abort records its caller, not the author of the restored
config. Confirmation alone does not create a row.

History recording is best effort after an accepted durable config. Up to and
including 10 MiB of normalized TOML qualifies for a payload, subject to the
16 MiB serialized source manifest limit and the 32 MiB limit on the complete
JSON row. If either limit is exceeded, recording fails. Larger TOML snapshots
retain only a canonical metadata envelope of at most 64 KiB, including a redacted summary of
at most 4 KiB. Neither normalized TOML nor the external-source roster is retained
in metadata-only rows. All versions share one newest-first, twenty-row sequence. Listing rejects
a twenty-first recognized final before decoding any row (`INTERNAL`, storage
unavailable or unsafe); rollback maps the same unsafe roster to
`FAILED_PRECONDITION`. Hashes identify accepted history; they cannot recover
omitted bytes or authorize use of commit-confirm cleanup residue.

For a supported transaction with an independent mutation, the plan carries one canonical committed candidate
through token, runtime stage, persistence, and accepted history. It may materialize omitted RFC 8212 presence
(epoch-1 omission as epoch 1 plus explicit `false`; epoch-2 omission as epoch 2 plus explicit `true`)
without changing effective policy. Changing only the spelling of that RFC 8212
pair at the same effective values is `NOOP`. Changing the effective posture
is rejected before mutation. Other settings can change inheritance: setting
`hold_time = 90` on a neighbor that inherits 90 from its group counts as a
neighbor edit. FIB transactions stage the full tables-plus-posture snapshot;
determinate failures attempt to restore both. Lost persistence acknowledgement remains ambiguous after attempted restore; rollback or post-durable finalization failure is also ambiguous.

Index 0 is not necessarily the running or currently persisted config. Payload rows
hash the accepted external-source identity, but do not archive the
`.rpol` or dataset bytes. Rollback performs one detached load and requires the
normalized TOML, complete manifest, and source digest to match exactly.

`DiffRuntimeConfigResponse` contains boolean summary fields, a
plain-text `human_text` rendering, and `diff_json` using the
`rustbgpd --diff --json` schema. `diff_json` is unversioned and explicitly
unstable; automation should read the boolean summary fields. Secret-bearing fields such as
neighbor `md5_password` and `tcp_ao.key` material are redacted in renderings.
The corresponding `grpc_authz` request summaries never log `candidate_toml`
content; they record only redacted metadata such as request body size and token
presence.

`DiffRuntimeConfig` compares the candidate's compiled dataset entries with
those in use, even if the TOML is identical. `diff_json.policy_files.datasets`
lists each difference as `{name, path, added, removed}`. Counts exclude
duplicates and comments. A range counts as one record, not one per ASN.
Adding or removing a binding counts all its records. A path change alone
does not change the entries. `policy_files.rpol_files` names the configured
top-level files for changed `.rpol` graphs, including edits to imports.
`.rpol` sets and other definitions are local to their compilation unit (a
configured file plus its imports), so a configured `.rpol` file whose module
graph defines no named policy and that is imported by no other file has no
effect on routing, and a content-only edit to it is not compared.
These details remain visible when SIGHUP would refuse the combination.
The diff does not list dataset record values. `token_certificate_and_key_files`
says `"not compared"`: validation can read these files, but the diff does not
compare their contents.

These flags classify the candidate against the running config. They do not
check whether a confirmed transaction currently blocks SIGHUP.

| `DiffRuntimeConfigResponse` field | When true |
|---|---|
| `has_reload_applied_changes` | At least one change would apply on reload. False for a rejected route; `sighup_reload` in `diff_json` has the reason. No reload is performed by the diff. |
| `has_restart_required_changes` | At least one classified change needs a daemon restart; other changes in the same diff may be reloadable. |
| `has_actionable_changes` | Either the reload-applied or restart-required flag is true, or SIGHUP would refuse the candidate. This does not mean a config transaction can commit the candidate. |
| `has_informational_changes` | A transaction plan makes the RFC 8212 `config_epoch` and `ebgp_requires_policy` settings explicit without changing their effective values. Always false for `DiffRuntimeConfig` itself. |
| `has_any_changes` | The underlying runtime diff has a reload-applied, restart-required or informational change, or SIGHUP would refuse the candidate. This is not a comparison of TOML bytes and does not count a file-only transaction edit; a content-only edit to a compiled dataset or `.rpol` file counts for `DiffRuntimeConfig`. |

`rbgp config plan` and `apply` stream candidates by default. Plan prints
its ephemeral plan token, when there is one, as part of the `next:` apply
command, and emits a JSON string or `null`;
Apply accepts `--plan-token`, or obtains one by streaming a fresh plan for the
same candidate and expected runtime snapshot. Plan and automatically planned
Apply receive one unary compatibility attempt only when the streaming call
returns the generated missing-method fingerprint (`UNIMPLEMENTED` with empty
message and details). Explicit `--plan-token` Apply fails closed instead,
because the unary RPC cannot preserve the reviewed candidate binding.
Before that fallback, a fully encoded request above the 4,194,304-byte unary
limit fails locally without a unary RPC or secret-bearing diagnostic. The
proto and unary server behavior are unchanged. Both streaming methods use
metadata version 1, which
must appear first and once, followed by zero or more non-empty chunks no larger
than 1 MiB, then one end frame carrying the exact aggregate length and raw
32-byte SHA-256, immediately followed by EOF. Aggregate input is capped at
384 MiB, idle input at 60 seconds, and the whole admission through planner
reply at 30 minutes. One stream is active process-wide across all listeners.
When it is busy, exactly one operator Plan or Apply may wait without preemption
under that request's original 30-minute deadline. A second waiter returns
`RESOURCE_EXHAUSTED`; this is one bounded waiter, not a general queue. The listener must authenticate clients (mTLS, bearer token, or the
owner-only UDS identity).
The daemon opens an owner-only spool file, immediately unlinks it and syncs
the spool directory before accepting any candidate bytes. A crash before the
sync can leave an empty owner-only stub, never candidate bytes at a pathname.
An unlink or directory sync failure rejects the request before ingress.
A `COMMITTABLE` streamed plan additionally carries `plan_token`, a UUIDv4
bound in memory to the runtime token, candidate digest, and length for 30
minutes. At most 256 bindings are live; a new binding evicts the oldest.
`NOOP`,
`REJECTED`, and failed plans never issue one. Streamed Apply
validates all framing and Apply metadata before atomically consuming the exact
token/runtime/digest/length binding. A mismatch preserves the token; an
expired, evicted, or successfully consumed token requires a new plan. After
consume, client cancellation or deadline never cancels the existing
state-changing apply future or restores the token.

`ConfigTransactionPlanResponse` wraps the same redacted diff with:

- `runtime_snapshot_token`: an optimistic-concurrency token for the live runtime
  snapshot used during planning, and for the accepted config file if that has an
  edit that does not run, for example one that waits for a restart. It is an
  opaque, process-local change detector, not a cryptographic commitment or
  authorization credential; re-plan after a daemon restart.
- `supported_sections`: sections the v1 transaction model can commit
  (`[[fib_tables]]`, `[[dynamic_neighbors]]`, static neighbor add/delete/modify,
  [`[[bfd_profiles]]`](reload-matrix.md#bfd_profiles) alone (add profiles or
  edit or remove unused ones),
  static and interface-only neighbor edits
  [together with peer groups, policy and `[[networks]]`](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction),
  catalog-only `[policy]` / `[peer_groups]` changes with no effective impact on
  static neighbors or dynamic ranges, pure live policy-chain impact for
  static neighbors or accepted dynamic peers, and peer-group/session
  reshape impact — static members and live dynamic sessions, and
  `[policy.explain]` / `[policy.reject_retention]`, which apply at each
  neighbor's next session and combine with every family except `[[fib_tables]]`
  and `[[bfd_profiles]]`).
  If the candidate equals the running config but the config file does not, for
  example because an edit there waits for a restart, each difference is listed
  as `config file only: drop <section>`; the commit writes the file and changes
  nothing else.
- `unsupported_sections`: hot-reloadable sections v1 refuses until an atomic
  executor exists. Edits to an existing dynamic range's `peer_group` or
  `remote_asn` report `effective neighbor inheritance impact`. An MD5 or GTSM change that the
  running listener must follow, including a static neighbor added or removed
  with either, reports `listener MD5/GTSM authentication (apply
  via SIGHUP reload)`. A static neighbor added at the address of a dynamic peer
  that an operator disabled reports that peer; enable it first.
- `restart_required_sections`: sections that still require daemon restart.
  For `[global]`, `[rpki]`, `[bmp]` and `[mrt]`, the section token is
  followed by the qualified names of changed fields. Values and redaction
  rules are described in the [reload matrix](reload-matrix.md).

`redacted_diff.reload_applied.effective_neighbor_impact[]` includes a
machine-readable `kind`: `policy_chain` for a pure resolved import/export chain
move that the live-policy executor can commit, or `session_reshape` when
inherited peer-group/session state changes — committed by the session reshape
executor (static members reconfigured in place; live dynamic sessions
gracefully reset post-persist).

The planner is intentionally stricter than SIGHUP: "reload-applied" does not
mean "transaction-committable" unless the section appears in
`supported_sections`. Check the plan status for the whole candidate.
For [changes of neighbors, peer groups and policy](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction),
the plan lists each section and `ApplyConfigTransaction` commits them together.
Other combinations return `REJECTED` without mutation. Later versions may
support more of them. Plan against the daemon that will apply the change.

Native plan/apply/rollback admit a full-snapshot family with external
`.rpol` main/import files or `[policy.datasets]` snapshots declared only when
the planner's fresh capture of those files is byte-identical to the accepted
snapshot's recorded identity (ADR-0130) — the bytes are not covered by the
transaction token and cannot be rolled back atomically with the TOML, so any
drift rejects the transaction without mutation. Deploy changed TOML, `.rpol`
graphs, and dataset snapshots together, then send SIGHUP. gNMI Set never
verifies external inputs: a gNMI full-snapshot candidate remains rejected
whenever they are present. A true no-op remains `NOOP`, but an apply
with a `confirm_id` needs the accepted files even then, and otherwise returns
`FAILED_PRECONDITION`. A pure `[[fib_tables]]` transaction with unchanged
external inputs remains committable because that executor substitutes only the
targeted table set rather than adopting the full candidate config.
`diff_json.reload_applied.datasets_changed` reports only dataset binding/path edits.
`diff_json.summary.declared_datasets_count` and
`diff_json.reload_applied.declared_datasets_count` report how many datasets
the candidate declares. Plans and rollback previews do not report entry counts.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d @ localhost:50051 rustbgpd.v1.ConfigService/DiffRuntimeConfig <<'JSON'
{
  "candidate_toml": "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n"
}
JSON
```

Plan a transaction without mutation:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d @ localhost:50051 rustbgpd.v1.ConfigService/PlanConfigTransaction <<'JSON'
{
  "candidate_toml": "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n"
}
JSON
```

For a `COMMITTABLE` plan, copy `runtime_snapshot_token` to the required
`expected_runtime_snapshot_token` on apply. The daemon re-plans under the
shared runtime-config coordinator before committing. A stale token fails
without mutation. `client_request_id` does not deduplicate calls. The unary
apply audit summary can show that ID and `confirm_id`; it records only the
presence of `comment`. Keep secrets out of the IDs.

An empty `confirm_id` requests an ordinary commit. For commit-confirmed:

- Supply a nonblank ID of at most 128 characters without control characters.
  Use it verbatim with `ConfirmConfigTransaction` to keep the change or
  `AbortConfigTransaction` to roll back immediately.
- With an ID, zero or omitted `confirm_timeout_seconds` means 600 seconds.
  A positive timeout without an ID or any timeout above 86400 seconds
  returns `INVALID_ARGUMENT`.
- If another persisted change [gets its turn](operations.md#when-config-changes-overlap)
  while confirmation is pending, it fails with `FAILED_PRECONDITION`.

A pending transaction is checked first: `RollbackConfigTransaction` refuses
with `CONFIG_TRANSACTION_PENDING` before it reads history or source files, so
that refusal wins over any error those reads would return.

If the timer expires first, the daemon re-applies the
pre-commit runtime snapshot through the same transaction executor and persists
the rollback. The confirm window is durable. Before commit, the v3 writer
publishes the exact accepted normalized prior to
`<runtime_state_dir>/commit-confirm-v3-prior.toml`, its provenance and
file-identity metadata to `commit-confirm-v3-metadata.json`, then the sole boot
authority to `<absolute lexical config path>.commit-confirm-locator.json`.
`<runtime_state_dir>` and the directory of the config file must belong to the
daemon's user and not be group- or world-writable. If the config path is a
symbolic link, this also holds for the directory of its target. Otherwise a
confirmed apply returns `FAILED_PRECONDITION`, names the directory, its mode
and its owner, and changes nothing.
Startup checks that locator before candidate contents and verifies the complete
chain before restoring; unsafe, torn, or mismatched state fails closed.
Confirm and successful rollback become terminal only after locator unlink and
parent-directory `fsync`. Subsequent verified exact metadata/raw cleanup and
pending-directory `fsync` are warning-only; locator-free residue cannot re-arm
the transaction.
Production reads and writes v3 authority only. A v2 locator or locator-free
v1/v2 journal makes v0.65.0 and every later release refuse untouched. Recover
with rustbgpd v0.64.0, or delete only after proving it terminal and intended.
Status reports pending/terminal state.
A failed abort/auto-revert rollback is not terminal: the transaction stays
pending with an `ABORT_FAILED`/`AUTO_REVERT_FAILED` status and the mutation
fence stays closed. Neither status tells you which config runs. The daemon
can restore the prior config but fail to durably remove the journal locator.
A failed abort leaves the original timer armed. Automatic
rollback can still revert the candidate at that deadline without a retry.
Check `human_text`: if recovery is required, neither abort nor confirm can
succeed. Otherwise you can retry the abort, confirm the candidate or restart
to boot-revert. A gNMI `CommitSetRollbackDuration` re-arms the automatic
rollback: status returns to `PENDING` at the new deadline, and a retry that
fails again reports the failed status again.

If a dynamic neighbor connects at a deleted static neighbor's address, the
latest drain, disable or enable you apply there also takes effect when a
rollback restores the static neighbor. An explicit enable clears its saved
prefix-limit and session-crash holds. If a failed rollback lifts a prefix-limit
stop, a later breach counts as a new stop when you retry the rollback.
A disable that returns `NOT_FOUND` does not affect a neighbor that connects
later at the same address.

A rollback that moves import policy restores the prior chains rather than
applying them as a new edit, so a peer that lost Route Refresh inside the
confirm window does not block it: that one session is reset (Cease/Administrative
Reset) once the prior chain is installed, and the peer resends its routes under
it. The rollback still succeeds, and the abort's `human_text` and the status
record name each reset peer. A restore that fails partway is never undone back
to the candidate; it fences the daemon for supervised recovery (exit 70, then a
boot revert from the retained journal). The machine status may still show
`ABORT_FAILED` or `AUTO_REVERT_FAILED` while that fence is active; its human
advice says recovery is required and that retrying or confirming will not help.

Abort and timer rollback do not depend on the runtime snapshot token. The
token is a Plan→Apply change detector for callers: it covers the runtime config
and the global RIB's live update-group membership. A change in that
membership invalidates it; a VRF session flap alone does not. A caller's
Plan, Apply, or `RollbackConfigTransaction` holding the older
token still fails with `FAILED_PRECONDITION` and must re-plan. A SIGHUP that
accepts an edit into the file changes it too, even if the edit waits for a
restart, because the apply would remove an edit that the plan did not name. A
comment or another spelling of the same settings does not. If an abort or timer
rollback puts such an edit back into the file, plan again: the token that it
returns does not cover the edit and is refused. The rollback of a
pending confirmed transaction instead restores the prior snapshot the
transaction recorded, under the runtime-config coordinator and behind the
mutation fence, whatever sessions did during the window. It depends on what
any apply depends on: the peer manager and config persistence being available,
and the prior snapshot still planning as committable.

V3 commit-confirm caps the current accepted normalized prior at 384 MiB. An
oversized prior makes Apply return `FAILED_PRECONDITION`, including actual and
limit byte counts, before authority publication or peer, persistence, and
runtime mutation. Ordinary unconfirmed Apply remains available.

`GetConfigTransactionStatus` (and the apply response) carries a
`ConfigTransactionConfirmation`:

| Field | Type | Meaning |
|-------|------|---------|
| `status` | `ConfigTransactionConfirmationStatus` | Lifecycle state (see below). |
| `confirm_id` | string | The operator-supplied handle for the transaction. |
| `timeout_seconds` | uint32 | Effective confirm timeout applied (echoed). |
| `deadline_unix_seconds` | uint64 | Wall-clock estimate of the auto-revert deadline at commit, retained in the last terminal lifecycle record. A clock step does not update this field or change the running monotonic timer. Pre-commit durable authority carries a separate informational deadline derived at publication because boot recovery is unconditional. |
| `committed_sections` | repeated string | Sections the confirmed apply committed. |
| `runtime_snapshot_token` | string | Post-commit token for the pending change. |
| `human_text` | string | Redacted human-readable summary. |

`ConfigTransactionConfirmationStatus` values:

| Value | Meaning |
|-------|---------|
| `..._UNSPECIFIED` | Default zero value; not emitted in normal responses. |
| `..._NONE` | No confirmed transaction is currently tracked. With a non-empty `confirm_id`, the last one failed and the daemon is about to restart; do not start another change. |
| `..._PENDING` | Applying, awaiting confirmation, or waiting for rollback after expiry. Check the ID and deadline before confirming. |
| `..._CONFIRMED` | Made permanent by `ConfirmConfigTransaction`. |
| `..._ABORTED` | Rolled back by `AbortConfigTransaction`. |
| `..._AUTO_REVERTED` | Timer expired; the pre-commit snapshot was re-applied. |
| `..._AUTO_REVERT_FAILED` | The timer expired but rollback did not finish. Check `human_text` for retry or recovery instructions. |
| `..._ABORT_FAILED` | The requested abort did not finish. Check `human_text` before retrying or confirming. Neither works if recovery is required. |

(Each value is prefixed `CONFIG_TRANSACTION_CONFIRMATION_STATUS_` in the proto.)

While apply is in progress, `confirm_id` is present, `timeout_seconds` and
`deadline_unix_seconds` are zero, and `committed_sections` and
`runtime_snapshot_token` are empty. Poll again. Confirm only your own change
after commit and before the deadline. If rollback is still waiting for the
runtime-config coordinator ten minutes after expiry, `human_text` reports
the missed deadline and the wait.

Confirmed lifecycle transitions are also exposed through the bounded Prometheus
counter `bgp_config_transaction_lifecycle_total{operation, outcome}`:
`confirm` and `boot_revert` (reversion at startup) count only `success`.
`abort` and `auto_revert` count `success` and rollback `failure`. This is
not a count of failed RPCs. Labels exclude `confirm_id`, candidate TOML,
peers and error strings.

The following apply examples are alternatives. Each candidate replaces the
whole document. Keep the rest of your configuration, including the listener
you are using, and plan each candidate separately.

Apply a pure full-set `[[fib_tables]]` transaction:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d @ localhost:50051 rustbgpd.v1.ConfigService/ApplyConfigTransaction <<'JSON'
{
  "candidate_toml": "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n\n[[fib_tables]]\nname = \"edge\"\ntable_id = 1000\nmetric = 200\n",
  "expected_runtime_snapshot_token": "<runtime-snapshot-token-from-plan>",
  "client_request_id": "deploy-2026-06-03-001",
  "comment": "roll edge FIB table definition"
}
JSON
```

Apply a pure static-neighbor modify transaction:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d @ localhost:50051 rustbgpd.v1.ConfigService/ApplyConfigTransaction <<'JSON'
{
  "candidate_toml": "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n\n[[neighbors]]\naddress = \"192.0.2.10\"\nremote_asn = 65010\nhold_time = 45\n",
  "expected_runtime_snapshot_token": "<runtime-snapshot-token-from-plan>",
  "client_request_id": "deploy-2026-06-03-002",
  "comment": "adjust neighbor hold timer"
}
JSON
```

Apply a transaction with a confirm timer:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d @ localhost:50051 rustbgpd.v1.ConfigService/ApplyConfigTransaction <<'JSON'
{
  "candidate_toml": "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n\n[[neighbors]]\naddress = \"192.0.2.10\"\nremote_asn = 65010\nhold_time = 45\n",
  "expected_runtime_snapshot_token": "<runtime-snapshot-token-from-plan>",
  "client_request_id": "deploy-2026-06-03-003",
  "comment": "safe neighbor timer deploy",
  "confirm_id": "deploy-2026-06-03-003",
  "confirm_timeout_seconds": 120
}
JSON
```

Inspect and confirm the pending transaction:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{}' localhost:50051 rustbgpd.v1.ConfigService/GetConfigTransactionStatus

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"confirm_id":"deploy-2026-06-03-003"}' \
  localhost:50051 rustbgpd.v1.ConfigService/ConfirmConfigTransaction
```

Abort instead of waiting for the timer:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"confirm_id":"deploy-2026-06-03-003"}' \
  localhost:50051 rustbgpd.v1.ConfigService/AbortConfigTransaction
```

The transaction executors share the same coordinator and persistence ordering
as the targeted runtime CRUD paths: re-plan under the runtime snapshot token,
durably stage the exact accepted candidate next to the config file, stage the
live config snapshot, apply the live runtime change, publish the staged
candidate with an acknowledgement, roll back on a publication failure, and
only then release the coordinator lock. A stage the persister refuses — an
unwritable or read-only config directory, a full filesystem, or a candidate
the daemon cannot derive from its accepted config — fails the transaction with
`FAILED_PRECONDITION` before any session, catalog, or policy state changes; a
rename that fails after the stage is compensated and carries the
fully-compensated marker described under the
[error taxonomy](#error-taxonomy) when the runtime change reached a peer or
the kernel; an ambiguous publication or lost acknowledgement fences the daemon.
The caller gets no status for that call: it sees its own deadline, or a closed
connection when the daemon exits. The daemon then exits for supervised restart (see
[the settlement watchdog](../how-to/settlement-watchdog.md)). After the restart,
plan again and compare the live config before re-issuing the change; the
mutation may already have applied
([ADR-0127](../adr/0127-config-transaction-settlement-watchdog.md)). FIB
transactions still require the FIB
reconciler to already be running, so adding the first `[[fib_tables]]` entry to
a daemon that started without any tables requires a restart.

Dynamic-neighbor transactions replace the complete `[[dynamic_neighbors]]` set
from the candidate TOML. Static-neighbor transactions support add/delete/modify:
a modify applies
[some fields in place](reload-matrix.md#neighbor-fields-that-keep-the-session)
and rebuilds the session for any other, then rolls back on apply or persistence
failure. A plan that rebuilds a session lists `effective neighbor session
reshape` in `supported_sections`.

Neighbor edits can go together with peer-group and policy edits; see
[Neighbors, groups and policy in one transaction](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction).

Policies and peer groups can share one catalog-only transaction, along with
`neighbor_sets` and global named policy-chain assignments. These are full-snapshot commits:
the daemon updates the live runtime config snapshot and persists the accepted
TOML, but does not run `SetPolicy` / `SetPeerGroup` live mutation commands.

Policy/neighbor-set/peer-group/global-chain transactions that move an existing
static neighbor's or accepted dynamic peer's resolved import/export
`PolicyChain` are also committable when the impact is purely a chain move. The
executor stages the candidate on disk and the snapshot, re-applies the resolved
chains to affected live sessions, captures prior chains for rollback, publishes
the staged candidate with an acknowledgement, and restores both live policy
chains and the snapshot on a publication failure. Dynamic peers
are selected by the canonical `[[dynamic_neighbors]]` range that accepted them,
not by a public API field. Re-evaluating already-received routes under a new
import chain requires Route Refresh, so every impacted Established peer must
have negotiated the Route Refresh capability; otherwise the apply is rejected
and rolled back without committing the candidate.

Peer-group/session reshape transactions commit peer-group field edits that
rebuild existing sessions. The
executor stages the candidate on disk and the snapshot, reconfigures affected
static peers with the same delete/re-add semantics as SIGHUP, captures prior
peer configs for rollback, publishes the staged candidate with an
acknowledgement, and restores both live peers and the snapshot on a publication
failure. Live dynamic sessions covered by an affected
`[[dynamic_neighbors]]` range cannot be delete/re-added (they exist only
because the remote dialed in), so after a successful persist the executor
gracefully resets them with a Cease NOTIFICATION carrying an RFC 9003 shutdown
communication; each remote's reconnect is re-accepted under the committed
config, and the `dynamic_neighbor_limit` slot accounting stays owned by the
normal session-idle reaping. The dynamic reset is post-persist and best-effort
by contract: a failed transaction never flaps a dynamic peer, and a session
that could not be signaled keeps its running config until it reconnects
(reported in the apply response, never silently swallowed). A member that no
configured range would accept into its group again is left up on its running
config; the response counts these members and names up to ten, unless no range
uses the group any more
([which members are reset](reload-matrix.md#which-dynamic-members-are-reset)).
Changing `peer_group` or `remote_asn` on an existing range edits the
`[[dynamic_neighbors]]` record itself, outside the reshape family (ADR-0086).
Use SIGHUP for these edits.

CLI equivalent:

```bash
# Diff exits 1 for changes. Plan exits 2 for a committable candidate.
rbgp config diff /tmp/new-config.toml || [ "$?" -eq 1 ] || exit 1
rbgp --json config diff /tmp/new-config.toml || [ "$?" -eq 1 ] || exit 1
plan_rc=0
plan=$(rbgp --json config plan /tmp/new-config.toml) || plan_rc=$?
[ "$plan_rc" -eq 2 ] || exit 1
RUNTIME_SNAPSHOT_TOKEN=$(jq -er 'select(.status == "committable")
  | .runtime_snapshot_token | strings | select(length > 0)' <<<"$plan") || exit 1
PLAN_TOKEN=$(jq -er '.plan_token | strings | select(length > 0)' <<<"$plan") || exit 1
# For an ordinary commit instead, omit the confirmation options below.
rbgp config apply /tmp/new-config.toml \
  --expected-runtime-snapshot-token "$RUNTIME_SNAPSHOT_TOKEN" \
  --plan-token "$PLAN_TOKEN" \
  --client-request-id deploy-2026-06-03-003 \
  --confirm-id deploy-2026-06-03-003 \
  --confirm-timeout 120
rbgp config status
# After checking the pending ID and the result, choose one:
rbgp config confirm deploy-2026-06-03-003
# Or: rbgp config abort deploy-2026-06-03-003
```

---

## NeighborService

Peer lifecycle management. Supports static peers from config and dynamic peers
added at runtime. There is no `UpdateNeighbor` RPC. Change a neighbor's
settings, such as `description`, `hold_time` or `families`, with
`ConfigService.ApplyConfigTransaction`; the plan says how many sessions will
reset. The peer group has its own call, `PeerGroupService.SetNeighborPeerGroup`,
and so have the policy chains, `PolicyService.SetNeighborImportChain` and
`SetNeighborExportChain`.

**Error answers.** Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `ALREADY_EXISTS` | `AddNeighbor`, `AddDynamicNeighbor` | The neighbor or range is there, perhaps with other settings. |
| `FAILED_PRECONDITION` | `AddNeighbor`, `DeleteNeighbor`, `AddDynamicNeighbor`, `DeleteDynamicNeighbor` | The change needs a reload or restart, for example a listener password. The message says which. |
| `FAILED_PRECONDITION` | `DeleteNeighbor` | A dynamic peer. Delete its range instead. |
| `FAILED_PRECONDITION` | `EnableNeighbor` | No range admits the dynamic peer any more, or route-flap dampening has no room for it. |
| `FAILED_PRECONDITION` | `ResetNeighbor` | The neighbor is disabled. |
| `FAILED_PRECONDITION` | `SoftResetIn` | The session is not Established, Route Refresh is not negotiated, a named family was not negotiated, or the session ended before anything was sent. Nothing was sent. |
| `FAILED_PRECONDITION` | `RefreshOutbound` | The peer has no active outbound RIB registration. Nothing was sent. |
| `FAILED_PRECONDITION` | `ReplayOutbound` | The session is not Established, negotiated no family or a non-unicast family, has a duplicate managed peer IP address, or its configuration has no collector monitoring `rib_out_post`. Nothing was sent. |
| `FAILED_PRECONDITION` | session actions, single-peer `SetGracefulShutdown`, `GetNeighborState` with comparison | An interface-only neighbor has no bound address yet. A plain state read and deletion by interface still work. |
| `UNAVAILABLE` | `EnableNeighbor`, `ResetNeighbor` | The command queue closed or did not accept the command within 500 ms. An enable can also be waiting for a dampening stop. The session was not started or reset. Retry. The message says if a reset closed a pending inbound connection. |
| `UNAVAILABLE` | `SetGracefulShutdown` | The setting is stored, but one or more target sessions did not take it, for example because they were busy for 500 ms. Repeating the call is safe. Without a repeat they use the setting from their next session on. |
| `UNAVAILABLE` | `AddNeighbor` | The RIB was too busy for the neighbor's conditional advertisements. Nothing changed. Retry. |
| `UNAVAILABLE` | `RefreshOutbound` | The RIB did not answer within 5 seconds or its dispatch failed. A refresh can have started; repeating it is safe. |
| `UNAVAILABLE` | `ReplayOutbound` | Another replay is active, the RIB or BMP manager is unavailable, no eligible connected `rib_out_post` collector exists, a session close or full queue preempts scheduling, or the RIB refuses the replay. Also when the replay is not scheduled within 5 seconds; the collector's view may then be empty. Repeat the replay until it succeeds. |
| `DEADLINE_EXCEEDED` | `DisableNeighbor` | With trailer `rustbgpd-neighbor-outcome: disabled`, the neighbor is disabled and its stop is queued. Do not repeat. |
| `DEADLINE_EXCEEDED` | `SoftResetIn` | The refresh may have been sent. Repeating it is safe. |
| `INTERNAL` | `DisableNeighbor` | The neighbor is disabled; its session had already ended. |
| `INTERNAL` | `SoftResetIn` | A later family failed after an earlier one was sent. |

`ListNeighbors` reports missing RIB counters in `rib_status`, not as an error.

**Repeating a call:**

- `AddNeighbor` and `AddDynamicNeighbor` return `ALREADY_EXISTS`;
  `DeleteNeighbor` and `DeleteDynamicNeighbor` return `NOT_FOUND`.
- `DisableNeighbor` and `EnableNeighbor` return `OK` and publish another
  `PeerDisabled` or `PeerEnabled` event. Enabling an Established neighbor
  leaves its session up. A dynamic peer still admitted by a range can be
  enabled. A live session can survive the enable; once the daemon retires
  the member, another enable returns `NOT_FOUND` until it reconnects.
  A member still present but no longer admitted returns `FAILED_PRECONDITION`.
- `ResetNeighbor` resets the session again, and returns `FAILED_PRECONDITION`
  for a disabled neighbor.
- `SetGracefulShutdown` returns `OK` and sends the neighbor's routes again.

| RPC | Description |
|-----|-------------|
| `AddNeighbor` | Add a peer dynamically through the presence-aware intent (starts session immediately); waits for the atomic config-file update; a persistence refusal before the peer change leaves no runtime change, while a final publication failure after the peer change ends without a gRPC status (the daemon fences and exits 70; the runtime change remains until restart, and the config file may hold either the prior or new state depending on how far the write got). Refused with `FAILED_PRECONDITION` naming the covering range when the address falls in a `[[dynamic_neighbors]]` range whose peer group applies `md5_password` or `ttl_security` on the startup-pinned BGP listener (add via the config file and SIGHUP instead). A neighbor's conditional advertisements are installed before its session starts; when the RIB is too busy to accept that request within 5 seconds the add returns `UNAVAILABLE` with nothing changed, and can be retried |
| `DeleteNeighbor` | Remove a peer with its settings, outbound maxima included, and tear down its session (Cease / Peer De-configured, inside a Cease / Hard Reset when the peer negotiated RFC 8538 Notification GR); waits for the atomic config-file update; a persistence refusal before teardown leaves the peer running, while a final publication failure after teardown ends without a gRPC status (the daemon fences and exits 70; the peer stays deleted at runtime, while the config file may hold either the prior entry or the deletion depending on how far the write got) |
| `ListNeighbors` | List peers with session state and counters; supports optional keyset pagination via `page_size` (0 = full list; values above 1000 clamp, and responses trim to ~3 MiB while keeping at least one row) and signed `page_token` / `next_page_token` + `total_count` in canonical IP/interface order (`page_token` with `page_size = 0`, malformed, or foreign tokens return `INVALID_ARGUMENT`). Keyset paging has no snapshot generation or `ABORTED` path: stable keys appear once, while a row whose key changes mid-walk (such as an unnumbered neighbor that binds) can be missed. Check `rib_status` on each page, including the last ([Partial neighbor listing](#partial-neighbor-listing)) |
| `GetNeighborState` | Get detailed state for a single peer |
| `EnableNeighbor` | Remove the administrative hold. Success does not imply that BGP has established or that BFD permits a start yet. |
| `DisableNeighbor` | Administratively disable a peer (sends NOTIFICATION: Cease / Administrative Shutdown, inside a Cease / Hard Reset when the peer negotiated RFC 8538 Notification GR). `DEADLINE_EXCEEDED` with `peer <addr> is disabled, but its session has not taken the stop yet` means the peer is disabled and its session is still up: the session's command queue was full for 500 ms. The daemon marks this error with `rustbgpd-neighbor-outcome: disabled`. With that marker, `rbgp` reports the late stop without saying the outcome is unknown. The stop stays queued and ends the session once the session takes it, so there is no need to repeat the call. `GetNeighborState` shows when the state leaves `Established`. An `EnableNeighbor` sent meanwhile takes effect after the stop. `INTERNAL` with `peer <addr> is disabled, but its session had already ended` means the peer is disabled, its session task was already gone, and `PeerDisabled` was still published |
| `SoftResetIn` | Request inbound route refresh (RFC 2918/7313) for one or more families. A peer that cannot refresh (not Established, Route Refresh not negotiated, or a family the request names was not negotiated) or a session that exited or closed its writer before anything was sent returns `FAILED_PRECONDITION`; a request that timed out or lost its reply returns `DEADLINE_EXCEEDED` (the refresh may or may not have been sent, and repeating it is safe); an unknown peer is `NOT_FOUND`; a bad family name is `INVALID_ARGUMENT`; a closed peer-manager channel is `UNAVAILABLE`; other failures stay `INTERNAL`. With several families, a later refusal after an earlier family was accepted is `INTERNAL`, because delivery cannot be excluded. |
| `RefreshOutbound` | Re-emit one peer's current exportable outbound inventory across all negotiated families, without resetting the session |
| `ReplayOutbound` | Schedule one Established peer's negotiated IPv4/IPv6 unicast replay with terminal UPDATE EoRs; outside the v1 contract |
| `ResetNeighbor` | Administratively reset one enabled peer's session (Cease/Administrative Reset with an optional shutdown communication); any pending inbound collision connection is withdrawn before the primary reset command and is not restored if that command fails |
| `AddDynamicNeighbor` | Add a `[[dynamic_neighbors]]` prefix range at runtime; persists the accepted change atomically before returning; a persistence refusal before the runtime change leaves no range, while a final publication failure after the runtime change ends without a gRPC status (fenced, exit 70; the range remains live until restart) |
| `DeleteDynamicNeighbor` | Remove a dynamic-neighbor range at runtime (stops future accepts; established peers drain on Idle; disabled members are released); waits for the atomic config-file update; a persistence refusal before the runtime change leaves the range, while a final publication failure after removal ends without a gRPC status (fenced, exit 70; the range stays removed and countdowns stay cleared until restart) |
| `ListDynamicNeighbors` | List configured dynamic-neighbor ranges (prefix, peer group, remote ASN, description) ordered by prefix; supports optional keyset pagination via `page_size` (0 = full list; values above 1000 clamp, trimmed to ~3 MiB) and signed `page_token` / `next_page_token` + `total_count` |
| `SetGracefulShutdown` | Set `enabled = true` to attach the RFC 8326 `GRACEFUL_SHUTDOWN` community to outbound updates for one peer. Set `enabled = false` to clear it (`rbgp gshut --neighbor 192.0.2.2 --clear`). The request applies to all peers only when both `address` and `interface` are empty. Returns `OK` once the live sessions accept the toggle; a session busy for 500 ms leaves the setting stored and returns `UNAVAILABLE`. The background refresher submits one request at a time and waits for up to eight replays concurrently. |

For `ListNeighbors`, `ListDynamicNeighbors` and `ListPeerGroups`, a zero
`page_size` requires an empty token and returns the full list with
`total_count = 0`. With paging, `total_count` counts the full view at that
read, not just the page. A token over 4096 bytes or from another list is
`INVALID_ARGUMENT`. Dynamic ranges sort by prefix string, not numeric IP.

`ListNeighbors` and `GetNeighborState` expose `stale=true` when a peer's
session-state observation is unavailable. The row remains in the inventory;
its placeholder `Idle` state is not evidence that the session is down.
Check `stale` before interpreting `state`. An observed `Idle` with
`stale=false` is a different result.

A `ListNeighbors` read that a configuration transaction admits while it waits
does not hold that transaction. Manager-owned fields (configuration, transport
settings, installed-policy RFC 8212 status, max-prefix latch) are captured when
the read is admitted. Every session's state query is queued at the same
instant, so each session field is observed before that session runs any later
configuration command; counters can still advance in the meantime. The
response can therefore arrive after the transaction, and after
`config reload complete`, while describing the configuration at admission. A
session that does not answer within its query bound is reported `stale=true`.
See the [ADR-0132 amendment](../adr/0132-operator-read-path.md#amendment-2026-10-10-reads-overlapping-reload-completion).

### Partial neighbor listing

`ListNeighbors` and `GetNeighborState` return the managed session even if the RIB
takes more than two seconds to answer or its channel closes. The limit includes
queue admission and the reply. A peer-manager failure or an inconsistent RIB
reply still fails the RPC. Without a managed session, the daemon needs the RIB
to find a retained peer. A comparison requires an actual RIB answer too.

Check `NeighborState.rib_status` before using RIB data:

| Status (without `NEIGHBOR_RIB_STATUS_`) | Meaning |
|---|---|
| `AVAILABLE` | The RIB answered. `prefixes_sent` is present, including a measured zero. |
| `TIMEOUT` | The summary deadline expired on this page or earlier in the walk. |
| `UNAVAILABLE` | The RIB channel closed or the reply was dropped. |
| `UNBOUND` | This interface-only neighbor has no RIB identity yet. |
| `UNSPECIFIED` | Old daemon: a missing sent count meant zero on bound peers. |

When the RIB observation is missing, `prefixes_sent` is absent. Ignore defaults for
`prefixes_sent_pending`, `update_group`, `effective_distribution_mode`,
`selection_deferral`, `outbound_prefix_limits`, resync and retention. The session's
`stale` flag and received counts are independent of the RIB read.

Check `ListNeighborsResponse.rib_status` even on an empty page. On `TIMEOUT` or
`UNAVAILABLE` the page and its `total_count` exclude peers known only through
retained routes. The signed continuation skips further RIB waits. Earlier
observations stay valid. Start a fresh list to retry the complete inventory.

### Dynamic neighbor identity

`AddDynamicNeighbor` requires `range` with a CIDR `prefix` and an existing
`peer_group`. `DeleteDynamicNeighbor` takes the range prefix, not a member
address. A nonzero `range.remote_asn` requires an exact match. For RR or ORR
clients, set it to the local ASN. Zero or omission rejects the range.
For other groups, zero (the default) admits any ASN except that a group with `route_server_client`
or `as_override` enabled, `role`, `next_hop_ownership`, `remove_private_as` or `local_asn` excludes
the local ASN. An empty description means no description.

`ListNeighbors` and `GetNeighborState` set `is_dynamic` and, for a dynamic
peer, include `accepted_dynamic_range` with the canonical prefix and peer group
captured when the connection was accepted. This is session provenance, not a
query against the current matcher: deleting or editing that range does not
rewrite the answer for an already-live session. The nested message is absent
for static peers and from older daemons.

### Remote ASN mode and the session ASN

`NeighborConfig.remote_asn_mode` carries how `remote_asn` matches the ASN in
the peer's OPEN, as the configuration's `remote_asn = <number>`,
`"external"` or `"internal"` does:

| Mode | Meaning | `remote_asn` |
|------|---------|--------------|
| `REMOTE_ASN_MODE_UNSPECIFIED` | `NUMERIC`, the behavior before the field existed | the configured ASN, non-zero |
| `REMOTE_ASN_MODE_NUMERIC` | the peer must send exactly `remote_asn` | the configured ASN, non-zero |
| `REMOTE_ASN_MODE_EXTERNAL` | any ASN except the local one; an iBGP OPEN is refused | `0` |
| `REMOTE_ASN_MODE_INTERNAL` | the local ASN | `0` |

- On `AddNeighbor`, `EXTERNAL` or `INTERNAL` with a non-zero `remote_asn` is
  `INVALID_ARGUMENT`. `remote_asn = 0` is rejected only for `NUMERIC` and
  `UNSPECIFIED`, and an unknown mode is rejected.
- `ListNeighbors` and `GetNeighborState` return the configured mode with
  `remote_asn = 0` for a non-numeric mode, so the configured intent round-trips
  and is never replaced by a resolved or negotiated number. `EXTERNAL` is not
  the dynamic-neighbor wildcard.
- The ASN the peer actually sent (the four-octet AS capability when present)
  is session state: `NegotiatedSessionState.remote_asn`, present while the
  session is Established.

### Administrative state

`NeighborState.admin_state` says whether the daemon is holding a neighbor down
and which owner did:

- `ENABLED`: not held down; the session connects or accepts as configured.
- `OPERATOR_DISABLED`: a runtime `DisableNeighbor` (`rbgp neighbor <addr>
  disable`). `EnableNeighbor` clears it. `state` can still be `Established`
  while a busy session has yet to take the stop.
- `CONFIG_ADMIN_DOWN`: the neighbor's configured `admin_down`.
- `MAX_PREFIX_LATCHED`: a max-prefix shutdown latch. `EnableNeighbor`, or the
  single automatic attempt that `max_prefix_restart_seconds` arms, clears it.
  An explicit disable keeps the latch.
- `SESSION_CRASH_LATCHED`: the neighbor's session task crashed three times
  within ten minutes and the daemon latched it down. Only `EnableNeighbor`
  clears it; an explicit disable, a reconfigure and an armed max-prefix
  restart keep it. While it holds, a max-prefix latch on the same neighbor
  reports `max_prefix_action` `shutdown` and no restart countdown, since its
  expiry cannot restart the neighbor.
- `UNSPECIFIED`: an older daemon that does not report it, or a retention-only
  row, which has no neighbor to hold.

When more than one owner holds a neighbor, `admin_state` names the first of
`SESSION_CRASH_LATCHED`, `MAX_PREFIX_LATCHED`, `CONFIG_ADMIN_DOWN` and
`OPERATOR_DISABLED`. A latch outranks the others because its message is the
reported `last_error`, and the crash latch outranks the max-prefix latch
because a max-prefix restart cannot lift it. A configured `admin_down`
outranks a later operator disable.

A held-down neighbor settles to `state` `IDLE` and is not trying to connect.
Disabling a session sends a Cease without replacing `last_error`, so for
`OPERATOR_DISABLED` and `CONFIG_ADMIN_DOWN` that field is the failure from
before the hold, not its cause. For the two latches it is the latch message:
the max-prefix breach, or the crash with its time and the recovery command.
`bgp_peer_admin_enabled` carries the same enabled or held-down state, without
the owner; `bgp_max_prefix_latched` and `bgp_session_crash_latched` separate
the two latches.

### Interface-only neighbors

An interface-only neighbor
([ADR-0142](../adr/0142-interface-only-unnumbered-neighbors.md)) is reported
with an empty `NeighborConfig.address` and its `interface`:

- `NeighborState.learned_peer_address` is the IPv6 link-local address bound to
  it, without a scope, and is empty until an address is bound.
- `NeighborState.discovery_state` is `INTERFACE_MISSING`, `LINK_DOWN`,
  `AWAITING_DISCOVERY` or `BOUND`, and `UNSPECIFIED` for every other neighbor.
- `ListNeighbors` lists a neighbor with no bound address after the addressed
  rows, ordered by interface. Session and RIB gauges are absent while unbound;
  previously accumulated per-neighbor lifetime totals are retained.
- A selector with an empty address and an `interface` selects that interface's
  interface-only neighbor. So does `fe80::x%swp1` (or `fe80::x` with
  `interface` `swp1`) for any link-local `x`, bound or not, because the
  interface owns at most one neighbor; a neighbor whose address and interface
  match the selector exactly is still selected first. A bare link-local
  selector stays `INVALID_ARGUMENT`. `GetNeighborState` answers for it bound
  or not.
  Actions that need a session (enable, disable, reset, soft reset, refresh,
  replay) and a single-neighbor `SetGracefulShutdown` return
  `FAILED_PRECONDITION` until an address is bound; the all-peers
  `SetGracefulShutdown` form (both address and interface empty) does not.
  `SetGracefulShutdown` applies to every peer only when both the address and
  the interface are empty; an interface alone selects that interface's
  neighbor like any other action.
- Once a dynamic neighbor leaves the peer list, clearing `SetGracefulShutdown`
  by address returns `NOT_FOUND`. If the daemon retained the setting for
  reconnect, an all-peers clear (`enabled = false`, no address or interface)
  clears it **for every peer**. A dynamic neighbor with no retained setting
  reconnects without graceful shutdown.
- Peer-scoped RIB and explain requests take the learned address with its
  scope, `fe80::2%swp1`, not the interface alone. gNMI lists an
  interface-only neighbor once it has a learned address.

`AddNeighbor` and `DeleteNeighbor` add and delete interface-only neighbors at
runtime, with the same effect as a SIGHUP reload of the stanza (see the
[reload matrix](reload-matrix.md#interface-only-neighbors)):

- `AddNeighbor` with an empty `NeighborConfig.address` and an `interface`
  adds an interface-only neighbor, including `remote_asn_mode` `EXTERNAL` or
  `INTERNAL`. Discovery starts on the interface and a peer is created once an
  address is learned. An interface that already has one returns
  `ALREADY_EXISTS`.
- The first interface-only neighbor needs `CAP_NET_RAW` and the link monitor.
  Without them `AddNeighbor` returns `FAILED_PRECONDITION`, naming the cause,
  with nothing changed. A static link-local `AddNeighbor` at an
  interface-only neighbor's learned endpoint, its address on the same
  interface, bound or still reserved, returns `ALREADY_EXISTS`. One at that
  address on another interface returns `FAILED_PRECONDITION` with
  `bmp_identity_conflict`, naming the interface, while a BMP collector
  refuses identity conflicts, or naming the address-keyed feature that
  cannot be shared (see
  [same address on two links](configuration.md#interface-only-neighbors)).
- `DeleteNeighbor` with an empty address and an `interface` deletes that
  interface's interface-only neighbor, bound or not: its session ends, its
  routes are purged, and the learned address it held or reserved is released.
  An interface with none returns `NOT_FOUND`. Deleting its bound peer by
  address returns `FAILED_PRECONDITION`, naming the interface selector.
- A `SetPeerGroup` edit that changes an interface-only member's session
  settings rebinds that member, as a reload does; members whose settings do
  not change keep their sessions.
- `SetNeighborPeerGroup` and `ClearNeighborPeerGroup` take an `interface`
  field. With an empty address it selects that interface's interface-only
  neighbor, which rebinds under its new group; with a link-local address it
  is the address's scope, as for `DeleteNeighbor`.

### Add a neighbor

`AddNeighborRequest.intent` is field 2 and carries an inner `NeighborConfig`
plus a required `google.protobuf.FieldMask override_mask`. Field 1 and the
name `config` are reserved. A missing intent, inner config, or mask returns
`INVALID_ARGUMENT` before persistence or runtime mutation; custom clients
must migrate the former top-level `config` object under `intent` and send a
mask naming each selected supported override (empty only when none are selected).

The bundled `rbgp neighbor ADDRESS add` command always sends `intent` with a present
mask, even when no overrides are selected. It does not retry another payload.
The daemon dials TCP port 179 unless `remote_port` names another.

On create, zero `hold_time` inherits the group setting (default 90 seconds);
a nonzero value must be 3–65535. Omit `local_address` to inherit any
peer-group `local_address` (when set, it must be a usable unicast IP matching
the neighbor's address family and is refused for link-local or unnumbered
neighbors; reads report the effective configured or inherited `local_address`,
distinct from `NegotiatedSessionState.local_address` which reports the live
socket address). Omit `local_asn` to inherit any peer-group `local_asn`
(eBGP-only, nonzero, and distinct from `[global].asn` and `remote_asn`; reads
report the effective configured or inherited `local_asn` when overridden). Omit
`local_asn_mode` to inherit any peer-group `local_asn_mode` or default to
`"replace"` (`"replace"`, `"keep-global"`, or `"prepend-both"`; only valid
together with `local_asn`; `route_server_client` allows only `"replace"`; reads
report the effective mode whenever `local_asn` is set). `allow_own_as` accepts
a received path that holds our own AS up to that many times (0 to 10; 0 refuses
the loop). `as_override` puts our AS in place of the neighbor's in exported
paths (eBGP only). `remote_port` selects the TCP port to dial (1 to 65535;
default 179), `passive` never dials and only accepts the neighbor's connection,
and `connect_retry_time` is the seconds before dialing again (1 to 300; default
5), doubled on repeated failures. Omit any of these fields to inherit the peer
group's value; reads show the value in effect and omit a default (0, false, 179,
false and 5) that the neighbor does not write itself. Omit `min_hold_time` and
`send_hold_time` to inherit. An explicit `min_hold_time` must be 3–65535 seconds and no
greater than the effective hold time, which must be nonzero. It rules out
a peer proposal of zero. `send_hold_time` defaults to the greater of
480 seconds and twice the effective hold time. Zero disables it; any other
value must exceed the effective hold time. Empty `remove_private_as` and
`role` inherit on create and mean disabled on read. The removal modes are
`remove`, `all` and `replace`.

On create, an absent or zero `NeighborConfig.max_prefixes` inherits the
peer-group limit. On read, check field presence: absent means unlimited,
and zero allows no accepted prefixes before `max_prefix_action` applies.
Older daemons omit both zero and unlimited. On those daemons, check for an
`aggregate` row in `inbound_prefix_limits` on a fresh session; a stale or
older response without rows cannot distinguish the two.

The create override mask has a closed top-level path set:
`families`, `required_families`, `route_server_client`, `per_client_best`,
`strict_role`, `add_path_receive`, `add_path_send`, `add_path_send_max`,
`paths_limit_receive_max`, and `discard_path_attributes`. Wildcards,
nested, duplicate, unknown, or partial
Add-Path paths are rejected. The four Add-Path paths are one atomic block.
Masked booleans preserve explicit `false`; masked family lists replace
inherited lists and must be non-empty. Of these ten fields, one that is not in
the mask must keep its protobuf default. All other `NeighborConfig` fields,
such as `address`, `remote_asn`, `hold_time` or `max_prefixes`, are set in
`intent.config` and are not allowed in the mask. Omit
`discard_path_attributes` to inherit; mask it to replace the list or clear it
with an empty list.

CLI positive/negative pairs are mutually exclusive:
`--[no-]route-server-client`, `--[no-]per-client-best`, and
`--[no-]strict-role`. Any Add-Path option selects the quartet; explicit numeric
zero remains an override, and `--no-add-path` emits the all-disabled tuple.
Effective inherited prerequisites are validated by the server.

Unmasked fields stay absent in the persisted neighbor and inherit through the
normal config resolver. This includes peer-group TTL security, Graceful
Restart, route-reflector mode, prefix ORF, IPv6-only behavior, policies, and
the complete Add-Path block. With no group and no family override, IPv4
neighbors resolve to IPv4 unicast while IPv6 neighbors resolve to IPv4 and
IPv6 unicast.

`NeighborConfig.required_families` must be a subset of `families`; otherwise
`AddNeighbor` returns `INVALID_ARGUMENT`. Only an unmasked empty list inherits a peer-group
list; when both are empty, partial negotiation is preserved.
`NeighborState.config.required_families` reports the effective inherited list.
Both fields accept the same canonical labels as the configuration file:
`ipv4_unicast`, `ipv6_unicast`, `ipv4_flowspec`, `ipv6_flowspec`,
`l2vpn_evpn`, `linkstate`, `linkstate_vpn`, `l3vpn_ipv4_unicast`,
`l3vpn_ipv6_unicast`, `ipv4_labeled_unicast`, `ipv6_labeled_unicast`, `rtc`,
`l3vpn_ipv4_flowspec`, and `l3vpn_ipv6_flowspec`. Read responses return those
same labels; the `bgpls` spellings remain metric labels rather than
configuration aliases.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"intent": {"config": {"address": "10.0.0.2", "remote_asn": 65002, "description": "peer-2"}, "overrideMask": {"paths": []}}}' \
  localhost:50051 rustbgpd.v1.NeighborService/AddNeighbor
```

For an IPv6 link-local / unnumbered peer, include `interface` in
`NeighborConfig`. Follow-up operations that address a scoped peer use the same
`address` + `interface` pair, or the scoped `fe80::5054:ff:fe00:1%eth1` form in `address`;
a bare link-local address is refused (see
[scoped neighbor identity](#scoped-neighbor-identity)).

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"intent": {"config": {"address": "fe80::5054:ff:fe00:1", "interface": "eth1", "remote_asn": 65101}, "overrideMask": {"paths": []}}}' \
  localhost:50051 rustbgpd.v1.NeighborService/AddNeighbor
```

### List all neighbors

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.NeighborService/ListNeighbors
```

### Get a single neighbor's state

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.NeighborService/GetNeighborState
```

### Disable a neighbor

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2", "reason": "maintenance"}' \
  localhost:50051 rustbgpd.v1.NeighborService/DisableNeighbor
```

### Enable a neighbor

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.NeighborService/EnableNeighbor
```

### Reset a neighbor's session

```bash
rbgp neighbor 10.0.0.2 reset --reason "maintenance"

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2", "reason": "maintenance"}' \
  localhost:50051 rustbgpd.v1.NeighborService/ResetNeighbor
```

`ResetNeighbor` is the one-shot session bounce (`bgpctl neighbor <peer>
clear`, `clear bgp <peer>`): the session sends Cease / Administrative Reset
(RFC 4486 subcode 4) carrying `reason` as an RFC 9003 shutdown communication
(deliberately capped at 128 bytes for interoperability, truncating at a UTF-8
boundary like `DisableNeighbor`) and closes the TCP connection. The peer's
enable/disable state is untouched, so no
`EnableNeighbor` follow-up is needed. A static active-open peer reconnects on
its normal schedule; if it is already Idle, reset clears any NOTIFICATION
backoff and starts the connection immediately. An accepted dynamic peer follows
the normal Idle reap path and must dial in again; its next inbound connection
is resolved from the current dynamic-range configuration. Scoped link-local
peers pass `interface` as for the sibling RPCs.

- Unknown peers return `NOT_FOUND`; administratively disabled peers return
  `FAILED_PRECONDITION` (enable the peer instead of resetting it).
- A pending inbound collision connection is withdrawn before the primary reset
  command is sent; a failed primary command does not restore it.
- A session that is not `Established` is still accepted: `Connect`/`Active`
  drop back to `Idle` without a NOTIFICATION and follow the static or dynamic
  lifecycle above. For an enabled static peer already in `Idle`, reset clears
  the NOTIFICATION reconnect backoff and starts a connection immediately; no
  teardown event or session-down sample is emitted because no session exists.
- When the peer negotiated RFC 8538 Notification Graceful Restart, the reset
  is sent as Cease / Hard Reset wrapping the Administrative Reset and its
  communication, so neither side retains stale routes across the bounce. A
  Cease / Out of Resources raised while the reset drains queued output is
  wrapped in the Hard Reset the same way.
- Routes still retained under graceful restart or LLGR from an earlier
  session loss are purged when the reset finds the session `Idle`,
  `Connect`, `Active`, `OpenSent` or `OpenConfirm`.
- An Established active-primary teardown increments
  `bgp_session_down_total{reason="local_notification"}`. Pre-established
  resets do not create an Established-session down sample.
- If the writer accepts the NOTIFICATION, `EventService` reports its encoded
  form: code 6/subcode 4 normally, or code 6/subcode 9 when Notification GR wraps the
  Administrative Reset as a Hard Reset. The decoded inner communication is
  still exposed as `shutdown_reason`; no new event type is introduced.

### Delete a neighbor

For a static neighbor using `md5_password`, `tcp_ao`, `ttl_security`, or
`tcp_mss`, follow [Remove a peer](operations.md#remove-a-peer) instead. `DeleteNeighbor`
cannot change those listener settings.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.NeighborService/DeleteNeighbor
```

### Trigger SoftResetIn

```bash
# Refresh all configured families (empty families list)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.NeighborService/SoftResetIn

# Refresh only IPv4 unicast
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2", "families": ["ipv4_unicast"]}' \
  localhost:50051 rustbgpd.v1.NeighborService/SoftResetIn
```

### Refresh one peer's outbound routes

```bash
rbgp neighbor 10.0.0.2 refresh-out

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.NeighborService/RefreshOutbound
```

`scheduled: true` means the RIB accepted the refresh pass. For a peer with
Enhanced Route Refresh, and for an eligible
[unicast group member](rib-lifecycle.md#receiver-falls-behind) without it, the
RIB replies when it schedules the resend. A peer with Enhanced Route Refresh
gets its routes between refresh markers and drops the routes that were not
sent again ([details](operations.md#refresh-outbound-re-send-a-peers-adj-rib-out)).
Success does not confirm
that the resend finished, the writer drained or the peer received it.
Unknown peers return `NOT_FOUND`; managed peers without an active outbound RIB
registration return `FAILED_PRECONDITION`.

RIB queue admission and acknowledgement share a five-second budget. Readiness
and operator reads remain admitted during that wait. A read already in
progress finishes under its own deadline before the scheduling call returns;
later mutations stay queued until both settle. A refresh whose five-second RIB
budget expires, or whose RIB dispatch fails, returns `UNAVAILABLE`. A timeout
does not prove that an admitted refresh had no effect.

This is an O(table) operation for the selected peer and can create a full-table
UPDATE burst on a production session. Serialize operational use; the API
intentionally has no all-peer or batch form.

### Replay one peer's unicast routes with terminal EoRs

```bash
rbgp neighbor 10.0.0.2 replay-out

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.NeighborService/ReplayOutbound
```

`ReplayOutbound` is an experimental, mutating RPC outside the v1 contract.
It schedules wire reannouncement of one Established peer's current exportable
IPv4/IPv6 unicast routes through the canonical export and transport paths.
Every negotiated unicast family receives a terminal UPDATE End-of-RIB (EoR),
including empty families. The request has `address` and optional `interface`;
there is no family filter or all-peer form. Existing `RefreshOutbound` behavior
is unchanged. An older daemon returns `UNIMPLEMENTED` for the new RPC.

The session must negotiate only IPv4/IPv6 unicast families, with at least one
family, and its IP address must be unique among managed peers. A single scoped
IPv6 peer is supported; repeated link-local addresses on different interfaces
are refused. These prerequisites are checked before monitoring reset or replay
traffic, because the reset clears the entire cached peer inventory.

Eligible collectors have a `monitor` list that includes `rib_out_post` and
omits `rib_in_pre` and `rib_in_post` (for example `monitor = ["rib_out_post"]`;
the default `["rib_in_pre"]` is not eligible).
Enrollment selects connected collectors without clearing their inventory.
Once the RIB accepts the replay, each still-connected enrolled collector
receives a monitoring-only Peer Down (reason 5) followed by the current Peer
Up, clearing its previous peer inventory before replay rows. The BGP session
stays established. Mixed inbound/outbound collectors are excluded because
this operation cannot rebuild their inbound inventory.

While the RIB decides, BMP copies of ordinary initial-table and peer-refresh
unicast EoRs wait with the routes. If the RIB refuses within the deadline,
collectors receive those copies in wire order and ordinary mirroring continues.
If the RIB accepts or the session loses the answer, BMP omits ordinary EoRs
for the rest of this BGP session, even for collectors excluded from enrollment.
A later refusal does not lift that restriction. Only another successful replay
can mark completion until the peer reconnects. BGP EoRs still go to the peer.

The response contains only `scheduled`. A true value confirms admission for
scheduling; it does not confirm completion, collector receipt, or remote BGP
processing. Terminal BMP EoRs mark replay completion only after the session
writer completes the preceding replay bytes and terminal wire EoRs. A caller
disconnecting after scheduling does not cancel traffic already admitted.

While scheduling waits, readiness and operator reads remain admitted. If the
five-second scheduling budget expires or its caller disconnects, an already
admitted read finishes under its own deadline before the peer manager moves
on to later mutations. These reads report live state; a session that cannot
answer still has the read's normal timeout and failure behavior. Other
commands that reach the session while scheduling waits are queued and run
after it. A stop, BFD-down or other session close, or more than a few queued
commands, ends the replay with `UNAVAILABLE` so they run at once;
retry the replay.

Unknown peers return `NOT_FOUND`. Replay requires an Established session
with a unique managed peer IP address, at least one negotiated family,
only IPv4 or IPv6 unicast families, and a configured `rib_out_post`
collector. Otherwise the RPC returns `FAILED_PRECONDITION`.

`UNAVAILABLE` means another replay is active, the RIB or BMP manager is
unavailable, no eligible collector is connected, a session close or full
queue preempted scheduling, the RIB refused or could not complete the
export, or the replay was not scheduled within five seconds.

A RIB refusal, for example while an End-of-RIB is withheld or the outbound
queue is full, leaves the collector's inventory intact. The session does not
request a reset if its wait for the RIB times out. A timeout at the RPC
caller can still race an accepted reset, and a reset can fail after Peer
Down. **Repeat the replay after a timeout or an error that says the view may
be empty.** Until a replay succeeds or a new session starts, ordinary traffic
alone does not prove a complete view.

Only the BMP copies wait for the RIB's answer. After the writer sends the
replay End-of-RIBs, later BGP UPDATEs continue even if the BMP reset has
not answered. Their copies wait behind the replay's terminal BMP markers.
On refusal or timeout before reset, the collector still
sees those UPDATEs in order as live traffic, without a terminal replay EoR.
If half of the BMP event queue, which all neighbors share, is in use while a
copy waits, the session cancels the replay and releases its copies so that
other neighbors keep room.

Later writer, peer, or collector generation failures suppress terminal BMP
completion for affected streams. Absence of terminal BMP EoRs is incomplete
evidence, even if scheduling succeeded.

This operation reannounces the selected peer's table on its live BGP session.
Serialize full-table use and collect the complete BMP stream through its
terminal EoRs when using the result as replay evidence.

---

## PolicyService

Named policy definition CRUD plus global and per-neighbor chain assignment.
`ListPolicies` and `ListNeighborSets` return the full lists in name order.
`SetGlobalImportChain` and `SetGlobalExportChain` **clear** the assignment
when `policy_names` is empty or omitted. The per-neighbor setters reject
an empty list instead. `GetNeighborPolicyChains` echoes `address` as sent,
including a link-local `%interface` suffix; it has no separate scope field.
Chain changes apply immediately for future route processing. Import-policy
changes also re-evaluate Established peers through a Route Refresh after
commit, so a change is refused when an Established peer that needs one did not
negotiate Route Refresh. Use `SoftResetIn` for an independent full inbound
refresh.

**Repeating a call:** the `Set` and `Clear` RPCs return `OK` again;
`DeletePolicy` and `DeleteNeighborSet` return `NOT_FOUND`.

| RPC | Description |
|-----|-------------|
| `ListPolicies` | List named TOML policy definitions; excludes `.rpol` policies |
| `GetPolicy` | Return one named TOML policy definition; does not look up `.rpol` policies |
| `SetPolicy` | Create or replace a named policy definition (`FAILED_PRECONDITION` when the name belongs to an `.rpol` file; no change) |
| `DeletePolicy` | Delete a named policy definition (`NOT_FOUND` if absent; `FAILED_PRECONDITION` listing blocking references while referenced) |
| `ListNeighborSets` / `GetNeighborSet` | List or fetch a named neighbor set |
| `SetNeighborSet` / `DeleteNeighborSet` | Create/replace or delete a named neighbor set (`DeleteNeighborSet` returns `NOT_FOUND` if absent and `FAILED_PRECONDITION` while referenced) |
| `GetGlobalPolicyChains` | Return global import/export chain assignments |
| `SetGlobalImportChain` / `SetGlobalExportChain` | Replace the global chain assignment. Sessions positively down (Idle/Connect/Active) accept the chain for their next `PeerUp`. A changed import chain withdraws GR/LLGR-retained input at commit if the connection was already down at install or dropped with a required replay still outstanding. If that connection drops after commit with replay still outstanding, it withdraws its input on disconnect instead. See [Import replay and graceful restart](reload-matrix.md#import-replay-and-graceful-restart). An export-only change does not withdraw retained input. A session that does not answer before the change begins refuses it with `UNAVAILABLE` and no effect. If the daemon cannot prove recovery during apply, it exits 70 without a gRPC status. Only proven restoration carries the [fully-compensated marker](#error-taxonomy). IPv4/IPv6-unicast Route Refresh requires an Established session with Route Refresh negotiated. |
| `ClearGlobalImportChain` / `ClearGlobalExportChain` | Remove the global chain assignment |
| `GetNeighborPolicyChains` | Return the named chains assigned directly to one neighbor, not its effective policy |
| `SetNeighborImportChain` / `SetNeighborExportChain` | Replace one neighbor's chain assignment; the chain also replaces that neighbor's inline `import_policy` / `export_policy` in the same direction, since the two are mutually exclusive. An empty `policy_names` returns `INVALID_ARGUMENT` with no change; use `ClearNeighborImportChain` / `ClearNeighborExportChain` to remove the assignment |
| `ClearNeighborImportChain` / `ClearNeighborExportChain` | Remove one neighbor's chain assignment |
| `ExplainImportPolicy` | Explain why a prefix was permitted / denied / withdrawn / evicted / stale / not-seen on import for a given neighbor, reading the per-session import-decision cache (ADR-0073). For `.rpol` chain members the statement trace names the deciding term and carries per-term trace lines (ADR-0096). An all-path query above 4096 matches returns `RESOURCE_EXHAUSTED`; specify `path_id` for a point lookup. A bounded read timeout returns `DEADLINE_EXCEEDED`, not synthetic `NO_SESSION`. Side-effect-free; IPv4/IPv6 unicast only. `SensitiveRead` tier. |
| `ListRejectedRoutes` | List rejected inbound routes a peer's session has retained, ordered by `(afi, safi, prefix, path_id)`, each tagged with its canonical reject-reason token (`policy_reject`, `otc_route_leak`, `next_hop_ownership`, `as_path_loop`, `rr_loop`, `treat_as_withdraw`), a bounded sub-reason detail, and a best-effort attribute summary. A named `.rpol` deny identifies its deciding `policy:term`; named TOML/default denies retain policy-only detail. The enumeration complement to `ExplainImportPolicy`'s point lookup. Retention is a bounded per-peer LRU (`[policy.reject_retention]`); the response reports `retention_enabled`, `capacity`, and optional `evictions_since_reset` (absent from older daemons) so completeness is explicit. Supports optional keyset pagination via `page_size` (0 = full store; values above 1000 clamp, trimmed to ~3 MiB while keeping at least one row) and peer-bound signed `page_token` / `next_page_token` + `total_count` (`page_token` with `page_size = 0`, malformed, or cross-peer tokens return `INVALID_ARGUMENT`; a reset or replacement of the retention store returns `ABORTED` on continuation). A bounded read timeout returns `DEADLINE_EXCEEDED`, not `NOT_FOUND`. Side-effect-free; IPv4/IPv6 unicast only. CLI: `rbgp rib received <peer> --rejected`. `SensitiveRead` tier. |
| `ListPrePolicyRoutes` | List the IPv4 and IPv6 unicast routes a neighbor's session keeps under `retain_pre_policy`, as import policy is given them, each with whether import policy accepted it, and say for every family whether the list is complete. Always paged: at most 1,000 routes, trimmed to ~3 MiB. Outside the v1 inventory. `SensitiveRead` tier. See [List a peer's pre-policy routes](#list-a-peers-pre-policy-routes). |
| `TestPolicy` | Dry-run a candidate `.rpol` policy (source sent in the request, compiled before RIB access) read-only over a version-fenced walk of the retained post-policy Adj-RIB-In (import) or Loc-RIB best routes (export). Import sees routes admitted by import policy when they were received or last re-evaluated: retained Adj-RIB-In under an active GR/LLGR window, or not yet re-evaluated after an import-policy change, can hold routes the installed chain would now reject, routes a candidate would newly admit are not visible (`ListRejectedRoutes` lists recent rejections), and the candidate sees the attribute values import policy stored, not the ones the neighbor sent. `prepend as self` resolves to the daemon's ASN, and an export candidate that uses `prepend as peer` returns `INVALID_ARGUMENT`, as in `ComparePolicy`. Routes are evaluated in canonical `(prefix, peer, path_id)` order in pages capped at 1,000; family, `limit`, `show_changes`, counts, and term hits apply globally; `limit = 0` evaluates the whole walk. Candidate `datasets` carry `{name, entries}` text, with at most 16 bindings and a 4 MiB encoded-request limit; missing, duplicate, undeclared, or malformed bindings return `INVALID_ARGUMENT`. `show_rejected` returns up to 1,000 candidate rejections among retained post-policy routes, and `show_changes` up to 1,000 diffs; a larger value of either returns `INVALID_ARGUMENT`. Samples of both kinds stop where the response reaches about 3 MiB, with `samples_truncated` set; the counts stay complete. For import, `next-hop self` is the address the source neighbor's session installs, so a route that already has it is not `modified`; when that session is not Established, or did not answer in time, the address is unknown and the write counts as a change. Each listener runs at most two `TestPolicy` and `ComparePolicy` requests at once, and a request holds its slot from compile through its last evaluated page; a request past that returns `RESOURCE_EXHAUSTED`. The compile runs off the async workers under a 30 s bound, and each route page is evaluated on the blocking pool; the RIB and peer reads that set up the walk and the walk itself share a 60 s bound, after which the request returns `DEADLINE_EXCEEDED`, naming how many routes it evaluated (or the read it was waiting on), with no partial response. A page already being evaluated when the client cancels or the deadline passes (at most 1,000 routes) finishes before its slot frees. A conservative mutation of the selected Received/Best table returns `ABORTED` with no partial response: retry the whole RPC from the beginning. Paging-generation exhaustion or an unavailable RIB backend returns `UNAVAILABLE`. No route, session, or counter impact; IPv4/IPv6 unicast (ADR-0096). CLI: `rbgp policy test`. `SensitiveRead` tier. |
| `ComparePolicy` | Compare a candidate `.rpol` chain with the chain installed for one peer (`peer`, required). `direction` is `export` (the default when empty) or `import`, and the response repeats it. v0.89.1 and older ignore the field and compare the export chain, so check that the response says `import`. Export walks the same version-fenced Loc-RIB best routes as `TestPolicy`. Import walks the routes the peer's session keeps under `retain_pre_policy`, rejected ones included, and returns `FAILED_PRECONDITION` with the reason and the fix when the setting is off, the session is not Established, or a requested family is not negotiated or [incomplete](#list-a-peers-pre-policy-routes); `families_without_end_of_rib` names compared families that are still being received. `policies` lists candidate policies from `rpol_source` in chain order (at most 64); with `replace_member`, the single candidate replaces that exactly named installed member and every other installed member stays in place. The installed export chain is read from the peer's live outbound registration when the walk starts; a peer without one, or a `replace_member` request for a peer with no installed chain, returns `FAILED_PRECONDITION`, and a `replace_member` that does not name exactly one installed member returns `INVALID_ARGUMENT`, as does a composed candidate chain that exceeds the configuration structural bound (`MAX_CHAIN_NODES`), whose static loops exceed `MAX_EVAL_COST`, or that references more than 16 datasets. Each member keeps its own dataset binding, so a candidate dataset that shares a name with an installed one does not replace it, and candidate members resolve `prepend as self` to the daemon's ASN. Attribute changes are compared on a canonical form: attribute and community-set order and a next-hop rewrite to the route's own next hop do not count; for import, `next-hop self` is the address the session installs. Returns both chains' member names, `routes_evaluated`, exact `newly_rejected`, `newly_accepted` and `attributes_changed` counts, and up to `max_samples` (at most 1,000) routes per class with their source neighbor (`peer` and `peer_interface`), path ID and each side's rendered attribute changes. Samples stop where the response reaches about 3 MiB, with `samples_truncated` set. Policy chains only: native egress steps (split horizon, iBGP and route-reflector rules, RS control communities, OTC, NO_EXPORT and NO_ADVERTISE, ORF, family negotiation, LLGR restrictions, and conditional advertisements) apply to neither side. `limit = 0` evaluates the whole walk. Compile diagnostics, datasets, size limit, paging, the shared admission slots, the compile and walk deadlines, `ABORTED` and `UNAVAILABLE` behave as for `TestPolicy`. No route, session, or counter impact; IPv4/IPv6 unicast only; outside the v1 inventory. CLI: `rbgp policy compare`. `SensitiveRead` tier. |
| `GetPolicyStats` | Read live per-term hit counters for installed policy chains (since chain install; direction `import`, `export`, or `both`). Each row's `policy_generation` names its counters: the install generation for import chains, the counter-instance id for export chains. Explicit-peer validation plus export, import, and dataset reads share one absolute 2 s deadline. Peer validation, import counters and dataset status come from the roster the peer manager publishes, and export counters from the roster the RIB manager publishes, not from an actor query, so success does not show that the peer manager or the RIB manager is making progress; readiness and health test that. A request that sees, after its capture, that either owner has stopped returns `UNAVAILABLE`. Reads stop on caller disconnect. By default, errors return no partial rows; unfiltered import/both requests may opt in to partial session-closure results as described below. Chainless sessions contribute no row; unknown peers return `NOT_FOUND`. Export rows derive `peer_interface` from their own chain's neighbor handle (see [scoped neighbor identity](#scoped-neighbor-identity)). CLI: `rbgp policy stats`. `SensitiveRead` tier. |
| `GetValidationPolicyPosture` | Conservatively classifies RPKI-invalid and ASPA-invalid routes as `ENFORCED`, `UNENFORCED`, `UNKNOWN`, or `NOT_APPLICABLE` for installed static/dynamic peers and one prospective row per accepted dynamic range. ASPA scopes for iBGP sessions are `NOT_APPLICABLE`, and an aggregate with no applicable scopes is `NOT_APPLICABLE`; an incomplete aggregate is never `ENFORCED`. The bounded response reports `complete` and `omitted`. This proves policy disposition only, not validator readiness, connectivity, configured intent, FIB state, or runtime enforcement. `SensitiveRead` tier; outside the narrow v1-stable surface. |
| `ListConditionalAdvertisements` | List installed conditional-advertisement definitions (ADR-0137), including those referenced by configured interface-only neighbors before binding, sorted by name. Each entry reports `advertise_if`, every condition entry (`prefix` plus optional range `ge`/`le`) with its own `state` (`present`, `absent`, or `unknown`), `present_prefix_count`, and up to eight `present_prefixes` in address order, the tracked `observed` condition and `observed_for_ms`, the `applied` gate (`pending`, `advertise`, or `suppress`), `settle_time_seconds`, `settle_pending` with `settle_remaining_ms`, `selection_deferred` (an RFC 4724 hold), and `attached_neighbors`, one row per static or bound interface-only neighbor sorted by address then interface, with a bare `peer_address` and the `peer_interface` of a link-local neighbor (empty for a numbered one). Unbound interface-only neighbors contribute no attachment row. Attachments retained during neighbor teardown may remain visible; internal retiring copies are omitted. The superseded `attached_peers` field 11 is reserved. One RIB read, bounded by a 2 s deadline covering admission and reply (`DEADLINE_EXCEEDED`); it has no priority over route work. Side-effect-free: it reports the tracker's recorded verdicts and evaluates no policy. CLI: `rbgp policy conditional-advertisements`. `SensitiveRead` tier; alpha, outside the v1-stable surface. |

**Error answers.** Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `INVALID_ARGUMENT` | chain changes | The compiled chain exceeds 1,000,000 IR nodes or 1,000,000 static loop steps, pins more than 16 dataset slots per evaluation, or can prepend more than 255 ASNs to one route. |
| `INVALID_ARGUMENT` | `TestPolicy`, `ComparePolicy` | The candidate parses but does not compile. A parse error is a successful answer with `compiled = false`. |
| `NOT_FOUND` | changes | The change names a policy, neighbor set, peer group or neighbor that does not exist. |
| `NOT_FOUND` | `ListRejectedRoutes`, `ListPrePolicyRoutes` | The neighbor has no session task to answer the query. |
| `FAILED_PRECONDITION` | `DeletePolicy`, `DeleteNeighborSet` | The object is in use. The message lists where. |
| `FAILED_PRECONDITION` | `SetPolicy` | The name belongs to an `.rpol` file. Edit that file. `GetPolicy` and `DeletePolicy` return `NOT_FOUND` for a file-only name. |
| `FAILED_PRECONDITION`, message `policy_preflight_rejected` | changes | An Established neighbor did not negotiate Route Refresh, which the change needs. Nothing changed, and a retry does not help. The daemon log names the neighbor. |
| `FAILED_PRECONDITION`, message `policy_state_non_established` | changes | The change gives a neighbor its first import policy or takes the last one away, and the neighbor is down while the RIB keeps its stale routes from a graceful restart. Nothing changed. Wait until they expire or the neighbor is back. |
| `UNAVAILABLE`, message `policy_preflight_busy`, `policy_rib_apply_rejected`, `policy_state_session_gone`, `policy_state_retry_exhausted` or `policy_state_rib_query_failed` | changes | A session or the RIB was busy, or a session still waits for the neighbor's End-of-RIB. Nothing changed. Retry. |
| `INTERNAL`, a `policy_*` message and the [fully-compensated marker](#error-taxonomy) | changes | A session or the RIB failed during the change, and everything was put back. Check the daemon log, then retry. |
| `FAILED_PRECONDITION` | `ComparePolicy` | The kept routes are not complete, or the neighbor has no installed chain. The message names the fix. |
| `RESOURCE_EXHAUSTED` | `TestPolicy`, `ComparePolicy` | Both dry-run slots are in use. Retry. |
| `RESOURCE_EXHAUSTED` | `ExplainImportPolicy` | More than 4,096 paths match. Name a `path_id`. |
| `ABORTED` `WALK_INVALIDATED` | `TestPolicy`, `ComparePolicy`, `ListRejectedRoutes`, `ListPrePolicyRoutes` | The routes or the session changed. Start again. |
| `DEADLINE_EXCEEDED` | `TestPolicy`, `ComparePolicy` | The compile took over 30 seconds or the walk over 60. Set a limit or a filter. |
| `DEADLINE_EXCEEDED` | `ExplainImportPolicy`, `ListRejectedRoutes`, `GetPolicyStats` | A session did not answer in time. Retry. |
| `UNAVAILABLE` | `GetPolicyStats` | A session ended during the read. Retry. |

`TestPolicy` requires `direction` (`import` or `export`), the `.rpol` text
in `rpol_source` and a `policy` name or parameterized call from that source.
Empty direction is `INVALID_ARGUMENT`. An optional `peer` restricts import
rows or supplies the export destination context. Omit `afi_safi` for both
unicast families. Zero `limit` walks all matching routes; zero
`show_changes` or `show_rejected` requests no samples of that kind. Each
sample limit is at most 1,000. Supply at most 16 candidate datasets.

Import rows use the selected session's actual installed counters, labels and
generation. Numeric fields are sampled during collection; neither a row nor
the fleet response is one atomic snapshot, and derived ratios are not exact
instantaneous fractions. Import error count and error detail are acquired
together. A session that has not initialized its observation remains pending
within the deadline; by default a closed session or invalid counter state
returns `UNAVAILABLE`, without partial rows. The roster names the sessions as
of the peer manager's last completed operation: while an operation that replaces or
removes many peers (a reload, a configuration transaction, a peer-group
change) is in progress, a fleet read can select a session that has already
exited and return `UNAVAILABLE`. Counter availability does not establish
that the session command loop or the peer manager is responsive, or replace
the live readiness checks.
A capture result observed at or after the shared absolute deadline returns
`DEADLINE_EXCEEDED`, including an otherwise successful final dataset read. See
[ADR-0133](../adr/0133-installed-import-counter-reads.md).

For fleet reads during peer churn, set `allow_partial=true` with an empty
`peer_address` and `direction=import` or `both` (CLI:
`rbgp policy stats --direction both --allow-partial`). Only a selected import
session's closed publication may be skipped. The response's
`incomplete_peers` lists those neighbors as `peer_address` and
`peer_interface` pairs, sorted by address then interface and unique. The
interface keeps link-local neighbors that share an address on different
interfaces apart. A nonempty list means partial, including when every selected
session exited.
New or replacement sessions published after selection are not substituted.
Live chainless sessions add neither a row nor an incomplete address. Closed
selected publications are reported in `incomplete_peers` regardless
of whether their last installed policy had a chain. In `both` mode, complete
export rows precede the retained import rows. The CLI prints
`Partial import stats` and the missing neighbors; its JSON includes
`incomplete_peer_addresses`, scoped (`fe80::1%eth0`) for a link-local
neighbor, only when nonempty. The marker requires both `rbgp` and the daemon
on 0.86 or later; with mixed versions it is missing, so an incomplete result
looks complete.

Using `allow_partial` with a peer filter or the export direction (including
the empty default direction) returns `INVALID_ARGUMENT` before backend work.
Unavailable counters, stopped roster owners, export errors, dataset errors,
and the shared deadline still fail the whole RPC. A later dataset timeout
discards even successfully collected partial import and complete export rows.
The default request contract and the live-sampling semantics are unchanged.

Export rows use the counter instances the RIB manager's published roster
designates: a peer's own export chain, or the global fallback when the peer
has none. The RIB republishes after each completed operation, and a grouped
policy transition switches its whole cohort once, at its final commit, so
a read during a long RIB operation reports the live counters of the chains
installed before it. `policy_generation` on an export row is the
counter-instance id: nonzero, shared by update-group members that share
counters, and new whenever the counters restart, including at each session
registration unless the peer rejoins an update group that other members
kept; compare it only for equality. The export
capture does not wait for the RIB; it yields only while a chain's error lock
is being written.

Sessions continue to service direct transport import-counter queries and
neighbor-state queries during grouped unicast output, including waits for
shared encoded chunks. Earlier queued session commands retain their ordering
for those reads. `GetPolicyStats` bypasses that session command queue for its
import stage, and reads the peer manager's and the RIB manager's published
rosters rather than queueing on either actor
([ADR-0136](../adr/0136-owner-published-counter-reads.md)); its capture waits
still consume the shared two-second deadline.

`GetPolicyStats` adds bounded stage timing to the existing `grpc_authz`
`request_summary`: `peer_validation` (targeted requests only), `export`,
`import`, and `datasets`, in execution order. Each completed stage records
`elapsed_ms`, its remaining shared `budget_ms` at entry, cumulative
`rpc_elapsed_ms`, and the gRPC `code`. A waiting stage records `state=waiting`
so cancellation retains the active API stage. A failed stage is the
last completed entry; no later stages run. The completed `import` entry also
records `publications=read/selected` session counter publications and
`yields`, the waits its capture took: one per session publication still
Pending and one per retry of a busy counter error lock. A capture of
installed publications takes no waits. These additive diagnostic fields
do not change RPC responses or the two-second deadline. Apart from that
import detail, they identify the API wait, not its underlying actor or
session cause. `RUST_LOG=info,policy_stats=debug`
also emits structured stage-completion events; no per-peer records are emitted
for a fleet request.

The daemon installs each peer's complete effective export chain, including
global inheritance. `GetPolicyStats` and `rbgp policy stats` report those
installed peer chains; they do not include a separate `global` export row.
The protobuf's `global` owner denotes a RIB fallback chain instance, not an
aggregate of peer counters. Embedders may still install that fallback through
`RibManager::new`; the daemon does not retain a startup fallback.

`SetPolicy` replaces one policy. Send the complete ordered statement list
in `definition`; omitted statements are removed.

- Use a nonblank name without parentheses. Names such as
  `rfc8212_missing_import_policy` are reserved.
- Supply `default_action` and each statement's `action` (`permit` or `deny`).
  Omission returns `INVALID_ARGUMENT`.
- Only `permit` can set `set_local_pref`, `set_med`, `set_next_hop`,
  `set_community_add`, `set_community_remove` or `set_as_path_prepend`.
  Prepending requires a nonzero ASN and count 1–10. An explicit zero differs
  from an omitted numeric edit.

Policy statements support the same match surface as TOML config:
`prefix`, `ge`, `le`, `match_community`, `match_as_path`,
`match_neighbor_set`, `match_route_type`, `match_as_path_length_ge/le`,
`match_local_pref_ge/le`, `match_med_ge/le`, `match_next_hop`,
`match_rpki_validation`, `match_aspa_validation`, and
`match_evpn_route_type` (1–6 when present; zero is invalid).

**Policy chains, import decisions and term counts**

| Response | Field | Meaning |
|---|---|---|
| `GlobalPolicyChains` | `import_policy_names`, `export_policy_names` | Names in configured order from `[policy].import_chain` and `[policy].export_chain`, respectively. An empty list means no global named assignment in that direction. |
| `NeighborPolicyChains` | `import_policy_names`, `export_policy_names` | Names in the configured neighbor's own import and export chains, in order. Empty means no direct named assignment in that direction; inherited and inline policy are not listed. |
| `ImportExplainMatch` | `evaluated_at_unix_ns` | Wall-clock time of the cached import evaluation, in nanoseconds since the Unix epoch. `WITHDRAWN` and `STALE` retain the original time. Zero without a recorded decision or if the clock value cannot be represented. |
| `ImportExplainStatementStep` | `policy_index`, `policy_name` | Zero-based member position in the resolved import chain and its name (empty for an anonymous member). A deny stops the trace; later members have no steps. |
| `ImportExplainStatementStep` | `statement_index` | Zero-based first matching TOML statement or deciding compiled `.rpol` term (including a term that fails closed). Ignore it when `default_action` is true: zero then denotes fallthrough, not the first term. |
| `ImportExplainStatementStep` | `matched_conditions` | TOML: the matching conditions, `any` for an unconditional statement, and only the first matching alternative in a community list. `.rpol`: one `guard …` description of the deciding term, even on an evaluation error. Empty on fallthrough. |
| `ImportExplainStatementStep` | `unmatched_statements`, `unmatched_statements_omitted` | TOML statements tried before the decision that did not match, each `statement <N>: <condition> does not match route <value>` with the first failing condition and route value; capped at 32 per policy, with the second field counting the rest. Empty and zero for `.rpol` members (see `term_traces`) and when the first statement matched. |
| `ImportExplainStatementStep` | `term_traces` | Human-readable `.rpol` walk in evaluation order, normally ending each term line with `[matched]` or `[not matched]`. Internal return-flag binds are omitted; loops, bindings and errors can add detail lines. The walk stops at a decision. Export explanations bound non-deciding terms to 32 and always keep the deciding term; import explanations keep every term. Normally empty for TOML; a prepend-limit denial adds an error line for either language. |
| `ImportExplainStatementStep` | `term_traces_omitted` | Number of tried `.rpol` terms omitted from `term_traces` by the export explanation's 32-term bound; the deciding term is always retained. Zero for import explanations and TOML members. |
| `ExplainAdvertisedRouteResponse` | `statements` | Export-policy statement trace for the chain the dry run evaluated, using `ImportExplainStatementStep` fields and semantics (including `unmatched_statements`, `term_traces`, and `term_traces_omitted`). Empty when no export policy was evaluated. |
| `TestPolicyResponse` | `diagnostics` | Rendered parse report when `compiled` is false. Empty when `compiled` is true unless a dry-run context note applies (for example, a target or evaluated source neighbor whose remote AS is not known yet, so `peer.asn` is absent). |
| `TestPolicyResponse` | `term_hits` | One row per compiled candidate term in order, including zeroes. Each row counts matching guards across evaluated routes in this request, including matches that continue; it does not count live traffic or just deciding terms. An unnamed term is `term N` (zero-based within its policy). Empty when `compiled` is false or there are no terms. Compile errors in policy selection, dataset binding, semantic compilation, or attachment return `INVALID_ARGUMENT`; only `.rpol` source parse errors return `compiled=false` with diagnostics. |
| `PolicyTermStat` | `policy_index` | Zero-based position of the policy in this installed chain, shared by all its term rows. Interpret it within the chain and generation reported by `GetPolicyStats`, not as a policy ID. |
| `PolicyTermStat` | `term_index` | Zero-based position within that policy. Use it for TOML statements, whose `term` is empty. |
| `PolicyChainStats` | `eval_errors` | Routes denied because evaluation failed since chain installation. `last_error` describes the most recent failure. |

### Explain an import decision

Answer "why didn't this prefix come in?" (or "what did the chain do to it?")
from the per-session import-decision cache (ADR-0073). Side-effect-free —
no RIB touch, no counter movement. Supply `peer_address`, an explicit IPv4
or IPv6 unicast `afi_safi`, a bare IP in `prefix` and a matching
`prefix_length` (0–32 or 0–128). Omit `path_id` for all cached paths
and remembered evicted IDs; an explicit zero selects path 0.

The cache is opt-in (`[policy.explain] enabled = true`). With an Established
session and caching off, expect `CACHE_DISABLED` for both all-path and
exact-path queries. An enabled cache with no record gives `NOT_SEEN`;
no session actor gives `NO_SESSION`. These are successful RPC responses.
Older servers can return `NOT_SEEN` for an exact `path_id` with caching off.
If `cache_size` and `evictions_since_reset` are absent, do not infer from
`NOT_SEEN` alone that the session recorded decisions.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "peer_address": "10.0.0.2",
    "afi_safi": "ADDRESS_FAMILY_IPV4_UNICAST",
    "prefix": "192.0.2.0",
    "prefix_length": 24
  }' \
  localhost:50051 rustbgpd.v1.PolicyService/ExplainImportPolicy
```

Each `matches` entry carries an outcome — `PERMIT` / `DENY` / `WITHDRAWN` /
`EVICTED` / `STALE` / `NOT_SEEN` / `NO_SESSION` / `CACHE_DISABLED` — plus
decision attribution and the modifications applied. With no record, a peer
that is not Established returns `NO_SESSION`, not `NOT_SEEN`. Only a
previously permitted path becomes `WITHDRAWN`. A Deny names its
configured denying member; a Permit
after a nonempty chain uses `chain_default_permit`, while an absent or empty
chain stays inline. Compare a match's
`policy_generation` to the response's `current_policy_generation` to spot a
`STALE` decision recorded before a policy reload. When an enabled cache
answered, the response also carries `cache_size` and `evictions_since_reset`
(absent from older daemons). The count measures evictions, not distinct keys.
Once eviction history exceeds `min(4 × cache_size, 2,097,152)` keys, unknown
keys return `EVICTED` instead of `NOT_SEEN` until session reset. This does
not prove the peer advertised the path. Without `path_id`, evicted IDs can
then be missing. If no path matches, a single `EVICTED` with `path_id = 0`
stands for unknown history.

A dataset refresh can change which term matches without changing the policy
generation. When `trace_superseded_by_dataset` is true, the decision and
`matched_policy` describe the original evaluation. `statements` is empty.
The next evaluation of that path records the current dataset generations.
Older servers omit this flag.

### List a peer's rejected routes

Answer "show me everything of mine you filtered, and why" without knowing a
prefix in advance — the looking-glass filtered-route surface. Side-effect-free.
Returns `NOT_FOUND` when the peer has no session task to read from.
An idle peer with a session task can return an empty list even before the
first connection. An empty list does not prove the session is established.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"peer_address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.PolicyService/ListRejectedRoutes
```

Each retained rejection carries the prefix identity, the canonical reason
token with its bounded sub-reason detail (`policy:term` for a named `.rpol`
deciding term, otherwise the matched policy name for `policy_reject`), the
announcement's next hop, AS_PATH, communities, RPKI/ASPA
validation states, and the rejection timestamp. A rejection before policy
evaluation leaves both validation strings empty. `retention_enabled: false`
means the empty listing is a configuration fact. Present
`evictions_since_reset: 0` proves no retained row was displaced this session;
a positive count means the listing may be incomplete, while absent means the
older serving daemon cannot answer. CLI:
`rbgp rib received <peer> --rejected`.

Pages walk a live store, not a snapshot. On `ABORTED` with the reason
`WALK_INVALIDATED`, discard the earlier pages and restart without a token. A new session has its own rejections and
eviction count.

### List a peer's pre-policy routes

`ListPrePolicyRoutes` answers "what does this peer send, before my import
policy". The session keeps the routes only when `retain_pre_policy` is on for
the neighbor ([configuration](configuration.md#keep-pre-policy-routes-retain_pre_policy)), and
answers `retention_enabled: false` otherwise.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"peer_address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.PolicyService/ListPrePolicyRoutes
```

A route is shown as import policy is given it: the received attributes after
the daemon's own normalization, with the RPKI and ASPA states of now.
`accepted` is import policy's latest verdict; an accepted-prefix or path limit
can still withhold such a route. Announcements stopped before
import policy (loops, OTC, next-hop ownership, treat-as-withdraw) are not
listed; `ListRejectedRoutes` shows those.

Each entry of `families` has `complete`. An incomplete family also has a
`reason`, the `action` that completes it, and both as a sentence in `detail`:

| Reason | Meaning |
|---|---|
| `started_late` | Retention was turned on after routes may have arrived |
| `refreshing` | The peer is re-sending the family; wait |
| `sweeping` | A refresh ended and the routes the peer did not re-send are being removed; wait |
| `refresh_timed_out` | The last route refresh did not finish before its deadline |
| `limit_withheld` | A received-prefix limit, or the path limit together with one, withheld a route; raise that limit first |
| `ceiling_exceeded` | The peer sent more routes than are kept, so the family's routes were dropped |
| `graceful_restart` | The RIB still holds routes from before the peer's graceful restart; wait |

The action is `wait` where the table says so. Otherwise it is `route_refresh`
when the peer supports enhanced route refresh (RFC 7313), which marks where the
refresh ends, and `session_reset` for other peers. When retention is turned on
for a peer in graceful restart before its End-of-RIB, the family stays
incomplete until a later refresh: End-of-RIB alone does not complete it.

A complete family is incomplete again while a refresh runs, and its listing can
then still show routes the peer no longer announces. A complete family without
`end_of_rib_received` holds what has arrived so far.

A family keeps at most as many routes as its received-prefix limit, or
2,097,152 without one. With Add-Path receive the ceiling counts paths, not
prefixes: it is the received-prefix limit times `add_path.receive_max`, and
without a `receive_max` it is never below 2,097,152. For example, a
limit of 100,000 prefixes with `receive_max = 8` allows 800,000 routes, about
160 MiB. `ceiling` in the response is the number in force.

A kept route costs about 208 bytes besides its attributes, which the session
keeps once per distinct set. At 2,097,152 routes a family takes about 415 MiB per session, so set a received-prefix limit on
every neighbor that retains its input.

Pages read live state. A route that changes between two pages is listed in its
old or new form, or not at all. A page token belongs to one session: if the
session or the setting restarts between two pages, the next one returns
`ABORTED` and the listing has to start again. `rbgp rib received <peer> --pre-policy`
prints human-readable rows a page at a time. Discard them if the command
fails. `--json` waits for the walk to succeed before printing the listing.

### Create or replace a named policy

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "name": "tag-internal",
    "definition": {
      "default_action": "permit",
      "statements": [
        {
          "action": "permit",
          "prefix": "10.0.0.0/8",
          "le": 16,
          "set_community_add": ["65001:100"]
        }
      ]
    }
  }' \
  localhost:50051 rustbgpd.v1.PolicyService/SetPolicy
```

### Attach a global import chain

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"policy_names": ["reject-bogons", "tag-internal"]}' \
  localhost:50051 rustbgpd.v1.PolicyService/SetGlobalImportChain
```

### Attach a per-neighbor export chain

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2", "policy_names": ["tag-ixp"]}' \
  localhost:50051 rustbgpd.v1.PolicyService/SetNeighborExportChain
```

### Create a named neighbor set

`SetNeighborSet` replaces `addresses`, `remote_asns` and `peer_groups`.
Supply a nonblank name and at least one member in `definition`. Leaving all
three lists empty returns `INVALID_ARGUMENT`, not a deletion. If the lists
cannot represent an existing set in full, the server must refuse replacement
with `FAILED_PRECONDITION`. Wider sets require a new method.

`SetNeighborSet` returns `INVALID_ARGUMENT` for an IPv6 link-local address in
`addresses`. Use `peer_groups` or `remote_asns` instead. The rejected request
leaves the existing set unchanged.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "name": "ix-clients",
    "definition": {
      "addresses": ["10.0.0.2", "10.0.0.3"],
      "remote_asns": [65002, 65003],
      "peer_groups": ["rs-clients"]
    }
  }' \
  localhost:50051 rustbgpd.v1.PolicyService/SetNeighborSet
```

### Delete a named policy

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"name": "tag-internal"}' \
  localhost:50051 rustbgpd.v1.PolicyService/DeletePolicy
```

---

## PeerGroupService

Peer-group CRUD plus neighbor membership assignment. `SetPeerGroup` replaces
every field `PeerGroupDefinition` carries and persists back to TOML. Group
fields the definition does not carry, such as `role`, `strict_role`,
`prefix_orf_receive`, `disable_ipv4_unicast`, `link_local_next_hop`, `tcp_mss`, `bfd`,
`conditional_advertisements`, and the per-family prefix limits, are set in the configuration file and keep their
configured values. When an inherited setting changes, the
daemon recomputes effective per-neighbor config and reconciles only the peers
that reference that group. Read responses redact `md5_password` and expose
only the non-secret `md5_password_set` presence flag. `SetPeerGroup` preserves
the existing stored MD5 password when the field is omitted or set to `true`
without a new `md5_password`. Setting `md5_password_set = false` with no
`md5_password` creates a new group without a password; it can't remove the
password of an existing group. On an absent group, `md5_password_set = true`
without `md5_password` returns `NOT_FOUND`. On an existing group, any change to
`md5_password`, `ttl_security`, or `ttl_security_hops` returns
`FAILED_PRECONDITION`, even when the group has no password yet. Edit the
configuration file and send SIGHUP (or restart the
daemon) to change these fields. Use the configuration file or write-side
source of truth to inspect credential material.

`SetPeerGroup` requires a name of at most 1024 bytes and a `definition`.
Omitted group settings fall back to defaults for members without their own
overrides. Graceful restart defaults to enabled, with `gr_restart_time`
120, `gr_peer_restart_time_max` 4095, `gr_stale_routes_time` 360 and
`llgr_stale_time` 0 (seconds). `orr_vantage` accepts an IP address or
`peer_address`.

`GetPeerGroup` and `SetPeerGroup` preserve an empty `families` list. A member
without its own family list then defaults to IPv4 unicast for an IPv4 peer
address, or IPv4 and IPv6 unicast for an IPv6 peer address. The same default
applies to dynamic neighbors. To configure IPv4 unicast alone for every
member, set `families` to `["ipv4_unicast"]` explicitly.

`PeerGroupDefinition.required_families` is the raw group list returned by
peer-group CRUD. An empty neighbor list inherits it and cannot clear it; a
non-empty neighbor list overrides it. Every effective requirement must be a
subset of the member's effective configured families.

`PeerGroupDefinition` also carries `local_address`, `local_asn`,
`local_asn_mode`, `allow_own_as`, `as_override`, `remote_port`, `passive` and
`connect_retry_time`, with the same rules as on `NeighborConfig`; members that
omit a field inherit the group's value.

**Error answers.** Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `NOT_FOUND` | `SetPeerGroup`, `SetNeighborPeerGroup` | A named policy, neighbor set or peer group does not exist. Also `md5_password_set = true` without a password for a group that does not exist. |
| `FAILED_PRECONDITION` | `SetPeerGroup`, `SetNeighborPeerGroup`, `ClearNeighborPeerGroup` | The change needs a reload or restart: MD5, TTL security, TCP MSS, BFD membership or derived route reflection. |
| `FAILED_PRECONDITION` | `DeletePeerGroup` | The group is in use. The message lists where. |
| `FAILED_PRECONDITION`, `UNAVAILABLE` or `INTERNAL` with a `policy_*` message | changes | As for the [PolicyService](#policyservice) changes. |

**Repeating a call:** the `Set` and `Clear` RPCs return `OK` again;
`DeletePeerGroup` returns `NOT_FOUND`.

| RPC | Description |
|-----|-------------|
| `ListPeerGroups` | List peer-group definitions ordered by name; supports optional keyset pagination via `page_size` (0 = full list; values above 1000 clamp, trimmed to ~3 MiB while keeping at least one row) and signed `page_token` / `next_page_token` + `total_count` |
| `GetPeerGroup` | Return one peer-group definition |
| `SetPeerGroup` | Create or replace a peer-group definition |
| `DeletePeerGroup` | Delete a peer-group definition (`NOT_FOUND` if absent; `FAILED_PRECONDITION` listing blocking references while referenced by a neighbor, dynamic range, neighbor set, or FIB table allow list) |
| `SetNeighborPeerGroup` | Assign one neighbor to a peer group |
| `ClearNeighborPeerGroup` | Remove a neighbor's peer-group reference |

### Create or replace a peer group

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "name": "rs-clients",
    "definition": {
      "families": ["ipv4_unicast", "ipv6_unicast"],
      "required_families": ["ipv6_unicast"],
      "hold_time": 90,
      "route_server_client": true,
      "export_policy_chain": ["tag-ixp", "suppress-leaks"]
    }
  }' \
  localhost:50051 rustbgpd.v1.PeerGroupService/SetPeerGroup
```

### Assign a neighbor to a peer group

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address": "10.0.0.2", "peer_group": "rs-clients"}' \
  localhost:50051 rustbgpd.v1.PeerGroupService/SetNeighborPeerGroup
```

---

## RibService

Query the routing information base. Its route surface is query-only; stream live
route changes through `EventService.WatchEvents`.

| RPC | Description |
|-----|-------------|
| `ListReceivedRoutes` | Retained post-import Adj-RIB-In, including non-best paths and local injections. Import rejections do not appear here. |
| `ListBestRoutes` | Loc-RIB: best route per prefix after path selection |
| `ListAdvertisedRoutes` | Adj-RIB-Out: routes advertised to a specific peer, with their attributes before UPDATE encoding. For example, `local_pref_attr` can be present for an eBGP peer, which never receives `LOCAL_PREF`, and the local ASN is not yet prepended |
| `ExplainAdvertisedRoute` | Dry-run export decision for one prefix (or, with `rd`, one VPN identity) to one peer: the gate ladder in live evaluation order (`best_route`, split horizon, RFC 4456 reflection, family, RFC 9494 LLGR, RFC 5291 ORF, RFC 4684 RT membership for VPN identities, the stop-only `no_advertise` / `no_export` / `rs_control` rungs, ADR-0137 conditional advertisement immediately before export policy (`conditional_advertisement_suppressed` / `conditional_advertisement_eval_error`), export-policy rejection with per-term attribution or nonempty Permit with `chain_default_permit`, then for Add-Path send the stop-only `add_path_send_max` check on the policy-compacted rank, RFC 9234 OTC, Adj-RIB-Out diff), produced by a dry run of the live staging body. `deny_validation` carries the deciding export term's `rpki_<state>` / `aspa_<state>` codes on a `policy_denied` stop, with the same semantics as [export read-back](#export-read-back); it is empty otherwise. The rung set and order vary by selection shape; see the [explain how-to](../how-to/explain.md). With Add-Path send negotiated for the requested VPN or labeled family, this single-path explanation returns `FAILED_PRECONDITION`. For negotiated unicast Add-Path send, optional `source { peer_address, path_id }` selects one exact Adj-RIB-In candidate. |
| `ExplainBestPath` | Show all candidates for a prefix with decisive comparison reasons; optional `peer_address` field scopes to that peer's Add-Path send view, and optional `rd` selects the VPNv4/VPNv6 (RD, prefix) best path |
| `LookupBestPath` | Outside-v1 global-only LPM: bounded ancestor probes return the closest installed Loc-RIB winner plus every alternative for that one matched prefix from one actor turn; old daemons fail with `UNIMPLEMENTED` |
| `ListNextHops` | Outside-v1 read of tracker and recursive-resolver next-hop state; exact address or paged list, optional unreachable-only filter, bounded pages |
| `ListFlowSpecRoutes` | FlowSpec selected Loc-RIB, local-intent reconciliation, or per-peer committed advertised Adj-RIB-Out within the scoped controller contract; remote received-candidate diagnostics remain alpha |
| `ListReceivedEvpnRoutes` | Bounded accepted post-policy EVPN Adj-RIB-In for one source neighbor, filterable by type / RD |
| `ListAdvertisedEvpnRoutes` | Bounded committed EVPN Adj-RIB-Out for one destination neighbor, filterable by type / RD |
| `ExplainEvpnRoute` | Exact typed EVPN candidate selection, optional destination export trace and caller-selected SRv6 Argument pair inspection, with installed and committed state kept distinct |
| `ListVpnRibRoutes` | Scoped RR-only L3VPN: bounded best/received/advertised pages with typed family, prefix, RD and peer filters |
| `ListLabeledRibRoutes` | Scoped RR-only labeled-unicast: bounded best/received/advertised pages with typed family, prefix and peer filters |
| `ListRtcRibRoutes` | Scoped RR-only RT-Constrain: bounded best/received/advertised pages with membership and peer filters |
| `ListBgpLsRibRoutes` | Scoped RR-only BGP-LS / BGP-LS VPN (RFC 9552): bounded best/received/advertised pages of opaque NLRI/TLV bytes with family, NLRI type and peer filters |
| `ListBestEvpnRoutes` | Bounded selected EVPN best pages with source/RD/MAC/ESI/VNI filters; scoped RR-only for Types 1–5, with all-types and Type 6 calls outside v1 |
| `ListOrrTopologyNodes` | Scoped RR-only: bounded pages of RFC 9107 ORR topology nodes built from the BGP-LS Adj-RIB-In union |
| `ListOrrTopologyLinks` | Scoped RR-only: bounded pages of RFC 9107 ORR topology links — IGP adjacencies, link addresses, and metrics (the SPF input) |
| `ListOrrStatus` | Scoped RR-only: RFC 9107 ORR vantages with outbound peer registrations, their resolution and bound peers (link-local peers scoped as `fe80::1%eth0`) |
| `ListBlackholeDiscards` | RFC 7999 BLACKHOLE kernel-discard install status when `[global] honor_blackhole = true` and `[global] install_blackhole_discard = true` |
| `ListFibRoutes` | ADR-0061 general unicast Linux FIB route status for configured `[[fib_tables]]` |
| `ListFibTables` | List the committed `[[fib_tables]]` and whether the FIB reconciler was started with an open command channel; `UNAVAILABLE` if that channel has closed. Served without querying the reconciler, so `runtime_available = true` is not a responsiveness guarantee. `lookups` says for each table whether an `ip rule` looks it up (`sensitive_read`) |
| `SetFibTable` | Create-or-replace a `[[fib_tables]]` entry by name (upsert; full definition, not a patch) at runtime; `metric` must be 1 through 4294967295 (0, which is also what an omitted field sends, returns `INVALID_ARGUMENT`); optional `resolve_via_table` is absent when disabled, accepts 1 through 254 or 256 through 4294967295 except 255, may equal `table_id`, and is rejected with `INVALID_ARGUMENT` otherwise; optional `policy` names a decision-only `.rpol` policy (omission clears it); optional `protocol` defaults to 186 on every set, accepts 5 through 255 except 197, and replaces owned rows at the same key; `table_id = 254` is the [`main` table](configuration.md#install-into-the-main-table) with more requirements; hot-applies through the reconciler and persists. Requires the reconciler running (≥1 table at startup) else `FAILED_PRECONDITION` (`mutating`). Validation failures return `INVALID_ARGUMENT`; persistence back-pressure or unavailability returns `UNAVAILABLE`; an internal fault that leaves nothing changed returns `INTERNAL`. A change that can be neither confirmed nor undone ends without a gRPC status (the daemon fences and exits 70) |
| `DeleteFibTable` | Remove a `[[fib_tables]]` entry by name at runtime; `NOT_FOUND` if absent (`mutating`). An empty name returns `INVALID_ARGUMENT`; persistence back-pressure or unavailability returns `UNAVAILABLE`; an internal fault that leaves nothing changed returns `INTERNAL`. A change that can be neither confirmed nor undone ends without a gRPC status (the daemon fences and exits 70) |
| `ListRouteEvents` | Recent unicast route add / withdraw / best-change / export-policy-filtered event history from the bounded in-memory RIB ring |

**Error answers.** Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `NOT_FOUND` | `ExplainAdvertisedRoute` | The neighbor is unknown or has no session, or there is no such path. |
| `NOT_FOUND` `PEER_NOT_REGISTERED` | `ExplainBestPath` | The scoped `peer_address` is unknown or has no outbound registration. |
| `NOT_FOUND` `NO_PATHS` | `ExplainBestPath` | The requested view has no candidate paths for the prefix (or RD and prefix). |
| `NOT_FOUND` | `LookupBestPath` | No best route covers the prefix. |
| `FAILED_PRECONDITION` | `ListAdvertisedRoutes`, `ListAdvertisedEvpnRoutes`, `ListVpnRibRoutes`, `ExplainAdvertisedRoute` | The neighbor is being brought up to date, so the daemon does not know what it holds. Retry. |
| `INVALID_ARGUMENT` | `ExplainAdvertisedRoute` | `source`, `rd` and `labeled` are mutually exclusive. |
| `FAILED_PRECONDITION` | `ExplainAdvertisedRoute` | `source` requires Add-Path send for the requested family. An `rd` or `labeled` explain is refused if the peer negotiated Add-Path send for that family. |
| `FAILED_PRECONDITION` | `SetFibTable`, `DeleteFibTable` | The FIB reconciler does not run, or its tables differ from the accepted config file. With the [fully-compensated marker](#error-taxonomy), the tables were applied and put back. |
| `ABORTED` `WALK_INVALIDATED` | version-fenced unicast and FlowSpec listings | The walk lost its version check. Start again with an empty token. Table changes alone do not abort live walks. |

A peer filter of `ListBestEvpnRoutes` or `ListRouteEvents` that names an unknown
neighbor gives an empty answer.

Limit-blocked `ListBlackholeDiscards` rows reuse `REJECTED` with stable reason
text `active_limit_exceeded` or `install_rate_limited`; both are retryable.

The bounded VPN, labeled, RTC, BGP-LS, EVPN (best, received and advertised)
and ORR topology pages walk the live table, not a snapshot. A continuation
token is bound to the RPC, view and filters, and returns the next rows after
its cursor in the table as it is now. A table change between pages never
aborts the walk: a row present for the whole walk appears exactly once, a row
removed mid-walk stops appearing, and a row added mid-walk appears only if it
sorts after the cursor. An advertised walk whose destination session drops
ends with an empty final page. Because rows added ahead of the cursor are
returned, a walk can take more pages than its first `total_count` implies
while routes keep arriving. Every page reports `page_version`. The same
value on every page means the rows and their route data did not change,
except for the live restart flags in advertised views described below.
Unicast route pages keep their version fence by default and walk live
only with `live_paging`
([Pagination](#pagination)); `ListFlowSpecRoutes` keeps its fence and returns
`ABORTED` instead.

The three unicast route-listing RPCs return raw ordered
`extended_communities`, the ASPA verification string in `aspa_state`, and
`received_at_epoch_seconds` on every `Route` (`0` means unknown). The daemon
subtracts the monotonic route age from its current wall clock at query time.
A clock correction can change this timestamp without a route update. MED is
reported only by the optional `med_attr`: it is set when the route carries a
MULTI_EXIT_DISC attribute, including an explicit `0`, and absent when it
carries none. The bare `med` scalar (field 8), which reported an absent MED as
`0`, is removed; its number and name are reserved. Native
`rbgp --json rib` preserves the raw extended-community values, omits an empty
`aspa_state` from an older daemon but retains a genuine `"unknown"` state, and
retains the zero receive-time sentinel. The same native route serializer is
used by best, received, advertised, and embedded `ExplainBestPath` routes.

### Unknown peers in peer-scoped views

A peer-scoped view that finds no rows returns `NOT_FOUND` with the message
`neighbor <address> not found` when the address names no known peer. This
covers `ListReceivedRoutes` with `neighbor_address` set, `ListAdvertisedRoutes`,
received/advertised-mode `ListFlowSpecRoutes`, `ListReceivedEvpnRoutes`,
`ListAdvertisedEvpnRoutes`, `ExplainEvpnRoute` with `received_from` or
`advertised_to` when that side is absent, and `BfdService.GetBfdSessions`
with `peer_address` set. A known peer is a configured neighbor, an accepted
dynamic peer, or an address whose Adj-RIB-In still retains Graceful Restart or
LLGR stale routes after its session ended; the first two clauses are the
managed peers `GetPolicyStats` resolves from the published roster. The synthetic peer `0.0.0.0` that
owns routes added through `InjectionService` is always known. A known peer that
is down or has sent nothing still returns `OK` with an empty result. The daemon checks only when a
view is empty, so a view with rows never pays for it. The whole check is bounded
by one peer-manager read deadline, and exceeding it returns `DEADLINE_EXCEEDED`.

At startup the gRPC listeners serve before the configured-peer roster is
installed. If a peer-scoped read would otherwise return `NOT_FOUND` in that
window, it returns retryable `UNAVAILABLE` until registration completes.
This includes `GetNeighborState`, `GetNeighborPolicyChains`, scoped
`GetPolicyStats`, `ExplainAdvertisedRoute`, `ExplainBestPath`, and a
concrete-neighbor gNMI `Get`. A link-local `WatchEvents` filter that needs
the initial roster to check its scope also returns `UNAVAILABLE`. gNMI
`Subscribe` retains its empty snapshot behavior for an absent neighbor.
The peer manager registers the whole configured set in one operation:
a view that reaches it while registration runs waits for the complete roster,
within its read deadline, and `GetPolicyStats` sees every configured neighbor
at once when registration ends. `/readyz` and systemd `READY=1` are reported
only after the roster is installed.

RPCs that change the saved configuration or act on neighbors are refused in
that window with retryable `UNAVAILABLE`, and nothing is changed or saved.
Registration installs settings resolved when the daemon started, so an earlier
change would not reach the configured neighbors. This covers every mutating
RPC of `NeighborService`, `PolicyService` and `PeerGroupService`,
`SetFibTable`, `DeleteFibTable`, gNMI `Set`, and applying, confirming,
aborting or rolling back a config transaction. Route injection, EVPN runtime
RPCs, `Shutdown`, `TriggerMrtDump`, and config diffs and plans are served
throughout. A `SIGHUP` that arrives in the window is handled after
registration. The refusal is audited as `result="handler_unavailable"`.

A live walk continues past its cursor, including a peer-filtered walk while
the peer still resolves. A version-fenced walk can return `ABORTED` if
the view changes. A peer-scoped token can fail with `INVALID_ARGUMENT`
if the identity disappears or changes. In either case, restart with an
empty token.

A dynamic peer can leave the roster while the RIB retains its identity
through GR or LLGR. A received walk still applies its usual version check.
A fresh request returns `OK` with retained rows, and `NOT_FOUND` only
once the peer is neither managed nor retaining stale routes.

### Prefix-SID inspection on VPN and EVPN routes

`VpnRouteEntry.prefix_sid` (field 14) and `EvpnRouteEntry.prefix_sid`
(field 17) are optional views of the retained Prefix-SID path attribute.
VPN Loc-RIB listings and all EVPN route views, explain snapshots, and current
or previous event snapshots use the same conversion. An absent attribute
leaves the field absent; older daemons and stored event records decode with
no view.

The view carries the complete attribute value in `raw_value` and the original
path-attribute `flags`. `services` contains the first L3 (type 5) and first
L2 (type 6) Service TLV, preserving service, SID Information, and SID Structure
order. Each SID exposes its advertised IPv6 `sid_value`, numeric
`endpoint_behavior` (including unknown codes), separate SID `flags`, and all
six structure fields: locator block, locator node, function, argument,
transposition length, and transposition offset. Reserved bytes, unknown TLVs,
and ignored duplicate services remain available in `raw_value`.

| Field | Meaning |
|---|---|
| `Srv6Service.tlv_type` | Advertised Service TLV type: `5` for L3, `6` for L2. Only the first of each appears; unknown types do not produce service rows. |
| `Srv6SidStructure.locator_block_length`, `locator_node_length` | Widths in bits of the locator's block and node portions, respectively. |
| `Srv6SidStructure.function_length`, `argument_length` | Widths in bits of the SID's Function and Argument, respectively. |
| `Srv6SidStructure.transposition_length` | Number of SID bits carried in the NLRI label field. Zero means no transposition. |
| `Srv6SidStructure.transposition_offset` | Starting bit of that slice in the SID, counting from zero at the most significant bit. |

Each structure field preserves its advertised octet (0–255), even if the widths or offset do not fit a 128-bit SID. A zero width is not a missing field; if no structure was advertised, the `structures` list is empty.

`rbgp --json rib vpn`, EVPN route lists and explain output, and EVPN event
JSON expose an optional `prefix_sid` object with lowercase hex `raw_value`.
Text output adds an advertised SID summary; `structure` lists the six fields
in the order above. JSON includes a nonempty `decode_error` and no decoded
services if stored raw data fails structural inspection; the raw bytes remain
available. Routes without Prefix-SID keep their existing JSON shape.

Each SID can also carry optional `reconstructed_sid` (field 5), restoring a
Function from the high-order bits of the route's label: a single 20-bit VPN
label or the applicable EVPN service field. MAC/IP L2 and L3
services use label 1 and label 2 respectively; L3 requires an IP address.
Ethernet A-D per EVI uses its L2 label and IP Prefix uses its L3 label; these
EVPN labels supply up to 24 Function bits. IMET uses a single
ingress-replication (`0x06`) PMSI label for up to 24 Function bits or an SRv6
P2MP (`0x0d`) PMSI label for up to 20 high-order Function bits
([RFC 10018 §4.1.1.1.2](https://www.rfc-editor.org/rfc/rfc10018.html#section-4.1.1.1.2)).
The raw `sid_value` stays unchanged.
Text labels the derived value `reconstructed-sid`; JSON omits the field when
it is unavailable, including when reading an older daemon or event record.

Reconstruction requires exactly one SID Structure, a nonzero transposition
wholly inside its Function, valid bounds, and zero advertised bits in the
vacated slice. Missing or ambiguous labels/structures, no transposition, and
nonzero Argument lengths leave it absent. A missing or unsupported IMET PMSI
tunnel type also leaves a transposed Function unavailable. Argument composition
involving another route (such as Ethernet A-D per ES plus IMET) is outside this
per-route view; use the explicit
[EVPN Argument pair inspection](#inspect-an-explicit-srv6-argument-pair).

This is attribute inspection. It does not validate endpoint behavior against
the route family, select a service, originate SRv6 routes, or program forwarding.
The EVPN `prefix_sid` field remains alpha, outside the scoped
[EVPN reflector boundary](v1-stable-contract.md#evpn-route-reflector-boundary).

### Runtime observability surfaces

Runtime visibility is intentionally split by access pattern rather than forced
through one RPC shape.

| Need | Surface | Shape | Retention / loss behavior |
|------|---------|-------|---------------------------|
| Live unicast route deltas | `EventService.WatchEvents` with `EVENT_CATEGORY_ROUTE` | Streaming event feed | Live-only; `WatchEvents` emits `stream_lagged` when slow subscribers miss events |
| Recent unicast route timeline | `ListRouteEvents` / `rbgp events` | Bounded history query | In-memory 4096-event ring, process-local, oldest entries evicted |
| Live session lifecycle | `EventService.WatchEvents` with `EVENT_CATEGORY_SESSION` | Streaming event feed | Live-only; no replay after reconnect |
| Recent session lifecycle | `EventService.ListSessionEvents` / `rbgp events sessions` | Bounded history query | In-memory 4096-event ring shared by all peers, process-local; the response reports `evicted_total` and `oldest_retained_unix_ms` |
| Live policy mutation summaries | `EventService.WatchEvents` with `EVENT_CATEGORY_POLICY` | Streaming event feed | Live-only; slow subscribers can lag and miss events |
| Recent policy mutation summaries | `EventService.ListPolicyEvents` / `rbgp events policy` | Bounded history query | In-memory 4096-event ring, process-local, oldest entries evicted |
| Live EVPN route best-path deltas | `EventService.WatchEvents` with `EVENT_CATEGORY_EVPN` | Streaming event feed | Live-only; slow subscribers can lag and miss events |
| Recent EVPN route timeline | `EventService.ListEvpnEvents` / `rbgp events evpn` | Bounded history query | In-memory 4096-event ring, process-local, oldest entries evicted |
| RFC 7999 discard programming | `ListBlackholeDiscards` / `rbgp rib blackholes` | Snapshot | Current reconcile snapshot only; retryable limit blocks are `REJECTED` with `active_limit_exceeded` or `install_rate_limited` |
| ADR-0061 general Linux FIB programming | `ListFibRoutes` / `rbgp rib fib` | Snapshot | Current reconcile snapshot plus persisted owned-state semantics |
| ADR-0061 FIB route apply outcomes | `EventService.WatchEvents` with `EVENT_CATEGORY_DATAPLANE` and `BGP_EVENT_TYPE_DATAPLANE_ROUTE_*` / `rbgp events watch --category dataplane` | Streaming event feed | Live via `WatchEvents`; no replay and no bounded `List*` history API |
| EVPN L2/L3 dataplane readiness and managed-netdev ownership status | `EvpnService` (`ListEvpnInstances`, `ListEvpnNexthops`, `ListEthernetSegments`, `ListIpVrfs`, `ListManagedNetdevs`) / `rbgp evpn ...` | Snapshot | Latest daemon or dataplane report snapshot |
| BGP-LS topology objects | `ListBgpLsRibRoutes` / `rbgp rib bgpls` | Bounded pages | Selected Loc-RIB, accepted input or committed export; raw BGP-LS NLRI/TLV bytes preserved |
| ADR-0067 BFD session state | `BfdService.GetBfdSessions` / `rbgp bfd` | Snapshot | Current BFD actor snapshot |
| Live BFD session state changes | `EventService.WatchEvents` with `EVENT_CATEGORY_BFD` and `BGP_EVENT_TYPE_BFD_SESSION_*` / `rbgp events watch --category bfd` | Streaming event feed | Live-only; opt-in (not in the default route+session set); slow subscribers can lag |
| Alerting / counters | Prometheus `/metrics` | Cumulative counters and gauges | Process lifetime, scrape-dependent |

Use a live stream when you need a tail, `ListRouteEvents` when you need recent
route context after the fact, and status RPCs for current ownership/readiness
state. `WatchEvents` does not replay `ListRouteEvents`; clients that need both
context and a live tail should open `WatchEvents` first, then call
`ListRouteEvents`, and skip live route events whose `event_id` the history
already returned.

### List received routes (Adj-RIB-In)

```bash
# All received routes
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.RibService/ListReceivedRoutes

# From a specific peer
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"neighbor_address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.RibService/ListReceivedRoutes
```

### List best routes (Loc-RIB)

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.RibService/ListBestRoutes
```

### List advertised routes (Adj-RIB-Out)

When export policy sets an IPv6 next hop on IPv4 unicast but the session
did not negotiate Extended Next Hop (RFC 8950), both the list and
`ExplainAdvertisedRoute` show the default IPv4 next hop sent instead: the
local address for ordinary eBGP or the stored `NEXT_HOP` for iBGP and
route-server clients. A route injected with next hop `0.0.0.0` uses the
local address on every session. The `ipv6_next_hop_fallback` step explains
why the next hop differs from the policy action.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"neighbor_address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.RibService/ListAdvertisedRoutes
```

### Explain one advertised route decision

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"peer_address": "10.0.0.2", "prefix": "203.0.113.0", "prefix_length": 24}' \
  localhost:50051 rustbgpd.v1.RibService/ExplainAdvertisedRoute
```

This dry-runs the current export decision for a single prefix and peer. The
response includes the final decision, decisive reasons, selected best-route
identity, and any export modifications that would be applied. A neighbor whose
session is down returns `NOT_FOUND`, like an unknown one; `GetNeighborState`
tells the two apart.

`ExplainAdvertisedRouteResponse.route_peer_address` identifies the source of the path examined for export, not the target `peer_address`. It can name the requested Add-Path candidate or the peer-specific winner rather than the global best. Local origination uses `0.0.0.0`; a link-local source needs `route_peer_interface` as well. The field is empty if the trace stopped before recording a source, but a later denial keeps the source. An unresolved source handle renders as `peer#index.generation` rather than an IP address.

The `ExplainModifications` lists report policy actions, not the route's final attributes or a before/after diff. Each list is empty if no action of that kind remains. A later policy addition cancels an earlier removal of the same community, and vice versa.

| Add | Remove | Element |
|---|---|---|
| `communities_add` | `communities_remove` | Standard community as a `uint32`: `high16 × 65536 + low16`. |
| `extended_communities_add` | `extended_communities_remove` | Raw eight-byte extended community as a `uint64`. Route targets and route origins each match by decoded administrator/value pair across encodings; other values match by raw bits. |
| `large_communities_add` | `large_communities_remove` | Three decimal `uint32` values as `global_admin:local_data1:local_data2`. |

In `ExplainModifications`, used by this response, `ExplainImportPolicy` and
`ExplainEvpnRoute` export, `as_path_prepend` lists the ASNs the policy chain places in
front of the `AS_PATH`, leftmost first, with computed operands resolved: a
policy that prepends `2.5` three times and then `666.5` twice reports
`[43646981, 43646981, 131077, 131077, 131077]`. It replaced the
`as_path_prepend_asn` / `as_path_prepend_count` pair, whose field numbers and
names are reserved, because one ASN and count cannot represent that sequence.
Route-server control prepends are separate from the policy action. When
one applies, the `rs_control_prepend` step shows the resulting `AS_PATH`,
including the member copies before any policy prepend. Compare it with
`ListAdvertisedRoutes`.

Without `source`, an ORR or Add-Path query explains the best candidate
(the vantage winner for ORR). A stop applies to that candidate. Another
path can still pass the export gates and reach an Add-Path peer.
`add_path_send_max` reports the effective send limit for this family, not
the number of paths sent. Zero means no Add-Path send or an older daemon
that omits this field. `4294967295` means unlimited. `prefix_admission`
reports a prefix-level gate that blocks admitting any new path for this
prefix, independently of the explained candidate's own first stop: the
outbound prefix limit (`outbound_prefix_limit` /
`outbound_prefix_limit_reached`) or a missing required export policy
(`export_policy` / `rfc8212_missing_export_policy`). The limit applies only
to unicast prefixes without an admitted slot. If both checks block admission,
the response reports the limit. Older daemons omit this field, as do current
daemons when neither check blocks admission.

For an IPv4/IPv6 unicast peer with negotiated Add-Path send, set the optional
presence-bearing `source` message to explain one exact Adj-RIB-In candidate:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"peer_address":"10.0.0.2","prefix":"203.0.113.0","prefix_length":24,"source":{"peer_address":"198.51.100.7","path_id":0}}' \
  localhost:50051 rustbgpd.v1.RibService/ExplainAdvertisedRoute
```

The echoed `source.path_id` remains the inbound Add-Path identity. The
top-level response `path_id` is the independent outbound path ID rustbgpd
would use after eligibility and export policy. It is 0 for a
pre-selection/policy denial or a candidate beyond `add_path_send_max`. A
later OTC or exact-wire denial retains the attempted non-zero ID, and the
`adj_rib_out` rung compares the row at that exact ID.
Inbound ID 0 remains selectable because message presence, not a sentinel,
distinguishes selection from the legacy winner-oriented query. Unknown source
identity returns `NOT_FOUND`; a source selector without negotiated unicast
Add-Path send returns `FAILED_PRECONDITION`. `source` is mutually exclusive
with `rd` and `labeled`.

Outbound IDs are neither ranks nor permanent source identities. A path
normally keeps its ID across rank changes. To keep discard coverage, a new
BLACKHOLE path can take the old BLACKHOLE ID even if the previous path stays
in the set without BLACKHOLE. The daemon reuses IDs freed in the same update
before filling older gaps. If ID 1 was vacant and path 2 is replaced, its
replacement can get 2.

**Restart flags in advertised views.** For unicast, VPN, labeled unicast,
EVPN, FlowSpec (including VPN FlowSpec), RT-Constrain and BGP-LS, `stale`
and `llgr_stale` describe the source at the time of the read. The route
and its exported attributes still describe what the daemon last committed
to the destination. An unchanged refresh can clear `stale` without another
UPDATE. A source route carrying `LLGR_STALE` (65535:6) counts as
`llgr_stale` even when export policy removes that community.

The same `page_version` on every page means the set of advertised rows and
their route data did not change. It does not cover `stale` or `llgr_stale`:
the daemon reads these flags when it builds each page, and a new flag value
does not advance the version. The event that changed the flag can still
advance it. Every received unicast announcement or withdrawal does, even an
unchanged refresh, and then a fenced `ListAdvertisedRoutes` walk ends with
`ABORTED`.

The lookup follows the advertised source peer and NLRI, even if another
peer now wins. An outbound Add-Path ID is not a received path ID. If that
source has several paths, the view uses each flag that all of them agree on.
For a flag they disagree on, or when no source path remains, the view keeps
the value from the last committed advertisement.

For unicast Add-Path, RPKI and ASPA verdicts follow the received path ID
stored for each outbound path ID. Single-best exports do not store the received ID.
For per-client best and optimal route reflection clients, the listing uses
the current value of each verdict that the source's paths for the prefix
agree on, and the value recorded at advertisement for a verdict they disagree
on. Other clients get the Loc-RIB winner's verdicts if it came from that
source, and the same rule otherwise. During a partial move between update groups, a row
left over from the old group can therefore show the new winner's verdicts.
The validation filters use those same verdicts. To investigate a mismatch,
compare the received paths from that source and repeat the advertised query
after the move finishes.

Unicast explain and `ListAdvertisedRoutes` return `FAILED_PRECONDITION` while
the daemon does not know which routes a peer holds. The listing's message is
`advertised routes are unavailable until outbound resynchronization
completes`. The conditions include:

- A grouped peer missed an update because its outbound queue was full or its
  receiver closed before peer teardown, and no pre-regroup baseline exists.
  Nothing records which group entries it missed, so neither RPC reports the
  group's desired routes as advertised.
- A peer's next resync still owes withdrawals for unicast routes that it may
  hold but that no table lists. This follows a move out of an update group
  while the peer's queue is full, or a first outbound prefix limit during a
  resync. The peer can be grouped or not, and can retain a baseline. The
  listing always refuses. Explain refuses only if the peer's update-group
  recovery fallback is set (`update_group_recovery_fallback`). Otherwise it
  still answers, and `already_advertised` can be false for a route the peer
  holds.
- A peer's private or initial group admission is incomplete (for example while
  initial member replay changes are pending), or a held export-policy page
  exists for the peer's family.

Otherwise both RPCs answer a grouped peer that retains a regroup baseline from
that baseline. The refusal is transient and clears when the peer's next resync
is admitted, so retry after its queue drains or a new session registers.
`ListVpnRibRoutes` with `view = ADVERTISED` and VPN explain refuse in the same
way while VPN withdrawals are owed, and while a grouped peer retains a regroup
baseline. Labeled-unicast explain does not apply the owed-withdrawals refusal.

Best-path explain is also available via `ExplainBestPath` RPC — it returns all
candidates for a prefix with the decisive comparison reason for each. Set
`peer_address` on the request to scope the response to that peer's Add-Path
send view: candidates that pass the peer's live export gates (the RFC 5291 §6
refresh gate, sendable-family, the Address-Prefix ORF filter, split-horizon and
iBGP / RFC 4456 route-reflector rules, RFC 1997 `NO_ADVERTISE` / `NO_EXPORT`,
route-server control communities, the LLGR export restriction, conditional
advertisement and export policy), fall within the peer's effective
`add_path_send_max` and are not withheld at commit (RFC 9234 OTC egress, the
outbound prefix limit) get a non-zero `advertised_path_id` naming the path ID
they would carry on the wire; everything else stays at `advertised_path_id =
0`. Without Add-Path send, zero does not mean the route was filtered.
A family still waiting for the peer's ROUTE-REFRESH and an ORF-denied
prefix report no IDs. The IDs are the next staging decision: an ORF filter
pushed with DEFER takes effect at the prefix's next change or the next
ROUTE-REFRESH, so until then the peer can still hold a path explain reports at
0. `ExplainAdvertisedRoute` names the gate that stops a path. The
response echoes `peer_address` and the effective `add_path_send_max`
so the operator can read advertisement intent without cross-referencing the
peer config. Empty `peer_address` returns the v0.7.0 global Loc-RIB view
unchanged. Unknown `peer_address` → `NOT_FOUND`. Import explain is available via
`PolicyService.ExplainImportPolicy` (ADR-0073), including structured
statement/term traces for matched policies.

Set `rd` on `ExplainBestPathRequest` to explain one VPNv4/VPNv6 identity
instead of unicast: `rd` is the lossless typed RD and `prefix`/`prefix_length`
are the inner prefix. It cannot be combined with `peer_address` (VPN best-path
explain is global); both together return `INVALID_ARGUMENT`. The response
carries the canonical `route_distinguisher` (empty for unicast) and uses the
same `best_route`, `candidates`, `best_reason`, and `vs_best_reason` fields.
VPN selection uses the same step names and order as unicast, including
`next_hop_unreachable`, `stale_preference`, and `llgr_stale_community`; it has
no `configured_network`, RPKI, or ASPA step. RT-Constrain is a destination
export gate, not a best-path input: `ExplainAdvertisedRoute` with `rd` reports
the `rt_membership` rung and `rt_membership_miss` when the peer's advertised
RT filter hides the path.

For `ExplainBestPath`, match the `google.rpc.ErrorInfo` reason
(`domain: "rustbgpd"`) on `NOT_FOUND`. Older daemons send only the code and
message, which remain unchanged for older clients.

- `PEER_NOT_REGISTERED`: the peer is unknown, the scoped link-local address is
  on another interface, or the peer has no outbound registration.
- `NO_PATHS`: the requested view has no candidates. A route can still be in
  Adj-RIB-In while selection is deferred or when split horizon or reflection
  rules exclude it from a peer's ORR view.

Before the initial configured-peer roster is installed, a peer-scoped call
that would return `NOT_FOUND` returns `UNAVAILABLE` instead.

In `ExplainBestPath`, each `BestPathCandidate` compares the candidate to the selected path, not to the next candidate in the list. `vs_best_ordering` is `better`, `equal`, or `worse` from the candidate's point of view. `vs_best_detail` gives the decisive values candidate-first (for example, `local_pref 100 < 200`; an unknown ORR cost reads `unreachable`). Read `vs_best_reason` for the machine-readable step, not the wording of the detail. A retained `srv6_sid_invalid` candidate reports `worse` and a diagnostic instead of two values, even if there is no eligible best route.

`best_reason_detail` gives the winner's value first and is empty for
`only_path`. Use `best_reason` and `vs_best_reason` for comparisons in code.
New reasons can appear; existing tokens keep their meaning. An unfamiliar
reason does not imply a tie. Read `vs_best_ordering` for the comparison.

For ORR, `ExplainAdvertisedRoute` names the resolved vantage in `orr_vantage`
and lists `orr_candidates` best first. An absent `OrrExplainCandidate.cost`
means the vantage cost is unknown and ranks as unreachable. This says
nothing about next-hop reachability.

For an ASPA-invalid route accepted on import, `ExplainBestPath` and
`LookupBestPath` report the first proven `NotProviderPlus` pair in
`best_aspa_invalid_hop` (winner) or `candidates[].aspa_invalid_hop`.
`customer_asn` identifies the attesting AS; `provider_asn` is the provider
its attestation excludes. The check uses the received AS path before import
edits, the original session context and the current ASPA table. It does not
change `aspa_state`. The field is absent if the route is not Invalid or the
check cannot prove a pair, including a first-AS mismatch, missing context or
a table that no longer confirms the failure.

`rank_by_validation` in those responses reports whether selection ranks by
validation for the queried family. When false, neither `rpki_preference` nor
`aspa_preference` can decide the winner. Older daemons that omit this field
always rank by validation. `ExplainAdvertisedRoute` omits the field; an ORR
export explanation names either step only when ranking is on.

SRv6 semantic ineligibility is distinct from an import-policy rejection.
`ExplainBestPath` retains these candidates with `vs_best_reason =
"srv6_sid_invalid"`, `multipath = "none"`, and `advertised_path_id = 0`.
If no eligible candidate remains, the RPC succeeds with an absent `best_route`
and empty `best_reason`; the CLI prints the retained candidates. A prefix with
no retained candidates still returns `NOT_FOUND`. `only_path` means one
eligible candidate, even if other retained candidates are ineligible. EVPN
received views and exact explain likewise retain the received route and its
eligibility reason. Use `ListVpnRibRoutes` for bounded selected, received and
advertised VPN pages.

### Longest-prefix lookup in the global Loc-RIB

```bash
rbgp rib lookup 203.0.113.99
rbgp --json rib lookup 2001:db8::7/128

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix":"203.0.113.99","prefix_length":32}' \
  localhost:50051 rustbgpd.v1.RibService/LookupBestPath
```

`rbgp rib lookup <IP|CIDR>` issues exactly one `LookupBestPath` request. Bare
IPv4 and IPv6 addresses use `/32` and `/128`; an explicit CIDR keeps its mask.
The daemon performs bounded ancestor probes and returns the closest installed
global Loc-RIB winner plus every alternative for that matched prefix from one
actor turn. The response therefore uses the existing best-path explanation
shape, and its prefix may be less specific than the query. There is no
peer-scoped mode and no client-side listing fallback. A syntactically invalid
target is rejected locally, no covering route returns `NOT_FOUND`, and a
daemon without the outside-v1 method returns `UNIMPLEMENTED` (`not supported
by this daemon` in the CLI).

### Address family filtering

Route-listing RPCs and the route-event surfaces (`ListReceivedRoutes`,
`ListBestRoutes`, `ListAdvertisedRoutes`, `ListRouteEvents`, and
`EventService.WatchEvents`) accept an
`afi_safi` field to filter by address family. Supported values are
`IPV4_UNICAST` (1), `IPV6_UNICAST` (2), or unspecified (0, returns both
unicast families). Route watch events include the address family of each route
change. FlowSpec routes use `ListFlowSpecRoutes` with
`IPV4_FLOWSPEC` (3), `IPV6_FLOWSPEC` (4), or unspecified (0). EVPN routes
use the bounded `ListBestEvpnRoutes`, `ListReceivedEvpnRoutes` and
`ListAdvertisedEvpnRoutes` with EVPN-specific filters. BGP-LS routes use
the bounded `ListBgpLsRibRoutes` with `ADDRESS_FAMILY_BGP_LS` (6),
`ADDRESS_FAMILY_BGP_LS_VPN` (7), or unspecified (0).

### Pagination

The unicast route-listing RPCs `ListReceivedRoutes`, `ListBestRoutes`, and
`ListAdvertisedRoutes` support pagination via `page_size` and `page_token`.
The unicast cursor orders rows by prefix, then source address, an internal
peer identifier to break address ties, and path ID. This is not preference
order. `Route.aggregator` is absent without AGGREGATOR; `atomic_aggregate`
reports the separate ATOMIC_AGGREGATE attribute.
`ListBestRoutes` is the global Loc-RIB view and rejects a non-empty
`neighbor_address` with `INVALID_ARGUMENT` (use `ListReceivedRoutes` for a
neighbor's received view).
`ListFibRoutes` also supports optional pagination; unlike the route-listing
RPCs, `page_size = 0` preserves the legacy behavior and returns the full
filtered FIB status snapshot. The bounded family reads are described in
[Bounded VPN, labeled, RTC, BGP-LS and EVPN best pages](#bounded-vpn-labeled-rtc-bgp-ls-and-evpn-best-pages).
Unicast, FlowSpec and the bounded family reads default to 100 rows when
`page_size` is zero or omitted. Follow `next_page_token` until empty.
`ListFlowSpecRoutes` uses [version-fenced pages](#paging-flowspec-listings).
On `ABORTED`, discard the partial listing and start again.
`ListBlackholeDiscards` does not support pagination.

On `ListRoutesRequest`, `community_filter` matches any listed standard community, encoded as an unsigned 32-bit value (`65001:100` is `65001 × 65536 + 100`). Zero matches community `0:0`; it does not disable the filter. `large_community_filter` matches any listed canonical `global_admin:local_data1:local_data2` string (three decimal `uint32` values, no signs, spaces or leading zeros except `0`). Malformed or noncanonical entries never match and do not cause an RPC error; a nonempty list with no valid entries matches no routes. An empty list disables its filter. If both lists are set, the route must match both; order and duplicates do not matter.

Their shared `ListRoutesRequest` also accepts optional recorded-route
predicates: typed `rpki_validation` (`VALID`, `INVALID`, or `NOT_FOUND`), typed
`aspa_validation` (`VALID`, `INVALID`, or `UNKNOWN`), and presence-aware
`as_path_contains` for one exact nonzero ASN. `UNSPECIFIED` means no verdict
filter; unknown numeric enum values and ASN 0 return `INVALID_ARGUMENT`.
Predicates are identical across Received, Best, and Advertised, compose AND-wise
with the existing prefix/origin/community filters, apply to both `total_count`
and bounded pages, and are part of the opaque continuation-token identity. AS-path
membership covers exact numeric members of represented `AS_SEQUENCE` and
`AS_SET` segments only; it is not a regex or policy evaluation. RFC 9774
rejection of newly received `AS_SET` and `AS_CONFED_SET` forms remains
unchanged.

```bash
# First page (2 routes)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"page_size": 2}' \
  localhost:50051 rustbgpd.v1.RibService/ListBestRoutes

# Next page (pass the previous response's next_page_token verbatim)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"page_size": 2, "page_token": "<next_page_token>"}' \
  localhost:50051 rustbgpd.v1.RibService/ListBestRoutes
```

`page_token` is opaque: always pass the `next_page_token` from the previous
response (empty = listing complete), and only reuse it with the same RPC,
neighbor, route scope, and semantically equivalent route filters. Changing a
scope or filter returns gRPC `INVALID_ARGUMENT`; changing only `page_size` is
safe. Tokens are process-local and, by default, mutation-fenced: Received and Best share one
conservative table generation, while Advertised has an independent generation.
Any mutation in that class makes the next request fail with gRPC `ABORTED`, with
one exception. A walk of one peer's received routes (`ListReceivedRoutes` with
a `neighbor_address`, `0.0.0.0` for local routes included) is fenced on that
peer's routes only. Its continuation returns `ABORTED` when those routes
changed after its first page (an UPDATE, a local route added, withdrawn,
expired or moved to a new lease generation, graceful-restart stale marking or
sweeps, Route Refresh completion, or a changed RPKI or ASPA verdict), when the
peer's routes were cleared, and when startup selection release started or
finished for an address family the response shows. Another peer's changes do
not abort it. Every page of such a walk, the last included, reports the first
page's `page_version` and `total_count`. A local route's `lease_remaining_ms`
counts down between pages, and renewing a lease does not abort the walk. An
unscoped `ListReceivedRoutes`, `ListBestRoutes` and `ListAdvertisedRoutes`
keep the class-wide fence, so an advertised listing for one peer can still
restart after an unrelated change. The server retains no route snapshot or
cursor registry. `page_size` is capped server-side at 1000 rows per page
(0 = default of 100).

On a busy table a fenced walk of many pages may never finish. Set
`live_paging` to walk the live table instead, with the cursor semantics of the
[bounded family pages](#bounded-vpn-labeled-rtc-bgp-ls-and-evpn-best-pages).
A continuation returns the rows after its cursor in the table as it is now,
and a table change between pages never returns `ABORTED`. A row present for
the whole walk appears exactly once, a row removed mid-walk stops appearing,
and a row added mid-walk appears only if it sorts after the cursor. Every page
still reports `page_version`, and `total_count` counts the table when the page
was served, so a walk can take more pages than its first `total_count`
implies. The token records the mode: continuing it with the other
`live_paging` value returns `INVALID_ARGUMENT`. `live_paging` is independent
of `accept_releasing`, and the Advertised resynchronization and readiness
checks apply in both modes. The default stays fenced, because snapshot
consumers depend on it: `rbgp diff`, the `TestPolicy` and `ComparePolicy` dry
runs, and clients that compare `page_version` across pages. Human-output
`rbgp rib` listings and the `rbgp top` route explorer set `live_paging`. Older
daemons ignore the field and keep the fence.

Every `ListRoutesResponse`, including an empty or terminal page, carries a
`page_version` message with an `epoch` and `generation`. The pair exposes the
same process-local consistency fence used by continuation tokens. A client may
compare the complete pair across Received and Best pages in one logical
capture; a changed value means the entire capture must be discarded. A fenced
walk of one peer's received routes reports its first page's pair on every page, so it
matches a Best walk's pair only when no table change came between the two
first pages. The
values are opaque, may repeat after daemon restart, and are not a RIB snapshot
generation. In particular, `page_version.generation` must never be compared
with or substituted for a producer-local `rbgp-ribsnap/2` header generation.
Older daemons omit this additive message field.

During startup unicast selection release, clients may set `accept_releasing`
to read the rows already committed. The same response names each releasing
address family in `selection_release.releasing_families`, including on empty
and final pages. A present `selection_release` with no families means that
none of the requested families was releasing when the actor answered. An
absent message means the daemon did not report its release state.
A zero count therefore means that no matching rows are visible yet. Release
batches invalidate continuations through the usual scope generations. A walk of
one peer's received routes is refused after a release start or finish of a
family the response shows, even when both happened between two of its pages,
and continues across one of a family it does not show. Clients
that omit the opt-in receive their page after release. Older daemons ignore the
opt-in and finish the synchronous release before answering.

Every response also carries `total_count`: the exact filtered count for the
whole selected view, regardless of page size. This is the contract behind
`rbgp rib --count` and
`rbgp rib received|advertised <PEER> --count`, which request a single-row
page and read only `total_count`. For an address that names no known peer the
count fails with `NOT_FOUND` rather than reporting zero
([unknown peers](#unknown-peers-in-peer-scoped-views)).

Exact-prefix filters use existing prefix lookups for Received, Best, and
clean Advertised views; other predicates then examine only that prefix's
candidate rows. Family-only first pages seek into the existing ordered
indexes and read maintained family counts. For a clean update-group member,
the Advertised count accounts for split horizon and export rejections using
maintained counts.

A page can still inspect the whole table. For example, if a member supplied
nearly every route in its group, split horizon can leave just one row to
return. Finding that row and checking for another can visit the whole group,
even for `--count`. A cold Best index can require rebuilding, and dirty
grouped Advertised baselines still scan their admitted rows.

A community filter without an exact prefix scans the selected scope on
**each page**, including for `--limit` and `--count`. The same applies to a
prefix range such as `10.0.0.0/8` with `longer_prefixes`. A smaller page
reduces response size but can increase total work for a complete walk.

The same contract backs `rbgp rib --limit N`,
`rbgp rib received PEER --limit N`, and
`rbgp rib advertised PEER --limit N` for `N` from 1 through 1000
(`--limit 0` is a usage error). A limited query issues one RPC and exposes the
exact `total_count` plus whether the returned page is complete; it never
follows a continuation into a potentially changing table on its own. When more
routes match, human output prints `Next page token: <token>`, `--json` adds
`next_page_token` to its envelope, and the `rbgp-rib/1.3` JSON-lines `end`
record carries the same field. Pass it back with `--page-token` and the same
view, `--limit`, filters, and output mode for the next page. Human output walks
the live table: a table change does not return `ABORTED`. A matching row present
throughout the walk appears exactly once; a row added behind the cursor is missed.
JSON and JSON-lines output use fenced pages: if a mutation invalidates the
continuation, restart without the token.

`Route.next_hop_unreachable` and `VpnRouteEntry.next_hop_unreachable` are
present only when `[global.next_hop_tracking]` is enabled at startup, and
only in received, best and best-path explain views. `true` means the kernel
lookup reported the watched next hop down; `false` is neutral (reachable,
unknown, untracked, local or link-local). Advertised rows and pre-policy rows
omit it because they are not locally ranked.

`Route.validation_state` is the route's recorded RPKI origin-validation
verdict, not a configuration/readiness sentinel. `not_found` means the
validation table applied to that route had no covering VRP. It is therefore
the natural value for every route when no `[rpki]` sources are configured, but
on a configured and ready deployment it is a real per-route uncovered-origin
result. Consumers must use the RPKI cache/readiness surfaces when they need to
distinguish those deployment states; this route field cannot do so by itself.
The `rpki_validation` request filter selects that recorded fact and therefore
inherits the same distinction. `aspa_validation` likewise selects the recorded
per-route ASPA fact rather than cache readiness.
`aspa_state` can be stale after [session context exhaustion](#scoped-neighbor-identity).
A received `path_id` of 0 can mean either no Add-Path or a peer-supplied
ID of 0. Check the negotiated direction for that family.
For single-best advertisements to per-client best or optimal route
reflection clients, `Route.validation_state` and `Route.aspa_state` each
retain the value recorded when the route was sent if the source's paths for
that prefix disagree on it.

### Watch route changes (streaming)

Live route deltas stream through `EventService.WatchEvents` with
`EVENT_CATEGORY_ROUTE` (see [Watch unified events](#watch-unified-events)).

```bash
# Live route stream (streams until interrupted)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_ROUTE"]}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Watch changes for a specific peer and family
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_ROUTE"], "neighbor_address": "10.0.0.2", "afi_safi": "ADDRESS_FAMILY_IPV4_UNICAST"}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents
```

Each route event arrives as a `BgpEvent` whose `route` payload is the same
`RouteEvent` message that `ListRouteEvents` returns. Event types: `ROUTE_EVENT_TYPE_ADDED`, `ROUTE_EVENT_TYPE_WITHDRAWN`,
`ROUTE_EVENT_TYPE_BEST_CHANGED`, and `ROUTE_EVENT_TYPE_POLICY_FILTERED`.
A best-changed event can repeat the same winner when the route's attributes
or staleness changed. It is not a record of staleness: a peer that enters
graceful restart, or sends an unchanged route again afterwards, usually
causes no event. Read `stale` from the route instead.
Policy-filtered events are route-level export-policy denials: `peer_address`
is the source route peer, `target_peer_address` is the outbound peer whose
export policy denied the route, and `reason` is currently `policy_denied`.
They do not count denials: one that ends within seconds may not be reported,
and one that lasts can be reported again.

Each `RouteEvent` carries an `event_id`, a monotonic process-local cursor that
is assigned before the event is written to history and broadcast to live
subscribers. The cursor resets on daemon restart and is not reused within one
process.

`WatchEvents` does not backfill recent events for new subscribers. Clients
that need both context and a live tail should open `WatchEvents` first, then
call `ListRouteEvents`. `rbgp events watch --backfill 50` prints history first
and skips only the live route events whose IDs it printed from history.
`WatchEvents` emits `BGP_EVENT_TYPE_STREAM_LAGGED` with a `StreamLagEvent`
payload when a subscriber falls behind the bounded route broadcast.

### List recent route events

```bash
# Return the recent route-event timeline (oldest-to-newest within the window)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"limit": 100}' \
  localhost:50051 rustbgpd.v1.RibService/ListRouteEvents

# Filter by peer and IPv4 unicast
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"neighbor_address": "10.0.0.2", "afi_safi": "ADDRESS_FAMILY_IPV4_UNICAST", "limit": 50}' \
  localhost:50051 rustbgpd.v1.RibService/ListRouteEvents

# Drill into one exact prefix
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix": "203.0.113.0", "prefix_length": 24, "limit": 20}' \
  localhost:50051 rustbgpd.v1.RibService/ListRouteEvents
```

`ListRouteEvents` reads the same unicast route events that feed
`WatchEvents`, but from a bounded 4096-event in-memory ring. `limit` selects
the newest matching events and returns them oldest first. Omit `limit`, set
it to 0, or ask for more than 4096 to get all retained matches. Peer filters
match `peer_address`, `previous_peer_address`, and `target_peer_address`, so a
peer-scoped query includes withdraws, best-path moves away from that peer, and
routes filtered by that peer's export policy. Prefix filters are exact-match
only and can be combined with peer, family, and limit filters. The
filter does not do containment or longest-prefix matching, so a query for
`203.0.113.0/16` will not return an event recorded for `203.0.113.0/24`.
`event_id` values are monotonic within the running daemon and can be used by
clients to de-duplicate a history window against a live stream. They are not
persisted or reused within one process. The history is process-local and
resets on daemon restart.

### List FlowSpec routes

```bash
# List global IPv4 and IPv6 FlowSpec routes (SAFI 133)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.RibService/ListFlowSpecRoutes

# List only IPv6 FlowSpec routes
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"afi_safi": "ADDRESS_FAMILY_IPV6_FLOWSPEC"}' \
  localhost:50051 rustbgpd.v1.RibService/ListFlowSpecRoutes
```

These calls list **selected** rules. For the controller's own injections,
set `received_peer_address` to `0.0.0.0` instead of leaving it unset
([example](#flowspec-injection-contract)). The family selector narrows one
view at a time: `ADDRESS_FAMILY_UNSPECIFIED` (0) includes global IPv4 and
IPv6 FlowSpec (SAFI 133).
The explicit global families also exclude VPN rules. Select
`ADDRESS_FAMILY_L3VPN_IPV4_FLOWSPEC` (13) or
`ADDRESS_FAMILY_L3VPN_IPV6_FLOWSPEC` (14) to read the corresponding VPN
FlowSpec family (AFI 1 or 2 / SAFI 134). Its rows carry `rd` and typed
`route_targets`; the RTs also remain in raw `extended_communities`.
VPN receive/reflection is outside
the origination contract: received SAFI 134 is decoded and discarded, so
remote received views have no retained VPN rows. See the
[VPN controller contract](#vpn-flowspec-controller-api).

For TCP flags (type 9) and fragments (type 12), each `FlowSpecComponent.value`
term accepts a decimal mask or `0x` or `0X` followed by hex digits without
a sign. `/any` matches packets with at least one
of the masked bits set (M=0). `/match` or no suffix requires all of them (M=1).
Prefix `!` to negate a term. For example, `0x0012/any & !0x0004/match`
matches SYN or ACK but excludes RST. Use at most one suffix per term.

Listings and leased keys spell out `/any` or `/match`. Older daemons reject
`/any` with `INVALID_ARGUMENT` and list M=0 without a suffix. Re-read those
rules after upgrading before using the listed values to add or delete a rule.
A received always-false numeric comparison such as `?6` is display-only.

`rbgp --json flowspec` retains the legacy formatted `components` array and
also emits ordered `component_details` records with the API component `type`,
`prefix`, `value`, and `offset`. The explicit offset preserves the RFC 8956
IPv6 prefix-match semantics, including zero and nonzero values.
`--json-version 2` reports `rbgp-json/2.1` and omits `components` from
selected, received, and advertised rows; `--json-version 1` and unversioned
`-j` keep the legacy array.
When a returned row contains VPN scope, JSON also preserves nonempty `rd`
and `route_targets`; empty fields are omitted, preserving global output.
The CLI accepts and renders `l3vpn_ipv4_flowspec` and `l3vpn_ipv6_flowspec`,
and includes RD/RTs in text rows. Select a VPN family explicitly with
`--family`; `flowspec add` takes `--rd` and repeated `--route-target` flags,
and `flowspec delete` takes the same `--rd`.

Each row reports its action communities twice: typed in `actions`, and raw
in `extended_communities` (8-octet values) or `ipv6_extended_communities`
(20-octet values from path attribute 25). Each entry in the latter protobuf
bytes list is exactly 20 octets. Unknown values, reserved bits, order and
duplicates survive in the raw lists. The CLI JSON represents each 20-octet
value as an array of octets and omits the new list when empty. Only the raw list carries a community the API does not model, so a
client that cross-checks the two should expect each typed action to have a
raw twin. `actions` types traffic-rate-bytes (`traffic_rate`),
traffic-rate-packets (`traffic_rate_packets`), traffic-action,
traffic-marking, direct target-IP redirect/copy (`redirect_ip`), and three
VRF redirect forms. A VRF redirect's
`route_target` selects its form, on input and in listings:

| `route_target` | Extended community |
|---|---|
| `ASN:value`, ASN up to 65535, 32-bit value | Redirect 2-octet AS (`0x8008`) |
| `a.b.c.d:value`, 16-bit value | Redirect IPv4 address (`0x8108`, RFC 7674) |
| `ASN:value`, ASN above 65535, 16-bit value | Redirect 4-octet AS (`0x8208`, RFC 7674) |
| `high.low:value` (RFC 5396 asdot+), 16-bit value | Redirect 4-octet AS, for any ASN |

A listing renders a 4-octet-AS redirect whose ASN fits in 16 bits in RFC 5396
asdot+ form, `0.ASN:value`. A plain `ASN:value` with that ASN would select
the 2-octet-AS community instead, so the asdot+ spelling is what keeps the
4-octet-AS encoding when a controller reads a rule back and re-injects it.
The [v1 controller boundary](v1-stable-contract.md#flowspec-controller-boundary)
pins these typed actions, packet rate included, as API shape only: it makes
no forwarding or enforcement guarantee for any action.
`traffic_rate`, `traffic_rate_packets`, `traffic_action` and
`traffic_marking` may each appear at most once in `actions`; a second one
returns `INVALID_ARGUMENT`, because two values of one action interfere
(RFC 8955 §7.7). Traffic-rate-bytes and traffic-rate-packets are distinct
types and may be combined. `redirect` and `redirect_ip` may repeat with
distinct values: RFC 10085 load-shares across several target
addresses and selects the highest-valued of several VRF redirects. An
identical typed action given twice, including the same `redirect_ip` address
and copy bit, returns `INVALID_ARGUMENT`. Every entry in `actions` must set a
supported action: an entry with no action set, including an action a newer
client sends that this daemon does not know (an unknown oneof field decodes as
unset), returns `INVALID_ARGUMENT` naming its zero-based index, such as
`actions[1]`, and changes nothing. An empty `actions` list remains valid. The
same rule applies to `AddFlowSpec`, `AddLeasedFlowSpec` and
`AddGuardedFlowSpec`. A `traffic_rate` or
`traffic_rate_packets` rate, typed or in a raw `0x8006` or `0x800c` value,
must be zero or positive: zero discards matching traffic, and a negative or
NaN rate returns `INVALID_ARGUMENT` instead of being encoded as zero.
`AddFlowSpec` does not deduplicate the existing actions against raw values:
send each action once, typed or raw. The new `redirect_ip` rejects any raw
target-IP action in either list when a typed target-IP action is also present,
even if the targets or copy bits differ. Raw-only lists remain lossless.

`traffic_marking: { dscp: 46 }` originates the traffic-marking community
`0x8009` ([RFC 8955 §7.5](https://www.rfc-editor.org/rfc/rfc8955.html#section-7.5)).
`dscp` must be 0 to 63: `AddFlowSpec`, `AddLeasedFlowSpec` and
`AddGuardedFlowSpec` return `INVALID_ARGUMENT` for a larger value before
mutation, on every FlowSpec family. A raw `0x8009` value
is advertised as supplied; the typed projection ignores the two reserved bits
above the DSCP of a raw or received community and the raw list retains them.

`redirect_ip: { address: "192.0.2.10", copy: false }` originates the direct
IPv4 target community `0x010c`. An IPv6 literal originates `0x000c` in the
20-octet IPv6 Address Specific Extended Communities attribute (type 25).
`copy: true` sets the copy bit; false redirects the original traffic. Target
addresses must be IP literals; unspecified, multicast and IPv4 broadcast
addresses, hostnames, CIDRs and scoped literals return `INVALID_ARGUMENT`
before mutation. The typed action sets reserved bits to zero. Raw-only
injection preserves them, so the caller must clear them before originating
a redirect. The typed projection ignores received reserved bits and the raw
list retains them. See [RFC 10085 §2](https://www.rfc-editor.org/rfc/rfc10085#section-2).
Neither the existing VRF `redirect` action
nor the legacy next-hop-based `0x0800` encoding is an alias for this action.

Pin controller stubs to a release that implements these fields: an older
protobuf server may ignore an unknown action or raw list. An accepted add is
not a feature probe. These additive fields do not add a bounded authorization
deadline or per-admission revision to leased mutation; an RPC timeout still
does not cancel an admitted operation. A safety-sensitive diversion controller
needs those additional safeguards and exact router/software qualification;
this action/read-back slice does not provide them. See
[ADR-0143](../adr/0143-flowspec-direct-ip-actions.md).

The ordinary `ListFlowSpecRoutes` response remains the selected Loc-RIB view
in `routes`. Set `received_peer_address` to an IP address to inspect that
peer's retained, post-import-policy candidates instead, including nonselected
and infeasible rules. `afi_safi` narrows all three views. Invalid peer addresses
are rejected before the query reaches the RIB. The address `0.0.0.0` selects
the rules injected through `InjectionService`; see the
[FlowSpec injection contract](#flowspec-injection-contract). Each
`FlowSpecRouteEntry` (including the nested `route` inside
`ReceivedFlowSpecRouteEntry`) reports `stale: true` while retained during a
source peer's RFC 4724 Graceful Restart window and `llgr_stale: true` while
retained in the RFC 9494 Long-Lived Graceful Restart stale phase; both clear
once the peer refreshes the rule. In advertised views a rule that arrived
with `LLGR_STALE` also reports `llgr_stale: true`.

Received mode returns `received_routes` and sets `received_view: true`, even
when empty; ordinary mode leaves both unset. Advertised mode
(`advertised_peer_address`) returns `routes` and sets `advertised_view: true`.
An empty received view for an address that names no known peer returns
`NOT_FOUND` instead
([unknown peers](#unknown-peers-in-peer-scoped-views)). Clients must check this
acknowledgement because older servers ignore the additive request field.
`rbgp flowspec received PEER [-a FAMILY]` performs that
check and reports an unsupported operation instead of displaying an older
server's selected routes as received candidates.

Set `advertised_peer_address` to inspect the destination peer's committed
post-export-policy Adj-RIB-Out. The response uses `routes` and sets
`advertised_view: true`, including for an empty result; `received_view` stays
false. Both peer selectors together return `INVALID_ARGUMENT`. Unknown peers
return `NOT_FOUND`; until the initial configured-peer roster is installed,
an unresolved peer returns `UNAVAILABLE`. A known peer with no negotiated
FlowSpec family returns an acknowledged empty view. Each row's `peer_address`
is the **source** peer, including `0.0.0.0` for local injection, not the queried
destination. Export denials and suppression omit rows; export modifications
appear in the committed attributes and actions.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"advertised_peer_address":"192.0.2.1"}' \
  localhost:50051 rustbgpd.v1.RibService/ListFlowSpecRoutes
rbgp flowspec advertised 192.0.2.1 -a ipv4_flowspec
```

Clients must check `advertised_view` before interpreting the rows: an older
server ignores the selector and returns its selected Loc-RIB instead.
`rbgp flowspec advertised PEER [-a FAMILY]` rejects that
unacknowledged response. This gRPC mode belongs to the
[scoped controller contract](v1-stable-contract.md#flowspec-controller-boundary)
and retains the `sensitive_read` authorization tier.

The daemon does not advertise a selected FlowSpec rule back to the peer
that supplied it. If the source changes, the daemon withdraws any previous
advertisement of that rule from the new source.

"Committed" means admitted to the destination's outbound channel. When that
channel is full, the peer becomes outbound-dirty and this view retains the
previous committed rows until resynchronization succeeds, including a prior
row awaiting withdrawal. Admitted updates can still await transport encoding
or socket writes. This is local state, not evidence that the edge accepted,
installed, or enforced a rule. The RIB filters advertised rows before copying
them. FlowSpec reads check for cancellation at bounded intervals,
even when the filter rejects every rule. A page limits the rows returned,
not the number of rules the RIB visits.

#### Paging FlowSpec listings

All three views return pages. Zero or omitted `page_size` means up to 100
rows per page. Values above 1000 clamp to 1000. This release orders rows by
AFI (IPv4 first), RD (global rules first), rule, source and path ID. Only
the order within a walk is guaranteed. Sort before comparing walks.
`total_count` is the number of rows the whole walk
returns: the same view, peer and family (every RD of a VPN family), counted
in the RIB turn that drew `page_version`, independent of the cursor.
`page_version` is the page's consistency fence
([RoutePageVersion](#pagination)), drawn from the FlowSpec versions and never
comparable with a unicast or family page's version. Pass `next_page_token` back verbatim
with the same selectors and `afi_safi`; an empty token ends the listing.
`page_size` may change between pages.

The token follows the family-page contract. It is opaque, signed and
process-local, and binds the view, peer, family and the view's table version.
A malformed or tampered token or one presented with another view, peer or
family returns `INVALID_ARGUMENT`. Any change
in the view's version class between pages returns `ABORTED`. FlowSpec keeps
its own pair of versions, separate from the unicast and family route pages:
the selected and received views share a FlowSpec table version, which a rule
added, withdrawn or reselected anywhere advances, and advertised views share
a FlowSpec export version. Session and policy events that can change every
family (peer up or down, graceful restart, route refresh, export-policy
changes) advance both. Unicast route churn does not end a FlowSpec walk
unless `rfc9117` validation re-checks a rule whose destination the change
covers; that re-check advances the FlowSpec table version even when the
verdict and selection stay the same. FlowSpec churn does not end a unicast or
family walk. Restart with an empty token. A walk that completes without
`ABORTED` saw one consistent table, except a received row's `pending` flag:
it is a live validation status, not part of the versioned snapshot.
Each page scans the view inside the RIB task but clones only the rows it
returns.

For compatibility with older daemons, request a positive page size.
Daemons that predate paging return the whole view without a token or version.
`rbgp flowspec` fetches every page. When a rule change aborts its walk, it
restarts from the first page, at most three walks in all, and then fails with
the `ABORTED` error; it never prints a partial set.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"received_peer_address":"0.0.0.0","page_size":500}' \
  localhost:50051 rustbgpd.v1.RibService/ListFlowSpecRoutes
```

Each received row contains the existing `route` projection plus `path_id`,
`selected`, `validation`, `reason`, and `pending`. Validation is `disabled`,
`local`, `feasible`, or `infeasible`; `pending` is the validation value only
when no result has completed for this candidate. Otherwise a pending
revalidation preserves the last completed value and reason, with
`pending: true`. Selection is reported independently: a completed feasible
result does not mean the candidate currently owns the selected entry.

Infeasibility reasons are `missing_destination`, `nonzero_destination_offset`,
`no_covering_unicast`, `local_covering_unicast`, `missing_as_path`,
`unsupported_as_path`, `originator_mismatch`, `leftmost_as_mismatch`,
`unknown_neighbor_as`, and `conflicting_more_specific`. An empty reason means
no completed failure. `local_covering_unicast` names an eBGP rule whose
best-match cover is a locally injected unicast route with no leftmost
`AS_SEQUENCE` ASN (no AS_PATH or an empty one), which cannot supply the
leftmost AS that RFC 9117 section 4.2 requires.
Received means retained after import policy, not a historical record of every
UPDATE. See [the feasibility decision](../adr/0135-flowspec-feasibility.md)
for opt-in validation and convergence semantics.

### Bounded VPN, labeled, RTC, BGP-LS and EVPN best pages

`ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes` and
`ListBgpLsRibRoutes` require
`view = BEST` (1), `RECEIVED` (2) or `ADVERTISED` (3). `UNSPECIFIED` (0) and
unknown values return `INVALID_ARGUMENT`. Received and advertised require
`neighbor_address`: it names the source for accepted post-policy input,
or the destination for local export state. Best accepts only the optional
`source_peer_filter`, which selects a winner's source. A neighbor in Best
or a source filter in a peer view returns `INVALID_ARGUMENT`.

Advertised rows keep the source peer in `peer_address`; they do not prove
remote receipt. Unknown received or advertised neighbors return `NOT_FOUND`,
while a known peer with no matching routes gets an empty page. An unknown
Best source returns an empty page. Group-owned VPN advertised pages return
`FAILED_PRECONDITION` while the destination is dirty, awaiting resync, or its
outbound receiver is closed before peer teardown: shared staging cannot
reconstruct that peer's last admitted announcements or undelivered withdrawals.
The same applies to a peer outside a group while its resync still owes VPN
withdrawals, for example after it left its group with a full queue. Retry after
export settles or a new session registers. The existing operator count
projection retains its behavior; the new page never presents deferred desired
rows as committed advertised routes.

VPN and labeled pages take typed `AddressFamily` values in `afi_safi`:
`ADDRESS_FAMILY_L3VPN_IPV4_UNICAST` (8),
`ADDRESS_FAMILY_L3VPN_IPV6_UNICAST` (9),
`ADDRESS_FAMILY_IPV4_LABELED_UNICAST` (10), or
`ADDRESS_FAMILY_IPV6_LABELED_UNICAST` (11), as appropriate.
`ADDRESS_FAMILY_UNSPECIFIED` (0) selects both address families of that RPC;
other values return `INVALID_ARGUMENT`. Their `prefix_filter` is an IP address
with `prefix_filter_length`, as in unicast listings. Host bits are normalized.
`longer_prefixes = true` includes longer-or-equal prefixes; otherwise the
match is exact. An empty prefix selects all prefixes, requires length 0,
and makes `longer_prefixes` irrelevant.

VPN also accepts an exact typed `rd_filter`, using the same
[lossless RD grammar](#route-distinguisher-identity) as legacy EVPN reads,
peer pages, explain, event filters and injection.

| VPN result field | Meaning |
|---|---|
| `VpnRouteEntry.route_distinguisher` | All eight RD bytes from the VPN NLRI, in wire order, including the two-byte type. An all-zero RD is eight zero bytes, not an absent RD. |
| `VpnRouteEntry.route_distinguisher_str` | The same RD as `ASN:value` or `IPv4:value`; unknown types and Type 2 RDs with ASN ≤ 65535 use `0x` plus 16 lowercase hex digits. The all-zero RD prints as `0:0`. Pass the string unchanged to `rd_filter`. |

| RTC result field | Meaning |
|---|---|
| `RtcRouteEntry.is_default` | True only for the zero-length wildcard membership, whether learned or locally originated. A `/32` also covers every Route Target but is not the default: it includes an origin AS. |
| `RtcRouteEntry.origin_as` | First 32 bits of a non-default membership NLRI, identifying the AS that originated the membership, not the Route Target administrator. Zero for the default, which carries no AS; a non-default NLRI can also carry AS 0. |

RTC accepts `ADDRESS_FAMILY_UNSPECIFIED` (0) or
`ADDRESS_FAMILY_IPV4_RT_CONSTRAIN` (12). It uses native membership fields
rather than IP prefixes or RDs: optional `origin_as_filter` and exact full
`/96` `route_target_filter` (`RT:65000:1`, numeric ASN or IPv4 administrator),
or any string that `ListRtcRibRoutes` prints for a /96 membership (`RT:`/`RO:`
text, `OV_*`, or `0x` plus 16 raw hexadecimal digits). Default and
partial RTC memberships remain visible without that full-target filter.
To check one peer's subscriptions, walk every `RECEIVED` page for that
`neighbor_address` and check RTC negotiation separately. `BEST` with a
`source_peer_filter` omits the peer's nonwinning paths, which still count
toward membership.

Those five values — `ADDRESS_FAMILY_L3VPN_IPV4_UNICAST` (8),
`ADDRESS_FAMILY_L3VPN_IPV6_UNICAST` (9),
`ADDRESS_FAMILY_IPV4_LABELED_UNICAST` (10),
`ADDRESS_FAMILY_IPV6_LABELED_UNICAST` (11) and
`ADDRESS_FAMILY_IPV4_RT_CONSTRAIN` (12) — are request selectors only. No
response carries them in a typed `AddressFamily` field: `VpnRouteEntry.afi_safi`
and `LabeledRouteEntry.afi_safi` are strings, and `RtcRouteEntry` has no family
field. Typed response values are the unicast families, the four FlowSpec
families, `ADDRESS_FAMILY_BGP_LS`/`ADDRESS_FAMILY_BGP_LS_VPN`, and
`ADDRESS_FAMILY_L2VPN_EVPN` on `BgpEvent` envelopes;
`ADDRESS_FAMILY_UNSPECIFIED` appears on `BgpEvent` envelopes for categories
without a family.

VPN and labeled-unicast received and best rows can show multiple MPLS
labels. The daemon exports only single-label routes. A multi-label
replacement withdraws the previous advertisement even without RTC.

VPN and labeled-unicast `extended_communities` strings and the RTC
`route_target` string use the lossless text form in
[Extended communities in JSON](../../crates/cli/README.md#extended-communities-in-json):
`RT:`/`RO:` text only for the encoding a policy `set` of that text produces,
otherwise `0x` plus 16 hex digits, so each string parses back to the original
value. For a full `/96` membership, `route_target_filter` accepts the RTC
`route_target` string unchanged. A partial membership's string carries its
covered bits with the rest zero, and the full-target filter never selects it.

BGP-LS accepts `ADDRESS_FAMILY_UNSPECIFIED` (0), `ADDRESS_FAMILY_BGP_LS` (6)
or `ADDRESS_FAMILY_BGP_LS_VPN` (7), and an optional raw `nlri_type_filter`
(0 selects every type). Rows are ordered by family, raw NLRI type, Route
Distinguisher, opaque NLRI bytes, source and path, so a page walk visits each
row once. A continuation token carries the last row's NLRI bytes, so BGP-LS
tokens can be larger than other family tokens.

`ListBestEvpnRoutes` reads installed best routes. Its optional filters are
`route_type_filter` (0 or 1–6), `source_peer_filter`, `rd_filter`, exact Type 2
`mac_filter`, exact 10-byte `esi_filter`, and `vni_filter` (0–16777215).
Filters combine with AND. Types without the selected MAC or ESI do not
match. VNI means a VXLAN Encapsulation Extended Community (tunnel type 8)
and either Type 2 label, the Type 1 per-EVI label, the Type 5 label, or
Type 3's PMSI label field. An MPLS label with the same numeric value does
not match.

Every request takes `page_size` (0 defaults to 100; values above 1000 clamp
to 1000) and an opaque `page_token`. The effective size is a maximum.
Even after a short page, continue until `next_page_token` is empty.
Each response includes `routes`, the exact filtered `total_count` for that
page's view, `next_page_token` and `page_version { epoch, generation }`.
Temporary row storage scales with page size. The current implementation
scans the table for each count, so a smaller page need not save CPU.
Tokens include scope, canonical filters, family,
source and Add-Path identity. A continuation is a live walk, not a
snapshot: it returns the rows after the cursor in the table as it is now, so
a table change between pages never aborts the walk. A row present for the
whole walk appears exactly once, a row removed mid-walk stops appearing, and a
row added behind the cursor is missed. Tokens are process-local and cannot
survive a daemon restart. Changed scope/filter or malformed tokens return `INVALID_ARGUMENT`.

These five RPCs are inventoried within their scoped RR-only roles. EVPN
calls must select each of Types 1–5 separately to stay inside its role;
all-types and Type 6 calls remain alpha, as do the `prefix_sid` and `smet`
entry fields. The best-request filters are included; the existing EVPN peer
MAC/ESI/VNI filters remain explicitly unstable. Authorization is unchanged:
all five methods require `sensitive_read`.

The whole-table `ListVpnRoutes`, `ListLabeledRoutes`, `ListRtcRoutes`,
`ListBgpLsRoutes` and `ListEvpnRoutes` methods have been removed. Their
replacements are `ListVpnRibRoutes`, `ListLabeledRibRoutes`,
`ListRtcRibRoutes`, `ListBgpLsRibRoutes` with `view = BEST`, and
`ListBestEvpnRoutes`, respectively; the
[upgrade note](../how-to/deployment.md#bounded-family-reads) maps each request.
A current daemon returns `UNIMPLEMENTED` for a removed method, and an older
daemon returns `UNIMPLEMENTED` for a bounded one: do not fall back to a
whole-table read when a caller requires bounded pages or peer views.

```bash
rbgp rib vpn received 192.0.2.1 --rd 65000:100 --prefix 10.0.0.0/24 --limit 100
rbgp rib labeled advertised 192.0.2.2 -a labeled-v4 --limit 100
rbgp rib rtc received 192.0.2.1 --route-target RT:65000:100 --limit 100
rbgp evpn best --mac 00:11:22:33:44:55 --vni 100 --limit 100
```

The new CLI pages print a JSON object with `view`, `neighbor` (nullable for
unscoped best), `routes`, `total_count`, `next_page_token` and `page_version`.
The plain list commands keep their JSON arrays and build them by walking
every bounded page, so rows come out in the pages' key order. `--page-token`
continues the selected page. Per-peer
views and filtered queries default to 100 rows. No CLI command requests an old
whole-table RPC.

### Route Distinguisher identity

Every RD-typed API request accepts structured text (`65000:100` or
`192.0.2.1:100`) or `0x`/`0X` followed by exactly 16 hexadecimal digits
for the complete eight wire bytes. This includes legacy EVPN lists,
paged VPN and EVPN reads, export explain, exact EVPN selectors, event
filters, and EVPN injection or withdrawal. Empty optional filters select
any RD; an empty VPN export-explain RD still selects unicast. An exact
selector or injection requires a nonempty RD.

API and CLI output renders a Type 2 RD whose ASN is at most 65535 in
canonical lowercase raw hexadecimal: `0x00020000fde80064` is distinct from
the Type 0 RD `65000:100`. Other RD display forms remain unchanged. Feed
the returned RD text into a filter or selector to retain the same identity.
The published wire crate's text parsing and display behavior are unchanged.

Existing persisted event labels and payloads keep their historical spelling;
they are not migrated or made newly distinguishable by this correction.
New EVPN event envelopes and payloads use the same lossless spelling.

### List EVPN routes

Use `ListBestEvpnRoutes` for bounded best pages. The
`ListReceivedEvpnRoutes` and `ListAdvertisedEvpnRoutes` methods require
`neighbor_address` and accept `route_type_filter` (0 or 1–6), `rd_filter`,
`page_size`, and `page_token`. They also accept the explicitly unstable
`mac_filter`, `esi_filter`, and optional `vni_filter`, with the same matching
rules as `ListBestEvpnRoutes`. The
[EVPN route-reflector boundary](v1-stable-contract.md#evpn-route-reflector-boundary)
includes calls filtered to Types 1–5 through its inventoried fields and JSON
floor; all-types and Type 6 calls remain alpha. Older servers return
`UNIMPLEMENTED` without falling back to a unicast table.

Requests with MAC, ESI or VNI filters return response metadata
`x-rustbgpd-evpn-peer-filters: mac,esi,vni`. Clients must check this
acknowledgement before interpreting rows or counts: older daemons can silently
ignore additive request fields. `rbgp` fails before printing text or JSON when
the acknowledgement is absent or different. Calls without those filters keep
their existing response behavior.

`EvpnRouteEntry.label2` is the secondary Type 2 label, zero when absent.
`tunnel_type` comes from the encapsulation extended community (8 for VXLAN)
and defaults to zero when absent.

Received means **accepted post-policy Adj-RIB-In**, including candidates that
are not best. An absent route does not prove the neighbor never sent it;
historical EVPN import rejection details are not retained. Advertised means
**committed Adj-RIB-Out** for the requested destination, after export gates and
successful outbound enqueue. It does not confirm remote receipt or installation.
Each row's `peer_address` remains its original source peer, which may differ
from the requested destination. Use [exact EVPN explain](#explain-an-exact-evpn-route)
for candidate-selection and destination export diagnostics.

These peer methods return one page with `routes`, `total_count`,
`next_page_token`, and `page_version`. The default page size is 100; the maximum
is 1000, and larger requests clamp to 1000. Rows are ordered by typed
EVPN route identity and source peer. Use the returned token with the same
neighbor, direction, and filters to continue. Changed scope or filters, malformed
or modified tokens return `INVALID_ARGUMENT`. A table change between pages does
not abort the walk: the next page returns the rows after the cursor in the table
as it is now (a live walk, not a snapshot). An empty page for an address that names
no known peer returns `NOT_FOUND`
([unknown peers](#unknown-peers-in-peer-scoped-views)). `ListAdvertisedEvpnRoutes`
returns `FAILED_PRECONDITION` (`EVPN advertised routes are unavailable until
outbound resynchronization completes`) while EVPN outbound resync/recovery or a
dirty grouped member is pending; that refusal is transient; retry after resync.
Tokens expire on daemon restart.
`page_version` is conservative across peers and families in the same table
class: the same value on every page means the walk saw no change to route
data, but does not cover live advertised restart flags. A different value
can come from an unrelated mutation. Types 3/4, attribute
changes, retained-route lifecycle changes, and peer teardown participate.

Each page scans the selected table: O(table size × log page size) work and
O(page size) retained route references/copies. Pagination bounds response memory;
it does not provide an index or a snapshot retained across mutations.

```bash
rbgp evpn received 192.0.2.1 --route-type 2 --rd 65000:100 --limit 100
rbgp evpn advertised 192.0.2.2 --rd 65000:100 --limit 100

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"neighbor_address":"192.0.2.2","route_type_filter":2,"rd_filter":"65000:100","page_size":100}' \
  localhost:50051 rustbgpd.v1.RibService/ListAdvertisedEvpnRoutes
```

The CLI prints one page and its continuation metadata; pass `--page-token '<token>'`
to resume, quoting the opaque token for the shell. `--json` returns a page
object. For selected Loc-RIB pages, use `ListBestEvpnRoutes`: each example
below returns one page, not the whole table. Repeat the same filters with the
returned `next_page_token` until it is empty. A table change between pages
does not abort the walk; the listing is a live walk, not a snapshot. Plain
`rbgp evpn` walks every page itself and prints one listing.

```bash
# First Loc-RIB page across all supported types (outside the scoped v1 profile)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"page_size":100}' \
  localhost:50051 rustbgpd.v1.RibService/ListBestEvpnRoutes

# First Type 2 (MAC/IP) page within the scoped RR-only role
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"route_type_filter":2,"page_size":100}' \
  localhost:50051 rustbgpd.v1.RibService/ListBestEvpnRoutes

# First Type 2 page filtered by Route Distinguisher
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"route_type_filter":2,"rd_filter":"65000:100","page_size":100}' \
  localhost:50051 rustbgpd.v1.RibService/ListBestEvpnRoutes

# Continue the preceding filtered query with its returned nonempty token
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"route_type_filter":2,"rd_filter":"65000:100","page_size":100,"page_token":"<next_page_token>"}' \
  localhost:50051 rustbgpd.v1.RibService/ListBestEvpnRoutes
```

For `ListBestEvpnRoutes`, `route_type_filter` accepts 0 (no filter)
or `1..=6` matching the EVPN route type numbers (RFC 7432, RFC 9136, and RFC 9251 Type 6). `source_peer_filter`
is an optional typed IP-address match (for example, expanded and compressed IPv6 spellings are equivalent); `rd_filter`
is an optional typed route-distinguisher match using the shared
[RD input grammar](#route-distinguisher-identity), including raw hexadecimal
for every RD type. Empty strings
disable each filter. Invalid filters fail with `INVALID_ARGUMENT` before the
RIB actor is queried.

Type 6 rows carry the optional `EvpnRouteEntry.smet` message (`EvpnSmetView`):
`source`, `group`, `originator_ip`, and the raw `flags` byte (0–255).
Each source/group is an `EvpnSmetAddress` with an explicit oneof value:
`{"wildcard":true}` or `{"ip":"239.1.2.3"}`. A wildcard group requires a
wildcard source; concrete source and group addresses must share a family.
The originator address may use either family independently. CLI JSON renders
source and group as `"*"` or IP strings. Flags remain payload and do not form
part of the key. Type 6 is alpha relay support; see the
[SMET boundary](rfc-notes.md#type-6-smet-reflection).

`EvpnRouteEntry` reports `stale: true` (field 19) while retained during a
source peer's RFC 4724 Graceful Restart window and `llgr_stale: true` (field
20) while retained in the RFC 9494 Long-Lived Graceful Restart stale phase
across `ListBestEvpnRoutes`, `ListReceivedEvpnRoutes`,
`ListAdvertisedEvpnRoutes`, `ExplainEvpnRoute`, and EVPN route events. In the
selected and received views both clear once the peer refreshes the route.
`ListAdvertisedEvpnRoutes` and the advertised row in `ExplainEvpnRoute`
also track the source flags. For example, a peer that joins during GR can
see `stale: true` clear after an unchanged refresh without another UPDATE.
LLGR promotion still triggers re-advertisement even when export policy
removes `LLGR_STALE`. A route that arrived with that community also reports
`llgr_stale: true` in the advertised view.

### Explain an exact EVPN route

`RibService.ExplainEvpnRoute` takes a required `EvpnRouteSelector` in `key`:
its `rd` and exactly one route-specific selector identify a single NLRI.
Optional `received_from` looks up one retained source, and `advertised_to`
evaluates one destination. Both are neighbor IP addresses. This additive,
`sensitive_read` RPC is outside the narrow v1 contract; older servers return
`UNIMPLEMENTED`. Existing unicast explain requests keep their current meaning.

The CLI uses `rbgp evpn explain <selector> --rd <RD>` with optional
`--received-from <PEER>` and `--advertised-to <PEER>`. Put these options after
the selector. Each selector is an exact key lookup, with no pattern or
longest-prefix matching:

| CLI selector | Proto selector | Required key fields beyond RD | Ethernet Tag |
|---|---|---|---|
| `ead-per-es` | `ead_per_es` | `--esi` | CLI fixes it to MAX_ET; RPC requires 4294967295 |
| `ead-per-evi` | `ead_per_evi` | `--esi`, `--ethernet-tag` | Required; MAX_ET is rejected |
| `mac-ip` | `mac_ip` | `--mac`; optional `--ip` | `--ethernet-tag` defaults to 0 |
| `imet` | `imet` | `--originator-ip` | `--ethernet-tag` defaults to 0 |
| `es` | `es` | `--esi`, `--originator-ip` | Not part of the Type 4 key |
| `ip-prefix` | `ip_prefix` | `--prefix` in canonical CIDR form | `--ethernet-tag` defaults to 0; nonzero tags are supported |
| `smet` | `smet` | `--source`, `--group`, `--originator-ip` | `--ethernet-tag` defaults to 0 |

For Type 2, omitting `--ip` (an empty RPC `ip`) selects the MAC-only key;
it does not match every host IP attached to that MAC. Type 5 prefixes must
have zero host bits. ESI uses ten colon-separated hex octets; MAC uses six.
Labels, next hop, and gateway are route payload, not selector fields. Invalid
selectors return `INVALID_ARGUMENT` before querying the RIB. The route
companion's shape and peer-scope consistency are checked after the
peer-scope lookup, so an unavailable RIB can return `UNAVAILABLE` before a
malformed companion is rejected.

For Type 6, source and group must be explicit. The CLI accepts an IP or the
quoted literal `'*'`; RPC selectors use the same `EvpnSmetAddress` oneof as
route views, and `wildcard` must be `true`. This selects the route's literal
wildcard field, not every source or group. A wildcard group requires a wildcard
source, concrete source/group families must agree, and the originator family is
independent. Flags are not selector fields.

```bash
# Exact MAC-only route, with source and destination diagnostics
rbgp evpn explain mac-ip --rd 65000:100 --mac 02:00:00:00:00:11 \
  --received-from 10.0.0.1 --advertised-to 10.0.0.2

# The same MAC with a host IP is a distinct key
rbgp evpn explain mac-ip --rd 65000:100 --mac 02:00:00:00:00:11 \
  --ip 192.0.2.11 --advertised-to 10.0.0.2

# Type 6: exact wildcard-source route with an independent IPv6 originator
rbgp evpn explain smet --rd 65000:100 --source '*' --group 239.1.2.3 \
  --originator-ip 2001:db8::1 --advertised-to 10.0.0.2

# Type 5 supports an exact IPv6 prefix and a nonzero Ethernet Tag
rbgp evpn explain ip-prefix --rd 65000:100 --ethernet-tag 100 \
  --prefix 2001:db8:100::/64 --advertised-to 10.0.0.2

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"key":{"rd":"65000:100","imet":{"ethernet_tag":0,"originator_ip":"10.0.0.1"}},"received_from":"10.0.0.1","advertised_to":"10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.RibService/ExplainEvpnRoute
```

The response is a read-only snapshot for that exact key. It walks the peer
roster using exact lookups and returns a bounded number of routes, rather than
copying every candidate or scanning the full EVPN table. `--json` exposes the
same distinctions as the text output:

| Field | Meaning |
|---|---|
| `received` | Accepted post-policy Adj-RIB-In route from `received_from`, or `null` if no source was requested or no accepted route is retained. |
| `candidate_count` | Number of currently retained accepted candidates across sources. |
| `best` | Installed Loc-RIB route, or `null` if none is installed. |
| `selection_best` | Winner of a fresh comparison over the retained candidates, without installing it, or `null` if there is no winner. |
| `compared` | Requested retained source when it loses; otherwise the runner-up when the source wins or none was requested. `null` when the requested source is not retained or there is no comparison. |
| `selection_reason` | Decisive reason why `selection_best` beats `compared`; `null` without a pair. |
| `selection_deferred` | EVPN selection is currently deferred; the installed best may differ from fresh selection or be absent. |
| `export` | Export decision for `advertised_to`, or `null` if no destination was requested. |

Selection uses the live EVPN comparator: the least-preferred stale tier
(local LLGR-stale or received `LLGR_STALE`) precedes Type 2 sticky and MAC
Mobility sequence preferences, followed by the remaining BGP criteria.
Ordinary GR-stale routes keep normal rank. A fresh comparison can still
select a stale route if that is the best retained candidate. Missing input is
not an import rejection explanation: historical
EVPN import rejection details are not retained, and absence does not prove
that a peer never sent this key.

`export.decision`, `reasons`, `gates`, and `modifications` describe a current
dry run through the shared export staging path, using **installed `best`**.
`export.staged` is the post-policy candidate that clears that path, while
`export.advertised` is the **committed local Adj-RIB-Out** route for the
requested destination. Each route's `peer_address` remains its source;
`export.peer_address` names the destination. `rbgp` prints a link-local
neighbor with its interface, as `fe80::1%eth0`; in the RPC the interface is a
[separate field](#scoped-neighbor-identity). A missing outbound session is
reported as a stopping `destination_unavailable` gate.

`already_advertised` means staging found an identical committed route and
suppressed a duplicate advertisement. `outbound_dirty` is a destination-wide
resynchronization flag, not proof that this particular route is pending.
A retained exact-encoder rejection can stop an otherwise eligible candidate.
The query neither sends nor freshly encodes an UPDATE, and committed state
is not proof of remote receipt, acceptance, or installation.

#### Inspect an explicit SRv6 Argument pair

For an IMET `key`, optional `srv6_argument_companion` (request field 4)
selects one exact EAD-per-ES key with MAX_ET and a nonzero ESI. Its RD is
independent of the IMET RD. The CLI exposes this only on `evpn explain imet`
as paired `--argument-rd` and `--argument-esi` options:

```bash
rbgp --json evpn explain imet --rd 65000:100 --originator-ip 192.0.2.3 \
  --argument-rd 65000:200 --argument-esi 00:11:22:33:44:55:66:77:88:99 \
  --advertised-to 192.0.2.9
```

Both routes are read in one RIB actor turn. `received_from` selects the same
accepted-source Adj-RIB-In for both; `advertised_to` selects the same committed
local Adj-RIB-Out for both; neither selects installed Loc-RIB. Both peer
filters together return `INVALID_ARGUMENT` when a companion is requested.
The primary snapshot remains in `received`, `export.advertised`, or `best`,
respectively. Fresh selection and staged export are never composition inputs.

The optional `srv6_argument` response (field 11) records `companion_key`,
the retained `companion` snapshot if present, `scope` (`received`, `advertised`
or `best`), `scope_peer`, `status`, `detail`, optional `sid`, and `association`.
The companion route's `peer_address` remains its source; `scope_peer` identifies
the requested source or destination. CLI JSON adds `srv6_argument` only for a
pair request and omits its `sid` when no candidate can be computed.

| Status | Meaning |
|---|---|
| `COMPOSED` / `composed` | A candidate SID combines the IMET LOC:FUNC with the selected companion's Argument. |
| `LOC_FUNC_ONLY` / `loc_func_only` | A candidate LOC:FUNC SID with zero Argument bits, including when no usable companion Argument is present or the IMET Argument length is zero. |
| `CONFLICT` / `conflict` | Both relevant Argument lengths are nonzero and differ; no candidate SID. This concerns the requested pair, not route selection. |
| `UNAVAILABLE` / `unavailable` | Required SID, structure, label or transposition input cannot be used; no candidate SID. |
| `AMBIGUOUS` / `ambiguous` | Multiple SID entries, structures or label sources prevent a unique result; no candidate SID. |

For transposed IMET Function bits, inspection uses the same PMSI label limits
as the per-route view: 24 bits for ingress replication (`0x06`) and 20 high-order
bits for SRv6 P2MP (`0x0d`). A missing or unsupported PMSI tunnel type makes
the Function unavailable; duplicate label sources remain ambiguous.

This is alpha, read-only RFC 9819 section 3.3 inspection. The association is
always `caller_selected`: computation is conditional on the caller choosing
the applicable same-egress Ethernet Segment route. Retained peer, RD and
next-hop metadata do not establish original egress identity. The result does
not assert forwarding, remote receipt or installation, and no pairing search
or service origination is performed. Advertised SID values, raw Prefix-SID
bytes and per-route Function reconstruction are unchanged.

Omitting the companion preserves the existing request meaning and CLI text
and JSON shape. An older server can ignore the additive request field; the CLI
then fails explicitly if the requested `srv6_argument` response is absent.

### List BGP-LS routes

```bash
# First page of BGP-LS and BGP-LS VPN routes in Loc-RIB
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"view": "FAMILY_ROUTE_VIEW_BEST", "page_size": 1000}' \
  localhost:50051 rustbgpd.v1.RibService/ListBgpLsRibRoutes

# BGP-LS only, selected from one peer, for Node NLRI; repeat with
# "page_token" set to each non-empty next_page_token
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"view": "FAMILY_ROUTE_VIEW_BEST", "afi_safi": "ADDRESS_FAMILY_BGP_LS", "source_peer_filter": "10.0.0.2", "nlri_type_filter": 1}' \
  localhost:50051 rustbgpd.v1.RibService/ListBgpLsRibRoutes
```

`ListBgpLsRibRoutes` is the ADR-0077 controller-facing BGP-LS surface; see
[bounded pages](#bounded-vpn-labeled-rtc-bgp-ls-and-evpn-best-pages) for its
views, paging and errors. `rbgp rib bgpls` walks every page and prints one
JSON array with `--json` (without it, a summary table). It preserves BGP-LS routes as opaque RFC 9552 objects: raw Route Distinguisher
bytes for BGP-LS VPN, raw NLRI descriptor/payload bytes, and raw BGP-LS
Attribute (type 29) bytes when present. Negotiated BGP-LS routes can also be
reflected to eligible peers through the normal route-reflector pipeline and feed
the RFC 9107 ORR topology used for per-vantage best-path selection. The daemon
does not synthesize BGP-LS from a local LSDB or negotiate BGP-LS Add-Path. GR /
LLGR stale preservation for BGP-LS and BGP-LS VPN is implemented as part of the
RR-family stale pipeline.
Its `afi_safi` filter accepts only unspecified, BGP-LS, or BGP-LS VPN.
As with EVPN, VPN, labeled-unicast, and RT-Constrain route listings, a
non-empty peer filter must parse as an IP address and matches by address
identity rather than display spelling.

`BgpLsRouteEntry` uses the same encoding in best, received and advertised views:

| Field | Value |
|---|---|
| `nlri_type`, `nlri_type_name` | Wire type (16-bit unsigned) and label: 1 `node`, 2 `link`, 3 `ipv4_topology_prefix`, 4 `ipv6_topology_prefix`. Every other wire value is preserved as `unknown_<decimal>`, including `unknown_0`. `unmodeled` is reserved for a wire-library variant the API does not yet name. |
| `route_distinguisher` | First eight bytes of the VPN NLRI value, separate from `payload`. Empty for non-VPN routes; an all-zero VPN distinguisher is eight zero bytes, not empty. |
| `raw_descriptor` | For types 1–4, the bytes after the one-byte Protocol-ID and eight-byte Identifier in `payload`, including TLV headers. Empty when there are no descriptor bytes or the type is unknown; the unknown payload remains available in `payload`. |
| `bgp_ls_attribute` | Value bytes of path attribute 29, without the path attribute header. Empty if absent or zero-length. |

### List ORR topology nodes and links

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"page_size": 1000}' \
  localhost:50051 rustbgpd.v1.RibService/ListOrrTopologyNodes

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"page_size": 1000}' \
  localhost:50051 rustbgpd.v1.RibService/ListOrrTopologyLinks
```

`ListOrrTopologyNodes` and `ListOrrTopologyLinks` page the RFC 9107 topology
built from every peer's BGP-LS Adj-RIB-In. Nodes are ordered by canonical
node key. Links are ordered by local key, remote key, then the Link NLRI
(Route Distinguisher and bytes), so parallel links between the same
endpoints each appear once even when their visible fields match. Paging
follows the [bounded family contract](#bounded-vpn-labeled-rtc-bgp-ls-and-evpn-best-pages):
`page_size` 0 defaults to 100 and values above 1000 clamp to 1000. Tokens are
process-local and signed. A continuation walks the current topology: a BGP-LS
input change between pages does not abort it. A changed or malformed token
returns `INVALID_ARGUMENT`.
A link token carries its Link NLRI bytes, so it can be larger than other
family tokens. `rbgp topology nodes` and `rbgp topology links` walk every
page and keep their JSON arrays. Both methods require `sensitive_read`.

| Topology row | Field | Value |
|---|---|---|
| `TopologyNodeEntry` | `bgp_ls_id` | BGP-LS Identifier from node-descriptor sub-TLV 513 (four-byte unsigned integer), not the NLRI's eight-byte Identifier. Zero if missing, not four bytes, or advertised as zero. |
| `TopologyNodeEntry` | `link_count` | Usable outgoing directed links, not distinct neighbors. Parallel Link NLRIs count separately; incoming-only or links without an IGP metric contribute zero. |
| `TopologyLinkEntry` | `local_key`, `remote_key` | Source and destination `TopologyNodeEntry.key`, respectively. Each is lowercase hex of the Protocol-ID byte, eight-byte big-endian Identifier, and the raw **value** of the endpoint's Node Descriptors container (local TLV 256 or remote TLV 257). A listed link has both keys. |
| `TopologyLinkEntry` | `local_router_id`, `remote_router_id` | IGP Router-ID sub-TLV 515 value at the respective endpoint, as lowercase hex, not a dotted address. Empty if missing or zero-length. Use the keys, not these display values, to join links to nodes. |

The whole-graph `ListTopologyNodes` and `ListTopologyLinks` have been removed.
`ListOrrStatus` stays unpaged. A configured vantage with no registered
peer has no row, which differs from a bound but unresolved vantage. Its
`vantages[].peers` lists each Established peer bound to the vantage, with a
link-local neighbor scoped as `fe80::1%eth0` and a numbered neighbor as its
bare address ([scoped neighbor identity](#scoped-neighbor-identity)).
`rbgp orr` prints the same strings in its `Peers` column and in `--json`
output.

`ListOrrStatusResponse` reads the vantage cache. With no peer bound to an ORR vantage, its totals and diagnostic counts are zero even if the on-demand topology pages contain rows.

| Field | Value |
|---|---|
| `topology_nodes` | Distinct canonical node keys in the cached default-topology graph. Nodes can come from Node NLRIs, Link endpoints (even without a metric), and Prefix advertisers. |
| `topology_links` | Usable directed Link NLRIs in that graph. Duplicate advertisements of one NLRI count once; distinct parallel links count separately. A link needs both endpoints and an IGP metric. |
| `input_diagnostics` | Counts for the current graph build, not lifetime counters. Counts each eligible Adj-RIB-In input before deduplication; unknown NLRI types and families with deferred selection do not count. `default_with_ignored_flex_algo` is a subset of `included_default`. Present even when all counts are zero; older servers can omit the message. |

| `OrrVantageStatusEntry` field | Value |
|---|---|
| `node_key` | Canonical `TopologyNodeEntry.key` for the node to which the vantage IP resolves; empty if unresolved. Exact link addresses take precedence over a covering prefix. |
| `bgp_ls_id` | The resolved node's four-byte BGP-LS Identifier (sub-TLV 513). Zero if unresolved, missing, the wrong length, or advertised as zero. |
| `reachable_nodes` | Distinct nodes reachable from the vantage along usable directed links, including the vantage node itself. Zero if unresolved; one for a resolved, isolated node. |

The node and link totals, per-node link count, and per-vantage reachable count stop at `4294967295` rather than wrapping.

### List BLACKHOLE discard status

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.RibService/ListBlackholeDiscards
```

Returns one row per currently observed best route carrying the RFC 7999
`BLACKHOLE` community when the opt-in FIB reconciler is active. `state` is a
`BlackholeDiscardState` enum (`BLACKHOLE_DISCARD_STATE_INSTALLED`,
`BLACKHOLE_DISCARD_STATE_REJECTED`, or `BLACKHOLE_DISCARD_STATE_FAILED`);
`reason` carries values such as `installed`, `owned`, `adopted`,
`adopted_pending_reap`, `broad_prefix`, `not_ebgp`, `active_limit_exceeded`,
`install_rate_limited`, `route_churn_deferred`, `foreign_route_exists`,
`ownership_state_unavailable`, `receipt_write_failed`, `dump_failed`,
`install_unknown`, `remove_unknown`, `remove_deferred`, `kernel_unresponsive`,
`remove_failed`, `reap_failed`, or the kernel install error string.
`remove_deferred` marks a withdrawn route, or an unclaimed one from a previous
run, that the last kernel dump did not show; the daemon deletes it when a later
dump does, or forgets it after five dumps without it.
`receipt_write_failed` marks an install refused because the ownership receipt
could not be written ahead of it; the next pass retries. Both limit reasons are retryable and may
transition to installed when active capacity or a token becomes available.
Discard routes adopted from a previous run at startup are also listed: a
leftover that no BGP route has claimed yet appears as `adopted_pending_reap`
with an unspecified peer (`0.0.0.0` or `::`) until it is reaped (`reap_failed`
if the kernel removal fails); one that a BLACKHOLE best route re-claims is
reported as `adopted` with that route's peer.
An empty list means either the reconciler is disabled or no BLACKHOLE-marked
best routes are currently visible.

### List general FIB route status

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.RibService/ListFibRoutes

rbgp rib fib          # human table
rbgp rib fib --json   # JSON array for scripts
rbgp rib fib --table edge --state rejected --reason route_limit_exceeded
rbgp rib fib --prefix 203.0.113.0/24 --neighbor 198.51.100.2
rbgp rib fib --limit 100
```

Returns one row per desired route, daemon-owned route, or one-pass
reconciliation outcome in the ADR-0061 general unicast Linux FIB runtime.
Route installation requires at least one `[[fib_tables]]` entry at startup.
With none, a [recovery worker](configuration.md#shutdown-and-table-retirement)
can still withdraw old routes. `state` is a `FibRouteState` enum (`FIB_ROUTE_STATE_INSTALLED`,
`FIB_ROUTE_STATE_REJECTED`, `FIB_ROUTE_STATE_FAILED`, or
`FIB_ROUTE_STATE_UNRESOLVED`); `reason`
carries values such as `owned`, `restart_hold`, `foreign_route_exists`,
`next_hop_family_unsupported`, `next_hop_unspecified`, `peer_not_allowed`, `policy_denied`,
`route_limit_exceeded`, `owned_route_drifted`, `next_hop_unresolved`, `dump_failed:DETAIL`,
or a kernel apply error such as `install_failed:DETAIL`. When a pre-kernel
planning query fails, this RPC preserves the last successful status snapshot;
use `bgp_dataplane_reconcile_planning_failures_total` and the matching
structured warning for the current failure.

`ListFibRoutesRequest.vrf` selects a plain VRF's writer, as in
`rbgp rib --vrf blue fib`. Omit it for global tables. Page tokens cannot
cross scopes. A VRF without an active writer returns `FAILED_PRECONDITION`.
Check that `ListFibRoutesResponse.vrf` matches the requested name before
using the rows: older daemons ignore the selector and return global data.
The CLI refuses such a response.

`ListFibRoutesRequest` supports optional filters for `table_name`, `state`,
`reason`, exact `prefix` + `prefix_length`, and `peer_address`; filters compose
with AND semantics. The prefix filter is an exact route-key match, not
longest-prefix or containment matching, so `203.0.113.0/24` does not match
`203.0.113.128/25`. Empty strings and `FIB_ROUTE_STATE_UNSPECIFIED` mean "no
filter"; for direct gRPC callers, `prefix_length` must be `0` when `prefix` is
empty. `rbgp rib fib` exposes the same filters as `--table`, `--state`,
`--reason`, `--prefix`, and `--neighbor`. `page_size` and `page_token` enable
optional pagination over the filtered status rows; `page_size = 0` keeps the
legacy full-snapshot response, and `page_token` is valid only when
`page_size > 0`. A malformed or mismatched `page_token`, or an offset past the
matching rows, returns `INVALID_ARGUMENT`. The response includes
`next_page_token` and `total_count`.

A scoped peer selector such as `fe80::1%eth0` matches the row's retained
address and interface. Rows with another interface or no recorded interface do
not match that selector.

Each request reads one complete status publication. While a new publication
is being prepared, reads can lag reconciliation. Page tokens bind the filters
and offset, not the publication. A change between pages can cause rows to
repeat or be skipped.

The first paged or filtered request for a publication can sort the full
publication on a blocking worker, and so can the first request for a new
combination of filters. An unpaged request without filters returns the
publication as it is. Later requests reuse the index for exact counts
and convert only the returned rows.
Index preparations are serialized across listeners. Canceling a request leaves
its started preparation running to completion without holding the publication
lock, so newer status rows can still be published. Unpaged reads still allocate
and return the complete matching result. The legacy dataplane event summary
uses three counts prepared with the same publication, so polling it does not
walk the FIB rows.

CLI JSON output remains a route array unless `--limit` is given (1 or
more; omit it for the full snapshot), in which case it emits an object with `routes`,
`next_page_token`, `total_count`, and optional `sampling` metadata.

`ListFibTables` and `ListFibRoutes` return the numeric Linux route protocol.
For tables it is the configured value. For routes it describes the intended
or recorded route, not the protocol of a conflicting foreign row. The CLI
shows 186 for older servers that omit it. Upgrade the daemon before using
`--protocol`: an older server can accept the change but ignore this field.

`SetFibTable` carries optional `resolve_via_table` (absent disables recursive
resolution; 1 through 254 or 256 through 4294967295, never 255). `ListFibTables`
returns it when set; table JSON reports `resolve_via_table` as `null` when
disabled, and the human table shows `RESOLVE_VIA`. Use `--resolve-via-table` on
`rbgp fib-table set`, on every set for a table that needs it because omission
disables it. An older server accepts the call but ignores the field; upgrade
the daemon first. When recursive resolution is configured, `ListFibRoutes`
`next_hops` carries the kernel gateway and an unreachable next hop has state
`unresolved`.

`ListFibTablesResponse.lookups` has one `FibTableLookup` row per table in
`tables`, read from the kernel for that response. Each row carries `table_id`,
`ipv4` and `ipv6`, both `FibLookupRule` values: `FIB_LOOKUP_RULE_PRESENT` when
an `ip rule` selects the table directly or an `l3mdev` rule selects it
through a VRF device (the rule may select only part of the traffic),
`FIB_LOOKUP_RULE_NONE` when no rule looks up the table, and
`FIB_LOOKUP_RULE_UNSPECIFIED` when the daemon cannot determine the answer.
Older daemons omit `lookups`. A kernel read that does not finish within 2 seconds reports
`FIB_LOOKUP_RULE_UNSPECIFIED` for every table.

`table_id`, `metric`, `protocol`, `prefix`, `prefix_length`, `next_hop`, and `next_hops`
describe the route identity and forwarding value. `next_hop` is the selected
best route's representative gateway; `next_hops` is the canonical installed
set for ECMP / multipath rows. The CLI human table renders `Table`, `Metric`, `Protocol`,
`Prefix`, `Next hop`, `State`, and `Reason`; JSON output uses `table_name`,
`table_id`, `metric`, `protocol`, `prefix`, `next_hop`, `next_hops`, `peer_address`,
`state`, `reason`, and optional `sampling`. Sampling is present
on `route_limit_exceeded` rows and on projection rejection reasons
(`peer_not_allowed`, `policy_denied`, `next_hop_family_unsupported`,
`link_local_next_hop_scope_missing`, `next_hop_unspecified`) whenever rows are
omitted past the per-table/reason status sample cap (128); it reports the
number of surfaced sample rows, suppressed rows, total rows in that
table/metric/reason set, the configured `max_routes` (`0` for non-limit
reasons), the status sample cap, and whether the sample is complete. When any
rows are omitted, `rbgp rib fib` also prints a `Sampling:` summary line in
human output (even without `--limit`). Pagination still applies only to
surfaced rows: `total_count` does not include suppressed rows. See [FIB route status](operations.md#view-general-fib-route-status) for the
difference between a foreign route and one that changed under rustbgpd.
The daemon releases ownership of a changed route and does not delete the
replacement on a later withdrawal.

### List next-hop state

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"address":"192.0.2.1"}' \
  localhost:50051 rustbgpd.v1.RibService/ListNextHops

rbgp nexthop                       # every known next hop
rbgp nexthop 192.0.2.1 --json      # one address and example prefixes
rbgp nexthop --unreachable         # only entries in state unreachable
```

`ListNextHops` is a `sensitive_read` outside v1. A reflector with tracking
enabled reports one row per watched address. With tracking off,
`tracking_enabled` is false and the daemon lists only recursive FIB lookups,
one row per address and resolver table. These modes are mutually exclusive.
Pages cover up to 128 rows before filtering. An empty filtered page can still
carry `next_page_token`. Counts and examples reflect the latest census, not
a frozen snapshot across pages.

`ListNextHopsRequest` fields:

| Field | Value |
|---|---|
| `address` | Exact next-hop IP address; empty lists every known entry. Non-empty invalid addresses return `INVALID_ARGUMENT`. With one exact address the response fills `prefixes`, up to eight dependent prefixes, for each matching row. |
| `unreachable` | When true, return only rows whose `state` is `unreachable`; when false, return every state. |
| `page_token` | Opaque continuation from `next_page_token`; binds address and `unreachable` and returns `INVALID_ARGUMENT` when malformed or changed. Continue while `next_page_token` is nonempty, even after an empty filtered page. |

`ListNextHopsResponse` carries `tracking_enabled`, `entries` and
`next_page_token`. `NextHopEntry` fields:

| Field | Value |
|---|---|
| `address` | Next-hop IP address. |
| `table_id` | Resolver table id; absent for a tracker row. |
| `state` | Tracker rows carry the stable verdict `reachable`, `unreachable`, or `unknown` (including before or after expiry); resolver rows carry the current recursive cover usability, not final install. |
| `reason` | Short cause for the state, or empty. |
| `metric` | Resolved metric when known; absent otherwise. |
| `via` | Up to eight kernel legs formatted `<gateway-or-address> ifindex <N>`; may be empty for a usable cover without copyable legs. |
| `changed_at` | Unix seconds of the last observed state or cover change; `0` when unknown. |
| `routes` | Tracker rows: observed candidate paths across unicast and VPN. Resolver rows: dependent projected routes for that table. |
| `prefixes` | Up to eight dependent prefix examples (IP prefix text, no RD) when `address` is exact; empty for an all-addresses list. |

`rbgp nexthop` follows every page. `--json` prints an object with
`tracking_enabled` and `entries`, with every entry field named as above and
`table_id`/`metric` as `null` when absent. Human output prints a
`Next-hop tracking: disabled` line when tracking is off and still lists
resolver entries. `--unreachable` requests only unreachable rows.

---

## EventService

The v1 methods are `WatchEvents`, `ListSessionEvents` and `ListPolicyEvents`.
`ListEvpnEvents` and the `BgpEvent` payloads `evpn`, `dataplane`,
`dataplane_route` and `bfd` are outside that guarantee.

Unified typed live event stream. Current categories are route events, session
events (peer lifecycle plus BGP NOTIFICATION sent/received metadata), policy
mutation summary events, EVPN route best-path events, dataplane status-row
summary changes for the daemon-owned FIB / BLACKHOLE discard reconcilers, live
ADR-0061 per-route FIB apply outcomes, and BFD session state changes.

| RPC | Description |
|-----|-------------|
| `WatchEvents` | Server-streaming: unified typed event stream sourced from structured daemon events |
| `ListSessionEvents` | Unary: recent session lifecycle events from the peer manager's bounded in-memory history |
| `ListPolicyEvents` | Unary: recent policy / neighbor-set / peer-group / chain mutation events from the peer manager's bounded in-memory history |
| `ListEvpnEvents` | Unary: recent EVPN route add / withdraw / best-change events from the RIB's bounded in-memory history |

**Error answers.** Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `RESOURCE_EXHAUSTED` `WATCH_EVENTS_STREAM_LIMIT` | `WatchEvents` | All watch slots are in use. Close an unused stream. |
| `UNAVAILABLE` | `WatchEvents` | The initial roster is not yet available to check a link-local filter, or the daemon is stopping, also at the end of an open stream. Reconnect with backoff. |

A stream that falls behind gets a `STREAM_LAGGED` event, not an error.

Every event carries its time as `int64 timestamp_unix_ms`, Unix epoch
milliseconds captured when the event is recorded: the `BgpEvent` envelope and
each payload (`RouteEvent`, `SessionEvent`, `NotificationEvent`,
`PolicyEvent`, `DataplaneRouteEvent`, `EvpnRouteEvent` and
`BfdSessionEvent`) carry the same value. `ListRouteEvents` returns
`RouteEvent` with the same field. The former decimal-string `timestamp`
fields are removed, and their numbers and names are reserved.

#### Event payload fields

| Event field | Meaning |
|---|---|
| `BgpEvent.event_type` | The `BGP_EVENT_TYPE_*` value in the compatibility table below. The daemon does not emit `BGP_EVENT_TYPE_UNSPECIFIED`. |
| `BgpEvent.severity` | `EVENT_SEVERITY_INFO` in general; `EVENT_SEVERITY_WARNING` for `SESSION_LOST`, `MAX_PREFIX_WARNING`, `NOTIFICATION_SENT`, `NOTIFICATION_RECEIVED`, `STREAM_LAGGED`, `DATAPLANE_ROUTE_FAILED`, `DATAPLANE_STATUS_CHANGED` when `failed > 0`, and `BFD_SESSION_DOWN`. Future event kinds may use `EVENT_SEVERITY_ERROR`. The daemon does not emit `EVENT_SEVERITY_UNSPECIFIED`. |
| `BgpEvent.stream_lag`, `StreamLagEvent.source_category` | `stream_lag` is present only on `BGP_EVENT_TYPE_STREAM_LAGGED`, instead of a data payload. `source_category` equals the envelope category: `EVENT_CATEGORY_ROUTE`, `EVENT_CATEGORY_SESSION`, `EVENT_CATEGORY_POLICY`, `EVENT_CATEGORY_DATAPLANE`, `EVENT_CATEGORY_EVPN`, or `EVENT_CATEGORY_BFD`. Both dataplane sources use `EVENT_CATEGORY_DATAPLANE`. The warning counts skipped events before filtering; BFD and per-route FIB also report bridge loss before the next surviving event. |
| `RouteEvent.event_type` | Uses a different enum from the envelope: `ROUTE_EVENT_TYPE_ADDED` when a unicast prefix gains a best path, `ROUTE_EVENT_TYPE_WITHDRAWN` when it loses its last best path, `ROUTE_EVENT_TYPE_BEST_CHANGED` when a previous and current best both exist, or `ROUTE_EVENT_TYPE_POLICY_FILTERED` for an outbound policy denial. Never zero. |
| `SessionEvent.event_type` | Same type as the envelope: the eight lifecycle types listed under `ListSessionEvents` below. Entering or leaving Established gives `BGP_EVENT_TYPE_SESSION_ESTABLISHED` or `BGP_EVENT_TYPE_SESSION_LOST`; a promotion snapshot gives `BGP_EVENT_TYPE_SESSION_STATE_CHANGED` even if the new primary is already Established. `ListSessionEvents` also returns it inside a `BgpEvent`, as `session`. |
| `SessionEvent.old_state`, `SessionEvent.new_state` | Strings, not the `SessionState` enum: `idle`, `connect`, `active`, `open_sent`, `open_confirm`, `established`, or empty when there is no such state. |
| `NotificationEvent.event_type` | `BGP_EVENT_TYPE_NOTIFICATION_SENT` when the local writer accepts the frame (not confirmation of delivery), or `BGP_EVENT_TYPE_NOTIFICATION_RECEIVED` when the peer sends it. Live only. |
| `SessionEvent.session_role`, `NotificationEvent.session_role` | `primary` for the managed session (including a candidate after promotion commits), `inbound_candidate` for a candidate before promotion. Lifecycle state changes and max-prefix warnings carry the role; peer added, removed, enabled and disabled events leave it empty. NOTIFICATION events always carry the source session's role. |
| `PolicyEvent.event_type`, `PolicyEvent.target_type` | Always `BGP_EVENT_TYPE_POLICY_CHANGED`. `target_type` identifies the edited object: `policy`, `neighbor_set`, `peer_group`, `global_import_chain`, `global_export_chain`, `neighbor_import_chain`, `neighbor_export_chain`, or `neighbor_peer_group`. A neighbor-scoped target can be `interface NAME` without a peer address. |
| `PolicyEvent.affected_peer_count` | Distinct managed neighbors whose policy or session the named edit updated, not routes or update steps. Zero means none. The wire count saturates at 4,294,967,295. |
| `BfdSessionEvent.event_type` | Same type as the envelope: `BGP_EVENT_TYPE_BFD_SESSION_UP` when `new_state` is `UP`, `BGP_EVENT_TYPE_BFD_SESSION_DOWN` when it is `DOWN` or `ADMIN_DOWN`, and `BGP_EVENT_TYPE_BFD_SESSION_STATE_CHANGED` when it is `INIT`. Removing BFD reports `BFD_SESSION_DOWN` with `new_state` `ADMIN_DOWN`, not `DOWN`. |
| `BfdSessionEvent.old_state`, `BfdSessionEvent.new_state` | `BfdSessionState` values (`BFD_SESSION_STATE_{ADMIN_DOWN,DOWN,INIT,UP}`) for the local session transition. |
| `BfdSessionEvent.diagnostic` | Local diagnostic for the transition as a stable snake_case name (RFC 5880 section 4.1). BFD events carry no strict flag and no remote-AdminDown field; those are current-session properties, not transition payloads. |
| `BfdSessionEvent.reason` | Empty. Use the envelope's `BgpEvent.summary` for display and `diagnostic` for the local cause. `GetBfdSessions` reports the current strict setting, not its value at event time. |

On a [generation-route](reload-matrix.md#sighup-reload-routes) reload, a
policy or neighbor-set event counts each updated, added, or removed neighbor
whose effective import or export chain used that definition or set before or
after the change. A sequential-route reload and a direct edit count only the
neighbors that the step itself updated, so their deletions normally report
zero. A neighbor's own assignment overrides its group's, and either overrides
the global chain in that direction. A deleted definition can therefore have a
nonzero count on the generation route. A global chain event counts peers that
took that direction's global assignment or its removal; a neighbor chain or
group assignment counts only the named neighbor. A peer-group event counts
members updated in place, replaced, added with the group's settings or
signaled to reset. Bound interface members count when their policy changes;
unbound ports and members left on their old settings do not. An unused
definition reports zero.

Each event counts a neighbor once, even if both directions changed or the
same edit updated policy and reset the session. One neighbor can appear in
several events. Do not sum the counts to get a reload total. A reset signal
does not confirm that the peer has reconnected.

### Watch unified events

```bash
# Watch the default live route + session events
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Watch only route adds for one exact prefix
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_ROUTE"], "event_types": ["BGP_EVENT_TYPE_ROUTE_ADDED"], "prefix": "203.0.113.0", "prefix_length": 24}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Watch session establishment/loss for one peer
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_SESSION"], "event_types": ["BGP_EVENT_TYPE_SESSION_ESTABLISHED", "BGP_EVENT_TYPE_SESSION_LOST"], "neighbor_address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Watch BGP NOTIFICATIONs for one peer
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_SESSION"], "event_types": ["BGP_EVENT_TYPE_NOTIFICATION_SENT", "BGP_EVENT_TYPE_NOTIFICATION_RECEIVED"], "neighbor_address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Watch policy / peer-group / chain mutation summaries
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_POLICY"], "event_types": ["BGP_EVENT_TYPE_POLICY_CHANGED"]}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Query recent session establishment/loss history for one peer
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"event_types": ["BGP_EVENT_TYPE_SESSION_ESTABLISHED", "BGP_EVENT_TYPE_SESSION_LOST"], "neighbor_address": "10.0.0.2", "limit": 20}' \
  localhost:50051 rustbgpd.v1.EventService/ListSessionEvents

# Query recent peer-scoped policy mutation history
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"event_types": ["BGP_EVENT_TYPE_POLICY_CHANGED"], "neighbor_address": "10.0.0.2", "limit": 20}' \
  localhost:50051 rustbgpd.v1.EventService/ListPolicyEvents

# Watch FIB / BLACKHOLE dataplane status-row summary changes
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_DATAPLANE"], "event_types": ["BGP_EVENT_TYPE_DATAPLANE_STATUS_CHANGED"]}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Watch per-route FIB install failures for one prefix
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_DATAPLANE"], "event_types": ["BGP_EVENT_TYPE_DATAPLANE_ROUTE_FAILED"], "prefix": "203.0.113.0", "prefix_length": 24}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Watch EVPN route best-path changes for one peer
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"categories": ["EVENT_CATEGORY_EVPN"], "event_types": ["BGP_EVENT_TYPE_EVPN_ROUTE_ADDED", "BGP_EVENT_TYPE_EVPN_ROUTE_WITHDRAWN", "BGP_EVENT_TYPE_EVPN_ROUTE_BEST_CHANGED"], "neighbor_address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents

# Query recent Type 2 EVPN route events for one RD
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"route_type_filter": 2, "rd_filter": "65000:100", "limit": 20}' \
  localhost:50051 rustbgpd.v1.EventService/ListEvpnEvents
```

`WatchEvents` is a live stream only: it does not replay the bounded
`ListRouteEvents` history and it does not persist events. The `rbgp
events watch --backfill N` command composes both RPCs client-side for route
events by subscribing live first, printing recent `ListRouteEvents` results
through the same `BgpEvent` renderer used by the live stream, and suppressing
live route events whose `event_id` was already printed. The command prints a
history block followed by the live tail; it does not server-side merge the two
streams by wall-clock timestamp.

There is no durable event cursor. On each connection:

1. Open `WatchEvents` and wait for response headers:
   [`stream.Header()` in Go](../../examples/api-go/main.go) or
   [`stream.initial_metadata()` in Python](../../examples/python-client/README.md#watch-events-from-python).
   The daemon subscribes to all requested sources before sending headers.
   `rbgp events watch` writes `watching` to stderr when it receives them,
   including with `--json`.
   Proxies must forward them without waiting for an event. An idle stream
   may never send one.
2. Buffer events while reading the snapshot. Neither `ListBestRoutes` nor
   `ListNeighbors` returns an `event_id` watermark. `page_version` checks
   route pages, not events.
3. Drain the buffer in arrival order. Re-read affected prefixes and peers
   and replace or remove their cached rows. Only route events have a
   process-local `event_id`; equal timestamps do not identify duplicates.

On `STREAM_LAGGED` or stream closure (even a clean end or `UNAVAILABLE`),
start over from step 1, including while draining the buffer.
Session events dropped before publication produce no lag warning. If
`bgp_session_event_source_dropped_total{kind="state_change"}` increases,
refresh the neighbor snapshot before applying more session changes.

The separate RPCs give no atomic
handoff: a change between a state read and a later stream open is lost with no
lag signal. gNMI `Subscribe` ON_CHANGE subscribes before its snapshot
internally. BMP to a collector, Prometheus, and the daemon logs
are the durable record.

Filters compose AND-wise across category, type, peer, family, and exact prefix.
Repeated categories are ORed, repeated types are ORed, and the two dimensions
are ANDed. A request is accepted when any selected category/type pair is real;
no intersection returns `INVALID_ARGUMENT`. An empty category or type dimension
is a wildcard for compatibility validation (the live default/opt-in selection
rules below still apply).

Synthetic `BGP_EVENT_TYPE_STREAM_LAGGED` control frames bypass ordinary
category, type, peer, family, and prefix filters after compatibility validation.

`WatchEvents` compatibility:

| Category | Compatible event types |
|----------|------------------------|
| Route | `BGP_EVENT_TYPE_ROUTE_ADDED`, `BGP_EVENT_TYPE_ROUTE_WITHDRAWN`, `BGP_EVENT_TYPE_ROUTE_BEST_CHANGED`, `BGP_EVENT_TYPE_ROUTE_POLICY_FILTERED`, `BGP_EVENT_TYPE_STREAM_LAGGED` |
| Session | `BGP_EVENT_TYPE_SESSION_STATE_CHANGED`, `BGP_EVENT_TYPE_SESSION_ESTABLISHED`, `BGP_EVENT_TYPE_SESSION_LOST`, `BGP_EVENT_TYPE_PEER_ADDED`, `BGP_EVENT_TYPE_PEER_REMOVED`, `BGP_EVENT_TYPE_PEER_ENABLED`, `BGP_EVENT_TYPE_PEER_DISABLED`, `BGP_EVENT_TYPE_MAX_PREFIX_WARNING`, `BGP_EVENT_TYPE_NOTIFICATION_SENT`, `BGP_EVENT_TYPE_NOTIFICATION_RECEIVED`, `BGP_EVENT_TYPE_STREAM_LAGGED` |
| Policy | `BGP_EVENT_TYPE_POLICY_CHANGED`, `BGP_EVENT_TYPE_STREAM_LAGGED` |
| Dataplane | `BGP_EVENT_TYPE_DATAPLANE_STATUS_CHANGED`, `BGP_EVENT_TYPE_DATAPLANE_ROUTE_INSTALLED`, `BGP_EVENT_TYPE_DATAPLANE_ROUTE_WITHDRAWN`, `BGP_EVENT_TYPE_DATAPLANE_ROUTE_FAILED`, `BGP_EVENT_TYPE_STREAM_LAGGED` |
| EVPN | `BGP_EVENT_TYPE_EVPN_ROUTE_ADDED`, `BGP_EVENT_TYPE_EVPN_ROUTE_WITHDRAWN`, `BGP_EVENT_TYPE_EVPN_ROUTE_BEST_CHANGED`, `BGP_EVENT_TYPE_STREAM_LAGGED` |
| BFD | `BGP_EVENT_TYPE_BFD_SESSION_UP`, `BGP_EVENT_TYPE_BFD_SESSION_DOWN`, `BGP_EVENT_TYPE_BFD_SESSION_STATE_CHANGED`, `BGP_EVENT_TYPE_STREAM_LAGGED` |

Route events are sourced from the structured RIB broadcast, including
export-policy denial events (`route_policy_filtered`) for unicast routes
present in Loc-RIB but filtered from an outbound peer, reported once per
session with that peer while the route stays denied. Many denials at once
follow in pages, and a path that is permitted or withdrawn before its page gets
none. A denial that ends within seconds may therefore not be reported, for
example when a policy change is undone quickly, and counting these events does
not count denials. An event reports the policy decision, whether or not the
peer can take updates at the time. A peer without an update group, such as an
Add-Path peer or one that left its group because it is slow, is told only when
its writer takes the update. An event can repeat for a path that stays denied
when a peer's policy changes again before the events of the last change are
out, when the update group that the peer left permits the path before that, or
when a selection hold ends. A consumer must therefore accept repeated denial
events;
session events are sourced from the peer manager's session broadcast and cover
both lifecycle transitions and metadata-only BGP NOTIFICATION sent/received
events; policy events are sourced from the peer manager after a runtime policy
/ neighbor-set / peer-group / chain mutation is accepted and are also retained
in the bounded `ListPolicyEvents` process-local history ring; dataplane summary
events are status-row count changes from the existing `ListFibRoutes` and
`ListBlackholeDiscards` snapshots. ADR-0061 per-route FIB dataplane events are
emitted directly by the FIB runtime when a route is installed, withdrawn, or
fails to apply; they are live only and are not replayed by `ListFibRoutes`.
EVPN events are sourced from the RIB's EVPN best-path broadcast and are also
retained in a bounded `ListEvpnEvents` process-local history ring.
The FIB `rejected` count reflects surfaced status rows; sampled projection
rejection rows (`route_limit_exceeded` and over-cap `peer_not_allowed`, `policy_denied`,
`next_hop_family_unsupported`, `link_local_next_hop_scope_missing`, and
`next_hop_unspecified` sets) carry `ListFibRoutes` sampling metadata with
suppressed-row totals, so the event count itself is not a global
suppressed-route total. Empty category and type filters subscribe to
the default route + session live stream. A non-empty type filter narrows the
stream; `BGP_EVENT_TYPE_POLICY_CHANGED`,
`BGP_EVENT_TYPE_DATAPLANE_STATUS_CHANGED`, an ADR-0061 per-route dataplane
event type, an EVPN route event type, or a `BGP_EVENT_TYPE_BFD_SESSION_*` type
with empty categories selects the corresponding opt-in stream, and
`EVENT_CATEGORY_POLICY`, `EVENT_CATEGORY_DATAPLANE`, `EVENT_CATEGORY_EVPN`, or
`EVENT_CATEGORY_BFD` selects those streams explicitly. Transport sessions send ordinary
state-change lifecycle events over
a bounded channel that is separate from the lossless TCP collision-coordination
path, so high churn can drop observability events without risking collision
handling. A state change or NOTIFICATION dropped before publication
produces neither a `stream_lagged` warning nor a history eviction.
`bgp_session_event_source_dropped_total{kind,reason}` counts these losses.
Even `evicted_total = 0` does not prove complete history.
`afi_safi` accepts only `ADDRESS_FAMILY_UNSPECIFIED` (no family filter),
`ADDRESS_FAMILY_IPV4_UNICAST`, and `ADDRESS_FAMILY_IPV6_UNICAST`; non-unicast
families — including EVPN (`ADDRESS_FAMILY_L2VPN_EVPN`), BGP-LS
(`ADDRESS_FAMILY_BGP_LS`), and FlowSpec (`ADDRESS_FAMILY_IPV4_FLOWSPEC`,
`ADDRESS_FAMILY_IPV6_FLOWSPEC`) — are rejected with `INVALID_ARGUMENT`.
When a valid unicast `afi_safi` or `prefix` filter is set, it matches unicast
route events and per-route FIB dataplane events; session, policy, EVPN, BFD,
and peerless dataplane summary events do not match those requests. Peer filters
match route, session, EVPN, BFD, and per-route FIB dataplane events; route
events also match `target_peer_address` for `route_policy_filtered`. Peer
filters do not match peerless dataplane summary events. `BgpEvent` repeats
common fields such as peer, target peer, prefix, type, and severity at the top
level even when the payload also carries them so category-agnostic clients can
render or filter events without unpacking the `oneof`.

`ListSessionEvents` accepts `neighbor_address`, lifecycle-only `event_types`,
and `limit` filters. Valid `event_types` are the eight session lifecycle types:
`BGP_EVENT_TYPE_SESSION_STATE_CHANGED`, `BGP_EVENT_TYPE_SESSION_ESTABLISHED`,
`BGP_EVENT_TYPE_SESSION_LOST`, `BGP_EVENT_TYPE_PEER_ADDED`,
`BGP_EVENT_TYPE_PEER_REMOVED`, `BGP_EVENT_TYPE_PEER_ENABLED`,
`BGP_EVENT_TYPE_PEER_DISABLED`, and `BGP_EVENT_TYPE_MAX_PREFIX_WARNING`. Empty
`event_types` means all eight lifecycle types.

The history is one ring for all peers. When it is full, the daemon evicts
the oldest `STATE_CHANGED` event, even if it occurred only once. If none
remain, it evicts the oldest event of any type. The response
carries `evicted_total` (events lost since daemon start, all peers, also
exported as `bgp_session_event_history_evicted_total`) and
`oldest_retained_unix_ms` (the timestamp of the first event in the ring,
before filtering or limiting). A nonzero `evicted_total` means rows were
dropped. `STATE_CHANGED` rows can be missing anywhere in the window.
For other types, the ring retains every event recorded after its first
remaining row. Use insertion order, not timestamps: the clock can step
backward. `rbgp events sessions` prints a note on stderr when `evicted_total`
is nonzero.

`NeighborState.last_error` is not cleared when the session reaches
Established. `last_error_unix_ms` is when the session recorded it (0 when
there is no error or the message is a daemon-owned latch or refusal). An error
older than the current session's establishment, `now - uptime_seconds`, is
history, not a cause. `rbgp neighbor` shows the time as `(at <time>)` and in
JSON as `last_error_unix_ms`.
`BGP_EVENT_TYPE_MAX_PREFIX_WARNING` is one crossing of a configured
max-prefix warning threshold (`max_prefix_warning_percent`, or the bound
itself under `max_prefix_action = "warning"`): it carries
`EVENT_SEVERITY_WARNING`, empty old and new states because nothing
transitioned, and a reason naming the scope, usage, bound, and threshold
percentage. It is never a teardown. Crossings that happen while an earlier
warning for the same scope is still queued in the daemon are folded into
that warning's single event: its reason then ends with `; N threshold
crossings since the last report`, and the usage, bound, and threshold it
names are those of the first crossing. `bgp_max_prefix_warning_total` counts
every crossing.
NOTIFICATION sent/received types are not retained in the history ring
and are rejected here with `INVALID_ARGUMENT`; subscribe to `WatchEvents` with
`BGP_EVENT_TYPE_NOTIFICATION_SENT` / `BGP_EVENT_TYPE_NOTIFICATION_RECEIVED`
for live NOTIFICATION metadata. Route event types are likewise rejected; use
`RibService.ListRouteEvents` for route history. The history ring holds at most
4096 events; `limit = 0` requests that full bounded daemon window, and larger
values are clamped to the same ceiling. Responses contain the most recent
matching events, ordered oldest-to-newest within that selected recent window.

`ListPolicyEvents` accepts `neighbor_address`,
`BGP_EVENT_TYPE_POLICY_CHANGED`, and `limit` filters. Empty `event_types`
means all policy event types, which is currently equivalent to
`BGP_EVENT_TYPE_POLICY_CHANGED`; route, session, dataplane, and
`stream_lagged` event types are rejected with `INVALID_ARGUMENT`. A peer
filter matches only peer-scoped policy mutations such as neighbor import/export
chain changes; global policy, neighbor-set, peer-group, and global-chain
mutations are peerless and do not match a `neighbor_address` filter. The
history ring holds at most 4096 events, is process-local, and resets on daemon
restart.

`ListEvpnEvents` accepts `neighbor_address`, EVPN route-event `event_types`,
`route_type_filter`, `rd_filter`, `limit`, and `page_token`. Valid event types are
`BGP_EVENT_TYPE_EVPN_ROUTE_ADDED`,
`BGP_EVENT_TYPE_EVPN_ROUTE_WITHDRAWN`, and
`BGP_EVENT_TYPE_EVPN_ROUTE_BEST_CHANGED`; empty `event_types` means all three.
The peer filter matches both the current and previous best-path peer so
withdrawals and best-path moves away from a peer remain visible to
peer-scoped dashboards. `route_type_filter` accepts EVPN route types 1 through 6
(RFC 7432 / RFC 9136 / RFC 9251), and `rd_filter` uses the same display format as
`ListBestEvpnRoutes`. The history ring holds at most 4096 events, is process-local,
and resets on daemon restart. Each response returns at most 256 events (`limit = 0` uses the 256-event count
cap, and larger values clamp to 256) and trims pages by encoded protobuf size to
a 3 MiB byte budget (always keeping at least one event) so wide
extended-community / route-target lists stay below default 4 MiB gRPC decode
limits. Events within a page are ordered oldest-to-newest, together with a
signed, process-local `next_page_token` when older matching retained events
remain. Pass `next_page_token` verbatim with the same filters to walk older
pages; malformed, pre-restart, or filter-mismatched tokens return
`INVALID_ARGUMENT`. `rbgp events evpn --all` pages until `next_page_token` is
empty and prints all retained events in chronological order.

The default `WatchEvents` capacity is at least 64 concurrent calls across
all listeners (currently 64). No client has reserved slots. Each call uses
one slot regardless of source count until it fails, ends or is canceled.
At capacity the daemon refuses new calls with `RESOURCE_EXHAUSTED` and
`WATCH_EVENTS_STREAM_LIMIT`. Read the limit from `ErrorInfo.metadata["limit"]`.
Close unused streams and back off before reconnecting.
When the gRPC server stops or restarts, it releases watch slots
and reports `UNAVAILABLE` to readers. After that shutdown, a client that
stops reading can keep the old HTTP/2 connection open, but not its watch
slot. During normal operation, a slow reader keeps its slot. Reconnect and
check retained history for missed events where available.

Each HTTP/2 connection allows up to 128 concurrent RPCs across all services.
For example, 64 watches and 64 gNMI `POLL` subscriptions leave no room for
ordinary calls. A new call can wait for a free stream or hit its deadline
before reaching the handler, without receiving `RESOURCE_EXHAUSTED`. Use a
separate connection for ordinary calls if you keep many streams open.

The daemon closes TCP connections if the client does not send the 24-byte
HTTP/2 preface within 10 seconds of accept or, for TLS, handshake completion.

On TCP listeners the daemon sends an HTTP/2 PING on a connection that has sent
no request data for 30 seconds. If the client does not answer within 20
seconds, the daemon ends every RPC on that connection and releases its
`WatchEvents` and gNMI `Subscribe` slots. A client that vanishes without
closing its connection therefore frees its slots within about 50 seconds. The
gRPC library answers PINGs itself, so they do not end a stream that has no
events or whose application reads slowly. A client that is suspended or cut
off for longer loses its streams and must reconnect. So does one behind a link
so slow that queued response data delays the PING or its answer past the 20
seconds. Unix socket listeners send no PINGs: the kernel closes the socket when
the client exits, and a suspended client keeps its streams.

A PING checks only the nearest HTTP/2 hop. Behind a proxy that answers PINGs
itself, a watch keeps its slot until the proxy ends the stream. If a client of
your own sends PINGs, check what the servers on its path accept: a gRPC server
with default settings closes a connection that sends them more often than every
5 minutes, with `too_many_pings`. The daemon has no such limit.

Over TCP, `rbgp` also sends a PING when it has received nothing for 30 seconds
while an RPC is open, and gives up if no answer arrives within 20 seconds. It
then exits with "connection to the daemon lost", as for any broken connection.
For a change, the error says that the outcome is unknown. `rbgp` cannot answer
PINGs while its own output is blocked, for example in a paused pager, so the
daemon ends an `rbgp watch` over TCP that stays blocked for about 50 seconds.
Write to a file, or use the Unix socket, if the reader can pause that long.

Slow live-stream consumers do not block the daemon. If a `WatchEvents`
subscriber falls behind the bounded broadcast channel, missed events are
skipped and `bgp_event_stream_lagged_total{service,source}` records the missed
count. `WatchEvents` emits an in-band `stream_lagged` warning for every live
source (route, session, policy, dataplane summary and per-route, EVPN, and
BFD). `StreamLagEvent.missed_count` counts skipped source events before
filtering, not the number that would have matched your subscription.
If the FIB or BFD bridge falls behind, all watchers of that source
receive the warning before the surviving events, regardless of filters.
The counter includes each event missed by the bridge once, not once per
watcher. The first dataplane watch takes its summary baseline before
returning response headers. Changes that revert between polls can still
go unseen. Use
`bgp_event_stream_subscribers{service,source}` to see active stream readers and
`bgp_route_event_history_depth` /
`bgp_route_event_history_capacity` to understand how much recent unicast route
history is available through `ListRouteEvents`. See
[`docs/reference/operations.md`](operations.md#grpc-authorization-audit-and-resource-guardrails)
for alerting guidance that combines these stream metrics with ADR-0064
authorization decision volume.

Unified event types:

| Type | Meaning |
|------|---------|
| `BGP_EVENT_TYPE_ROUTE_ADDED` | Best path for a prefix was added |
| `BGP_EVENT_TYPE_ROUTE_WITHDRAWN` | Best path for a prefix was withdrawn |
| `BGP_EVENT_TYPE_ROUTE_BEST_CHANGED` | Best path for a prefix changed |
| `BGP_EVENT_TYPE_SESSION_STATE_CHANGED` | BGP FSM state changed; payload carries old/new state and session role. An empty `old_state` marks a promotion snapshot, not an FSM step. A retry that re-enters `connect` keeps `old_state=connect` |
| `BGP_EVENT_TYPE_SESSION_ESTABLISHED` | FSM reached `Established` |
| `BGP_EVENT_TYPE_SESSION_LOST` | The session left `Established`; severity is `WARNING`. The reason names the cause, including a session task that crashed or was aborted because it did not stop in time |
| `BGP_EVENT_TYPE_PEER_ADDED` | Peer entered the authoritative managed set; payload carries new state `idle` and the neighbor's exact address and interface. An idle dynamic neighbor kept for Graceful Restart retention stays in the set, so its reconnect emits no second `PEER_ADDED` |
| `BGP_EVENT_TYPE_PEER_REMOVED` | Peer left the authoritative managed set after session retirement; payload carries no FSM state or role and preserves the neighbor's exact address and interface. For a dynamic neighbor kept for Graceful Restart retention it arrives when the neighbor is deleted, not when its session goes idle |
| `BGP_EVENT_TYPE_PEER_ENABLED` | Peer reported as administratively enabled, including at startup or after automatic max-prefix recovery |
| `BGP_EVENT_TYPE_PEER_DISABLED` | Peer reported as administratively disabled, including at startup or after repeated session crashes |
| `BGP_EVENT_TYPE_NOTIFICATION_SENT` | The local writer accepted a BGP NOTIFICATION, not necessarily delivered to the peer; payload carries direction, code, subcode, description, session role, and optional RFC 9003 shutdown reason |
| `BGP_EVENT_TYPE_NOTIFICATION_RECEIVED` | rustbgpd received a BGP NOTIFICATION from the peer; payload carries the same metadata |
| `BGP_EVENT_TYPE_BFD_SESSION_UP` | BFD session transitioned to `UP` |
| `BGP_EVENT_TYPE_BFD_SESSION_DOWN` | BFD session transitioned to `DOWN` or `ADMIN_DOWN`; removing BFD reports `ADMIN_DOWN`, not `DOWN` |
| `BGP_EVENT_TYPE_BFD_SESSION_STATE_CHANGED` | BFD session transitioned to `INIT`; the payload carries `old_state`, `new_state`, diagnostic, peer address and interface, with no strict flag and an empty `reason` |

Adding a configured peer publishes its initial administrative state. Repeating
`EnableNeighbor` or `DisableNeighbor` also publishes the state again. Neither
event proves that the state changed or that an operator made a call. For caller
identity, check the [gRPC audit log](operations.md#grpc-audit-and-resource-guardrails).

A send-hold expiry closes the session without a NOTIFICATION. Look for
code 8, subcode 0 on the session loss, not a `NOTIFICATION_SENT` event.

NOTIFICATION events are metadata-only. Raw NOTIFICATION packet data remains
limited to BMP peer-down handling; `WatchEvents` does not retain or replay it.
`NotificationEvent.shutdown_reason` (RFC 9003) is peer-supplied free text
delivered verbatim over the API — it can legally contain ANSI escape sequences
as valid UTF-8, so consumers rendering it to a terminal must sanitize it;
rustbgpd's own CLI and log paths already escape it.

Stream health event types:

| Type | Meaning |
|------|---------|
| `BGP_EVENT_TYPE_STREAM_LAGGED` | Source-scoped route, session, policy, dataplane (summary or per-route), EVPN, or BFD loss on the live stream. |

Policy event types:

| Type | Meaning |
|------|---------|
| `BGP_EVENT_TYPE_POLICY_CHANGED` | Runtime policy, neighbor-set, peer-group, or chain mutation accepted by the peer manager. Payload carries operation, target type, target, optional peer address, and affected peer count. This is a runtime-applied audit signal; config-file persistence is a separate path. |

Dataplane event types:

| Type | Meaning |
|------|---------|
| `BGP_EVENT_TYPE_DATAPLANE_STATUS_CHANGED` | FIB / BLACKHOLE installed, rejected, or failed status-row count changed; the legacy three-bucket summary intentionally ignores unresolved FIB rows, which are exposed by `ListFibRoutes` and `bgp_fib_routes_unresolved` |
| `BGP_EVENT_TYPE_DATAPLANE_ROUTE_INSTALLED` | ADR-0061 FIB runtime successfully installed or replaced one route |
| `BGP_EVENT_TYPE_DATAPLANE_ROUTE_WITHDRAWN` | ADR-0061 FIB runtime successfully removed one owned route |
| `BGP_EVENT_TYPE_DATAPLANE_ROUTE_FAILED` | ADR-0061 FIB runtime failed to apply one route operation; severity is `WARNING` |

---

## InjectionService

Programmatic route injection and withdrawal. Injected routes appear as locally
originated (peer address `0.0.0.0`) and are advertised to all peers (subject to
export policy).

| RPC | Description |
|-----|-------------|
| `AddPath` | Inject a route with specified attributes |
| `DeletePath` | Withdraw a previously injected route |
| `ListPathExportDispositions` | Per-peer export disposition of one injected unicast route; see [export read-back](#export-read-back) |
| `BatchListPathExportDispositions` | Outside v1. The same for up to 1000 injected unicast route keys per paged walk; see [batch read-back](#batch-read-back) |
| `ListFlowSpecExportDispositions` | The same for one injected FlowSpec rule; see [FlowSpec read-back](#flowspec-read-back) |
| `BatchListFlowSpecExportDispositions` | The same for up to 1000 injected FlowSpec rule keys per paged walk; see [FlowSpec batch read-back](#flowspec-batch-read-back) |
| `AddFlowSpec` | Inject a FlowSpec rule with actions |
| `DeleteFlowSpec` | Withdraw a previously injected FlowSpec rule |
| `AddLeasedPath` / `AddLeasedFlowSpec` | Inject a route or FlowSpec rule under an owner's lease; see [leased injection](#leased-injection) |
| `RenewLease` | Renew an owner's lease generation |
| `ListInjectionLeases` | List the injection lease table |
| `ListLeasedKeys` | List the keys one lease owner holds; see [reconcile an owner's keys](#reconcile-an-owners-keys) |
| `IssueMutationWindow` / `AddGuardedFlowSpec` / `DeleteGuardedFlowSpec` / `RenewGuardedLease` | Window- and revision-fenced FlowSpec mutations; see [guarded FlowSpec mutations](#guarded-flowspec-mutations) |
| `MarkReplayComplete` | Signal that a controller finished replaying after a planned restart; see [replay-complete signal](#replay-complete-signal) |
| `AddEvpnRoute` | Inject an EVPN Type 2 (MAC/IP), Type 3 (IMET), or Type 5 (IP Prefix) route; Type 5 may be interface-less or carry an overlay-index gateway; returns `FAILED_PRECONDITION` if the key is originated by the daemon |
| `DeleteEvpnRoute` | Withdraw an EVPN route previously injected via `AddEvpnRoute`; returns `FAILED_PRECONDITION` if the key is originated by the daemon |

**Error answers.** The [reasons](#injectionservice) below come as `ErrorInfo`.
Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `NOT_FOUND` | `DeletePath`, `DeleteFlowSpec`, `DeleteEvpnRoute`, `ListPathExportDispositions`, `ListFlowSpecExportDispositions` | No such injected entry. `allow_missing` on the first two makes it a success. |
| `FAILED_PRECONDITION` `OWNER_MISMATCH` or `KEY_UNOWNED` | adds and deletes | Another owner, or nobody, holds the key. Nothing changed. |
| `FAILED_PRECONDITION` `GENERATION_NOT_LIVE` | `RenewLease`, `RenewGuardedLease` | The lease ended or the daemon restarted. Announce the keys again. |
| `FAILED_PRECONDITION` `WINDOW_NOT_LIVE` | guarded add and renewal | Issue a new window. |
| `FAILED_PRECONDITION` `REVISION_MISMATCH` | guarded add and delete | The rule has another revision. Read it again. |
| `FAILED_PRECONDITION` `INCARNATION_MISMATCH` | `MarkReplayComplete` | The daemon restarted. Replay again. |
| `FAILED_PRECONDITION` | `AddEvpnRoute`, `DeleteEvpnRoute` | The daemon itself originates the key. |
| `RESOURCE_EXHAUSTED` with a reason | leased and guarded adds, `IssueMutationWindow` | An owner, key or window limit; see [Error Taxonomy](#error-taxonomy). |
| `ABORTED` `WALK_INVALIDATED` | paged listings | An entry, a session or the lease changed. Start again. |
| `UNAVAILABLE` | adds and deletes, `MarkReplayComplete` | The RIB did not take the request. Nothing changed. |
| `INTERNAL` | adds and deletes, `MarkReplayComplete` | The RIB took the request but its answer was lost. Repeat the same call or read the entry back. |

In a batch listing, a missing or malformed key is an entry of a successful
answer.

### Inject an IPv4 route

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "prefix": "10.99.0.0",
    "prefix_length": 24,
    "next_hop": "10.0.0.1",
    "communities": [4259905793]
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddPath
```

### Inject an IPv6 route

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "prefix": "2001:db8:ff::",
    "prefix_length": 48,
    "next_hop": "fd00::1",
    "origin": 0,
    "as_path": [65001],
    "local_pref": 100
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddPath
```

Optional fields: `as_path`, `origin`, `local_pref`, `med`, `communities`, `extended_communities`, `large_communities`, `path_id`.

The `prefix` and `next_hop` fields accept both IPv4 and IPv6 addresses. Prefix
length is validated against the address family (max 32 for IPv4, 128 for IPv6).
Host bits are masked without an error: `198.51.100.1` with length 24 becomes
`198.51.100.0/24`. The delete RPCs, FlowSpec prefixes, EVPN Type 5 prefixes and the prefix filters of listings, unicast explains and `WatchEvents` do the same.
`ExplainEvpnRoute` refuses host bits with `INVALID_ARGUMENT`.
An IPv4 prefix takes either next-hop family (RFC 8950). An IPv6 prefix requires
an IPv6 next hop; an IPv4 `next_hop` is rejected with `INVALID_ARGUMENT`.
Multicast and broadcast next hops are rejected.
A next hop that is the address of an iBGP peer or route-server client is
accepted, and that client gets the route too; see
[known issues](known-issues.md#open-issues) for how to withhold it.
`path_id` defaults to `0` (default path) when omitted. `4294967295` is
reserved for [`[[networks]]`](configuration.md#networks): an add or a
delete with it is `INVALID_ARGUMENT`. An own prefix and an injected route for
the same prefix are two routes, so neither call changes the configured one.
While the prefix is in `[[networks]]`, [both win over received
routes](configuration.md#networks).
Listings mark the configured one with `configured: true`, except `ListAdvertisedRoutes`, whose
rows carry the outbound path ID.

**Repeating a call:** `AddPath`, `AddFlowSpec` and their leased forms report
`CREATED`, `REPLACED` or `UNCHANGED`. `AddEvpnRoute` also replaces the route
of the same key, but its response is empty. `DeletePath` and `DeleteFlowSpec`
return `NOT_FOUND` for a missing entry, or `NOT_PRESENT` with `allow_missing`;
`DeleteEvpnRoute` always returns `NOT_FOUND`. `RenewLease` sets the deadline
anew each time.

#### Next-hop self

An unspecified `next_hop` (`0.0.0.0` or `::`, for either prefix family) means
next-hop self, the usual default for a remotely triggered blackhole (RTBH)
controller that lets the edge's own policy map a community to a discard
route. The daemon resolves it per session at export, like `set next-hop self`
in export policy, for eBGP, iBGP and route-server-client sessions alike; an
explicit export-policy next-hop action still wins. An export-policy IPv6 next
hop cannot apply to an IPv4 route toward a peer without Extended Next Hop; as
for any route, the default next hop is used instead, which for this route is
self.

| Prefix | Next hop sent on each session |
|---|---|
| IPv4 | On IPv4 transport, the local IPv4 socket address, even with Extended Next Hop (RFC 8950). On IPv6 transport with Extended Next Hop, the neighbor's `local_ipv6_nexthop` or the local IPv6 socket address in `MP_REACH_NLRI`. On IPv6 transport without Extended Next Hop, the route is not sent to that peer (`exact_export_rejected:missing_ipv4_next_hop`); the router ID is never substituted |
| IPv6 | The neighbor's `local_ipv6_nexthop`, else the session's local IPv6 address |

An IPv6 route on a session with neither, for example IPv6 unicast over an
IPv4-only session without `local_ipv6_nexthop`, is not sent to that peer.
`AddPath` still succeeds and the local read-back still shows the route: it was
accepted locally, and only the export to that peer is withheld.
[`ListPathExportDispositions`](#export-read-back) reports the peer as
withheld with reason `family_suppressed:missing_ipv6_next_hop` (eBGP) or
`exact_export_rejected:missing_ipv6_next_hop` (iBGP and route-server
clients). The daemon
never sends an unspecified next hop. How the suppression shows depends on the
session:

- **eBGP, other than route-server clients:** the whole IPv6 unicast family is
  withheld when the session establishes. The daemon logs one WARN per session
  and increments
  `bgp_export_family_suppressed_total{family="ipv6_unicast",reason="missing_ipv6_next_hop"}`.
  `rustbgpd --check` warns about such neighbors before deployment. The peer
  still receives an empty IPv6 unicast End-of-RIB with the initial table, so a
  restarting peer does not wait out its graceful-restart selection deferral
  for the family.
- **iBGP and route-server clients:** the session keeps the family, and the
  exact-export preflight refuses each next-hop-self route with reason
  `missing_ipv6_next_hop` in `bgp_exact_export_rejections_total`.

For IPv6 RTBH over IPv4 sessions, set `local_ipv6_nexthop` on the neighbor or
its peer group. A reloaded value applies to the per-route refusals on the next
route emission. On an eBGP session that withheld the family, the reload
restores it without a session reset: the session receives its full IPv6
unicast table and an End-of-RIB.

The route is stored with the unspecified next hop, so `ListBestRoutes`,
`ListReceivedRoutes`, BMP Loc-RIB and MRT show `0.0.0.0` or `::`, and a
`[[fib_tables]]` table rejects it with reason `next_hop_unspecified` rather
than installing a gateway. GoBGP (v3.37.0 and v4.10.0) also treats an
unspecified `AddPath` next hop as the session's local address for eBGP and
iBGP peers, but sends it unchanged to route-server clients.

A route-server client gets the injected `as_path` unchanged, because a route
server does not add its own AS number. Without an `as_path` the client receives
an empty AS_PATH. BIRD and FRR accept that; GoBGP drops the route. Set `as_path`
(`rbgp rib add --as-path`) to at least one ASN, such as the route server's own,
for routes injected at a route server.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "prefix": "198.51.100.7",
    "prefix_length": 32,
    "next_hop": "0.0.0.0",
    "communities": [4294902426]
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddPath
```

`4294902426` is `65535:666`, the RFC 7999 BLACKHOLE community.

### Withdraw a route

```bash
# IPv4
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix": "10.99.0.0", "prefix_length": 24}' \
  localhost:50051 rustbgpd.v1.InjectionService/DeletePath

# IPv6
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix": "2001:db8:ff::", "prefix_length": 48}' \
  localhost:50051 rustbgpd.v1.InjectionService/DeletePath

# Unspecified next hop (BLACKHOLE)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix": "198.51.100.7", "prefix_length": 32}' \
  localhost:50051 rustbgpd.v1.InjectionService/DeletePath

# Treat an already absent route as success
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix": "10.99.0.0", "prefix_length": 24, "allow_missing": true}' \
  localhost:50051 rustbgpd.v1.InjectionService/DeletePath
```

#### Unicast injection contract

A local route is identified by `(prefix, prefix_length, path_id)`. `AddPath`
is an upsert on that key, so a controller can re-announce its whole route set
on every reconcile pass:

| `AddPathResponse.outcome` | Meaning |
|---|---|
| `PATH_INJECT_OUTCOME_CREATED` | No local route had this key. |
| `PATH_INJECT_OUTCOME_REPLACED` | A local route with this key had a different next hop or attributes; the new route replaced it. |
| `PATH_INJECT_OUTCOME_UNCHANGED` | An identical local route already existed. The stored route, including its RPKI validation state, is kept and nothing is redistributed. |
| `PATH_INJECT_OUTCOME_UNSPECIFIED` | The daemon predates the field. |

`as_path` must not contain AS 0 (RFC 7607). The complete UPDATE for the
route, its own NLRI or `MP_REACH_NLRI` included, must fit in 65535 octets,
the RFC 8654 Extended Message limit, so oversized community,
extended-community, large-community or `as_path` lists return
`INVALID_ARGUMENT` before mutation. The same bound applies to every add
RPC: `AddPath`, `AddLeasedPath`, `AddFlowSpec`, `AddLeasedFlowSpec`,
`AddGuardedFlowSpec` and `AddEvpnRoute`. The size is computed with 4-octet AS
encoding, without an Add-Path path identifier, and with the route's own next
hop. A larger encoding toward a given peer (`AS_PATH` plus `AS4_PATH` for a
2-octet-AS peer, Add-Path path identifiers) and what export adds for that
peer (a prepended AS, LOCAL_PREF, a rewritten next hop, policy changes) are
not counted: a route that outgrows a peer's limit there, or that fits only an
Extended Message, is still accepted and is withheld from that peer as an
export disposition.

The outcome compares the new route with the previous *local* route only, as
for FlowSpec: replacing a local route that a received route out-selects still
reports `REPLACED`, although nothing changes on the wire. `0.0.0.0` and `::`
are the same next-hop-self route.

`OK` confirms that the route was accepted into the local Adj-RIB-In (peer
`0.0.0.0`). Selection and outbound distribution for an eligible changed route
run in the same RIB turn, before the reply.
Existing export policy, next-hop-self and admission checks still apply.
`OK` does not mean that a peer received or installed the route.

After a planned restart, while selection is deferred for a unicast family,
only local RTBH candidates participate in ordinary best path, Add-Path, ORR
and per-client best selection. A local route qualifies when it is an IPv4
`/32`, an IPv6 `/128`, or carries the standard BLACKHOLE community
`65535:666` (RFC 7999), regardless of prefix length. This covers `AddPath`
and `AddLeasedPath` with every `path_id`. Other injected unicast, including
untagged defaults and aggregates, remains retained but ineligible, like
received candidates. When selection becomes available, ordinary competition
resumes and a received route can replace a local one. Collision failback can stage that selection while
completion markers remain held. See the
[ADR-0141 amendment](../adr/0141-injection-owner-lease.md#amendment-limit-unicast-deferral-bypass-to-rtbh-2026-10-27).

`ListPathExportDispositions` reports the actual local export outcome; local
RTBH injection bypasses `selection_deferred`; other injected unicast reports
that pending reason while its family is held. A row the peer's Adj-RIB-Out
already held before the hold stays frozen there and reports `COMMITTED`
until the injection changes. `ExplainAdvertisedRoute` explains that frozen
row in every export mode, with a `selection_deferred_frozen` step. Once the
injection would export differently, or not at all (including through an ORF
installed during the hold), explain stops at `selection_deferred`: the peer
keeps the admitted row until release. That is the one deciding stop; its
detail names the gate that would apply after release. A grouped
route-server client is compared in its own control-scrubbed form. Another
eligible local path
can still out-select an RTBH route, and policy or admission can withhold or
delay export. The family's End-of-RIB remains held until release selection
is sent and all existing completion gates allow it. `MarkReplayComplete` releases
only the separate End-of-RIB grace window. It does not release selection
deferral; see
[Controller upgrade and rollback](v1-stable-contract.md#controller-upgrade-and-rollback).

`DeletePath` removes only a local route, including a leased path with
matching `owner` or `override_owner`. It never removes a received route.
During selection deferral, delete and lease expiry withdraw
the local route or select another eligible local RTBH path immediately;
removing the last eligible local path never advertises a received fallback
before selection becomes available. A key with no local route returns
`NOT_FOUND` by default. Set
`allow_missing: true` to get `OK` with outcome `NOT_PRESENT` instead, so a
controller's withdraw is idempotent across retries and daemon restarts.

| `DeletePathResponse.outcome` | Meaning |
|---|---|
| `PATH_DELETE_OUTCOME_DELETED` | A local route with this key was removed from the local Adj-RIB-In. |
| `PATH_DELETE_OUTCOME_NOT_PRESENT` | No local route had this key; returned only with `allow_missing`. |
| `PATH_DELETE_OUTCOME_UNSPECIFIED` | The daemon predates the field. |

A daemon that predates these fields ignores `allow_missing`: a missing route
returns `NOT_FOUND`, and a present route is deleted with outcome
`UNSPECIFIED`.

`rbgp rib add` prints the outcome, for example `Route 10.99.0.0/24 added
(unchanged)`, and its `--json` result carries `outcome` (`created`,
`replaced`, `unchanged`, or `unknown` for an older daemon).
`rbgp rib delete` reports the delete outcome the same way: its `--json`
result carries `outcome` (`deleted`, `not_present`, or `unknown` for an older
daemon). With `--allow-missing`, a missing route prints `Route 10.99.0.0/24
not present` and exits 0; without the flag a missing route is still an error.
An older daemon's success prints `Route 10.99.0.0/24 deleted (the daemon did
not report an outcome)`.

Injected routes are process-local. They are not written to the config and do
not survive a daemon restart. A restart can fall between two polls of any
signal, so a controller does not rely on detecting it. It reconciles
periodically and idempotently: it re-adds its whole desired route set, where
routes still present report `UNCHANGED` and cost no redistribution, and
withdraws what it no longer wants with `allow_missing: true`. It always
reconciles after reconnecting to the daemon. A `ControlService.GetHealth`
`uptime_seconds` lower than on the previous poll is an extra trigger to
reconcile at once, not the detector: a poll can see a restarted daemon whose
uptime has already passed the previous reading. A
[leased](#leased-injection) controller gets a stronger signal: renewing a
lease generation from before the restart fails. To list only injected
routes, call `RibService.ListReceivedRoutes` with
`neighbor_address: "0.0.0.0"` and skip rows with `configured = true`.

#### Export read-back

`AddPath` confirms local acceptance only. To learn which peers the route was
exported to, call `ListPathExportDispositions` with the same
`(prefix, prefix_length, path_id)` key. By default `peers` contains one row
per peer registered for outbound updates, in peer-address order. An absent
peer is not a withholding decision. Registration can lag session establishment.

`include_configured` also lists peers in the published managed roster without
outbound registration as `PATH_EXPORT_DISPOSITION_NOT_ESTABLISHED`. The
roster includes dynamic neighbors while the daemon tracks them. During
startup it can still be incomplete; wait for initial neighbor registration
before treating this as a full inventory. A link-local row carries
`peer_interface`. The roster and outbound state are not an atomic snapshot.

| `disposition` | Meaning |
|---|---|
| `PATH_EXPORT_DISPOSITION_COMMITTED` | This exact route sits in the peer's Adj-RIB-Out, committed to its outbound path. `advertised_path_id` is its outbound Add-Path identifier, 0 on single-best. |
| `PATH_EXPORT_DISPOSITION_WITHHELD` | The route is not exported to this peer; `reason` says why. |
| `PATH_EXPORT_DISPOSITION_PENDING` | Export has not settled; `reason` names what is outstanding. |
| `PATH_EXPORT_DISPOSITION_NOT_ESTABLISHED` | Managed but not registered for outbound updates. Returned only with `include_configured`. |

Committed is local send-side state. BGP carries no acceptance signal, so it
does not mean the peer received, accepted or installed the route. A route for
the same prefix from another peer, or under another local `path_id`, never
counts as this route's export: when another path is a peer's selected route,
this route is `WITHHELD` with reason `not_selected`, even though the peer has
a route for the prefix.

If no path passes per-client best, `reason` describes the injected path.
A conditional advertisement stop on that path gives `export_rule`, even if
export policy denied a sibling. A denial on the injected path gives
`export_policy`, even if a sibling stopped at the condition. The unsourced
export explanation can show both stops.

| `reason` | Disposition | Meaning |
|---|---|---|
| `family_suppressed:<reason>` | Withheld | The session negotiated the family but withholds it from export, for example `family_suppressed:missing_ipv6_next_hop` for eBGP IPv6 unicast without an IPv6 next hop. A reload that supplies `local_ipv6_nexthop` restores it. |
| `family_not_negotiated` | Withheld | The session did not negotiate the route's family. This takes precedence over any pending reason. |
| `not_selected` | Withheld | Another path won, the route ranks beyond Add-Path `send_max`, or no candidate survived selection for this peer (`no_best_route` or `no_orr_candidate`). |
| `export_policy` | Withheld | Export policy or the RFC 8212 default deny rejects the route. For per-client best, `explain_code` names the injected path's own policy stop (`policy_denied` or `rfc8212_missing_export_policy`); the unsourced export explanation's ladder can additionally end at `per_client_none_exportable` or `per_client_all_denied` when every candidate was denied. |
| `outbound_prefix_limit` | Withheld | The peer's outbound prefix limit is reached. |
| `exact_export_rejected:<reason>` | Withheld | The session's encoder refuses the route's exact wire form, for example `exact_export_rejected:missing_ipv6_next_hop`. A bare `exact_export_rejected` means a fresh probe no longer reproduces the refusal. |
| `export_rule` | Withheld | Another export gate stops the route, such as split horizon, `NO_ADVERTISE`, `NO_EXPORT`, route-server control communities, LLGR, an ORF filter, OTC or conditional advertisement. For per-client best, `explain_code` names the injected path's own stop; the unsourced export explanation's ladder can end at `per_client_none_exportable` when some paths were suppressed before ranking and none of the ranked paths passed. |
| `selection_deferred` | Pending | Graceful Restart selection deferral holds injected unicast other than local `/32`, `/128` or BLACKHOLE `65535:666` routes. An exact match to the peer's retained admitted row reports `COMMITTED`. |
| `outbound_resync` | Pending | Outbound delivery to the peer is resynchronizing, including a policy change sent in pages, a held policy page, grouped admission reconciliation, queued initial-replay changes, or an export-policy re-evaluation after a dataset change. |
| `orf_pending` | Pending | The peer negotiated ORF and has not sent its first ROUTE-REFRESH. |
| `not_yet_committed` | Pending | The route is staged but the Adj-RIB-Out does not hold it yet. |
| `not_established` | Not established | The RIB has no outbound registration for this peer. |

During a hold, an ordinary local route can remain in a grouped single-best or
per-client-best peer's Adj-RIB-Out after the group table removes it.
Read-back and `ExplainAdvertisedRoute` use that peer's retained export, including
its source and next-hop action. A changed export stays pending. The RIB retains
up to 4,096 grouped member rows and 4 MiB of charged row data per held unicast
address family. When a hold starts, the RIB inspects at most 4,096 local prefixes
per newly held unicast family across all members, including unsuccessful lookups.
If it lacks the admitted row, the disposition stays pending and explain can report
that the advertised state is resynchronizing.

New reason codes may be added. `explain_code` gives the stop code of the
[export explain](#explain-one-advertised-route-decision) ladder behind a
reason, the same vocabulary as `ExplainAdvertisedRoute`, and `detail` is
human-readable text that may change. A key with no local route returns
`NOT_FOUND`.

`deny_validation` tells a validation deny, such as route-origin validation
dropping an RPKI-Invalid blackhole, from any other policy deny without parsing
`detail`. It is empty unless `explain_code` is `policy_denied`. Then it holds
one code for each validation state the deciding export-policy statement's match
tests, carrying the route's state at evaluation: `rpki_valid`, `rpki_invalid`
or `rpki_not_found`, then `aspa_valid`, `aspa_invalid` or `aspa_unknown`.

| Deciding statement | `deny_validation` |
|---|---|
| TOML statement with `match_rpki_validation = "invalid"`, alone or with other conditions such as a prefix | `["rpki_invalid"]` |
| rpol term whose guard compares `route.rpki` and whose `reject` decides, such as `if route.rpki == invalid { reject }` | `["rpki_invalid"]` for an Invalid route |
| Statement testing both RPKI and ASPA | `["rpki_invalid", "aspa_invalid"]`, with the route's states |
| Statement testing no validation state, such as a prefix-list deny | empty |
| Later statement's deny after a statement that tested RPKI permitted | empty |
| RFC 8212 default deny | empty; `explain_code` is `rfc8212_missing_export_policy` |

The code records what the deciding statement tests, not that validation alone
decided. Statement conditions AND together, so other conditions also matched.
Inside an rpol guard under `||` or `!`, the validation comparison need not be
the operand that held. An rpol term decided by a loop, a fail-closed evaluation
error or a fail-closed bound reports no codes. New codes may be added.

`page_size` 0 returns up to 100 peers, and larger values are capped at 1000.
A non-empty `next_page_token` continues after the last peer returned. The
call is a `sensitive_read`. A page costs at most one single-prefix export
explain per peer; unregistered peers need none.

Pages are read live, one call at a time. A resumed page returns `ABORTED`
when any of these changed since the walk's first page:

- The route's content: next hops, path attributes or validation state. Removing
  the route counts as a change.
- The outbound registration set: a peer joined or left. A flap, where the peer goes
  down and comes back, counts even though the set ends up the same.
- The export policy of an Established peer, such as a reload that replaces it
  without resetting the session, or the contents of a dataset that policy, or
  the `advertise_policy` of a conditional advertisement attached to the peer,
  reads.
- Another export setting of an Established peer that changes without a
  session reset: its outbound prefix limits, a conditional advertisement
  attached to it (installed, restored, or its applied state changing), its
  peer group, its Add-Path send limits, a withheld family becoming
  exportable, its ORF filter or initial ORF gate, or its session's outbound
  encoding profile, such as a reload that changes `local_ipv6_nexthop`.
  Rewriting a setting to the value it already had does not count.
- With `include_configured`, the managed peer set: a neighbor was added or
  removed. Outbound registration also invalidates a walk that listed the
  peer as `NOT_ESTABLISHED`.

Any page, including the first, also returns `ABORTED` when such a dataset
is refreshed, or a session's outbound encoding profile changes, while the
page's rows are being evaluated, so no page mixes either.

On `ABORTED`, discard the rows already collected and restart the walk with an
empty `page_token`. A restarted walk for a removed route returns `NOT_FOUND`,
so `NOT_FOUND` on a first page always means no local route has the key.

The route check compares content, not identity. Removing the route and
restoring identical content between pages cannot be told apart from no change,
and the walk stays valid. Each row keeps the destination address and
interface used for that page, even if the neighbor changes address before
the reply arrives. Changes to other local routes do not abort a walk, unless they
change the applied state of a conditional advertisement attached to a
listed peer.

Other inputs are read live on each page and are not part of this check:
routes from other sources that change which path a peer selects or fill its
outbound prefix limit, and outbound delivery progress, such as a peer
resynchronizing or a staged route reaching its Adj-RIB-Out. A change to one
of them between pages need not abort the walk, and a peer's row reflects
them as of the page that listed it.

The `next_page_token` is opaque. It is bound to the route key,
`include_configured` and the daemon process that issued it. A token for
another key or another `include_configured`, an altered token, or one from
before a daemon restart returns `INVALID_ARGUMENT`; restart the walk with an
empty `page_token`.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix": "2001:db8::7", "prefix_length": 128}' \
  localhost:50051 rustbgpd.v1.InjectionService/ListPathExportDispositions
```

##### Batch read-back

`BatchListPathExportDispositions` is outside the v1 inventory.

`BatchListPathExportDispositions` reads many keys in one paged walk, such as
every `path` key `ListLeasedKeys` lists for an owner, excluding `flow_spec`
entries. `keys` takes the same
`(prefix, prefix_length, path_id)` keys, and `include_configured` works as
above. Each page lists keys in request order. Each key appears as one
`routes` entry that echoes the key as requested, with the key's rows as
`ListPathExportDispositions` lists them.

A malformed key does not fail the call. A key that `ListPathExportDispositions`
would refuse with `INVALID_ARGUMENT`, such as an invalid prefix address or a
`prefix_length` outside 0..=32 for IPv4 or 0..=128 for IPv6, keeps its place
as one entry with `found = false`, no rows and `error` set: `code` is
`invalid_key` and `message` begins with `keys[i]:`. Malformed keys are never
duplicates, even of each other.

A key with no local route is listed with `found = false` and no rows; the
call does not fail with `NOT_FOUND`. When `error` is unset, `found = false`
means the key had no local route when the page that lists it was read; a
malformed key also has `found = false` with `error` set. Each resumed page
also checks that every key has a route exactly when it had one on the first
page, so a key that gains or loses its route between those reads returns `ABORTED`.
The check compares reads, not the history between them: a route added and
removed again between two pages leaves nothing to compare and does not abort
the walk.

The cost of a walk is bounded in three ways:

- **Keys per walk.** A request names 1 to 1000 keys. This bounds the keys,
  not the routes or rows one response returns. An empty list, more than 1000
  keys, or a parsed key named twice after host bits are masked returns
  `INVALID_ARGUMENT` before any work. Split a larger set across walks.
  Malformed keys are never duplicates.
- **Entries per page.** `page_size` 0 returns up to 100 entries, and larger
  values are capped at 1000. Each peer row is one entry, and so is a key
  listed with no rows. Peer rows use up the page budget, so a page covers
  fewer keys as the peer count grows, and one key with more peers than the
  page size spans several pages. Each row costs at most one single-prefix
  export explain; `NOT_ESTABLISHED` rows and keys without a route cost none.
- **Route checks per page.** Every page re-reads the route of each named key
  to check the walk, so this per-page cost grows with the key count, up to
  1000 route lookups.

A key whose rows do not fit on a page is listed again at the start of the
next page with its remaining rows, so concatenate a key's entries across
pages.

A resumed page returns `ABORTED` on the changes `ListPathExportDispositions`
checks. The route check covers every named key, not only the one being listed:
if any key's route content, or whether it has a route, differs from the
first page, the whole walk aborts. Changes to local routes outside the
key list do not abort it. The `next_page_token` is bound to the keys exactly
as sent, in order, `include_configured` and the daemon process. A token for
another key list returns `INVALID_ARGUMENT`.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"keys": [{"prefix": "2001:db8::7", "prefix_length": 128},
                {"prefix": "203.0.113.9", "prefix_length": 32}],
       "include_configured": true}' \
  localhost:50051 rustbgpd.v1.InjectionService/BatchListPathExportDispositions
```

##### FlowSpec read-back

`ListFlowSpecExportDispositions` reports the per-peer export disposition of
one rule added with `AddFlowSpec`, `AddLeasedFlowSpec` or
`AddGuardedFlowSpec`, named by the same `(afi_safi, rd, components)` key.
`rd` is empty for global rules and required for VPN families 13 and 14.
This diagnostic RPC is outside v1. Rows, peer order,
`include_configured`, paging, the page-to-page `ABORTED` check and the token
rules are those of [`ListPathExportDispositions`](#export-read-back), applied
to the rule: its content is its path attributes, and the token is bound to
the rule key. A key with no local rule returns `NOT_FOUND`; a malformed key
returns `INVALID_ARGUMENT`.

The token is bound to the complete scope: it cannot resume a different RD's
walk. A peer that negotiated only global FlowSpec (AFI 1 or 2, SAFI 133)
still reports `WITHHELD` / `family_not_negotiated` for a VPN rule without
the corresponding SAFI-134 family.

`COMMITTED` means the peer's Adj-RIB-Out holds this key from the local rule,
with the attributes export would send now. A received rule with the same key
never counts: when it is the selected rule, the local rule is `WITHHELD` with
`not_selected`. `advertised_path_id` is always 0. Graceful Restart selection
deferral does not hold a local rule, so `selection_deferred` is not reported;
a daemon without that exemption reports the hold as pending. The reasons are a
subset of the unicast ones:

| `reason` | Disposition | FlowSpec meaning |
|---|---|---|
| `family_not_negotiated` | Withheld | The session did not negotiate the rule's FlowSpec family. |
| `not_selected` | Withheld | A received rule with the same key is selected (no `explain_code`), or no rule is selected (`no_best_route`). |
| `export_policy` | Withheld | Export policy, or the RFC 8212 default deny, rejects the rule. |
| `export_rule` | Withheld | A gate before or after policy stops it; `explain_code` is `no_advertise_suppressed`, `no_export_suppressed`, `llgr_stale_suppressed`, `ibgp_split_horizon` or `no_advertise_policy_suppressed`. |
| `exact_export_rejected` | Withheld | The session's encoder refuses the rule. |
| `outbound_resync`, `not_yet_committed` | Pending | As for unicast. |
| `not_established` | Not established | As for unicast, with `include_configured`. |

Export policy evaluates a FlowSpec rule with RPKI state `not_found` and ASPA
state `unknown`, so `deny_validation` reports `rpki_not_found` or
`aspa_unknown` when the deciding statement tests them. Each row costs one
FlowSpec export evaluation, and no policy counters move.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"afi_safi": "ADDRESS_FAMILY_IPV4_FLOWSPEC",
       "components": [{"type": 1, "prefix": "192.0.2.0/24"}],
       "include_configured": true}' \
  localhost:50051 rustbgpd.v1.InjectionService/ListFlowSpecExportDispositions
```

##### FlowSpec batch read-back

`BatchListFlowSpecExportDispositions` is
[`BatchListPathExportDispositions`](#batch-read-back) for FlowSpec rules,
such as every FlowSpec key `ListLeasedKeys` lists for an owner. `keys` takes
`LeasedFlowSpecKey` values, the same `(afi_safi, rd, components)` keys
`ListFlowSpecExportDispositions` takes, and one walk may mix global and VPN
families and RDs. Each response lists `rules` in request order; each entry
echoes the key as requested, with its rows as
`ListFlowSpecExportDispositions` lists them. This diagnostic RPC is outside
v1. Daemons that predate it return `UNIMPLEMENTED`.

The contract is that of the unicast batch, with the FlowSpec key validation:

- A key with no local rule is listed with `found = false` and no rows; the
  call does not fail with `NOT_FOUND`.
- A malformed FlowSpec key does not fail the call either. A key that
  `ListFlowSpecExportDispositions` would refuse with `INVALID_ARGUMENT`, such
  as a non-FlowSpec family, a VPN key without an RD, a global key with one,
  or invalid or out-of-order components, keeps its place as one entry with
  `found = false`, no rows and `error` set: `code` is `invalid_key` and
  `message` begins with `keys[i]:`.
- A request names 1 to 1000 keys. An empty list, more than 1000 keys, or a
  parsed key named twice returns `INVALID_ARGUMENT` before any rule is read.
  Only the duplicate-key error names the offending index (`keys[i]`).
  Two parsed keys are the same
  when they name the same family, RD and components. Malformed keys are
  never duplicates, even of each other: each is reported at its own index.
- `page_size` counts entries: each peer row is one, and so is a key listed
  with no rows, including a malformed key. A key whose rows do not fit
  continues at the start of the next page.
- Every page re-reads the rule of each named key. A resumed page returns
  `ABORTED` when any key's rule content (its path attributes), or whether it
  has a rule, differs from the first page, or on the peer, policy and
  managed-set changes `ListPathExportDispositions` checks. A malformed key
  never has a rule, so it never aborts a walk.
- The `next_page_token` is bound to the keys exactly as sent, in order,
  `include_configured` and the daemon process. A token from another key list
  or from another export-disposition RPC returns `INVALID_ARGUMENT`.

Each page reads all its keys in one RIB turn, so the rows on one page
describe one RIB state. Across pages, the `ABORTED` check above keeps every
key's rule and the peer and policy inputs as they were on the first page.
Loc-RIB selection, which decides `not_selected` when a received rule with the
same key wins, and outbound delivery progress are read live on each page and
are not fenced, so a later page can reflect a change to them.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"keys": [
         {"afi_safi": "ADDRESS_FAMILY_IPV4_FLOWSPEC",
          "components": [{"type": 1, "prefix": "192.0.2.0/24"}]},
         {"afi_safi": "ADDRESS_FAMILY_IPV4_FLOWSPEC",
          "components": [{"type": 2, "prefix": "198.51.100.7/32"},
                         {"type": 3, "value": "=6"}]}],
       "include_configured": true}' \
  localhost:50051 rustbgpd.v1.InjectionService/BatchListFlowSpecExportDispositions
```

#### Leased injection

Unowned injected state lives until it is deleted or the daemon stops, so a
controller that stops while the daemon runs leaves its routes and rules in
place. `AddLeasedPath` and `AddLeasedFlowSpec` take the same request as
`AddPath` and `AddFlowSpec` plus an `InjectionLease { owner, lease_seconds }`,
and return the same outcome plus the owner's `LeaseGeneration`
([ADR-0141](../adr/0141-injection-owner-lease.md)). Every entry an owner adds
shares that owner's one lease across all families and VPN RDs. Separate
deadlines require separate owners. When the lease's deadline passes without a
renewal or a further leased add, the daemon withdraws all of the owner's
routes and rules in one RIB turn, logs a WARN line with the counts and the
lag from the deadline, and counts it in
`bgp_injection_lease_expiries_total{owner}`.

| Rule | Behavior |
|---|---|
| `owner` | 1-64 bytes of `[A-Za-z0-9._-]`, else `INVALID_ARGUMENT` |
| `lease_seconds` | 5-3600, else `INVALID_ARGUMENT` |
| Leased add, owner has a live lease | Joins it; the deadline becomes `max(current, now + lease_seconds)` and never moves earlier |
| Leased add, no live lease | Starts a new generation. The current limit is 64 live owners across both namespaces (`X` and `guarded:X` use two slots), else `RESOURCE_EXHAUSTED` (`LEASE_OWNER_LIMIT`) |
| Leased add of a key the owner does not hold | The current limit is 16,384 keys per owner, unicast and FlowSpec together, else `RESOURCE_EXHAUSTED` (`LEASE_KEY_LIMIT`); keys awaiting expiry still count |
| `RenewLease(owner, generation, lease_seconds)` | Sets the deadline to exactly `now + lease_seconds`, which may shorten it; `FAILED_PRECONDITION` (`GENERATION_NOT_LIVE`) unless `generation` is the owner's live lease |
| Leased add on a key held by another owner | `FAILED_PRECONDITION` (`OWNER_MISMATCH`) |
| Leased add on a key held by no owner | `FAILED_PRECONDITION` (`KEY_UNOWNED`); delete the unowned entry first or, for unicast, add under another `path_id` |
| Unowned add on an owned key | `FAILED_PRECONDITION` (`OWNER_MISMATCH`) |
| `DeletePath`/`DeleteFlowSpec` | `owner` must match the entry (`""` for unowned) unless `override_owner` is set, else `FAILED_PRECONDITION`: `OWNER_MISMATCH` when an owner holds the entry, `KEY_UNOWNED` when an owner is named but the entry is unowned |

Every rejection above leaves the RIB, the lease table and the wire unchanged.
Each ownership or generation `FAILED_PRECONDITION` carries one
`google.rpc.ErrorInfo` detail with `domain: "rustbgpd"` in the
`grpc-status-details-bin` trailer. Match `reason` (in parentheses above),
not the message. Use `tonic-types` in Rust or `status.Convert(err).Details()`
in Go. In Python, call `grpc_status.rpc_status.from_call(error)` from
`grpcio-status` and unpack `ErrorInfo` for the `rustbgpd` domain as in
[`error_reason`](../../examples/python-client/controller.py).

A lease is live while `now < deadline` on the daemon's monotonic clock, so a
renewal at exactly the deadline fails. A renewal never creates or resurrects a
lease. On `GENERATION_NOT_LIVE` or a changed generation from a leased add,
re-add the owner's full desired state. Run one replay pass at a time.
Record each owner's generation on its first add. If it changes mid-pass,
schedule another pass instead of starting one inside the add handler.

Store a `LeaseGeneration` and compare it as an opaque pair:
both `incarnation` and `sequence` must match, and neither alone orders or
identifies a generation. `incarnation` is a random `fixed64` and `sequence`
a `uint64`, so proto JSON (for example grpcurl output) renders both as
strings, such as `{"incarnation": "3238451053446743976", "sequence": "1"}`;
keep them as strings rather than parsing them into floating-point numbers. In `rbgp rib` JSON
lines, `route.lease.generation.incarnation` is a string but `sequence` is a
number. Use a parser that preserves 64-bit integers. For `RenewLease`, renew
well inside the lease, for example every third of it.
`RenewLease` is served from the lease table and never waits behind RIB work.

A leased add whose outcome is unknown, such as a deadline, a lost connection
or `INTERNAL` "RIB manager dropped reply" (which can follow a commit), may be
retried as the same leased add. Whether or not the first attempt committed,
the entry is owned intent: the retry joins the owner's lease, or starts a new
generation if it has expired, and a leased add never becomes permanent
injection.

List the retained rules again at intervals, for example with every renewal,
and add back what is missing. An operator can remove a leased FlowSpec rule by
hand. The lease then stays live, and `WatchEvents` has no event for FlowSpec
rules, so neither a successful renewal nor a quiet watch shows that a rule is
still there.

`ListInjectionLeases` keeps listing an owner past its deadline, with
`lease_remaining_ms: 0`, until the expiry pass scheduled for that deadline
takes it and hands its routes to the RIB for withdrawal; the routes may still
be present until the RIB applies that batch. Remaining 0 means expired and
pending removal: `RenewLease` refuses that generation with
`GENERATION_NOT_LIVE`, so a controller that adopts such an entry after its
own restart re-adds its full desired state instead of renewing.

Expiry removes local intent only. Other eligible routes or rules can keep
applying; during selection deferral only local RTBH unicast (`/32`, `/128`
or BLACKHOLE `65535:666`) and local FlowSpec candidates are eligible.
The daemon makes no promise about remote acceptance or enforcement. The lease
bounds how long a stopped controller's state outlives it; when the daemon
itself stops, peers drop the routes as their sessions close or their Graceful
Restart timers run out. SIGHUP does not touch leases. A daemon that predates
these RPCs answers `UNIMPLEMENTED` and creates nothing, so never retry a failed leased
add through `AddPath` or `AddFlowSpec`.

The lease RPCs, the delete `owner` and `override_owner` fields and the
read-back below are part of the v1 inventory. A daemon restart invalidates
every generation: injected state is process-local, so after a restart the
first renewal returns `FAILED_PRECONDITION` and the controller re-adds. The
[v1 contract](v1-stable-contract.md#injection-lease-lifecycle) lists the
pinned semantics. When peers withdraw an expired entry, and whether a
dataplane stops enforcing it, are outside the guarantee.

`RibService.ListReceivedRoutes` with `neighbor_address: "0.0.0.0"` and
`ListFlowSpecRoutes` with `received_peer_address: "0.0.0.0"` report each
owned entry's `injection_owner`, `lease_generation` and `lease_remaining_ms`
(0 means expired, withdrawal pending); unowned entries leave them unset. The
three are set together or not at all, so a row with only some of them is
malformed.
An unscoped `ListReceivedRoutes` and `ListBestRoutes` report them on a local
route too. No other reply does: `ListAdvertisedRoutes` (its `path_id` is the
outbound one), `ExplainBestPath`, `LookupBestPath`, and the selected and
advertised views of `ListFlowSpecRoutes` always leave the three fields unset.
An empty `injection_owner` there does not mean that the entry is not leased;
read the owner from one of the listings above.
`PolicyService.ListPrePolicyRoutes` lists only neighbor routes, which are
never leased.
`InjectionService.ListInjectionLeases` lists the lease table, sorted by
`owner`. `rbgp rib received 0.0.0.0` and `rbgp flowspec received 0.0.0.0`
show each owned entry's owner and remaining lease, in text and under `lease`
in `--json`.

##### Reconcile an owner's keys

`InjectionService.ListLeasedKeys` lists exactly the keys one owner holds:
each unicast key as the `(prefix, prefix_length, path_id)` that `DeletePath`
takes, each FlowSpec key as the `afi_safi`, `rd` and `components` that
`DeleteFlowSpec` takes, with the key's `LeaseGeneration` and
`lease_remaining_ms` (0 means expired, withdrawal pending). Another owner's
keys and unowned entries never appear. Keys come in a fixed order: unicast
keys first, by prefix and `path_id`, then FlowSpec keys by AFI (IPv4 before
IPv6), then optional RD (global rules with no RD before VPN rules, RDs in byte
order), then the rule's encoded NLRI bytes with their length prefix. That
byte order is stable across pages; it is not RFC 8955 rule priority (for
example, a `/32` destination rule sorts before a `/48`).
An absent RD identifies SAFI 133; a present RD identifies SAFI 134. The
existing `t1` cursor preserves that complete identity, including boundaries
between global scope and two RDs with identical components. `page_size` 0
returns up to 100 keys, larger values are capped at 1000, and a non-empty `next_page_token`
continues after the last key returned, so a key added or removed elsewhere
does not shift the pages. `ListLeasedKeys` is a `sensitive_read`, served
on read-only listeners.

VPN lease keys report family 13 or 14 and their lossless RD. Echo both into
a delete: either VPN family without its RD returns `INVALID_ARGUMENT`,
including when an older client drops the unknown RD field. It cannot address a global
sibling. Every scoped key counts toward the same per-owner cap; an RD does
not create another lease or quota.

Every page carries `generation`, the owner's live generation the walk is
bound to, so an empty page is never ambiguous:

| `generation` | `keys` | Meaning |
|---|---|---|
| absent | any | The owner has no live lease. Re-add the whole desired state; any keys listed are expired and awaiting withdrawal. |
| present | some | The owner's keys. Each row carries its own `generation`: a row whose generation differs from the page's belongs to an expired generation and awaits withdrawal (`lease_remaining_ms` 0). Renewing the live generation does not keep it; re-add it if it is still wanted. |
| present | none | A live lease that holds no keys. |

A walk is bound to the daemon process and to the owner's generation at its
first page. If the daemon restarts, or the owner's lease expires or a new
generation starts, before a later page, that page returns `ABORTED` with no
keys and a `google.rpc.ErrorInfo` whose `reason` is `WALK_INVALIDATED`
(domain `rustbgpd`): start the walk again with an empty `page_token`. A walk that began
with no live lease also aborts if any lease generation started since, even
one that expired again before the next page. A token from a previous daemon
process is never accepted, and a token is valid only for the owner it was
issued for: another owner's token returns `INVALID_ARGUMENT`. Adding or deleting keys does not
change the generation, so it does not abort a walk. Errors are always gRPC
statuses, never an empty `OK` page.

For a `guarded:` owner, use the prefix only for reads. To remove a listed
rule, call `DeleteGuardedFlowSpec` with the bare owner and the listed
`admission_revision`. Use [guarded mutations](#guarded-flowspec-mutations)
for adds and renewals too.

For ordinary leases, a controller that restarts while the daemon keeps
running can reconcile its previous process's keys as follows:

1. List its owner's keys page by page, restarting the walk on `ABORTED`.
2. Re-add each key it still wants with a leased add; this joins the owner's
   live lease, or starts a new generation if the old one expired.
3. Delete each listed key it no longer wants with `DeletePath` or
   `DeleteFlowSpec`, passing its `owner`.
4. Renew with the generation the leased adds returned.

The listing reads the daemon's state at the time of each page; a key can
expire between the listing and the delete, so delete with `allow_missing:
true`. After a daemon restart the owner holds no keys: injected state is
process-local, and the keys the controller adds again carry the new
process's `incarnation`. The FlowSpec `components` come back in the daemon's
canonical spelling, for example `==80` for a request's `=80`, which
`DeleteFlowSpec` accepts unchanged.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"owner": "rtbh-pop1"}' \
  localhost:50051 rustbgpd.v1.InjectionService/ListLeasedKeys
```

To remove an owned entry by hand, for example a blackhole still announced for
a controller that is wedged or gone, delete it as its owner or override the
owner:

```bash
rbgp rib delete 198.51.100.7/32 --override-owner
rbgp flowspec delete -a ipv4_flowspec --match "dest=203.0.113.7/32" --owner rtbh-pop1
```

Without either flag, a delete of an owned entry fails with exit status 1,
names the owner and points at both flags. Deleting an entry does not stop a
live controller from adding it again; stop the controller, or let its lease
lapse, first. The leased adds and `RenewLease` are `operator_only`; a
successful `RenewLease` is audited at INFO rather than WARN. A delete's audit summary names the owner and
generation the removed entry held, so an `override_owner` delete names the
owner it bypassed; a different requested owner is logged as
`requested_owner`. The summary is diagnostic text, not contract: its field
order and separators may change; only the owner, generation and
`requested_owner` values it names are documented. The owner is a label that
keeps controllers from changing each other's state by mistake, not a
security boundary between operators.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "path": {"prefix": "198.51.100.7", "prefix_length": 32,
             "next_hop": "0.0.0.0", "communities": [4294902426]},
    "lease": {"owner": "rtbh-pop1", "lease_seconds": 30}
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddLeasedPath

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"owner": "rtbh-pop1", "generation": {"incarnation": "<from the add>",
       "sequence": "<from the add>"}, "lease_seconds": 30}' \
  localhost:50051 rustbgpd.v1.InjectionService/RenewLease
```

#### Connecting a controller

Injection writes require the `operator` role. For a local controller, see
[Authentication and TLS](#authentication-and-tls) and choose either:

- **Owner-only Unix socket.** Run as the daemon user and connect to
  `unix:///var/lib/rustbgpd/grpc.sock` with insecure channel credentials.
  Check the [channel authority](#client-connection-guidance) and
  [socket path](security.md#unix-socket-path-integrity). A non-sticky
  `0775` ancestor fails even with a private socket directory. Use daemon-owned
  `0700` directories for the socket parent, `runtime_state_dir` and, for
  confirmed changes, the config file's parent.
- **Loopback TCP with a bearer token.** Send `authorization: Bearer <token>`
  on every call. Use channel credentials where possible:
  [Python local credentials](../../examples/python-client/README.md) or
  Go `grpc.WithPerRPCCredentials` with `RequireTransportSecurity` returning
  false. If your library refuses call credentials without TLS, attach
  metadata per call; the [Go controller
  example](../../examples/api-go/README.md#what-the-controller-example-shows)
  does the latter.

In C++ these are, for example:

```cpp
// Owner-only Unix socket.
grpc::ChannelArguments args;
args.SetString(GRPC_ARG_DEFAULT_AUTHORITY, "localhost");
auto uds = grpc::CreateCustomChannel("unix:///var/lib/rustbgpd/grpc.sock",
                                     grpc::InsecureChannelCredentials(), args);

// Loopback TCP with a bearer token, added to every call.
auto tcp = grpc::CreateChannel("127.0.0.1:50051",
                               grpc::InsecureChannelCredentials());
grpc::ClientContext context;
context.AddMetadata("authorization", "Bearer " + token);
```

Do not expose the listener beyond loopback to reach a remote controller;
see [security](security.md) for the remote mTLS posture.

#### Guarded FlowSpec mutations

A leased mutation can commit long after the controller sent it: it can wait
before its handler runs, for RIB queue admission and behind RIB work, and a
client timeout cancels none of these. The guarded methods
([ADR-0144](../adr/0144-guarded-flowspec-mutations.md)) fence a FlowSpec rule
against that. They are part of the
[v1 contract](v1-stable-contract.md#guarded-flowspec-mutations), which pins
their API shape only.

| RPC | Behavior |
|---|---|
| `IssueMutationWindow(owner, window_seconds)` | Issues a window living `window_seconds` (1..=120). The current limits are 64 live windows per owner and 4,096 in total. Exceeding either returns `RESOURCE_EXHAUSTED` |
| `AddGuardedFlowSpec(rule, lease, window, admission_revision)` | A leased FlowSpec add, checked against the window when it commits. The owner's deadline becomes `max(current, min(now + lease_seconds, window expiry))`: the add caps any extension at its window but keeps a later deadline set earlier, which the new rule then shares. `admission_revision` is a nonzero client-chosen value stored with the rule |
| `DeleteGuardedFlowSpec(rule key, owner, admission_revision)` | Removes the rule only at its admission revision: `DELETED`, or `NOT_PRESENT` for an absent rule. Needs no window |
| `RenewGuardedLease(owner, generation, lease_seconds, window)` | Sets the deadline to exactly `min(now + lease_seconds, window expiry)`, which may shorten it |

`IssueMutationWindowResponse.window_remaining_ms` is the full lifetime at issuance: `window_seconds` × 1,000 (1,000–120,000 ms). The daemon starts the window on its monotonic clock; time spent delivering the reply is not deducted from this field.

A guarded `rule` is an `AddFlowSpecRequest` and accepts the same component
grammar, actions, communities and VPN scope as `AddFlowSpec`. A rule needs no
destination component: for example, a source host with protocol, source ports
and TCP flags, a typed `redirect_ip` and a standard community. Export policy
evaluates such a rule without a prefix, so a prefix term does not match it;
match its communities instead.

A window's expiry is therefore not the rule's withdrawal deadline. The
owner's lease never outlives the latest-expiring window it used, and no
window lives more than 120 s after it was issued. Schedule renewal from
`lease_remaining_ms` on the rule, in `ListInjectionLeases` or in the last
renewal reply, not from `lease_seconds`. Allow for reply delay and obtain a fresh window before
renewing. Reusing the old window cannot extend the lease past its expiry
and can shorten it.

Owners are named without a prefix in requests. The daemon keeps a guarded
owner's rules and lease in a separate namespace and reports it as
`guarded:<owner>`: in `FlowSpecRouteEntry.injection_owner`, in
`ListInjectionLeases`, and as the owner `ListLeasedKeys` takes. The leased
and unleased methods cannot add, renew or delete a guarded owner's state;
`DeleteFlowSpec` with `override_owner` remains the operator's break-glass.
Read-back reports each guarded rule's revision under the same name it is
written with: `FlowSpecRouteEntry.admission_revision` and
`LeasedKey.admission_revision`.

| Refusal | Status |
|---|---|
| Malformed owner, `window_seconds` outside 1..=120, `admission_revision` 0, missing window, rule, lease or generation, `lease_seconds` outside 5..=3600 | `INVALID_ARGUMENT` |
| Window expired, unknown, another owner's or another process's | `FAILED_PRECONDITION`, `WINDOW_NOT_LIVE` |
| Present rule at another revision, or at the same revision with another payload; delete of another revision | `FAILED_PRECONDITION`, `REVISION_MISMATCH` |
| Rule held by another owner, guarded or not, or by no owner | `FAILED_PRECONDITION`, `OWNER_MISMATCH` or `KEY_UNOWNED` |
| Renewal of a generation that is not live | `FAILED_PRECONDITION`, `GENERATION_NOT_LIVE` |
| Window cap reached | `RESOURCE_EXHAUSTED`, `OWNER_WINDOW_LIMIT` or `GLOBAL_WINDOW_LIMIT` |

On a guarded add with more than one fault, malformed input
(`INVALID_ARGUMENT`), ownership (`OWNER_MISMATCH` or `KEY_UNOWNED`), the
per-owner key limit (`LEASE_KEY_LIMIT`), and, for a present rule, revision
and payload (`REVISION_MISMATCH`) are checked before window liveness
(`WINDOW_NOT_LIVE`); the live-owner limit (`LEASE_OWNER_LIMIT`) is checked
after the window. A guarded renewal checks its window before the generation,
so a dead window returns `WINDOW_NOT_LIVE` even when the generation is not
live.

These refusals, `UNIMPLEMENTED` (method absent) and `PERMISSION_DENIED`
(insufficient role) mean nothing changed. Treat any other failure, including
`DEADLINE_EXCEEDED`, `UNAVAILABLE`, `INTERNAL` or a lost connection, as an
unknown outcome. Never fall back to leased or unleased methods for a guarded
mutation.

- **Add:** read back `admission_revision` or retry the same revision and
  payload under a live window (`UNCHANGED` if already present).
- **Delete:** repeat at the same revision (`NOT_PRESENT` once gone).
  To change a rule, delete it at its revision and add it with a new one.
  Never reuse a revision for a different admission of the same key.
- **Renew:** check the lease generation and remaining time with
  `ListLeasedKeys` or `ListInjectionLeases`.
- **Issue a window:** neither listing recovers a lost `IssueMutationWindow`
  ID. Retrying creates another window. The first can still count against
  both limits until it expires.
- **Mark replay complete:** `MarkReplayComplete` is idempotent.

All four methods are `operator_only`. A successful `IssueMutationWindow` or
`RenewGuardedLease` is audited at INFO rather than WARN.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"owner": "scrubber", "window_seconds": 60}' \
  localhost:50051 rustbgpd.v1.InjectionService/IssueMutationWindow

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "rule": {"afi_safi": "ADDRESS_FAMILY_IPV4_FLOWSPEC",
             "components": [{"type": 1, "prefix": "203.0.113.7/32"}],
             "actions": [{"traffic_rate": {"rate": 0}}]},
    "lease": {"owner": "scrubber", "lease_seconds": 30},
    "window": {"incarnation": "<from the window>", "sequence": "<from the window>"},
    "admission_revision": "1"
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddGuardedFlowSpec
```

### Replay-complete signal

After a planned restart, the
[End-of-RIB grace window](configuration.md#planned-restart-end-of-rib-grace-window)
holds End-of-RIB toward configured Graceful Restart helpers. A controller
listed in `[global] gr_eor_replay_owners` releases it early, once its replay
is done:

1. Read the daemon incarnation `I` from `ControlService.CheckLiveness`
   (or `LeaseGeneration.incarnation` from a leased add) before replaying.
2. Re-add the full desired state.
3. Call `MarkReplayComplete(owner, I)`.

The signal is sent through the RIB queue after the controller's earlier
injections, and each add commits before its RPC returns, so every route
added before the call reaches the helpers ahead of the released End-of-RIB.
Release needs every listed controller (AND); the window's deadline still
releases End-of-RIB if one stays silent. Windows belong to the configured
neighbors from daemon start, so the release also covers a neighbor whose
session is not up yet: when it establishes, its initial table ends in
End-of-RIB once the other convergence gates allow it.

This signal releases only the replay grace window. It does not release
selection deferral or other convergence and refresh holds. Local RTBH unicast
(`/32`, `/128` or BLACKHOLE `65535:666`) and FlowSpec injection are eligible
during selection deferral without this signal; other injected unicast waits
for selection to become available. Ordinary policy and admission checks
still apply.

| Result | Meaning |
|--------|---------|
| OK `RELEASED` | This owner was the last one awaited; the replay grace hold was released. Other convergence gates still apply. |
| OK `RECORDED` | Recorded; `awaiting` lists the listed owners that have not signaled |
| OK `NOT_EXPECTED` | The owner is not in `gr_eor_replay_owners`; nothing changed (logged at WARN) |
| OK `NOT_HOLDING` | No End-of-RIB is held: a cold boot, no window configured, or the window already ended. Nothing is released; the signal is still recorded for this incarnation |
| `FAILED_PRECONDITION`, `ErrorInfo` reason `INCARNATION_MISMATCH` | `I` is not the current incarnation: the daemon restarted. Nothing changed; read `I` again and replay again |

A repeated signal for the same owner changes nothing. The RPC is
`operator_only` and outside the v1 stable surface. Like the lease owner, the
owner name is a label, not an authenticated identity: any operator credential
can signal for any owner. The signal proves only that the controller replayed
its own desired state.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"owner": "gobgp-bridge", "incarnation": "<from CheckLiveness>"}' \
  localhost:50051 rustbgpd.v1.InjectionService/MarkReplayComplete
```

### Inject a FlowSpec rule

Component types 1 and 2 (destination and source prefix) take `prefix`. All other
types, such as 3 (IP protocol or IPv6 Next Header), 4 (port) and 5 (destination
port), take `value`. Leave the other field empty: a `value` on type 1 or 2, or a
`prefix` on any other type, returns `INVALID_ARGUMENT` in adds, deletes and
export-disposition queries (`invalid_key` for that key in a batch query). To
match a prefix and a port, send two components.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "afi_safi": "ADDRESS_FAMILY_IPV4_FLOWSPEC",
    "components": [
      { "type": 1, "prefix": "203.0.113.0/24" },
      { "type": 4, "value": "==80" }
    ],
    "actions": [
      { "traffic_rate": { "rate": 0.0 } }
    ]
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddFlowSpec
```

### Withdraw a FlowSpec rule

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "afi_safi": "ADDRESS_FAMILY_IPV4_FLOWSPEC",
    "components": [
      { "type": 1, "prefix": "203.0.113.0/24" },
      { "type": 4, "value": "==80" }
    ]
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/DeleteFlowSpec
```

The daemon returns values in one canonical form: `80` and `=80` come back as
`==80`, `>=1024&<=65535` as `>=1024 & <=65535`, and the TCP flags `2` as
`0x0002/match`. The order of terms stays. A controller that compares text must
compare this form, or it takes its own live rule for a stale one. Deletes
accept every spelling.

FlowSpec component lists must be non-empty, in strictly ascending type-code
order with no type repeated, and limited to the supported RFC 8955 /
RFC 8956 unicast component set. The daemon does not reorder components; an
out-of-order or repeated type is rejected with `INVALID_ARGUMENT`. Each
injected or withdrawn rule must also encode to at most 4095 NLRI payload
bytes; larger rules are rejected with `INVALID_ARGUMENT`.
Prefix lengths must be at most 32 for IPv4 or 128 for IPv6; oversized
lengths are rejected rather than clamped. IPv4 prefix offsets must be zero.
For IPv6, use length and offset both zero for an all-address match; otherwise
`offset < length <= 128`. The API canonicalizes skipped leading bits to
zero before forming the rule key. Each numeric value must fit its field:
at most 255 for IP protocol, ICMP type and ICMP code, 65535 for the port
components and packet length, 63 for DSCP, and 1048575 for the IPv6 Flow
Label. A fragment value may set only DF (`0x01`, IPv4 only), IsF (`0x02`),
FF (`0x04`) and LF (`0x08`). These checks apply to global and VPN
adds, deletes and export-disposition queries.

`AddFlowSpec`, `AddLeasedFlowSpec` and `AddGuardedFlowSpec` also reject
incompatible packet headers with `INVALID_ARGUMENT` (RFC 8955 §4.2 and
RFC 8956 §3). For global and VPN rules:

- A port needs TCP or UDP. TCP flags need TCP. Neither can match alongside
  an ICMP type or code.
- An explicit protocol expression must allow the required protocol: TCP
  (6), UDP (17), ICMP (1 for IPv4) or ICMPv6 (58 for IPv6).
- With any of those transport fields, a fragment expression must allow
  an unfragmented packet or a first fragment.

These checks do not prove that all numeric conditions can hold at once.
They do not affect rules learned from peers or the keys used for reads
and deletes. A controller can still delete a key saved before the upgrade.

#### FlowSpec injection contract

A local rule is identified by `(afi_safi, rd, components)`, with an empty RD
for global SAFI 133. `AddFlowSpec` is an upsert on that key, so a controller
can re-announce its whole rule set on
every reconcile pass:

| `AddFlowSpecResponse.outcome` | Meaning |
|---|---|
| `FLOW_SPEC_INJECT_OUTCOME_CREATED` | No local rule had this key. |
| `FLOW_SPEC_INJECT_OUTCOME_REPLACED` | A local rule with this key had different actions or communities; the new payload replaced it. |
| `FLOW_SPEC_INJECT_OUTCOME_UNCHANGED` | An identical local rule already existed. Nothing is redistributed. |
| `FLOW_SPEC_INJECT_OUTCOME_UNSPECIFIED` | The daemon predates the field. |

The outcome compares the new rule with the previous *local* rule only. A
received rule with the same key does not affect it, even when that received
rule is the selected one: replacing an out-selected local rule still reports
`REPLACED`, although nothing changes on the wire.

`OK` confirms that the rule was accepted into the local Adj-RIB-In (peer
`0.0.0.0`). Selection and outbound distribution run in the same RIB turn,
before the reply. `OK` does not mean that a peer received or installed the
rule, and a received rule with the same key can out-select it. Injected rules
are process-local: after a daemon restart, the controller must inject them
again.

Graceful Restart selection deferral after a planned restart does not hold a
local rule, leased or not
([ADR-0141 amendment](../adr/0141-injection-owner-lease.md#amendment-injected-flowspec-skips-selection-deferral-2026-10-26)).
While deferral holds the FlowSpec family, only local rules can win a new
selection. A re-injected rule goes through export policy and outbound
admission without waiting for release, including on a later peer's initial
table.
Rules received from peers wait for the deferral to release, except that a rule
already advertised when the deferral started stays while its source has it and
the peer may have it. The family's End-of-RIB also waits, so a Graceful Restart
helper keeps the stale rules from the previous session until then. When
deferral releases, the ordinary FlowSpec best-path order chooses between a
local rule and a received rule with the same key; a received rule that wins replaces the local one on the wire, and
the local rule then reads `selected: false` and `not_selected`.

`DeleteFlowSpec` removes only a local rule. A leased rule requires its
owner or an override. Use `DeleteGuardedFlowSpec` for a revision check;
`override_owner` bypasses ownership and can remove a guarded rule.
A key with no local rule returns `NOT_FOUND` by
default. Set `allow_missing: true` to get `OK` with outcome `NOT_PRESENT`
instead, so a reconciling controller can treat "already gone" as drift rather
than a failure. The same selection and distribution timing as `AddFlowSpec`
applies to a successful delete.

| `DeleteFlowSpecResponse.outcome` | Meaning |
|---|---|
| `FLOW_SPEC_DELETE_OUTCOME_DELETED` | A local rule with this key was removed from the local Adj-RIB-In. |
| `FLOW_SPEC_DELETE_OUTCOME_NOT_PRESENT` | No local rule had this key; returned only with `allow_missing`. |
| `FLOW_SPEC_DELETE_OUTCOME_UNSPECIFIED` | The daemon predates the field. |

A daemon that predates these fields ignores `allow_missing`: a missing rule
returns `NOT_FOUND`, and a present rule is deleted with outcome
`UNSPECIFIED`. Because such a daemon returns `OK` only after removing a rule,
`UNSPECIFIED` on success means the rule was deleted; it never means the rule
was absent.

To list the injected global rules, call `RibService.ListFlowSpecRoutes`
with `received_peer_address: "0.0.0.0"`. Set family 13 or 14 explicitly to
list injected IPv4 or IPv6 VPN rules. The received view returns every local
rule in the requested family scope, including one a received rule currently out-selects
(`selected: false`), with `route.peer_address` set to `0.0.0.0`. Selection
deferral never holds a local rule, so `selected: false` on a local rule means
a received rule with the same key is selected. A rule in a peer's received
view can also read `selected: false` because deferral still holds its family
after a planned restart; `NeighborState.selection_deferral` shows an active
row for the family while it does. Validation
reads `disabled` by default and `local` when `[flowspec] validation` is
enabled; local rules never report `feasible` or `infeasible`.

This command reads the first page. For the complete inventory, follow
[`next_page_token`](#paging-flowspec-listings) until it is empty.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"received_peer_address": "0.0.0.0"}' \
  localhost:50051 rustbgpd.v1.RibService/ListFlowSpecRoutes
```

`rbgp flowspec add` prints the outcome, for example `FlowSpec rule added
(unchanged)`, and its `--json` result carries `outcome` (`created`,
`replaced`, `unchanged`, or `unknown` for an older daemon).
`rbgp flowspec delete` reports the delete outcome the same way: its `--json`
result carries `outcome` (`deleted`, `not_present`, or `unknown` for an older
daemon). With `--allow-missing`, a missing rule prints `FlowSpec rule not
present` and exits 0; without the flag a missing rule is still an error. An
older daemon's success prints `FlowSpec rule deleted (the daemon did not
report an outcome)`.
`rbgp flowspec received 0.0.0.0` shows injected global rules; add
`-a l3vpn_ipv4_flowspec` or `-a l3vpn_ipv6_flowspec` for VPN rules.

The global IPv4/IPv6 modes of `AddFlowSpec`, `DeleteFlowSpec`, and the
selected, local-intent and advertised listings belong to the
[scoped v1 controller contract](v1-stable-contract.md#flowspec-controller-boundary).
Remote received-candidate mode, `Config.flowspec`, and the shared
`ReceivedFlowSpecRouteEntry.path_id`, `.validation`, `.reason`, `.pending`
fields and `FlowSpecValidationStatus` enum remain alpha. The gRPC promotion
does not promote FlowSpec CLI commands or their output. The same pre-v1
compatibility rules apply during 0.x; once v1.0 is tagged, removal of the
inventoried surfaces is no earlier than 2.0. Follow the
[controller upgrade guidance](v1-stable-contract.md#controller-upgrade-and-rollback)
for older servers, view acknowledgements and desired-state replay.
The [bounded dual-stack controller qualification](../artifacts/interop/m22-flowspec-controller-20261002/README.md)
exercises 100 local rules against FRR 10.7.1, including retained intent,
committed export policy, peer replay, and restart reconciliation. It does not
qualify receive-side feasibility validation, GR/LLGR retention, or dataplane
enforcement.

The dated receipt preserves the as-run driver hash and observations. Its
30-second convergence and 90-second session polling windows checked elapsed
time only after failed observations; a successful observation could finish
after the window. It therefore establishes functional convergence, not a
strict latency bound. The current driver also rejects success at or after
the deadline, covered by an offline clock-controlled regression. These are
acceptance deadlines; in-flight observation commands retain their own timeouts.
The current FRR oracle also rejects additional match components in both table
paths and detailed rows. An offline recheck of all 26 retained snapshots passed
with those checks, covering 980 paths and their matching detailed rows without
changing the original receipt or driver identity.

#### VPN FlowSpec controller API

Families `ADDRESS_FAMILY_L3VPN_IPV4_FLOWSPEC` (13) and
`ADDRESS_FAMILY_L3VPN_IPV6_FLOWSPEC` (14) originate IPv4 and IPv6 VPN FlowSpec
with explicit RD identity and Route Target attributes. The existing plain,
leased and guarded add/delete RPCs, `ListFlowSpecRoutes`, `ListLeasedKeys`
`ListFlowSpecExportDispositions` and `BatchListFlowSpecExportDispositions`
retain that scope. These additions are
outside v1; the global controller contract above is unchanged.
[ADR-0146](../adr/0146-vpn-flowspec.md) records the original IPv4-only design.
The IPv6 extension keeps that origination contract, using
[RFC 8955 §8](https://www.rfc-editor.org/rfc/rfc8955.html#section-8) for VPN
scope and [RFC 8956 §§2–3](https://www.rfc-editor.org/rfc/rfc8956.html#section-2)
for AFI 2 / SAFI 134 and IPv6 components. This API does not create a local
VRF or provide receive/reflection, router installation or traffic
enforcement guarantees.

The [pinned GoBGP qualification](../artifacts/interop/vpn-flowspec-qualification-20261106/README.md)
covers RD/RT preservation, replacement, withdrawal, family isolation and
239/240-byte NLRI framing. Nonzero IPv6 prefix offsets do not interoperate
with GoBGP 4.11.0 through 4.13.0: its codec uses the full prefix length instead of the
RFC 8956 pattern length. Offset-zero IPv6 and IPv4 checks passed; router
installation and forwarding remain unqualified.

| Message | Scope fields |
|---|---|
| `AddFlowSpecRequest`, including leased/guarded wrappers | `rd` (7), `route_targets` (8) |
| `DeleteFlowSpecRequest` | `rd` (6) |
| `DeleteGuardedFlowSpecRequest` | `rd` (5) |
| `LeasedFlowSpecKey` | `rd` (3) |
| `ListFlowSpecExportDispositionsRequest` | `rd` (6) |
| `FlowSpecRouteEntry` | `rd` (13), `route_targets` (14) |

Both VPN families require an RD of type 0, 1 or 2. Structured input accepts
`asn16:u32`, `a.b.c.d:u16` and `asn32:u16`; `0x` plus 16 hexadecimal digits
preserves an exact supported encoding. A small-ASN type-2 RD reads back in
raw hex so re-injection retains its type. Global families reject a nonempty
RD or typed `route_targets`. Components use their selected AFI's grammar,
including source-prefix matches. Family 13 rejects IPv6 prefixes, nonzero
prefix offsets and the IPv6 Flow Label component (type 13). Family 14
accepts IPv6 prefixes, valid prefix offsets and Flow Label, with the IPv6
upper-layer protocol and fragment semantics of RFC 8956; it rejects IPv4
prefixes. In families 4 and 14, a fragment (type 12) value may set only IsF
(`0x02`), FF (`0x04`) and LF (`0x08`); DF (`0x01`) is IPv4-only, and it or
any reserved bit is rejected. The rule plus its eight-octet RD must fit in 4,095 bytes, leaving
at most 4,087 bytes for components. Invalid scope or payload is rejected
with `INVALID_ARGUMENT` before mutation.

A VPN add requires at least one scope RT, typed in `route_targets` or raw
in `extended_communities`. Supported scope RTs have exact types `0x00`,
`0x01` or `0x02` and subtype `0x02`. Non-transitive raw forms (`0x40`–`0x42`)
remain passthrough values and do not satisfy this requirement. A redirect
action is not a scope RT. Typed RTs accept the same administrator grammar
as `FlowSpecRedirect.route_target`: AS2, IPv4, AS4 and RFC 5396 asdot+.
A small-ASN AS4 RT reads back as `0.ASN:value` to preserve its encoding.
Both families use the existing FlowSpec actions; API acceptance does not
establish a receiver's support for an action or combination.

Rows return scope RTs both typed and raw. VPN injection sorts scope RTs by
their eight encoded bytes and places them after the other extended communities.
It preserves duplicate raw RTs and the relative order of non-RT communities.
Re-inject each RT in **one**
representation: retain `route_targets` and remove their raw twins, or leave
`route_targets` empty and retain the raw values. With distinct scope RTs,
an otherwise identical payload is `UNCHANGED` in either representation.
Raw RT duplicates remain accepted and appear in both read-back lists; replay
such rows using the raw list with `route_targets` empty. Repeated typed RTs,
including aliases for the same encoded value, and typed/raw duplicates
return `INVALID_ARGUMENT`. Removing duplicates changes the payload: a plain
or same-owner leased retry can be `REPLACED`, while a guarded retry under
the same revision returns `REVISION_MISMATCH`. Keep the existing typed-or-raw
action rule too. Global raw-community behavior remains unchanged.

Identical components in global scope, RD A and RD B are separate keys,
as are rules in different AFIs. An RT-only plain or same-owner leased update
replaces one key's attributes.
It sends a replacement to eligible peers and withdraws from peers whose
export policy now rejects the rule. A guarded RT change under the held
revision returns `REVISION_MISMATCH`: delete that revision, then add the
new payload under a new revision. Changing the RD creates a new key; retire
the old identity explicitly. One owner's lease and 16,384-key cap span all
of its RDs and families; admission revisions remain scoped to each key.

The CLI uses the same identity and scope attributes:

```bash
rbgp flowspec add -a l3vpn_ipv4_flowspec --rd 64500:40 --route-target 64500:777 \
  --match "dest=192.0.2.0/24 port==80" --action drop
rbgp flowspec add -a l3vpn_ipv6_flowspec --rd 64500:40 --route-target 64500:777 \
  --match "dest=2001:db8::/48 port==80" --action drop
rbgp flowspec received 0.0.0.0 -a l3vpn_ipv6_flowspec
rbgp flowspec delete -a l3vpn_ipv6_flowspec --rd 64500:40 \
  --match "dest=2001:db8::/48 port==80"
```

Repeat `--route-target` for multiple RTs. Each peer must explicitly enable
the corresponding VPN family; see the
[controller configuration](../../examples/vpn-flowspec-controller/config.toml).

The release floor is **0.82.0**: it is the first published release containing
this API. `HealthResponse.daemon_version` alone does not establish support.
Pin a build containing this contract and require the read-only local-intent
probe for each required family, which needs no peer:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"afi_safi": 13, "received_peer_address": "0.0.0.0"}' \
  localhost:50051 rustbgpd.v1.RibService/ListFlowSpecRoutes
```

Use `afi_safi: 14` for the IPv6 probe. A supporting daemon acknowledges
`received_view: true`, even when the result is empty. A daemon that does
not recognize the requested family returns `INVALID_ARGUMENT`.
A transport or authentication failure is not that
capability result. Never retry a refused VPN request as global FlowSpec,
or send an RD with a global family: an older daemon can ignore the unknown
RD field and operate on the global key. A family requiring an RD is refused
without one on the new API, protecting old clients that echo lease keys.

### Inject an EVPN Type 2 (MAC/IP) route

`AddEvpnRoute` and `DeleteEvpnRoute` accept the required `rd` in the shared
[RD input grammar](#route-distinguisher-identity). The raw form, `0x`/`0X`
plus 16 hex digits, preserves all eight bytes, including RD types 3 and
above. The RD type is independent of the EVPN `route_type`, which accepts
2, 3, and 5.

The daemon tracks routes injected through the API separately from routes the
daemon originates itself (IMET, local Type 2, SVI gateway, Type 5 IP-VRF, and
Ethernet Segment Type 1/4). While the daemon holds a route at a key,
`AddEvpnRoute` returns `FAILED_PRECONDITION` and leaves the RIB unchanged. If
the daemon later originates the same route key that a client added earlier,
the daemon's route replaces the API route, takes ownership, and logs a warning
naming the route; when the daemon later withdraws that route, the replaced API
route does not come back and the client must add it again. Note one limit: the
daemon treats an API-injected route with a different next hop like a route
learned from a remote device, so while that route exists the daemon may not
advertise that MAC itself. API-injected EVPN routes are held in memory only
and are not persisted across a restart.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "route_type": 2,
    "rd": "65000:100",
    "ethernet_tag": 0,
    "mac": "02:00:00:aa:bb:cc",
    "ip": "10.0.0.5",
    "label": 100,
    "next_hop": "10.0.0.2",
    "route_targets": ["65000:100"]
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddEvpnRoute
```

`disable_vxlan_encap` defaults to `false` — the RFC 8365 §5.1.2 VXLAN
Encapsulation extended community (tunnel-type=8) is attached
automatically. Set `disable_vxlan_encap: true` for MPLS-over-GRE
deployments. The injection API supports `route_type` 2 (MAC/IP), 3
(IMET), and 5 (IP Prefix). Type 5 injection can use the default
interface-less gateway-zero shape or an explicit overlay-index
Gateway Address. Native Gate 9 Type 5
origination from `[[evpn_ip_vrfs]]` shipped in v0.18.0 (slice 6 PR A
#77): the daemon dumps kernel routes per
IP-VRF `table_id`, classifies them (connected/static/manual only —
routes installed by other routing daemons or whose output device is
the L3 VXLAN are filtered), and originates a Type 5 per surviving
prefix when the IP-VRF's readiness probe says `Ready`. Remote
Type 5 import + L3 FIB programming (kernel route + neighbor +
L3VXLAN FDB) shipped in v0.18.0 (slice 6 PR B #78) through the
transactional `L3OwnedState` model with four-phase apply ordering,
Router MAC conflict detection, and foreign-state preservation;
`RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` multicast (#79) drives
sub-second withdraw on tenant `ip addr del`.
Native Type 1/4 multi-homing origination is driven by
`[[ethernet_segments]]`; the injection API does not expose those route
types yet (the RR still reflects them when received from peers).

### Inject an EVPN Type 3 (IMET) route

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "route_type": 3,
    "rd": "65000:100",
    "ethernet_tag": 0,
    "ip": "10.0.0.2",
    "next_hop": "10.0.0.2"
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddEvpnRoute
```

### Inject an EVPN Type 5 (IP Prefix) route

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "route_type": 5,
    "rd": "65000:5000",
    "ethernet_tag": 0,
    "prefix": "10.50.0.0",
    "prefix_length": 24,
    "label": 5000,
    "next_hop": "192.0.2.10",
    "router_mac": "02:00:00:00:50:00",
    "route_targets": ["65000:5000"]
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/AddEvpnRoute
```

By default, Type 5 injection is interface-less: ESI and Gateway IP are
encoded as zero, `label` carries the L3VNI in the RFC 8365 VXLAN label
slot, `ethernet_tag` must be 0, and `next_hop` is the VTEP loopback.
Set optional `gateway` to inject a controller-supplied overlay-index
Type 5 route with a non-zero **unicast** Gateway Address; the prefix,
gateway, and next-hop must use the same IP family. Non-zero ESI
overlay-index injection is not exposed. `router_mac` is required when VXLAN
encapsulation is enabled (the default) and is advertised as the RFC
9135 Router MAC extended community. Omit it when
`disable_vxlan_encap` is true. At least one `route_targets` entry is
required for Type 5 injection.

### Withdraw an EVPN route

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "route_type": 2,
    "rd": "65000:100",
    "ethernet_tag": 0,
    "mac": "02:00:00:aa:bb:cc",
    "ip": "10.0.0.5"
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/DeleteEvpnRoute
```

The withdrawal key (route type + RD + ethernet tag + MAC + optional IP
for Type 2; route type + RD + ethernet tag + originator IP for Type 3;
route type + RD + `ethernet_tag=0` + prefix/prefix length for Type 5)
matches the EVPN route identity used by rustbgpd. Type 5 gateway is
payload, not part of the local route key.
Omit `ip` when withdrawing a MAC-only Type 2 route or the key will not
match. Requests that include key fields from another route type are
rejected with `INVALID_ARGUMENT`. Returns `NOT_FOUND` if no local route
exists for the key, and `FAILED_PRECONDITION` (leaving the RIB unchanged) if
the key is originated by the daemon rather than `AddEvpnRoute`. If the daemon
replaced an earlier API-injected route at that key, `DeleteEvpnRoute` returns
`FAILED_PRECONDITION` while the daemon holds it, and after the daemon
withdraws it the earlier API route does not come back (a subsequent delete
returns `NOT_FOUND` until a client adds it again).

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{
    "route_type": 5,
    "rd": "65000:5000",
    "ethernet_tag": 0,
    "prefix": "10.50.0.0",
    "prefix_length": 24
  }' \
  localhost:50051 rustbgpd.v1.InjectionService/DeleteEvpnRoute
```

---

## ControlService

Daemon lifecycle, health checks, and metrics.

`HealthResponse.vrf_routes` (alpha) lists the plain VRFs by name with their
own best-route counts. A missing `VrfRouteCount.total_routes` means the VRF
did not answer successfully within the shared deadline. This does not change
`healthy` or the global count. `rbgp health --json` reports `vrf_routes` as a
map from name to count (`null` if unavailable). Older daemons and daemons
without plain VRFs omit the breakdown.

| RPC | Description |
|-----|-------------|
| `CheckLiveness` | Empty authenticated request; `read` tier. A response means only the gRPC handler answered, without actor readiness or topology. Its one field, `incarnation`, is drawn at random at daemon start (the lease `incarnation`) and changes on every start. Outside the narrow v1 contract; older servers return `UNIMPLEMENTED`, or an `incarnation` of zero. |
| `GetHealth` | Returns health status, uptime, active peers and `total_routes` (best routes across all families of the global Loc-RIB); core actor probes are bounded by the same 200 ms deadline as HTTP `/readyz` |
| `GetMetrics` | Returns Prometheus metrics as text. Returns `INTERNAL` if the render thread cannot start; retry once resources are available. Returns `DEADLINE_EXCEEDED` when waiting for the shared one-at-a-time render slot plus the render itself exceeds 5 s; the render itself is not canceled |
| `Shutdown` | Requests ordinary shutdown, sending a Cease to every neighbor, including peers `PrepareRestart` would have spared. `OK` acknowledges the request, not Cease delivery or process exit. The daemon logs the optional `reason` as text. |
| `PrepareRestart` | Prepares the running daemon for one planned restart, for 5 minutes: the next SIGTERM or SIGINT closes eligible static neighbors (configured address, plain Graceful Restart, no negotiated EVPN family, and the daemon does not forward for a negotiated family) without a NOTIFICATION, so they keep the routes. Dynamic and interface-only neighbors still get a Cease. Returns for each neighbor what the stop would do, how long at most the neighbor keeps the routes, whether it is dynamic (`is_dynamic`), and whether the daemon forwards for a family of its session (`kernel_routes`). Both fields are optional; absence means the daemon does not report it. A [prepared stop](configuration.md#prepared-restart) can keep unicast FIB routes, but `kernel_routes` does not promise forwarding continuity. `cancel = true` ends the preparation. `FAILED_PRECONDITION` while the last start is not finished, the restart marker cannot be written to the state directory within 5 seconds, or the daemon is shutting down; `ABORTED` when a later call replaced this one. Outside the narrow v1 contract; servers before v0.90.1 return `UNIMPLEMENTED`. Servers through v0.90.4 lack the disk check. See [Planned restart](operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors) |
| `TriggerMrtDump` | Triggers an on-demand MRT TABLE_DUMP_V2 dump; bounded server-side to 30 minutes (`DEADLINE_EXCEEDED`), canceling an unfinished queued or in-flight dump while leaving an already-published file committed. Returns `FAILED_PRECONDITION` when MRT export is not configured, `UNAVAILABLE` when the manager cannot accept the trigger, and `INTERNAL` for any manager failure: preflight, snapshot, encode, or write (no file published), or a post-rename sync failure (final file remains on disk) |

**Error answers.** Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `UNAVAILABLE` with a reason | `GetHealth` | `DAEMON_SHUTTING_DOWN` or `RUNTIME_CONFIG_RECOVERY_FENCE`: lasts until the daemon restarts. |
| `UNAVAILABLE` | `GetHealth` | The peer manager or the RIB missed the 200 ms check. Retry once. |
| `INTERNAL` | `GetHealth` | A part of the daemon has stopped or stalled. |
| `DEADLINE_EXCEEDED` | `GetMetrics` | Waiting for the render slot and rendering together took over 5 seconds. |
| `INTERNAL` | `GetMetrics` | The renderer could not start, failed to encode the metrics or stopped without a result. |
| `UNAVAILABLE` | `TriggerMrtDump` | The MRT manager could not accept the trigger. |
| `FAILED_PRECONDITION` | `PrepareRestart` | The last start is not finished, the restart marker cannot be written, or the daemon is stopping. For the marker, the message names the file and the system error, or says that the disk took over 5 seconds; fix the disk first. No restart is prepared. |
| `ABORTED` | `PrepareRestart` | A later call or cancel replaced this one. |
| `FAILED_PRECONDITION` | `TriggerMrtDump` | MRT export is not configured. |
| `DEADLINE_EXCEEDED` | `TriggerMrtDump` | The dump was not finished after 30 minutes and was canceled. |
| `INTERNAL` | `TriggerMrtDump` | The dump failed. The message says why; the file can already be there if only its last sync failed. |

### Health check

`GetHealth.healthy=true` means the peer manager and the global RIB answered.
HTTP `/readyz` also probes the VRF RIBs. Neither result asserts that every
BGP session or the dataplane is healthy.
Failure to obtain the snapshot returns an RPC error, rather than a successful
`healthy=false` response. When the peer manager or the RIB misses the 200 ms
core-probe deadline, the error is `UNAVAILABLE`. A reply first observed after
the deadline counts as late even if it was already queued. The miss may be transient, an
actor busy for example in the short tail of a configuration reload, or
persistent, a wedged actor; a caller may retry once and should treat a
repeated miss as a failure. A closed actor channel, a dropped reply, or a
stalled RIB readiness owner returns `INTERNAL`.
`GetHealth` and HTTP `/readyz` check the daemon gate before querying the
actors and again before reporting success. If coordinated shutdown begins
or a runtime-config settlement arms its recovery fence, `GetHealth` returns
`UNAVAILABLE` with a
`google.rpc.ErrorInfo` detail (`domain: "rustbgpd"`) whose `reason` is
`DAEMON_SHUTTING_DOWN` or `RUNTIME_CONFIG_RECOVERY_FENCE`. That state lasts
until the process exits, so a retry does not help. `CheckLiveness` never
consults the gate.
`fib_tables_error` says why no route in `[[fib_tables]]` can be installed, if
the daemon found a reason at startup. It does not change `healthy`. Like
`[[fib_tables]]`, this field is alpha.
`daemon_version` gives the daemon package version; an older daemon can
leave it empty. `active_peers` counts managed peers whose session reports
`Established`, including dynamically admitted peers and VRF neighbors.
Each session publishes its state on every FSM transition and clears it when it
ends, and the peer manager counts from that published state without querying
any session, so a session busy writing a large export burst is still counted.
`ListNeighbors` queries each session and marks a session that does not answer
in time `stale`.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.ControlService/GetHealth
```

For a handler-liveness probe that needs only the `read` tier, call
`CheckLiveness` or run `rbgp health --liveness`, which prints `alive`. It does
not check actor readiness. The response's `incarnation` identifies one daemon
process lifetime, so a client that probes periodically sees a restart even
when no probe failed.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.ControlService/CheckLiveness
rbgp health --liveness
```

If `[global.telemetry] prometheus_addr` is configured, the same HTTP listener
also exposes unauthenticated probe endpoints:

```bash
curl -fsS http://127.0.0.1:9179/livez
curl -fsS http://127.0.0.1:9179/readyz
```

`/livez` only proves the process is accepting HTTP connections. `/readyz`
returns `200 ready` when PeerManager and RIB respond within 200 ms total, or
`503 not ready: <reason>` when either core actor is unavailable, drops its
reply, or times out. During an actor-owned export-policy transition the
dedicated read-only RIB lane stays healthy for bounded progress, then returns
`503 not ready: RIB export-policy transition stalled` if ownership reaches 30
seconds; commit or cleaned-up fallback restores readiness immediately. A
selection-deferral release shares that bound and returns
`503 not ready: RIB route selection stalled` once it runs for 30
seconds; readiness returns when the release finishes. It does not require
peers or routes to exist.

The readiness checkpoint of an ordinary ingest operation returns
`503 not ready: RIB ingest stalled` at the same 30-second ownership limit.
Other synchronous work holding a fixed Loc-RIB count, such as a standalone
initial table export, route refresh or detached peer cleanup, returns
`503 not ready: RIB work stalled`. A helper running inside another owner
inherits that owner's start time and reason. Ingest or peer teardown that starts
while a policy transition is pending counts from the transition's start and
returns the transition's reason. After the owner finishes, the next
probe reports the current owner's state, or `200 ready` on a healthy actor loop.

Authoritative export-policy replacement and rollback service this same RIB
readiness lane between construction, per-peer work, and cleanup steps. These
operations preserve Loc-RIB cardinality, so readiness replies report its exact
count while ordinary route queries and mutations remain queued. Nested
replacements retain the original command's 30-second transition-age limit.

### Get Prometheus metrics via gRPC

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.ControlService/GetMetrics
```

`MetricsResponse.prometheus_text` contains one UTF-8 Prometheus text exposition of the daemon's registry, gathered for this call with the same renderer as HTTP `/metrics`. A render error fails the RPC rather than returning partial text.

### Graceful shutdown

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"reason": "maintenance window"}' \
  localhost:50051 rustbgpd.v1.ControlService/Shutdown
```

### Trigger MRT dump

On success, `TriggerMrtDumpResponse.file_path` names the published file on the daemon host, under its configured MRT output directory: `<prefix>.<YYYYMMDD>.<HHMMSS>.<nanoseconds>.mrt`, with `.gz` appended when compression is enabled. The timestamp is UTC with nine fractional digits. It is not a download URL. A failed RPC returns no path.

`TriggerMrtDump` applies a 30-minute server-side timeout (`MRT_DUMP_TIMEOUT`)
across both queueing into the MRT manager and awaiting dump completion. On
expiry it returns `DEADLINE_EXCEEDED` and drops the reply channel, which
cancels an unfinished queued or in-flight dump (snapshot queueing, RIB chunk
wait, and encoding/writing); a file that has already finished publishing
remains committed. Any `MrtManager` failure returns `INTERNAL`: a preflight,
snapshot, encode, or write failure before publication leaves no file (and can
be a permanent configuration problem), while a non-timeout failure after the
final file is renamed, including a parent-directory sync failure, leaves that
published file on disk. `FAILED_PRECONDITION` means MRT export is not
configured; `UNAVAILABLE` means the manager could not accept the trigger.
After a lost reply, check the output directory before retrying. A retry
requests a new dump and can leave a second file.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.ControlService/TriggerMrtDump
```

---

## EvpnService

Local EVPN state and bounded controls for this VTEP. Empty read
responses are normal when the daemon is acting purely as an EVPN
route reflector — RR mode does not declare local instances. The same
`[[evpn_instances]]` table that this service exposes is the input to the Linux kernel
reconciler (Gate 7b, ADR-0054 — programs remote-MAC FDB entries
downward), the local-MAC originator + Type 3 IMET emitter (Gate 7b+1,
ADR-0055 — emits Type 2 / Type 3 routes upward from kernel-learned
state), the Gate 8 segment/DF orchestrator, and the Gate 9 Type 5 /
IP-VRF path. The originators and dataplane actors bypass this gRPC
surface; they translate kernel/RIB events directly into reconcile
inputs and `RibUpdate::InjectEvpn` / `WithdrawEvpn` against the RIB.
See ADR-0052 for the original boundary, ADR-0054/ADR-0055 for the
dataplane + origination boundaries, and ADR-0063 for the runtime mutation
semantics used by both `ApplyEvpnRuntime` and SIGHUP reload.

| RPC | Description |
|-----|-------------|
| `GetEvpnRuntime` | Return the committed EVPN runtime generation, lifecycle, mutation state, configured EVI/IP-VRF/ES counts, and a concise status message |
| `ListEvpnInstances` | List configured local EVPN instances sorted by VNI (vni, rd, resolved route_targets including any auto-derived RT, local_vtep_ip, optional bridge, optional local `bridge_vlan`, advertise_svi_mac flag, originated_local_macs_count, L2 dataplane `readiness_state`, `not_ready_reason` when NotReady, `remote_route_drop_counts`, `current_apply_failure_count`, and bounded `latest_permanent_apply_error`); response-level `unscoped_apply_failure_count` and `latest_unscoped_permanent_apply_error` cover host-wide L2 operations even with no EVI |
| `ListEvpnNexthops`  | List Linux dataplane reconciler-owned ADR-0059 FDB nexthop groups (per-VNI groups with ESI / Ethernet Tag / kernel group ID, per-VTEP member nexthop IDs + gateways, MAC refs) plus top-level L2 and L3 orphan-NH and pending-delete counts and the `drift_recovery_disabled` latch — read-only operator visibility |
| `ListEthernetSegments` | List configured Ethernet Segments sorted by ESI, joined with live multi-homing state: composed drain reasons, advertised DF preference/Don't-Preempt beside the administrative values (they differ while RFC 9785 recovery inherits another PE's preference), any pending recovery wait with its remaining milliseconds, per-member DF role and BUM forwarding action, same-ESI local-bias eligibility, whole-port AC-gate state/interface, and matching FDB-NHG group / MAC-ref counts — read-only ADR-0083/0085 diagnose visibility |
| `ListIpVrfs`        | List configured IP-VRFs / L3VNI tenants (name, l3vni, rd, resolved route_targets including any auto-derived RT, local_vtep_ip, router_mac, optional `evpn_instance` link, readiness state, originated_routes_count, installed_routes_count, remote_prefix_drop_counts) — Gate 9 / ADR-0058 |
| `ListManagedNetdevs` | List configured ADR-0091 managed EVPN bridge, fixed-VNI VXLAN, SVD / collect-metadata VXLAN, VLAN upper, VRF, and L3VXLAN rows joined with the latest Linux link snapshot, plus rustbgpd-stamped orphan/unsafe rows for the configured owner. Reports class, name, desired flag, ownership stamp, state (`desired-absent`, `owned-safe`, `foreign-present`, `owned-unsafe`, `orphaned`, or `unknown`), observed ifindex, bridge `vlan_filtering`, VXLAN/SVD/L3VXLAN `vni` / `local` / `dstport` / `learning` / `collect-metadata` / `vnifilter` / master attributes, VLAN upper `vlan`, VRF `table_id`, L3VXLAN `router_mac`, observed rustbgpd ownership stamps, and reason text. Bridge, fixed-VNI VXLAN, SVD VXLAN, VLAN upper, VRF, and L3VXLAN lifecycle execution is active in the dataplane actor; this RPC remains read-only status. |
| `GetIpVrf`          | Detail view of a single IP-VRF including the seven readiness predicates (`not_ready_reasons`) when `readiness_state != Ready` and scoped remote Type 5 projection-drop counts |
| `ListDuplicateMacQuarantines` | List at most 4096 active duplicate-MAC local-origin quarantine keys from one actor-published snapshot, ordered by VNI and raw MAC. `omitted` is exact and `complete` is true exactly when no rows were omitted. |
| `ClearDuplicateMacQuarantine` | Clear one RFC 7432 §15.1 duplicate-MAC local-origin quarantine by `(vni, mac)`. Returns `cleared=false` when the VNI is configured and no active quarantine exists; an unknown VNI returns `NOT_FOUND` only while the originator control is running, while an RR-only or dataplane-disabled daemon returns `UNAVAILABLE` for every VNI. An inactive clear still resets that key's duplicate-move window and known-key state. An absent control or closed channel changed nothing; an actor reply lost after acceptance returns `UNAVAILABLE` although the clear may have completed (read `ListDuplicateMacQuarantines`). Read-only listeners reject it. |
| `SetEthernetSegmentDrain` | Add or remove the `operator` drain reason on one configured Ethernet Segment (ADR-0084); see [Drain or undrain an Ethernet Segment](#drain-or-undrain-an-ethernet-segment) |
| `ApplyEvpnRuntime` | Validate or apply a full candidate EVPN runtime model through the ADR-0063 coordinator. `validate_only=true` returns the plan without mutation; no-op applies succeed. Supported live changes include single L2VNI/IP-VRF/Ethernet-Segment add/delete/redefine, additive build-up, atomic tenant teardown, `ip_vrf` relink, and decomposable mixed edits ordered as deletes -> redefines -> `ip_vrf` relinks -> adds. A binding-only or `[evpn_core_isolation]`-only change returns `COMMITTED` with the EVPN model generation unchanged, and plans report `bindings_changed`; a dry run names what would be updated after the shape or step verdict. L2VNI add/delete republishes the current instance table to the segment actor so later ES add/redefine can bind a VNI added at runtime, including the first segment on a daemon started without one; ES-member L2VNI redefine rebuilds the segment actor's Type 1/4 routes from the candidate instance snapshot. L3VNI/device/table IP-VRF identity changes remain restart-required by design. Unsupported dependency cycles fail closed before commit; mid-sequence convergence failures stop after already committed generations; unrestored failures pin the coordinator and increment `evpn_runtime_decomposed_fail_stops_total`. |

**Error answers.** Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `UNAVAILABLE` | `ClearDuplicateMacQuarantine` | This daemon originates no EVPN routes, for example a route reflector: a retry does not help. Or the answer was lost: list the quarantines before a retry. |
| `UNAVAILABLE` | `SetEthernetSegmentDrain` | The segment control is not running. |

For the other answers of `ApplyEvpnRuntime`, see its
[failure status](#applyevpnruntime-failure-status).

No per-instance create or delete RPC exists; instance changes go through
`ApplyEvpnRuntime` as a full candidate. `GetEvpnRuntime` now reports the daemon-owned ADR-0063
coordinator generation. At startup this is generation `1`, lifecycle
`active`, and mutation state `idle` when the coordinator is available.
`ApplyEvpnRuntime` accepts a full candidate rustbgpd TOML document so the
daemon can reuse the normal config parser, validator, and EVPN table
resolution. Because that TOML may contain unrelated credentials, audit
logs record only its byte length and mode. Runtime mutation is not a
shared-table swap: it drives the live IMET controller, the
MAC-only/MAC+IP/SVI Type 2 originators, the Type 5/IP-VRF originator, and
the Linux dataplane supervisor through ordered convergence commands with
rollback on partial failure.

Supported non-noop shapes converge live and commit the next generation:
single L2VNI/IP-VRF/Ethernet-Segment add/delete/redefine (except the
[first IP-VRF on a daemon started without one](configuration.md#evpn_ip_vrfs)),
additive build-up, atomic tenant teardown, `ip_vrf` relink, and decomposable
mixed edits. The
mixed-edit decomposer applies primitive commits in a fixed order — deletes,
redefines, `ip_vrf` relinks, then adds — so operators may observe multiple
runtime generations for one SIGHUP or `ApplyEvpnRuntime` request. ES
add/redefine can reference a member VNI added by an earlier live L2VNI add,
including the first segment on a daemon started without one; ES-member L2VNI
redefine rebuilds Type 4 /
EAD-per-ES / EAD-per-EVI routes from the candidate instance snapshot while
retaining the stable ESI label. L3VNI/device/table IP-VRF identity changes
remain restart-required by design. Unsupported dependency cycles fail closed
before commit. If a later primitive step or actor command fails after earlier
steps committed, the sequence fail-stops there: the committed generations stay
visible and an ERROR log names the step. If the failing step leaves unrestored
or unacknowledged effects, the coordinator pins `mutation_state=Failed` and
`evpn_runtime_decomposed_fail_stops_total` increments. A fully compensated step
leaves the prior committed model authoritative; it does not undo earlier
primitive commits. SIGHUP still fences that partial sequence for recovery.

`ApplyEvpnRuntime` changes only the running EVPN model. It isn't written to
the configuration file. A reload on the [sequential route](configuration.md#sighup-reload)
returns the model to the file, even if the file didn't change. A file without
neighbor, peer-group, policy or dataset changes always takes that route; with
such changes it usually takes the generation route, which leaves the running
model in place. `rbgp config last-reload` shows the route that was used. To keep
a change, put it in the configuration file too. Restart-required identity
changes still need a restart, and configuration transactions don't manage the
EVPN tables.

`rbgp config effective`, `rbgp config diff` and transaction plans show the
configuration, not a change made with this call. Use the EVPN service
(`ListEvpnInstances`, ...) to see what is running.

If a change fails partway, the steps that finished stay applied. To go back,
send SIGHUP with the original file and no neighbor, peer-group, policy or
dataset changes. If the daemon refuses that repair, it logs a warning,
continues with the rest of the reload and tries again at the next SIGHUP. If
the repair starts and then fails, SIGHUP fences it for recovery like any other
EVPN change.

If a failed step couldn't be undone, the running state is unknown. If the
model already matches the file, a reload doesn't touch it. In any case it logs
that a restart is needed; see
[`mutation_state=Failed`](#applyevpnruntime-failure-status) for how that state
clears.

### ApplyEvpnRuntime failure status

A failed `ApplyEvpnRuntime` status states what the failure left behind:

| Status | Meaning |
|--------|---------|
| `INVALID_ARGUMENT` | The candidate TOML is malformed or its EVPN table or link names do not resolve. Nothing was applied. |
| `FAILED_PRECONDITION` | No new divergence from the failing primitive step. Either the candidate was refused before any side effect, for example because the accepted config file was replaced on disk and the daemon must reload it first, or every effect from the failing primitive converge was rolled back to its previously committed model. Earlier primitive commits in a decomposed apply remain committed. A rolled-back failure is not a no-effect refusal: earlier publishes, such as an acknowledged Type 3 IMET originate and its compensating withdraw, can be observed before the rollback, and a retry can repeat those transient changes. |
| `INTERNAL` | Known divergence. A rollback step did not restore the committed model, or the failing step may have taken effect without an acknowledgement (for example, a Type 3 inject whose RIB acknowledgement timed out or whose reply was dropped). The message says the state was not restored; live EVPN state may need repair or a restart. A failed candidate-load task before apply also returns `INTERNAL`; nothing was applied. |
| `UNAVAILABLE` | Daemon shutdown cut the apply off after it published to the EVPN actors. Those publishes are not rolled back, because the same shutdown drains the actors next. A full candidate-load slot, or below `operator_only` a config directory change while the candidate's policy sources were read, also returns `UNAVAILABLE`; nothing was applied, and a retry can succeed. |

The apply runs in a daemon-owned detached task. A caller deadline or
disconnect can end the RPC while the apply continues and may commit and
advance the committed generation; read `GetEvpnRuntime` or retry, which is a
no-op once the candidate is committed.

The failing step does not advance the committed generation; earlier primitive
commits in a decomposed apply remain committed and are named in the error.
A refusal before convergence or a fully compensated failure preserves the
coordinator's prior state. Unrestored or unacknowledged effects pin
`mutation_state=Failed` until a later apply succeeds. A rollback counts as
restored only when every actor the step published to holds the committed
snapshot again and every Type 3 IMET route it changed has been put back with a
RIB acknowledgement.

Operators configure instances via the `[[evpn_instances]]` TOML block.
SIGHUP reload submits EVPN table edits through the same coordinator for
supported ADR-0063 shapes. If an edit needs an actor absent from the
startup configuration, SIGHUP reports a pending restart and can apply
independent edits. `ApplyEvpnRuntime` cannot start that actor. Unsupported
dependency cycles and L3VNI/device/table IP-VRF identity changes do not
commit through the coordinator.
Actor convergence failures inside a decomposed sequence fail-stop on the last
committed generation and keep the drift visible instead of silently advancing
the config snapshot.

### Get EVPN runtime status

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.EvpnService/GetEvpnRuntime
```

Or via CLI:

```bash
rbgp evpn runtime           # human format
rbgp evpn runtime --json    # JSON output
```

`lifecycle` is `active` for the committed generation and `degraded` after a
failed apply left the prior generation authoritative. `activating` and
`deleting` are reserved for coordinator phases the daemon does not implement;
it never returns them. `unknown` is the proto3 default and is not emitted by a
current daemon.

### List local EVPN instances

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.EvpnService/ListEvpnInstances
```

Or via CLI:

```bash
rbgp evpn instances           # human format
rbgp evpn instances --json    # JSON output
rbgp evpn diagnose            # instance / Type 2 / Type 3 / metric summary
```

The human CLI includes `readiness=ready|not-ready|unbound|unknown`,
`originated-local-macs=N`, and `bridge-vlan=N` when the instance has a
local bridge VLAN binding; `not-ready` rows include the single L2
readiness probe reason. JSON exposes the same fields as `readiness`,
`originated_local_macs_count`, `not_ready_reason`, and `bridge_vlan`
(`null` when absent); gRPC exposes the enum as `readiness_state` and the
local VLAN binding as optional `bridge_vlan`. `Unbound` means no
`bridge` is configured for that L2VNI. `Unknown` means the instance is
bridge-bound but no dataplane verdict is on file yet, usually cold start
before the first reconcile report or an RR-only / dataplane-disabled
deployment. `originated_local_macs_count` counts MAC-only Type 2 routes
currently originated by this daemon for the instance and accepted by the
RIB. `bridge_vlan` is local Linux attribution only, never the EVPN Ethernet
Tag. When present, it
selects ADR-0089's traditional VNI-per-broadcast-domain VLAN-aware path:
the probe requires `vlan_filtering=1`, exactly one VXLAN member for the
instance VNI, and the configured VLAN on both the bridge and that VXLAN
member; remote-MAC FDB rows are then programmed with `NDA_VLAN`. A
`vlan_filtering=1` bridge without `bridge_vlan` remains `NotReady`.

`service_interface` is `vlan_based` or `vlan_aware_bundle`, as configured,
and `ethernet_tag` is the Ethernet Tag the instance originates and imports
L2 routes under: `0` for `vlan_based`, the member tag for a
[VLAN-aware bundle member](configuration.md#vlan-aware-bundle-members). The
human CLI adds `service=vlan-aware-bundle ethernet-tag=N` for bundle members
only; JSON always carries both fields and reports `vlan_based` for a daemon
that predates them.

`remote_route_drop_counts` lists, by reason, the remote Type 1
EAD-per-EVI, Type 2 and Type 3 IMET routes that select the instance but
that the VTEP does not program: `ethernet_tag_mismatch`, `vni_mismatch` or
`multihoming_unsupported`, as described for
`evpn_l2_remote_route_drops`. It reports the same current values as the
`evpn_l2_remote_route_drops{vni,reason}` gauge, sorted by reason; a reason
with no drops is omitted. The routes stay in Adj-RIB-In and are still
reflected. The human CLI adds
`remote-route-drops=[ethernet_tag_mismatch=2]` when the list is non-empty,
and JSON exposes it as `remote_route_drop_counts` (`[]` when empty).

`current_apply_failure_count` counts still-current Linux L2 operations that
failed for this VNI, including those suppressed after a permanent error or
deferred by transient backoff. `latest_permanent_apply_error` is a bounded
diagnostic for the latest still-current permanent failure; it is empty when
none remains. These fields do not change bridge readiness. Host-wide BUM
port, AC gate, and managed-netdev operations have no VNI attribution; the
response-level unscoped count and bounded latest permanent error expose them
even when there are no configured EVIs. `rbgp evpn instances --json` retains
its array of EVI rows; use `rbgp evpn diagnose --json` for the host-wide
overview. The
same current state is exported as `evpn_current_apply_failures` metrics, which
also count refused L3 writes per L3VNI.

### List EVPN FDB nexthop groups

ADR-0059 operator-visibility surface. Returns the Linux dataplane
reconciler's owned FDB nexthop-group state: one row per group with
VNI, ESI, Ethernet Tag, kernel group ID, per-VTEP member nexthop IDs,
and MAC refs. The response also includes orphan tagged nexthop count,
pending-delete count, and whether periodic drift recovery latched off
after a permanent dump failure. `orphan_nexthops_count` and
`pending_delete_count` cover L2 FDB-NHG nexthops;
`l3_orphan_nexthops_count` and `l3_pending_delete_count` report the same
state for legacy L3 (all-active Type 5) FDB nexthops left by earlier versions,
which share the cleanup queue (newly retired IDs awaiting a reference check,
IDs held by a live kernel FDB or group reference and checked again every 60
seconds, and transient kernel delete retries).

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.EvpnService/ListEvpnNexthops
```

Or via CLI:

```bash
rbgp evpn nexthops          # human format
rbgp evpn nexthops --json   # JSON output
```

An empty `groups` list is normal on RR-only deployments, single-homed
VTEPs, or multi-homed VNIs with `apply_aliasing_ecmp = false` — the
top-level count fields and `drift_recovery_disabled` are always
populated regardless.

### List Ethernet Segments / multi-homing state

ADR-0083 / ADR-0085 diagnose surface. Returns one row per configured
`[[ethernet_segments]]` entry, optionally filtered by ESI. Each row
joins the committed ES config with the latest segment/dataplane
snapshots: drain reasons (`operator` / `link`), DF role and BUM action
per member VNI, same-ESI local-bias eligibility, the single-active
whole-port AC-gate state/interface, and matching owned FDB-NHG group /
MAC-ref counts. Empty runtime fields mean the segment actor or
dataplane has not published that snapshot yet; the RPC itself is
read-only.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"esi":"00:11:22:33:44:55:66:77:88:99"}' \
  localhost:50051 rustbgpd.v1.EvpnService/ListEthernetSegments
```

Or via CLI:

```bash
rbgp evpn es list
rbgp evpn es list 00:11:22:33:44:55:66:77:88:99 --json
```

### List IP-VRFs / L3VNI tenants

Gate 9 / ADR-0058 surface. Returns one row per `[[evpn_ip_vrfs]]`
entry with the readiness verdict the EVPN reconcile actor most
recently published, plus the Type 5 origination / install counters and
current scoped remote Type 5 drop counts, of the projection and of the
kernel install. The drop counts
reuse the bounded reason labels from
`evpn_ip_vrf_remote_prefix_drops{vrf,reason}` and omit per-route
prefixes, gateways, next-hops, MACs, RDs, and RTs.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.EvpnService/ListIpVrfs
```

Or via CLI:

```bash
rbgp evpn vrfs                  # human format
rbgp evpn vrfs --json           # JSON output
rbgp evpn vrfs vrf1             # single-VRF detail (matches GetIpVrf)
```

### List managed EVPN netdevs

ADR-0091 managed-netdev lifecycle/status surface. Returns configured
`[managed_netdevs]` bridge, fixed-VNI VXLAN, SVD / collect-metadata VXLAN,
VLAN upper, VRF, and L3VXLAN rows joined with the latest Linux link snapshot,
plus rustbgpd-stamped orphan links observed by the dataplane actor. This is
read-only status: a row can be `desired-absent`, `foreign-present`,
`owned-unsafe`, `owned-safe`, `orphaned`, or `unknown`. Bridge, fixed-VNI
VXLAN, SVD VXLAN, VLAN upper, VRF, and L3VXLAN rows are active lifecycle
intent inside the dataplane reconciler. The RPC itself never mutates links.

Bridge rows expose observed `vlan_filtering`. Fixed-VNI and SVD VXLAN rows
expose observed `vni`, `local`, `dstport`, `learning-disabled`,
`collect-metadata`, `vnifilter`, and bridge-master fields when the Linux link
snapshot reports them. VRF rows expose observed `table_id` and `up`. L3VXLAN
rows expose observed `vni`, `local`, `dstport`, `learning-disabled`,
`collect-metadata`, `vnifilter`, `vrf` master, `up`, and `router_mac`. VLAN
upper rows expose observed parent bridge, VLAN id, and link-up state.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.EvpnService/ListManagedNetdevs
```

Or via CLI:

```bash
rbgp evpn managed-netdevs
rbgp evpn managed-netdevs --json
```

### Get IP-VRF detail

Returns the same row as `ListIpVrfs` plus, when `readiness_state` is
not `Ready`, the `not_ready_reasons` list — one entry per failing
ADR-0058 §3 predicate, such as
`vrf table_id mismatch (observed 0, configured 100)` or
`l3vxlan device down`. These are human-readable lines, not machine tokens;
structured consumers should use `readiness_state` and the row's field values.
`remote_prefix_drop_counts` reports the
current bounded receive-side Type 5 drops for this IP-VRF, of the projection and
of the kernel install. Routes with the reason `router_mac_not_updated` are in the
kernel, but still use the old Router MAC, or drop their packets because it is at
another VTEP now. They also count in `installed_routes_count`, except routes from
before a daemon restart that were not announced again yet. Routes whose neighbor
or FDB row the kernel lost are not among them.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"name": "vrf1"}' \
  localhost:50051 rustbgpd.v1.EvpnService/GetIpVrf
```

### Clear duplicate-MAC quarantine

Clears local-origin suppression for one `(VNI, MAC)` after an operator
has confirmed the loop condition is gone. The RPC does not clear every
quarantine and does not remove Loc-RIB/RR visibility; if the MAC is
still locally present, the originator immediately replays the live
MAC-only or MAC+IP state through the normal recovery path.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"vni": 100, "mac": "aa:bb:cc:dd:ee:ff"}' \
  localhost:50051 rustbgpd.v1.EvpnService/ClearDuplicateMacQuarantine
```

Or via CLI:

```bash
rbgp evpn clear-duplicate-mac --vni 100 --mac aa:bb:cc:dd:ee:ff
rbgp evpn clear-duplicate-mac --vni 100 --mac aa:bb:cc:dd:ee:ff --json
rbgp evpn duplicate-mac-quarantines
rbgp evpn duplicate-mac-quarantines --json
```

### Drain or undrain an Ethernet Segment

`SetEthernetSegmentDrain` is the ADR-0084 maintenance control for one
configured Ethernet Segment. It is an `operator_only` mutation; a read-only
listener returns `PERMISSION_DENIED`.

Request fields:

- `esi` — the Ethernet Segment Identifier as 10 colon-separated hex octets,
  for example `00:11:22:33:44:55:66:77:88:99`. A malformed ESI returns
  `INVALID_ARGUMENT`; an ESI with no configured `[[ethernet_segments]]`
  entry returns `NOT_FOUND`.
- `drained` — `true` adds the `operator` drain reason, `false` removes it.

Draining withdraws the segment's Type 4 (ES), EAD-per-ES and EAD-per-EVI
routes, so this PE leaves DF election, and withdraws the local Type 2
MAC/MAC+IP routes of its member VNIs while suppressing new local-MAC
origination. Undraining re-originates the ES and EAD routes, re-runs DF
election and replays the cached local MAC/MAC+IP state.

Drain reasons compose (ADR-0085). This RPC adds or removes only the
`operator` reason; it never clears a `link` reason held by the segment's
bound interface. An operator undrain while the bound link is down therefore
leaves the segment drained, and origination resumes when the attachment
circuit recovers. An operator drain on a segment that is already
link-drained records the reason without withdrawing anything new.

Response fields:

- `drained` — the composed state after the request: `true` while any drain
  reason is held.
- `changed` — `false` when the `operator` reason already matched the
  request. Repeating a request is an idempotent no-op.
- `member_vni_count` — the number of member VNIs whose local Type 2
  origination the drain governs.
- `message` — a human-readable summary of the route classes withdrawn or
  re-originated and of any remaining drain reasons.
- `reasons` — the drain reasons held after the request, as lowercase
  strings (`operator`, `link`); empty when the segment is not drained.

Drain state is in memory only. A daemon restart clears it and replays the
configured state, so re-apply a drain after a restart that happens during
maintenance. `UNAVAILABLE` means the daemon's Ethernet Segment drain control
is not running.

An `esi = "auto-lacp"` segment leaves the runtime while its bond has no
usable LACP partner, for example after carrier loss. Its `operator` reason
stays on the last derived ESI meanwhile, so a segment that returns under the
same partner is still drained. While the segment is absent the RPC returns
`NOT_FOUND` for that ESI. A different partner is a new segment and starts
undrained. Removing the segment from the config drops the drain.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"esi": "00:11:22:33:44:55:66:77:88:99", "drained": true}' \
  localhost:50051 rustbgpd.v1.EvpnService/SetEthernetSegmentDrain
```

Or via CLI:

```bash
rbgp evpn es drain 00:11:22:33:44:55:66:77:88:99
rbgp evpn es undrain 00:11:22:33:44:55:66:77:88:99 --json
rbgp evpn es list 00:11:22:33:44:55:66:77:88:99   # drain reasons and DF role
```

See [ADR-0084](../adr/0084-evpn-ethernet-segment-drain.md) and
[ADR-0085](../adr/0085-evpn-es-interface-binding.md).

### Apply EVPN runtime candidate

Validates a full candidate rustbgpd TOML document against the committed
EVPN runtime model and returns a plan summary. Use `validate_only=true`
to inspect added/deleted/redefined/unchanged EVPN instances, IP-VRFs,
and Ethernet Segments — plus the `ip_vrf_references_changed` flag, which is
the only non-empty plan signal for a pure `ip_vrf` relink — without changing
the committed generation. A dry-run rejects exactly what a commit of the
identical candidate would reject, including the actor-availability
preconditions: an L2VNI add validated on an RR-only daemon (which spawns no
EVPN dataplane actors) fails with the same `FAILED_PRECONDITION` the commit
would return.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d @ localhost:50051 rustbgpd.v1.EvpnService/ApplyEvpnRuntime <<'JSON'
{
  "candidate_toml": "[global]\nasn = 65000\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\n[global.telemetry]\nlog_format = \"json\"\n\n[security.grpc]\nenforcement = \"tier\"\n\n[[evpn_instances]]\nvni = 100\nrd = \"65000:100\"\nroute_targets = [\"65000:100\"]\nlocal_vtep_ip = \"10.0.0.1\"\n",
  "validate_only": true
}
JSON
```

A non-`validate_only` request commits when the candidate is a no-op, a
binding-only or `[evpn_core_isolation]`-only change (the plan's
`bindings_changed` is true and the EVPN model generation does not advance), a
single L2VNI add, a single L2VNI delete that is not an Ethernet Segment member,
a single L2VNI redefine with unchanged `ip_vrf` link metadata, a single IP-VRF
add, a single standalone
IP-VRF delete with no L2VNI links, a single IP-VRF redefine with unchanged
L3VNI/device/table identity, a single Ethernet Segment add/delete/redefine,
additive build-up, an atomic tenant teardown, or an `ip_vrf` relink
against the committed model; the response
carries the committed generation and outcome. L3VNI/device/table IP-VRF identity changes remain restart-required by design.
Unsupported dependency cycles or an ES referencing an unknown member VNI are
rejected with `FAILED_PRECONDITION` before commit; decomposable mixed edits may
commit multiple generations and
fail-stop on a later primitive convergence failure as described above.

---

## BfdService

Read-only inspection of single-hop and multihop BFD sessions (ADR-0067,
RFC 5880/5881/5883).
Use SIGHUP to change BFD attachments on neighbors, groups or ranges.
A config transaction can change [profile definitions](reload-matrix.md#bfd_profiles)
alone, not attachments. There is no mutating BFD RPC.

| RPC | Description |
|-----|-------------|
| `GetBfdSessions` | List BFD sessions (peer address, state, last diagnostic, strict flag, remote-AdminDown cause, `multihop` mode flag), optionally filtered to one `peer_address`; a filter that matches no session and names no known peer returns `NOT_FOUND` ([unknown peers](#unknown-peers-in-peer-scoped-views)) |

```bash
# All BFD sessions
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  localhost:50051 rustbgpd.v1.BfdService/GetBfdSessions

# One peer
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"peer_address": "10.0.0.2"}' \
  localhost:50051 rustbgpd.v1.BfdService/GetBfdSessions
```

**Error answers.** Only [those of every method](#error-answers-by-service).

`state` is a `BfdSessionState` (`BFD_SESSION_STATE_{ADMIN_DOWN,DOWN,INIT,UP}`).
`remote_administrative_down` is an explicit-presence boolean: `true` explains
that the peer disabled BFD and RFC 5882 section 4.1 permits BGP even though the
local BFD `state` remains `DOWN`; `false` means a current daemon observed no
such cause. An absent field means the serving daemon predates this visibility
and the cause is unknown—clients must not default absence to `false`.
Live state-change events are available on `EventService.WatchEvents` with
`EVENT_CATEGORY_BFD` (opt-in). Those events carry no strict flag; read the current
strict setting and current state from `GetBfdSessions` when handling an event.
RFC 5882 BGP coupling — strict (withhold BGP until BFD is Up or the peer reports
remote `AdminDown`) and non-strict (tear BGP down on BFD-down before the hold
timer) — is driven by `PeerManager` from these sessions; it is not exposed as a
separate RPC.

An administratively disabled neighbor runs no BFD session and has no row here;
enabling it starts BFD when BFD is configured for it. A disabled interface-only
neighbor stays silent when it learns its first address.

---

## BmpService

`ListCollectors` is a `sensitive_read`, outside-v1 read of the configured BMP
collectors. Rows follow the configured collector order and use the same
`address` text as the `collector` label on the BMP Prometheus metrics.
`connected` is true while the daemon has an established BMP connection to that
collector. `last_error` (field 3) says why the last attempt failed or the last
connection ended. It is absent while connected, before any failure, and when
the daemon ended the connection, for example to send its tables again. An
accepted live change lists its collectors at once, as not connected, even
while the change waits for the RIB. The snapshot does not wait on a collector
or on the BMP manager actor.

```bash
rbgp bmp

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{}' localhost:50051 rustbgpd.v1.BmpService/ListCollectors
```

---

## RpkiService

**Error answers.** Besides [those of every method](#error-answers-by-service):

| Answer | Methods | When, and what to do |
|--------|---------|----------------------|
| `UNAVAILABLE` | `ValidateRouteOrigin`, `ListVrps`, `LookupAspa`, `VerifyAsPath` | No cache has delivered the needed table yet. Retry with backoff. |
| `FAILED_PRECONDITION` | `ValidateRouteOrigin`, `ListVrps`, `LookupAspa`, `VerifyAsPath` | No cache is configured. |

`ValidateRouteOrigin` is a `sensitive_read`, outside-v1 diagnostic over the
latest authoritative `VrpTable`. It accepts a bare IP address, an explicitly
present prefix length, and a nonzero origin ASN. Host bits are normalized in
the response. CIDR text in `prefix`, omitted or out-of-family prefix lengths,
malformed addresses, and AS0 queries return `INVALID_ARGUMENT`.

```bash
rbgp rpki validate 192.0.2.129/24 64496

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix":"192.0.2.129","prefix_length":24,"origin_asn":64496}' \
  localhost:50051 rustbgpd.v1.RpkiService/ValidateRouteOrigin
```

The `valid`, `invalid`, or `not_found` verdict is computed from the complete
table before diagnostic truncation. `covering_vrps` contains at most 256
effective duplicate-collapsed rows, authorizers first, followed by deterministic
non-authorizers. `complete` and exact `omitted` describe that listing. AS0 VRPs
remain visible but always have `authorizes: false`. Before the first
authoritative snapshot the RPC returns `UNAVAILABLE`, or `FAILED_PRECONDITION`
if no cache is configured. A received empty snapshot is authoritative and returns
`not_found` with a complete empty list.
This surface does not expose cache provenance, readiness, raw RTR data, or cache
management.

`ListCaches` exposes one row per configured RTR cache, current transport
connectivity, and the latest atomically accepted End of Data epoch. Rows are
ordered deterministically: numeric addresses in socket order and host names in
configuration order. `address` is the configured `address`: a numeric
`IP:port` in canonical form, or a host name and port as written. A host-name cache keeps that
identity across DNS answer changes; two configured entries that resolve to the
same server have separate rows. `last_error` (field 4) is present only for a
host-name cache whose latest connection attempt failed, with the lookup or
dial reason; a later successful connection clears it, and numeric caches and
older daemons omit it.
`accepted` is present for an accepted empty table and absent before the
first accepted epoch or after expiry/fatal flush. Protocol version, session ID,
and serial are set on every accepted epoch; the message keeps them `optional`
for wire compatibility. Counts are derived from the retained per-cache
contribution, and `age_seconds` is monotonic whole seconds.
`effective_expire_seconds` is the lifetime that the retained data got at that End
of Data: the expire interval of the cache, held to the RFC 8210 two-day maximum
and `max_expire_interval`. The data is flushed when `age_seconds` reaches it
without a new End of Data. An older daemon omits it.

Results are capped at 256 rows with exact `complete`/`omitted`; an unconfigured
daemon returns a complete empty list. A closed actor returns `UNAVAILABLE`,
while the two-second whole-query budget returns `DEADLINE_EXCEEDED`.

```bash
rbgp rpki caches

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{}' localhost:50051 rustbgpd.v1.RpkiService/ListCaches
```

`ListVrps` is a `sensitive_read`, outside-v1 listing over the latest
authoritative `VrpTable`. Each row is an effective duplicate-collapsed VRP:
canonical network `prefix`, `prefix_length`, `max_length`, and `origin_asn`
(AS0 is preserved). Rows are ordered IPv4 before IPv6, then prefix address,
prefix length, origin ASN, and max length. Without a filter it pages the whole
table; a `prefix` filter selects VRPs covering that prefix, or, with `below`
true, entries equal to or more specific than it. `origin_asn` may be combined
with either and uses presence so AS0 is a real filter value.

`page_size` zero defaults to 100 rows and values above 1000 clamp. The response
carries the page rows in `vrps` and a continuation in `next_page_token` that is
empty when the listing is complete. Follow `next_page_token` until it is empty;
the token is signed, process-local, and bound to the request filters and the
table version. A table change between pages returns `ABORTED` with a
`google.rpc.ErrorInfo` reason `WALK_INVALIDATED`, and the client starts again
with an empty token; a malformed, tampered, or foreign token returns
`INVALID_ARGUMENT`. No copy of
the table is kept for a client: each page reads one immutable snapshot, builds
the page off the async threads without an actor or lock, and examines at most
4096 effective rows per call. An AS-only filter that matches nothing can return
an empty page with a continuation token rather than scan the whole table.

```bash
rbgp rpki list
rbgp rpki list 192.0.2.0/24
rbgp rpki list 2001:db8::/32 --below --origin-asn 64496
rbgp rpki list --json

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix":"2001:db8::","prefix_length":32,"below":true,"origin_asn":64496,"page_size":100}' \
  localhost:50051 rustbgpd.v1.RpkiService/ListVrps
```

### ASPA provider and path diagnostics

`LookupAspa` and `VerifyAsPath` are `sensitive_read` methods outside the narrow
v1 contract. Each call clones the current authoritative validation snapshot
once, releases the watch borrow, and uses that immutable ASPA table throughout.
No snapshot epoch, per-cache provenance, or freshness claim is attached: those
metadata are not present in the merged table.

```bash
rbgp rpki aspa 64497
rbgp --json rpki verify-path --role peer --neighbor-asn 64496 "64496 64497"
```

`LookupAspa` takes a nonzero `customer_asn`. It returns `found` plus at most
256 sorted, deduplicated `provider_asns` from the effective merged table;
`complete` and exact `omitted` describe truncation. A missing customer has
`found: false`; a present empty provider set has `found: true`. AS 0 appears
only when no cache lists a nonzero provider for that customer. An authoritative
empty table yields a complete missing result.

`VerifyAsPath` takes `segments` of kind `SEQUENCE` or `SET`, an explicit nonzero
`neighbor_asn`, and `local_role`. The role describes the receiving speaker:
`CUSTOMER` selects downstream verification; `PROVIDER`, `PEER`, `ROUTE_SERVER`,
`RS_CLIENT`, and explicit `NONE` select upstream verification. Only `RS_CLIENT`
exempts the first-AS neighbor comparison. `UNSPECIFIED` and unknown roles or
segment kinds are invalid arguments. There is no caller-controlled exemption.

The request is limited to 4096 nonzero ASNs across at most 4096 nonempty
segments. An empty segment list represents an empty path. Empty paths, any
AS_SET, and nonexempt first-AS mismatches produce `INVALID` without an
`invalid_hop`. The `validation` result otherwise comes directly from the shared
ASPA verifier; `invalid_hop`, when present, is its first proven
`NotProviderPlus` customer/provider pair. Consecutive prepends retain the
verifier's existing compression semantics. The verdict uses the complete table,
independently of the provider-lookup display limit.

This is hypothetical eBGP IPv4/IPv6-unicast verification of an **effective
four-octet AS_PATH**, after AS4 reconstruction. It does not evaluate a complete
UPDATE, peer admission, other address families, or import policy. Live ingress
may treat an AS_SET or first-AS mismatch as a withdrawal before reaching ASPA.
Both methods return `FAILED_PRECONDITION` without a configured cache and
`UNAVAILABLE` before the first accepted RTR transfer. A v1-only cache
initializes an empty ASPA table, as does a v2 cache with no ASPA records.
The verifier still runs: a matching one-hop path is `VALID`, an upstream
path needing an attestation is `UNKNOWN`, and structural failures are
`INVALID`. See [cache transitions](aspa-conformance.md#cache-state-and-verdicts).
Malformed or oversized requests return
`INVALID_ARGUMENT` before table lookup. Successful diagnostic verdicts,
including `invalid`, produce CLI exit 0; malformed CLI input exits 64 before
connecting, and operational RPC failures exit 1.

The CLI accepts whitespace-separated decimal ASNs and `{ASN ASN}` sets in a
quoted literal, with a 65536-byte text limit. Both calls use its complete
30-second unary response deadline. Add `--json` for machine-readable results.

---

## VrfService

Alpha read-only status for configured `[[vrfs]]` on Linux. Outside the
narrow v1 contract. `ListVrfs` is a `sensitive_read` method. Its request,
`ListVrfsRequest`, has no fields, and its response carries the `VrfState` rows
in `vrfs` without paging. A table awaiting startup cleanup still appears,
even if the file no longer contains any VRFs. A removed table has a name
like `table-10`, `ready = false` and a reason starting with `startup cleanup
pending:`. Wait for that row to disappear before reusing the table or SIDs.
On other operating systems the list is empty.
The daemon returns its latest
status snapshot without querying Linux or waiting for reconciliation, so a row
can lag kernel changes. If the SRv6 owner has stopped, each row reports
`ready = false` and names that as the reason. Standard listener
authentication and tier errors apply; the call has no per-VRF error status.

| `VrfState` field | Meaning |
|---|---|
| `name` | Configured operator-facing VRF name. |
| `table_id` | Linux route table id. |
| `rd` | Route Distinguisher text, or empty when none is configured. |
| `sids` | Full assigned SID addresses: one End.DT46 SID, or End.DT4 then End.DT6. |
| `ready` | The daemon verified the Linux devices, table binding and SID routes and reconciled a known prefix snapshot. A VRF can be ready with no routes. |
| `reason` | Human-readable reason when `ready` is false; empty when ready. |
| `announced_routes` | VPN routes currently announced for this VRF. This counts local routes submitted to the RIB, including routes awaiting confirmation after a timeout; it does not measure peer receipt. |
| `imported_routes` | Remote VPN routes selected for import into this VRF, one winner per VRF prefix. |
| `fib_installed_routes` | Installed unicast rows in the plain VRF's `[[fib_tables]]` snapshot. Absent on older daemons, for SRv6 VRFs and without an active writer. |
| `installed_routes` | Imported SRv6-encapsulated routes currently installed in the VRF's Linux table. Local, connected, static and announced routes are not included. |
| `waiting_routes` | Selected imports waiting to be installed, for example because the remote SRv6 SID has no route in the main table, a local route takes precedence, or the VRF or underlay source is unavailable. |
| `rejected_routes` | Route-target matched candidates rejected during import, for example missing or invalid SRv6 service data or an unsupported behavior. |
| `waiting_reasons` | Map from stable reason token to count of waiting imports. Empty when none wait. Tokens are listed in the [SRv6 VPN edge guide](../how-to/srv6-vpn-edge.md#check-readiness-and-recovery). |
| `rejected_reasons` | Map from stable reason token to count of rejected candidates. Empty when none are rejected. |
| `device` | Configured Linux VRF device name. The device can be missing. |
| `export_route_targets` | Configured Route Targets attached to exported VPN routes. |
| `import_route_targets` | Configured Route Targets matching imported VPN routes. |
| `locator` | SID locator name, or empty when none is configured. |
| `functions` | Assigned 16-bit SID function numbers in behavior order: End.DT46, or End.DT4 then End.DT6 for per-family VRFs. |
| `sid_behavior` | `dt46` or `per_family`. See [VRF configuration and defaults](configuration.md#srv6-srv6_locators-and-vrfs-linux-alpha). |

```bash
rbgp vrf
rbgp vrf --json

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{}' localhost:50051 rustbgpd.v1.VrfService/ListVrfs
```

---

## Proto File

The full proto definition is at [`proto/rustbgpd.proto`](../../proto/rustbgpd.proto).
You can generate typed clients for Python, Go, Rust, Node.js, or any language
with protobuf/gRPC support.
