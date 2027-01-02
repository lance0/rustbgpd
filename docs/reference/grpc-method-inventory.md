# gRPC Method Inventory and Authorization Classification

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

**Status:** Accepted. Input artifact for
[ADR-0064 (gRPC authorization)](../adr/0064-grpc-authorization.md)
and mirrored in `crates/api/src/authz.rs`.
**Source:** `crates/api/src/authz.rs`, covering `proto/rustbgpd.proto`
plus vendored OpenConfig gNMI service definitions.
**Machine-readable export:** `docs/reference/grpc-method-inventory.json`.
**Maintenance:** Re-derive whenever an RPC is added, renamed, or
removed; the ADR's enforcement model assumes every method has a tier
assignment.

## Purpose

gRPC authorization is per-method. The runtime authorization layer
(`crates/api/src/authz_runtime/`) resolves the tier of every call from
this inventory before the handler runs, and applies two checks in order:

1. **Listener ceiling.** A listener's `max_tier` is a hard cap on the
   tiers it serves at all, regardless of who is calling; a call above the
   cap is rejected `PERMISSION_DENIED` with the bounded audit result
   `listener_tier_denied`. A listener capped below `mutating` is
   read-only: its mutating handlers also refuse the call, as a second
   check behind this layer.
2. **Principal role.** The call's authenticated principal is looked
   up in `[security.grpc.roles]` and the role's ceiling must reach the
   method's tier: `observer` reaches `sensitive_read`, `automation`
   reaches `mutating`, `operator` reaches `operator_only`. A principal
   with no role entry is denied (`principal_unmapped`); a principal whose
   role sits below the method tier is denied (`role_tier_denied`).
   This check is unconditional: `"tier"` has been the default since
   v0.24.0 and is the only mode since v0.63.0, when
   `enforcement = "legacy"` (roles as audit context only) was removed; v0.65
   removed its typed enum variant.
   Earlier editions of this document stated
   a two-minor/90-day floor (≈2026-10-09) as removal *eligibility*; that
   guidance is superseded by the explicit owner decision to remove the mode
   under the pre-1.0 alpha stability posture — see `docs/reference/api.md` for the
   supersession note and migration guidance.

Principals come from the listener's authenticated identity: native mTLS
listeners derive them from the validated client certificate (`rustbgpd:`
URI SAN, then email SAN, then Subject CN), while bearer-token and UDS
listeners carry an explicit configured `principal` label — except that an
owner-only UDS listener (no group/world mode bits) with no `principal` is
authorized as the reserved implicit `local-operator` principal at operator
tier (`authn = "uds_owner"`). Under tier enforcement, startup validation
rejects any other listener that offers no principal source rather than
falling back open.

The tier assigned to each RPC below is therefore load-bearing: it is the
floor a caller's role must reach and the value a listener cap is compared
against. A method path that is missing from the matrix fails closed as
`operator_only`. The one exception is the seven removed `RibService` methods
(`grpc.retired_methods` in `docs/reference/v1-stable-surface.json`): any caller
with a mapped role gets `UNIMPLEMENTED` for them, so an old client learns that
the method is gone. This document is the human-auditable form of that
assignment; `crates/api/src/authz.rs` is the source of truth the daemon
reads, and `docs/reference/grpc-method-inventory.json` is the machine-readable
export.

Read this inventory together with `docs/adr/0064-grpc-authorization.md`,
which records the tier model behind these assignments and which of its
slices remain open.
Auditors and generated-client authors can consume the same classification from
`docs/reference/grpc-method-inventory.json`; CI checks that JSON artifact against the
Rust source-of-truth table, and checks the per-service tables below against
the JSON artifact.

## Classification scheme

Compatibility is classified only by v1-stable-surface.json; a missing outside-v1 note is not a promise.

Every RPC is tagged with exactly one of four tiers. The criteria are
**worst-case effect on any accepted gRPC credential or principal**, not
nominal use.

| Tier | Definition | Worst-case if compromised |
|------|------------|---------------------------|
| `read` | Pure liveness. No state change, topology disclosure, or actor readiness check. | Health-check spam. |
| `sensitive_read` | Read-only, but exposes operational topology, RIB contents, policy structure, metrics shape, or other data a defender would not want a tenant or untrusted automation to see. | Reconnaissance: peer addresses, AS topology, policy structure, route counts, RIB content, MAC tables. |
| `mutating` | Changes daemon config, peer state, or routing decisions. Reversible. Per-peer or per-object scope. | Route policy tampering, single-peer disable/flap, individual route injection. |
| `operator_only` | High-blast-radius operation: network-wide impact, process lifecycle, dataplane-affecting injection at scale, or persistent side effects (disk I/O, drain-all-peers). | Network-wide outage, traffic-filter installation at line rate, blackhole community injection, daemon shutdown. |

A method that fits two tiers takes the **higher** one. Streaming RPCs
inherit the tier of the underlying read or mutation; the streaming
shape itself does not raise the tier.

## Per-service inventory

### GlobalService (1 RPC)

| RPC | Tier | Notes |
|-----|------|-------|
| `GetGlobal` | `sensitive_read` | Returns `GlobalState`: `asn`, `router_id`, `listen_port`, startup `bound_listeners`, TCP-AO kernel-support probe, and the Unix timestamp of the last successfully accepted full policy generation (zero until first acceptance). Topology and change-cadence disclosure. |

### ConfigService (13 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `DiffRuntimeConfig` | `operator_only` | Response is redacted by design (per RPC comment), but the diff structure exposes policy layout, peer-group inheritance, and which fields differ between candidate and runtime. It names changed `.rpol` and dataset files and counts added and removed dataset entries without listing them. Token, certificate and key file contents are not compared. Operator-only because the diff compares caller-supplied TOML with the live config, including raw `md5_password` and `tcp_ao.key` values: a lower-tier caller could test a guessed secret on each call by watching whether that field reports a change. Request `candidate_toml` can contain credentials and is audit-redacted (size and presence only, never the body) by `diff_runtime_config_summary`. The source confinement for callers below `operator_only` remains as defense in depth: the candidate's `.rpol`, `rpol_roots` and dataset paths must resolve under the running config's policy directories as resolved when that config was accepted at boot or SIGHUP (an `rpol_roots` entry that is a regular file admits only that file), and its gRPC TLS and token paths must be the running config's; errors never quote those files. A config directory change while those sources are read returns `UNAVAILABLE` (retryable). |
| `PlanConfigTransaction` | `operator_only` | Validate-only transaction planner. It returns a redacted diff, runtime snapshot token, v1 section classification, and `update_group_impact` topology projection without mutating daemon state. Operator-only for the same secret-comparison reason as `DiffRuntimeConfig`. Request `candidate_toml` can contain credentials and must be audit-redacted. External source paths follow the `DiffRuntimeConfig` rule. |
| `StreamPlanConfigTransaction` (stream) | `operator_only` | Outside-v1 bounded client-streaming ingress for large plan-only candidates. Requires an authenticated listener and shares one active process-wide slot plus one nonpreemptive operator waiter under the original 30-minute deadline; a second waiter fails `RESOURCE_EXHAUSTED`. This is not a general queue. Temporary bytes remain owner-private and descriptor-relative; audit output carries counts/outcome only. The streamed candidate's external source paths follow the `DiffRuntimeConfig` rule. Operator-only for the same secret-comparison reason as `DiffRuntimeConfig`. |
| `StreamApplyConfigTransaction` (stream) | `operator_only` | Outside-v1 bounded client-streaming commit ingress. Uses the same active slot and single operator wait path, then atomically consumes the exact candidate/runtime binding and hands the unchanged unary apply request to the existing cancellation-shielded executor. The 256-token store evicts lower-role bindings before protected operator bindings; exact consumption remains role-agnostic. |
| `ApplyConfigTransaction` | `operator_only` | Commit entry point for ADR-0076 config transactions. See the [transaction overlay](reload-matrix.md#transaction-overlay) for supported combinations, including new static neighbors with their groups, policies and neighbor sets. The daemon rejects unsupported combinations without mutation. Request TOML and comment are audit-redacted. |
| `ConfirmConfigTransaction` | `operator_only` | Confirm a pending confirmed config transaction before its timeout expires. Confirms deployment reachability rather than reading config contents. |
| `AbortConfigTransaction` | `operator_only` | Abort a pending confirmed config transaction and roll back immediately through the transaction executor. |
| `GetConfigTransactionStatus` | `sensitive_read` | Returns redacted confirmed-transaction lifecycle status: pending/last state, confirm id, deadline, committed sections, and snapshot token, but never candidate TOML. |
| `GetLastSighupReload` | `sensitive_read` | Outside-v1 process-local latest SIGHUP receipt: outcome, closed failure reason, sanitized target, sanitized `record.failure_detail` (`path:line:column: message` without quoted values on parse preflight failures), bounded applied/unapplied operation identities, and the names of fields found pending a daemon restart (`record.pending_restart_required_fields`); a `complete` outcome also carries RIB-side outbound `convergence` (`applied`, `converging`, or `converged`), not confirmation that peers received the view. Never includes candidate TOML, credential values, or raw error text. |
| `GetEffectiveConfig` | `sensitive_read` | Returns the full effective running config as normalized TOML with defaults resolved and selected default-empty policy lists omitted (`rbgp config effective`). Whole-config disclosure: peer lists, policy structure, topology. Secret material (`md5_password`, `tcp_ao.key`) is replaced with `<redacted>` before the document leaves the daemon. |
| `PreviewConfigRollback` | `sensitive_read` | Outside-v1 read-only plan for a retained payload at index 1 or higher. Returns the existing redacted transaction plan, including reload and update-group impact, after the same source-provenance checks as rollback. Missing, metadata-only, unreadable, or mismatched rows fail closed. Never exports retained TOML or changes runtime, persistence, history, or confirmed-commit state. Audit output contains only the index. |
| `ListConfigHistory` | `sensitive_read` | Lists bounded config history, newest row first: per-entry index, timestamp, principal when recorded, normalized-TOML SHA-256, config-source SHA-256 over that TOML digest plus the canonical accepted rpol/dataset source roster, explicit provenance status, and a one-line identity/count summary. Retired TOML files are ignored and retained; unreadable rows withhold both digests and use a constant summary. Metadata-only rows expose accepted byte count and reason, omit payloads/source rosters, and are permanently rollback-ineligible. Index 0 is not a claim about running or persisted state. Never returns config documents, but discloses change cadence and identity facts — full-config-adjacent read. |
| `RollbackConfigTransaction` | `operator_only` | Junos-style `rollback N`: a provenance-verified payload routes through the same transaction executor as `ApplyConfigTransaction` (same plan/impact classification and receipts). Metadata-only rows refuse before payload/source access, planning, confirm authority, or mutation. Unreadable rows and provenance mismatches fail closed before planning or mutation. Same tier as apply because it is an apply. Comment is audit-redacted (presence only). |

### NeighborService (14 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `AddNeighbor` | `mutating` | Reversible per-peer. Runtime neighbor creation does not currently accept TCP MD5 or TCP-AO key material over gRPC. |
| `DeleteNeighbor` | `mutating` | Single-peer scope; dynamic-range peers are refused (delete the range). Static peers with `md5_password` or `ttl_security` need SIGHUP to remove, and `tcp_mss` or `tcp_ao` need a restart; the RPC returns `FAILED_PRECONDITION`. Interface-only peers with `ttl_security` or `tcp_mss` can be deleted by interface, but `AddNeighbor` cannot re-add those settings. |
| `ListNeighbors` | `sensitive_read` | Returns full topology: addresses, ASNs, families, peer-group memberships, route-server flags, counters. No credentials in response. |
| `GetNeighborState` | `sensitive_read` | Single-peer detail; same shape as `ListNeighbors` element. |
| `EnableNeighbor` | `mutating` | Single-peer. |
| `DisableNeighbor` | `mutating` | Single-peer; causes one session flap. |
| `SoftResetIn` | `mutating` | Triggers RFC 7313 Route Refresh on one peer — heavy CPU + RIB churn but bounded. |
| `RefreshOutbound` | `mutating` | Re-emits one peer's current exportable outbound inventory across its negotiated families. The reply confirms scheduling, not writer drain or remote receipt; full-table use is an O(table) burst and should be serialized. |
| `ReplayOutbound` | `mutating` | Schedules one Established peer's negotiated IPv4/IPv6 unicast replay with terminal UPDATE EoRs. The reply confirms scheduling only; terminal BMP EoRs mark completion. Outside the v1 contract. |
| `ResetNeighbor` | `mutating` | Single-peer; causes one session flap (Cease/Administrative Reset) without changing enable/disable state. Static active-open sessions retry on their normal schedule; accepted dynamic peers are removed on Idle and must reconnect inbound. Same tier as `DisableNeighbor`. |
| `ListDynamicNeighbors` | `sensitive_read` | Topology and configuration disclosure for the configured dynamic-prefix ranges. |
| `AddDynamicNeighbor` | `mutating` | Adds an accept-prefix range (including wildcard `/0` prefixes and `remote_asn = 0`). Wider than `AddNeighbor` (multi-peer effective), but still per-prefix scope. A range that would inherit MD5, TTL security, TCP MSS, or BFD from its peer group, overlap a startup-pinned TCP-AO or MD5 range, contain a startup-pinned static TCP-AO neighbor, or enable derived RR mode is refused `FAILED_PRECONDITION`. |
| `DeleteDynamicNeighbor` | `mutating` | Removes a prefix range; stops future accepts — established dynamic peers keep running and drain when they next return to Idle, and admin-disabled members are released at once. Deleting a range whose peer group carries `md5_password`, `ttl_security` (including `ttl_security_hops`), `tcp_mss` or TCP-AO, or whose range runs BFD, is rejected `FAILED_PRECONDITION`: the inbound listener or BFD inventory is updated only by startup or SIGHUP reload. |
| `SetGracefulShutdown` | `operator_only` | Applies to all peers only when both `address` and `interface` are empty. |

### PolicyService (26 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `ListPolicies` | `sensitive_read` | Exposes named policies, statements, actions, communities. |
| `GetPolicy` | `sensitive_read` | Single-policy detail. |
| `SetPolicy` | `operator_only` | Replaces a named policy and hot-applies every affected peer; a widely referenced policy can change routing decisions network-wide. |
| `DeletePolicy` | `mutating` | Per-name. Returns `NOT_FOUND` if absent and `FAILED_PRECONDITION` if still referenced; the request does nothing. |
| `ListNeighborSets` | `sensitive_read` | Topology grouping disclosure. |
| `GetNeighborSet` | `sensitive_read` | Single-set detail. |
| `SetNeighborSet` | `operator_only` | Replaces a named match set and hot-applies every affected peer; a globally referenced set has network-wide policy impact. |
| `DeleteNeighborSet` | `mutating` | Per-name. Returns `NOT_FOUND` if absent and `FAILED_PRECONDITION` if still referenced; the request does nothing. |
| `GetGlobalPolicyChains` | `sensitive_read` | Global import/export chain structure. |
| `SetGlobalImportChain` | `operator_only` | Affects every neighbor without a per-peer override. Inbound-policy at the daemon scope. |
| `SetGlobalExportChain` | `operator_only` | Same shape, outbound side. Positively-down sessions adopt the new chain at PeerUp; ambiguous sessions fail closed. |
| `ClearGlobalImportChain` | `operator_only` | Same scope, removal direction. Positively-down sessions adopt the cleared chain at PeerUp. |
| `ClearGlobalExportChain` | `operator_only` | Same. Positively-down sessions adopt the cleared chain at PeerUp. |
| `GetNeighborPolicyChains` | `sensitive_read` | Per-neighbor chain readout. |
| `SetNeighborImportChain` | `mutating` | Per-neighbor scope. |
| `SetNeighborExportChain` | `mutating` | Per-neighbor. |
| `ClearNeighborImportChain` | `mutating` | Per-neighbor. |
| `ExplainImportPolicy` | `sensitive_read` | ADR-0073. Reads the per-session import-decision cache to explain why a prefix was permitted / denied / withdrawn on import. Side-effect-free; no RIB or counter mutation. |
| `ListRejectedRoutes` | `sensitive_read` | Enumerates a peer's retained rejected inbound routes with their reject-reason tokens and a compact attribute summary (`[policy.reject_retention]`, bounded per-peer LRU). Discloses policy structure and what a member announced. Side-effect-free; no RIB or counter mutation. |
| `ListPrePolicyRoutes` | `sensitive_read` | Outside-v1 paged listing of the unicast routes a neighbor's session keeps under `retain_pre_policy`, accepted or rejected, before import policy, with each family's completeness. Discloses what a neighbor announced and which routes policy rejected. Side-effect-free; no RIB or counter mutation. |
| `TestPolicy` | `sensitive_read` | ADR-0096. Compiles a submitted .rpol policy before RIB access, on the blocking pool under a 30 s deadline. At most two dry runs per service run at once, each holding its slot from compile through evaluation (more return `RESOURCE_EXHAUSTED`; `ComparePolicy` shares the limit), and the reads and walk after the compile have their own 60 s deadline; compile diagnostics are capped at 50 reports and 256 KiB. It then dry-runs it read-only over version-fenced pages capped at 1,000 in canonical `(prefix, peer, path_id)` order; family/limit/diffs/counts/hits are global. A conservative Received/Best mutation returns `ABORTED` with no partial response (retry the whole RPC); generation exhaustion or an unavailable RIB backend returns `UNAVAILABLE`. Side-effect-free; no RIB, session, or counter mutation. |
| `ComparePolicy` | `sensitive_read` | Outside-v1 policy comparison, export by default. Compiles a submitted .rpol candidate (a whole chain, or one policy replacing one named member of the installed chain) before RIB access, reads the target peer's installed export chain from its live outbound registration, then evaluates both read-only over the same version-fenced Loc-RIB best pages and returns counts plus at most 1,000 samples per class of newly rejected, newly accepted and attribute-changed routes. Paging, `ABORTED` and `UNAVAILABLE` match `TestPolicy`; a peer without a live outbound registration returns `FAILED_PRECONDITION`. With `direction = "import"` it reads the installed import chain and the routes kept under `retain_pre_policy` from the peer's session, and returns `FAILED_PRECONDITION` when they are incomplete. Discloses policy structure and RIB content. Side-effect-free; no RIB, session, or counter mutation. |
| `GetPolicyStats` | `sensitive_read` | ADR-0096 Decision 3.3. Snapshots the live per-term guard-hit counters of installed import/export chains (since chain install; reset on chain replace — import rows report their install generation, export rows their counter-instance id). Explicit-peer validation, export/import collection, and dataset reads share one absolute 2 s deadline, matching the peer-manager read and neighbor-service RIB snapshot budgets; a capture that exceeds it returns `DEADLINE_EXCEEDED` with no partial rows. Peer validation, import counters and dataset status are read from the roster the peer manager publishes, and export counters from the roster the RIB manager publishes (ADR-0136), so success does not show that either actor is making progress. Reads stop with the caller. By default all errors fail whole; opt-in unfiltered import/both requests may skip only closed selected sessions, named in `incomplete_peers` as sorted unique address and interface pairs. Deadlines and other errors still fail whole. Discloses policy structure and traffic shape. Side-effect-free; does not reset counters. |
| `GetValidationPolicyPosture` | `sensitive_read` | Bounded conservative proof of RPKI-invalid and ASPA-invalid import disposition for installed peers and prospective dynamic ranges. It does not assert validation readiness, connectivity, intent, FIB state, or runtime enforcement. |
| `ListConditionalAdvertisements` | `sensitive_read` | ADR-0137. Per-definition conditional-advertisement state: condition prefixes and their observations, applied gate, settle timer, and attached neighbors. Discloses route presence and policy structure. One RIB read bounded by a 2 s deadline (`DEADLINE_EXCEEDED`); no priority over route work. Side-effect-free. |
| `ClearNeighborExportChain` | `mutating` | Per-neighbor. |

### PeerGroupService (6 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `ListPeerGroups` | `sensitive_read` | Exposes group templates including inherited policy chain names; `md5_password` is redacted from read responses and represented by `md5_password_set`. |
| `GetPeerGroup` | `sensitive_read` | Single-group; `md5_password` is redacted from read responses and represented by `md5_password_set`. |
| `SetPeerGroup` | `operator_only` | Edits propagate to every neighbor inheriting the group — blast radius is N peers, not one. `md5_password` may be set when creating a group, but changing `md5_password`, `ttl_security`, or `ttl_security_hops` on an existing group is rejected `FAILED_PRECONDITION`: the inbound listener key/TTL inventory is updated only by startup or SIGHUP reload. |
| `DeletePeerGroup` | `operator_only` | Same propagation; returns `NOT_FOUND` if absent and `FAILED_PRECONDITION` if still referenced by neighbors, dynamic ranges, neighbor sets, or FIB tables. |
| `SetNeighborPeerGroup` | `mutating` | Single-neighbor reassignment. |
| `ClearNeighborPeerGroup` | `mutating` | Single-neighbor. |

### RibService (25 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `ListReceivedRoutes` | `sensitive_read` | Per-peer received RIB with typed recorded RPKI/ASPA verdict and exact AS-path-membership predicates — exposes upstream routing topology and reachability. |
| `ListBestRoutes` | `sensitive_read` | Daemon-level best paths with the same accepted-route predicates. |
| `ListAdvertisedRoutes` | `sensitive_read` | Per-peer advertised RIB with the same accepted-route predicates. |
| `ExplainAdvertisedRoute` | `sensitive_read` | Per-route policy evaluation trace; exposes policy decision logic. |
| `ExplainBestPath` | `sensitive_read` | Per-route best-path tie-break trace. |
| `LookupBestPath` | `sensitive_read` | Outside-v1 global-only LPM query. Returns the closest installed Loc-RIB ancestor, its winner, and all alternatives for that one matched prefix from one actor turn. No full-table or peer-scoped view. |
| `ListBlackholeDiscards` | `sensitive_read` | Per-discard reasons; exposes RFC 7999 BLACKHOLE community installations. |
| `ListFibRoutes` | `sensitive_read` | ADR-0061 FIB status snapshot — exposes which routes are installed in the kernel. |
| `SetFibTable` | `mutating` | Create-or-replace a `[[fib_tables]]` entry by name; hot-applies via the reconciler and persists. Programs kernel route tables. |
| `DeleteFibTable` | `mutating` | Remove a `[[fib_tables]]` entry by name; withdraws its kernel rows. |
| `ListFibTables` | `sensitive_read` | Configured FIB table set + runtime availability. |
| `ListRouteEvents` | `sensitive_read` | Bounded route-event history. |
| `ListFlowSpecRoutes` | `sensitive_read` | Selected, retained or committed FlowSpec rules. `UNSPECIFIED` selects global SAFI 133 only; explicit families 13/14 return RD/RT-bearing IPv4/IPv6 VPN rows outside v1. Discloses traffic-filter intent and export state, not remote installation. |
| `ListReceivedEvpnRoutes` | `sensitive_read` | Bounded accepted post-policy EVPN routes from one source neighbor. |
| `ListAdvertisedEvpnRoutes` | `sensitive_read` | Bounded committed EVPN routes to one destination neighbor, retaining route source identity. |
| `ExplainEvpnRoute` | `sensitive_read` | Exact EVPN candidate selection and export diagnostics, including policy gates and committed outbound topology. |
| `ListVpnRibRoutes` | `sensitive_read` | Scoped RR-only L3VPN: bounded, filtered, live-walk best/received/advertised pages; exposes RD-scoped route topology. |
| `ListLabeledRibRoutes` | `sensitive_read` | Scoped RR-only labeled-unicast: bounded, filtered, live-walk best/received/advertised pages; exposes label stacks and reachability. |
| `ListRtcRibRoutes` | `sensitive_read` | Scoped RR-only RT-Constrain: bounded, filtered, live-walk best/received/advertised pages; exposes membership topology. |
| `ListBgpLsRibRoutes` | `sensitive_read` | Scoped RR-only RFC 9552 BGP-LS / BGP-LS VPN: bounded, filtered, live-walk best/received/advertised pages; exposes controller-facing topology as opaque NLRI/TLV bytes. |
| `ListBestEvpnRoutes` | `sensitive_read` | Scoped RR-only EVPN Types 1–5: bounded, filtered, live-walk selected best pages. All-types and Type 6 calls remain outside v1. |
| `ListOrrTopologyNodes` | `sensitive_read` | Scoped RR-only RFC 9107 ORR topology nodes from the BGP-LS Adj-RIB-In union: bounded, live-walk pages; discloses IGP node identity (AS, router-IDs). |
| `ListOrrTopologyLinks` | `sensitive_read` | Scoped RR-only RFC 9107 ORR topology links: bounded, live-walk pages; discloses IGP adjacencies, link addresses, and metrics (the SPF input). |
| `ListOrrStatus` | `sensitive_read` | RFC 9107 ORR per-vantage status — discloses configured vantage IPs (IGP locations), their resolved topology nodes, and the peers bound to them. |
| `ListNextHops` | `sensitive_read` | Outside-v1 read of next-hop tracker and recursive-resolver state: address, origin table, reachability with reason, via gateways/interfaces, metric, last change, dependent route counts, and (for one exact address) up to eight prefixes. |

### BfdService (1 RPC)

| RPC | Tier | Notes |
|-----|------|-------|
| `GetBfdSessions` | `sensitive_read` | ADR-0067 BFD session snapshot — peer addresses, state, diagnostics, strict flag, and multihop mode. |

### BmpService (1 RPC)

| RPC | Tier | Notes |
|-----|------|-------|
| `ListCollectors` | `sensitive_read` | Configured BMP collector connection state and last error; outside the narrow v1 contract. |

### RpkiService (5 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `ValidateRouteOrigin` | `sensitive_read` | Bounded origin-validation diagnostic over the current authoritative VRP table. Exposes effective covering ROAs and origin ASNs; outside the narrow v1 contract. |
| `LookupAspa` | `sensitive_read` | Bounded merged-provider lookup for one customer ASN; outside the narrow v1 contract. |
| `VerifyAsPath` | `sensitive_read` | Literal AS_PATH diagnostic with explicit local role and neighbor ASN; outside the narrow v1 contract. |
| `ListCaches` | `sensitive_read` | Bounded configured-cache inventory with connection state and the latest atomically accepted RTR epoch; outside the narrow v1 contract. |
| `ListVrps` | `sensitive_read` | Paged effective VRP table listing ordered by family, prefix address, prefix length, origin ASN, and max length; bounded per-page scan and version-fenced continuation; outside the narrow v1 contract. |

### EventService (4 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `WatchEvents` (stream) | `sensitive_read` | Unified stream — route events, session lifecycle, NOTIFICATION metadata, policy mutation summaries, EVPN route changes, FIB / BLACKHOLE dataplane status. Discloses operational state in real time. |
| `ListSessionEvents` | `sensitive_read` | Bounded session lifecycle history per peer. |
| `ListPolicyEvents` | `sensitive_read` | Bounded policy mutation history. |
| `ListEvpnEvents` | `sensitive_read` | Bounded EVPN route add / withdraw / best-change history. |

### InjectionService (20 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `AddPath` | `operator_only` | Originates a unicast route from the daemon. Can pollute the global table; can inject community-tagged routes (BLACKHOLE, GRACEFUL_SHUTDOWN, custom). |
| `DeletePath` | `operator_only` | Withdraws an originated route. Lower-impact than Add, but classifying the inverse separately gives a misleading defense surface — treat as the same risk class. |
| `ListPathExportDispositions` | `sensitive_read` | Per-peer export disposition of one injected unicast route: committed, withheld with a bounded reason, or pending. Discloses per-peer export policy outcomes like `ExplainAdvertisedRoute`; mutates nothing. |
| `BatchListPathExportDispositions` | `sensitive_read` | `ListPathExportDispositions` for up to 1000 injected unicast route keys in one paged walk; the same disclosure. |
| `ListFlowSpecExportDispositions` | `sensitive_read` | Per-peer export disposition of one injected `(family, RD, components)` key; RD is required for VPN families 13/14. Same disclosure as `ListPathExportDispositions`; outside v1. |
| `BatchListFlowSpecExportDispositions` | `sensitive_read` | `ListFlowSpecExportDispositions` for up to 1000 injected FlowSpec keys, global or VPN, in one paged walk; the same disclosure. Outside v1. |
| `AddFlowSpec` | `operator_only` | Originates traffic-filter rules that receiving routers may enforce. Global families use an empty RD; outside-v1 VPN families 13/14 require an RD and scope RTs. Local acceptance does not establish remote enforcement. |
| `DeleteFlowSpec` | `operator_only` | Withdraws one scoped local key; VPN families 13/14 require its RD. Same risk class as Add. |
| `AddLeasedPath` | `operator_only` | `AddPath` under an owner's lease (ADR-0141); same risk class as `AddPath`. |
| `AddLeasedFlowSpec` | `operator_only` | `AddFlowSpec` under an owner's lease (ADR-0141); one lease spans all that owner's families and RDs. Same risk class as `AddFlowSpec`. |
| `RenewLease` | `operator_only` | Keeps an owner's injected routes and rules alive. Delaying a dead controller's withdrawal has the blast radius of the injection itself, so it shares the adds' tier; a successful renewal is audited at INFO instead of WARN (ADR-0141). |
| `IssueMutationWindow` | `operator_only` | Issues the mutation window a guarded FlowSpec add or renewal must commit within (ADR-0144). A window authorizes diversion and lease extension, so it shares the adds' tier; a successful issue is audited at INFO instead of WARN. |
| `AddGuardedFlowSpec` | `operator_only` | `AddFlowSpec` under a guarded owner's lease, fenced by a mutation window and an admission revision for the scoped key (ADR-0144). Changing RT payload requires delete/re-add under a new revision. Same risk class as `AddFlowSpec`. |
| `DeleteGuardedFlowSpec` | `operator_only` | Removes a guarded owner's scoped FlowSpec rule at one admission revision (ADR-0144); VPN families 13/14 require its RD. Same risk class as `DeleteFlowSpec`. |
| `RenewGuardedLease` | `operator_only` | `RenewLease` for a guarded owner, capped by a mutation window (ADR-0144); same tier and the same INFO audit for a successful renewal. |
| `ListInjectionLeases` | `sensitive_read` | Lease owners, generations and remaining time; discloses controller identities. |
| `ListLeasedKeys` | `sensitive_read` | The injected keys one owner holds, with each key's generation and remaining lease, paged. VPN keys and cursors retain family and RD; the owner has one lease across RDs. Same disclosure as `ListInjectionLeases` plus the owner's route and rule keys. |
| `MarkReplayComplete` | `operator_only` | A controller's replay-complete signal after a planned restart. The last listed controller's signal releases the held End-of-RIB, and helpers then remove every stale route the controllers did not re-add, so an early or forged signal has the blast radius of deleting those routes. Rare; audited at WARN like the adds. |
| `AddEvpnRoute` | `operator_only` | Originates EVPN Type 2/3/5; can blackhole an L2 segment by hijacking a MAC, or steer Type 5 traffic. |
| `DeleteEvpnRoute` | `operator_only` | Same risk class. |

### ControlService (6 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `Shutdown` | `operator_only` | Process termination. Worst-case outage primitive on the daemon. |
| `PrepareRestart` | `operator_only` | For 5 minutes, changes the next SIGTERM or SIGINT: neighbors with plain Graceful Restart are closed without a NOTIFICATION and keep forwarding on routes nobody updates. Also discloses the neighbor list. Outside the narrow v1 contract. |
| `CheckLiveness` | `read` | Authenticated response carrying only the process `incarnation`: the gRPC handler answered, and a changed value means the daemon restarted. No actor readiness or topology; outside the narrow v1 contract. |
| `GetHealth` | `sensitive_read` | Core-actor readiness plus `active_peers` and `total_routes`; the counts reveal operational state and route volume. |
| `GetMetrics` | `sensitive_read` | Returns Prometheus-shaped counters; volumetric metadata leaks RIB size, peer count, churn rate. |
| `TriggerMrtDump` | `operator_only` | Writes a TABLE_DUMP_V2 snapshot to disk. Disk-I/O burst, potentially very large; also exposes RIB content to whoever can read the dump file later. |

### EvpnService (11 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `GetEvpnRuntime` | `sensitive_read` | ADR-0063 committed runtime generation, lifecycle, mutation state, and EVPN table counts. Exposes topology size and no mutating surface. |
| `ListEvpnInstances` | `sensitive_read` | Per-VNI state — VTEP addresses, RT/RD, optional local bridge / `bridge_vlan` binding, L2 dataplane readiness, and originated MAC counts. |
| `ListEvpnNexthops` | `sensitive_read` | ADR-0059 FDB nexthop groups — exposes multi-homing topology, ES layout, drift-recovery status. |
| `ListEthernetSegments` | `sensitive_read` | ADR-0083/0085 Ethernet Segment diagnose state — exposes configured ES membership, composed drain reasons, DF/BUM role rows, AC-gate state, same-ESI local-bias eligibility, FDB-NHG refs, configured and advertised DF preference and Don't-Preempt, and pending RFC 9785 recovery wait. |
| `ListIpVrfs` | `sensitive_read` | Gate 9 IP-VRF table. |
| `ListManagedNetdevs` | `sensitive_read` | ADR-0091 managed EVPN netdev status — exposes desired bridge, fixed-VNI VXLAN, VLAN upper, VRF, and L3VXLAN names, ownership stamps, observed protected attributes, and orphan/foreign/unsafe state. |
| `GetIpVrf` | `sensitive_read` | Single-VRF detail. |
| `ListDuplicateMacQuarantines` | `sensitive_read` | Bounded deterministic key-only snapshot of active duplicate-MAC local-origin quarantines. |
| `ClearDuplicateMacQuarantine` | `mutating` | Clears one local duplicate-MAC suppression key and may replay still-live local MAC state. Reversible, per-`(VNI, MAC)` scope; not a route-injection primitive and not a clear-all. |
| `SetEthernetSegmentDrain` | `operator_only` | ADR-0084 manual Ethernet Segment drain/undrain. Draining withdraws the ES's Type 4/EAD routes and the member VNIs' local Type 2 routes and suppresses new local-MAC origination — traffic-impacting origination control that redirects live customer traffic onto remote PEs' backup paths (a step above the per-key, restorative duplicate-MAC clear). Owns the `operator` drain reason only (ADR-0085): reasons compose, so the response's `drained` is the composed state and `reasons` lists what holds (an operator undrain does not override a `link` drain from the interface binding). Runtime-only and in-memory; restart clears it (bound segments re-evaluate carrier at startup). |
| `ApplyEvpnRuntime` | `operator_only` | ADR-0063 full-candidate EVPN runtime validation/apply entry point. `validate_only` and no-op applies are bounded; supported shapes converge live and commit a new generation (single L2VNI/IP-VRF/Ethernet-Segment add/delete/redefine, additive build-up, atomic tenant teardown, `ip_vrf` relink, decomposable mixed edits ordered as deletes -> redefines -> `ip_vrf` relinks -> adds, Ethernet Segment link-binding updates, and `[evpn_core_isolation]` updates that can bring CE interfaces down). Operator-only because its scope extends to multi-object teardown, ES removal (same blast radius as `SetEthernetSegmentDrain`), and core-isolation link control. L3VNI/device/table IP-VRF identity redefine remains restart-required by design; unsupported dependency cycles fail closed before commit and later convergence failures fail-stop on the last committed generation. Request TOML can contain credentials and must be audit-redacted. Defense-in-depth source confinement for callers below `operator_only` remains in the converger; errors remain redacted for every caller. |

### VrfService (1 RPC)

| RPC | Tier | Notes |
|-----|------|-------|
| `ListVrfs` | `sensitive_read` | Alpha read-only status for configured `[[vrfs]]`: name, table id, RD, device, export/import Route Targets, locator, assigned SID functions and behavior, assigned SRv6 SIDs (full addresses), readiness and reason, announced route count, imported/installed/waiting/rejected route counts, and waiting/rejected reason count maps. Discloses VRF and SID topology; no mutating surface. Outside the narrow v1 contract. |

### gnmi.gNMI (4 RPCs)

| RPC | Tier | Notes |
|-----|------|-------|
| `Capabilities` | `sensitive_read` | OpenConfig/gNMI model inventory and supported encodings. Discloses management-plane capabilities and telemetry shape. |
| `Get` | `sensitive_read` | Read-only OpenConfig BGP telemetry subset. Exposes AS/router-id, neighbor identity/state, counters, and other operational topology. |
| `Set` | `operator_only` | Transaction-backed OpenConfig config subset for static numbered-neighbor, peer-group catalog, and dynamic-neighbor-prefix create/update/delete (incl. graceful-restart config leaves) plus commit-confirmed control; unsupported paths and extensions return `UNIMPLEMENTED`. Operator-only because successful calls mutate durable config. |
| `Subscribe` (stream) | `sensitive_read` | Read-only OpenConfig BGP telemetry stream. Streaming shape; same disclosure class as `Get`. |

## Totals

| Tier | Count | % |
|------|------:|--:|
| `read` | 1 | 0.7% |
| `sensitive_read` | 79 | 57.2% |
| `mutating` | 21 | 15.2% |
| `operator_only` | 37 | 26.8% |
| **Total** | **138** | **100%** |

(Counts include `SetGracefulShutdown` as one `NeighborService` RPC. The total
includes the four `gnmi.gNMI` RPCs; the remainder are native `rustbgpd.v1`
RPCs.)

## Notes for ADR-0064

These are the open questions the inventory surfaces that the ADR needs
to answer. The classification above is deliberately defensive ("when
in doubt, raise the tier") so the ADR can negotiate a lower tier for a
specific method if the model warrants it.

1. **Tier vs. service granularity.** Every service has at least one
   `sensitive_read` method; `InjectionService` has only
   `ListInjectionLeases`, `ListLeasedKeys`, `ListPathExportDispositions`,
   `BatchListPathExportDispositions`, `ListFlowSpecExportDispositions` and
   `BatchListFlowSpecExportDispositions`.
   `CheckLiveness` is a `read` method;
   `GetHealth` remains sensitive because it returns peer and route counts.
   `EventService` is pure observability (no mutations at all);
   `RibService` is read-only apart from the mutating `SetFibTable` /
   `DeleteFibTable` FIB-table CRUD pair (ADR-0074). The minimum-viable
   enforcement could be a per-service listener split: read-only
   listener for `EventService` plus the `RibService` read subset and
   lightweight health checks, mutating listener for everything else
   (including `SetFibTable` / `DeleteFibTable`). The 4-tier scheme allows
   richer enforcement (e.g., per-method capability tokens) but the
   per-service split is the cheapest first step.
2. **`operator_only` is small enough to gate by principal role.** 37
   methods total; carving these out into a separate listener or
   requiring a distinct principal role (`operator` vs. `automation`) has
   low operational cost and high blast-radius reduction.
3. **InjectionService is `operator_only` apart from its six reads.**
   Fourteen of the thirty-seven `operator_only` methods live here. The simplest model is
   to make the whole service gated behind an `inject` capability or a
   dedicated listener — operators rarely use it for automation, and
   when they do it should be a deliberate channel.
4. **Streaming methods need session-establishment authorization, not
   per-message.** `WatchEvents` and gNMI `Subscribe` open once and live
   for the connection lifetime. The enforcement model needs to
   reject at handshake, not pretend to filter per-event.
5. **Credential ingress is bounded but not `AddNeighbor`.** Static
   neighbor TCP-AO has no typed gRPC field. Credential material can
   still arrive through:
   - `PeerGroupDefinition.md5_password` through `SetPeerGroup` (group
     creation only — changing it on an existing group is rejected because
     the inbound listener key inventory is startup/SIGHUP-pinned). The
     audit summary records only whether a password was present.
   - gNMI `Set` on a peer group's `config/auth-password`, mapped to
     native `md5_password`. Unlike `SetPeerGroup`, it can change the password
     on an existing group when no static neighbor or dynamic range resolves
     that password into an effective key; a change that would alter a member's
     effective key is refused. The audit summary records operation counts and
     masks all values.
   - Candidate TOML that may contain `md5_password` or `tcp_ao.key`:
     `DiffRuntimeConfig`, `PlanConfigTransaction`,
     `ApplyConfigTransaction`, and `ApplyEvpnRuntime` log only the
     candidate size (plus token, confirm, or validate-only state), and
     `StreamPlanConfigTransaction` / `StreamApplyConfigTransaction` log
     only frame version, chunk count, byte count, and outcome.
     `ApplyConfigTransaction` also accepts a free-form comment that is
     logged as presence only.

   Read paths never echo secret material back:
   `ListPeerGroups` and `GetPeerGroup` redact `md5_password` instead
   of returning the stored value, while preserving a non-secret
   optional `md5_password_set` signal for safe read/modify/write
   preservation. The model does
   not need a separate "credential-write" tier yet — the existing tiers
   plus mandatory audit redaction cover the current surface.
6. **Backwards compatibility.** Today's coarse listener access is
   what existing operators rely on. The ADR needs a migration mode
   (for example a `[security.grpc]` block that defaults to
   legacy-permissive but can opt into per-tier enforcement) so the
   cut-over is not a breaking change for everyone on the same
   release. That opt-in path shipped as slice-5a, and the production
   default flipped to `tier` in v0.24.0.
   Current status: the Legacy migration mode completed its purpose and was
   removed in v0.63.0; v0.65 typed config accepts only `tier`.
7. **Audit logging.** The runtime now emits tier-decision logs and the
   low-cardinality `bgp_grpc_authz_decisions_total` metric for every RPC;
   listener `max_tier` denials use the bounded
   `result="listener_tier_denied"` label, and unauthenticated over-cap probes
   use `result="authn_failed"` without exposing tier details. Forwarded calls
   emit result-aware bounded labels such as `handler_ok` and
   `handler_invalid_argument`. mTLS listeners derive the audit principal from
   the client certificate (URI SAN → email SAN → Subject CN); non-mTLS
   listeners still emit operator-controlled principal labels.
   In tier mode, `principal_unmapped` and `role_tier_denied`
   distinguish role-map denials from listener caps. `DiffRuntimeConfig`,
   `PlanConfigTransaction`, `ApplyConfigTransaction`,
   `StreamPlanConfigTransaction`, `StreamApplyConfigTransaction`,
   `ApplyEvpnRuntime`, `SetPeerGroup`, and gNMI `Set` request summaries mask
   credential-bearing fields, including candidate TOML that may contain
   `md5_password` or `tcp_ao.key`. The default enforcement flip shipped in
   v0.24.0. Retention guidance for the log-based audit trail is in
   [operations.md](operations.md#grpc-audit-and-resource-guardrails); a
   durable in-daemon audit sink and optional proto credential markers remain
   open.

## Code matrix

`crates/api/src/authz.rs` contains the same method classification as a
static Rust table. `docs/reference/grpc-method-inventory.json` is the
machine-readable export for auditors, tooling, and generated clients. The
`authz` tests parse `proto/rustbgpd.proto` and fail if a new RPC is added
without a tier assignment; they also parse the JSON export and fail if it drifts
from `crates/api/src/authz.rs`, and parse the per-service tables above and fail
if this document's rows, per-service heading counts, or totals drift from the
JSON export.

## Maintenance

When adding a new RPC:

1. Add the row to the appropriate per-service table, bump that
   service's heading count, and bump the `## Totals` table.
2. Pick the tier defensively (higher when in doubt; the ADR will
   negotiate down if warranted).
3. Add the corresponding row to `docs/reference/grpc-method-inventory.json` and bump
   `method_count` / `tier_counts`.
4. Run `cargo test -p rustbgpd-api authz --no-fail-fast`; this verifies proto
   coverage and JSON drift.
5. Open a follow-up review-PR against ADR-0064 if the new RPC
   doesn't fit cleanly in one tier — that signals the model needs an
   extension, not just a row addition.
