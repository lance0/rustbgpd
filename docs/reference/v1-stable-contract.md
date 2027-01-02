# Narrow v1 route-server / route-reflector / FlowSpec controller contract

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

rustbgp remains a public-alpha project overall. This document defines a much
narrower compatibility promise for deployments that use rustbgpd as an IPv4 /
IPv6 unicast route server or route reflector, or as a FlowSpec controller's
control-plane backend. It does not make every protocol,
configuration key, RPC, CLI command, or Linux dataplane role stable.

The machine-readable source of truth is
[`v1-stable-surface.json`](v1-stable-surface.json). CI checks its config fields
against the generated JSON Schema, its RPC and top-level request/response
signatures against the protobuf, its RPC membership against the authorization
inventory, its CLI paths against the Clap tree, its pinned metric names,
types and labels against the metric definitions, and its consecutive-release
upgrade receipt. A surface absent from that file is outside the v1 promise.
Its `rustbgpd-rs-rr-v1` contract ID is a stable identifier; the inventoried roles
and exclusions define its scope.
[ADR-0125](../adr/0125-v1-stability-contract.md) defines the accepted evidence bar
for promoting this narrow 0.x promise to a v1.0 tag. During 0.x, the inventory
defines the existing narrow compatibility promise for route servers, route
reflectors and the scoped FlowSpec controller role. Under the alpha
correctness-over-compatibility posture, reviewed
correctness changes may still require breaking upgrades before the v1.0 tag.
The inventory freezes at that tag, after the evidence bar is complete. A 0.x
change that rejects previously accepted configuration is a breaking upgrade
for affected operators and needs migration guidance.

## Role matrix

| Classification | Role / family | Supported boundary |
|---|---|---|
| **Stable** | `route-server-unicast` — IPv4/IPv6 unicast route server | Control-plane route-server operation, [RFC 7947 transparency](#route-server-attribute-handling), Add-Path and proven per-client-best path-hiding mitigation, RPKI/ASPA policy, Roles/OTC, policy explain/test/stats, and the inventoried management/observability surfaces. |
| **Stable** | `route-reflector-unicast` — IPv4/IPv6 unicast route reflector | Control-plane reflection, Add-Path where negotiated, ORR where configured, policy, and the inventoried management/observability surfaces. |
| **Scoped RR-only** | `route-reflector-bgp-ls` — BGP-LS / BGP-LS VPN | Receive, reflect, query, and ORR topology input. No local topology origination or general link-state controller promise. |
| **Scoped RR-only** | `route-reflector-l3vpn` — VPNv4/VPNv6 | Single-label reflection and controller-feed use only. No PE VRF import, CE attachment, MPLS forwarding, or dataplane programming promise. |
| **Scoped RR-only** | `route-reflector-labeled-unicast` — IPv4/IPv6 labeled-unicast | Receive, query, and [single-label reflection](rfc-notes.md#rfc-8277--label-stacks-on-labeled-unicast-and-vpn-routes). Labels are not installed in a forwarding plane. |
| **Scoped RR-only** | `route-reflector-rtc` — RT-Constrain | Receive, reflect and query membership. Filter VPN and EVPN exports by the peer’s Route Target membership only if it negotiated RT-Constrain. |
| **Scoped RR-only** | `route-reflector-evpn` — EVPN Types 1–5 | Receive, reflect, and query through the [type-filtered best and peer views](#evpn-route-reflector-boundary). No local EVI, Ethernet segment, VTEP, IRB, or dataplane promise. |
| **Stable** | `flowspec-controller` — IPv4/IPv6 FlowSpec controller backend | Local origination, retained local-intent reconciliation, selected routes, and committed post-export-policy advertised views through the inventoried controller RPCs (`AddFlowSpec`, `DeleteFlowSpec`, `ListFlowSpecRoutes`), plus the lease and guarded-mutation RPCs in [Injection lease lifecycle](#injection-lease-lifecycle) and [Guarded FlowSpec mutations](#guarded-flowspec-mutations). Receive-side validation and dataplane enforcement remain outside this role. |
| **Alpha** | `evpn` — EVPN Type 6 SMET relay, VTEP, IRB, multi-homing | Functional and interop-tested slices exist, but everything outside the `route-reflector-evpn` boundary remains outside this v1 compatibility promise, including all Linux dataplane behavior. |
| **Alpha** | `linux-dataplane` — Linux FIB and managed netdev roles | Opt-in and tested, but not part of the control-plane RS/RR v1 contract. |
| **Experimental** | `paths-limit` — Paths-Limit | Draft capability; semantics and wire assignments are not stable. |

FlowSpec outside the controller boundary below, BFD, gNMI, TCP-AO runtime
lifecycle, BGP unnumbered outside the API fields named below, and other
unlisted features continue to follow the project-wide alpha posture even when
individual slices are interoperable. In particular, “shipped” or “tested” does
not automatically mean “v1 stable.”

For BGP unnumbered, v1 covers how a client selects and reads a neighbor, not
how one is configured. The `interface` selector on every `NeighborService` and
`PeerGroupService` request that names a neighbor is stable, including
`DeleteNeighbor` and `GetNeighborState`; with an empty address it selects the
interface-only neighbor on that interface. `NeighborState.learned_peer_address`,
`NeighborState.discovery_state`, `NeighborConfig.remote_asn_mode`,
`NeighborConfig.interface` and `NegotiatedSessionState.remote_asn` are stable
reads: a listed or fetched neighbor reports its interface in
`NeighborState.config.interface`, empty for an address-only neighbor.
`Neighbor.interface` in TOML is outside v1 for both interface-only and
scoped link-local neighbors. Setting `NeighborConfig.interface` in
`AddNeighbor` and Router Advertisement discovery and binding remain alpha.

In both unicast roles, selection compares RPKI and ASPA state before
`LOCAL_PREF` only if you enable ranking. The `[rpki]` setting
[`rank_by_validation`](configuration.md#validation-states) sets the default
for both unicast families (off). Import and export policies can match either
state in both modes.
On a pure Linux reflector, optional [next-hop tracking](configuration.md#next-hop-tracking)
ranks an unreachable next hop below a reachable or untracked one before
validation. A sole path can still win. Tracking is alpha.

### Route-server attribute handling

For the `route-server-unicast` role, RFC 7947 transparency means the following
for an IPv4 or IPv6 unicast route between two neighbors with
`route_server_client = true`. Your own policies can still change attributes, and
Graceful Shutdown and long-lived graceful restart add their communities.

| Attribute | What the member receives | Pinned by |
|---|---|---|
| Next hop | The received IPv4 or global IPv6 next hop, including an IPv6 next hop for an IPv4 route (RFC 8950). A link-local companion address is [forwarded only on its own link](rfc-notes.md#3--mp_reach_nlri-type-14). | `route_server_client_ebgp_preserves_next_hop`, `route_server_client_ipv6_preserves_next_hop`, `route_server_client_extended_nexthop_preserves_ipv6_next_hop` |
| `AS_PATH` | As received. The route server does not add its own ASN or remove private ASNs. A member can ask for its own ASN to be prepended with a control community. | `route_server_client_ebgp_does_not_prepend_asn`, `route_server_client_ebgp_does_not_synthesize_as_path`, `route_server_skipped`, `prepend_toward_target_asn_only` |
| `MULTI_EXIT_DISC` | As received. | `export_med_depends_on_session_origin_and_outbound_policy` |
| Ordinary standard, extended and large communities | Kept, including non-transitive extended communities and the origin validation state. | `control_communities_steer_per_target_announcement_and_scrub`, `non_transitive_extended_communities_preserve_on_exempt_or_opted_in_export`, `origin_validation_state_controls_keep_the_community` |
| [Control communities](configuration.md#route-server-control-communities-rfc-7947-232--rfc-8195-rs_control_communities) | Applied and removed by default for route-server clients. With `rs_control_communities = false` on the destination session, they have no effect and are kept. | `control_communities_steer_per_target_announcement_and_scrub` |
| `ORIGINATOR_ID`, `CLUSTER_LIST` | Removed, as toward every eBGP neighbor. | `classic_export_strips_rr_attrs_only_for_ebgp` |
| `LOCAL_PREF` | Removed, as toward every eBGP neighbor. | `route_server_client_still_strips_local_pref` |
| `ONLY_TO_CUSTOMER` | With `role = "route_server"` on the source session, rustbgpd drops tagged announcements as leaks. On export it keeps an existing tag. With that role on the destination session, it adds the server's ASN if the tag is absent (RFC 9234). | `otc_ingress_provider_drops_tagged_unicast_from_customer_but_keeps_withdrawals`, `otc_egress_sends_tagged_unicast_to_customer_and_route_server_client`, `otc_egress_adds_local_asn_for_provider_peer_and_route_server` |

Two rows can surprise you when you compare with a BIRD route server:

- `ONLY_TO_CUSTOMER`: if BIRD had no local role and you set
  `role = "route_server"` here, rustbgpd drops tagged unicast announcements
  from that member and tags untagged routes sent to it.
- Next hop: BIRD forwards a received link-local companion address to its
  route-server clients. rustbgpd sends only the global address unless both
  sessions are bound to the same interface.

This table covers what a sent route carries. Whether a well-known community
stops the route is a separate rule; see
[RFC 1997](rfc-notes.md#rfc-1997--well-known-community-export-coverage).

### Unicast injection and advertised routes

The inventory includes `InjectionService.AddPath`, `DeletePath` and
`ListPathExportDispositions`. [Injected paths](api.md#inject-an-ipv4-route)
are local to the process. Restore desired paths after a restart. A successful
add does not prove selection or receipt by any peer. Before injecting a
route whose next hop is an iBGP peer or route-server client, [exclude that
client from export](known-issues.md#open-issues).

`ListReceivedRoutes` for `0.0.0.0` includes **both** injected paths and
[configured networks](configuration.md#networks) in the global table.
Skip rows with `Route.configured = true` when reconciling injections.
Path ID `4294967295` is reserved for configured unicast paths. Withdrawing
an injection leaves any configured path in place.

The [advertised view](api.md#list-advertised-routes-adj-rib-out) is not a
wire capture. In particular, during a partial update-group move a single-best
row can show the validation verdict of a newer path from the same source.
Do not use that verdict as evidence of validation at send time.

By default, unicast `ListReceivedRoutes`, `ListBestRoutes` and
`ListAdvertisedRoutes` return `ABORTED` if the table version changes
between pages. For one peer's received routes, only changes to that peer's
rows or the start or end of selection release for a visible family count.
Set `live_paging = true` to continue from the cursor in the current table.
Human `rbgp rib` listings and `rbgp top` use live paging; `--json` and
`--json-lines` keep the version check. In either mode, advertised reads
can return `FAILED_PRECONDITION` while outbound admission or resync is
incomplete, including when the peer is still owed withdrawals.

### FlowSpec controller boundary

The `flowspec-controller` role uses the existing stable classification and
compatibility rules, including the pre-v1 rules during 0.x. Once v1.0 is
tagged, these inventoried surfaces remain functional for the rest of 1.x;
breaking removal is no earlier than 2.0. This adds no separate stability tier.

The exact API boundary is:

| RPC / mode | Included behavior |
|---|---|
| `InjectionService.AddFlowSpec` | Upsert a local rule identified by `(afi_safi, components)`; report `CREATED`, `REPLACED`, or `UNCHANGED` against the previous local payload, even when a received candidate wins selection. |
| `InjectionService.DeleteFlowSpec` | Delete only local intent; report `DELETED`, or `NOT_FOUND` for an absent key unless `allow_missing` requests `NOT_PRESENT`. |
| `RibService.ListFlowSpecRoutes`, both peer selectors empty | Return selected Loc-RIB entries in `routes`; both view acknowledgements are false. |
| `RibService.ListFlowSpecRoutes`, `received_peer_address = "0.0.0.0"`, advertised selector empty | Use `0.0.0.0` for both IPv4 and IPv6, not `::`. Return all retained local intent in `received_routes`, including outselected rules, with `received_view = true` even when empty. The stable fields are `route`, `selected` and the lease and admission fields listed below. |
| `RibService.ListFlowSpecRoutes`, `advertised_peer_address` names a destination peer, received selector empty | Return committed post-export-policy entries in `routes`, with `advertised_view = true` even when empty. Each row retains its source `peer_address`, not the destination. |
| `RibService.ListFlowSpecRoutes`, any mode above | As for unicast and EVPN route pages, zero or omitted `page_size` defaults to 100 and values above 1000 clamp to 1000. Follow `next_page_token` until empty. Row order is fixed within one walk, but a later 1.x may choose another order, so sort the rows yourself before comparing two walks. Each page carries `total_count` and `page_version`. A token binds the mode, peer, family and the mode's table version: a malformed, tampered or foreign token returns `INVALID_ARGUMENT`, and any change in the version class returns `ABORTED`. |

The inventoried injection modes accept `IPV4_FLOWSPEC` and `IPV6_FLOWSPEC`.
Plain, leased and guarded adds reject incompatible protocol, port, ICMP,
TCP flag and fragment combinations with `INVALID_ARGUMENT`. This add-only
check leaves previously saved keys valid for deletion.
`UNSPECIFIED` listing selects only those two global SAFI-133 families in
every view; explicit global-family selectors also exclude VPN rules.
A FlowSpec-key request whose family requires an RD is refused without one.
This also protects an older client that echoes a VPN lease key while dropping
the unknown RD field: it cannot delete a global sibling. Both peer selectors together return
`INVALID_ARGUMENT`; the advertised mode retains the documented unknown-peer
and initial-roster errors. The
[API reference](api.md#flowspec-injection-contract) specifies component
validation, outcome values, source identity, export filtering/rewriting and
the local mutation stage confirmed by `OK`. An RPC timeout or lost response
does not prove that an admitted mutation was canceled; reconcile retained
intent before deciding what to retry.

`FlowSpecAction` is inventoried in both directions: `AddFlowSpec` accepts it
and `ListFlowSpecRoutes` returns it typed. That includes traffic-rate-bytes,
traffic-rate-packets (`traffic_rate_packets`), traffic-action,
traffic-marking, the three VRF redirect forms, and direct target-IP
redirect/copy (`redirect_ip`). Each entry in `actions` must set one of those
actions; an entry with no action set, including one whose action variant is
newer than the daemon, returns `INVALID_ARGUMENT` naming its index and changes
nothing. An empty `actions` list remains accepted. Every 8-octet action
community is also echoed raw in `FlowSpecRouteEntry.extended_communities`;
20-octet IPv6 communities are echoed losslessly in
`ipv6_extended_communities`. The two raw lists keep unknown values, reserved
bits, order and duplicates. The additive field and
message-graph amendment is recorded in
[ADR-0143](../adr/0143-flowspec-direct-ip-actions.md).
A redirect read back as `0.ASN:value` uses RFC 5396 asdot+, which keeps the
4-octet-AS encoding when the rule is re-injected. This pins the API shape
only: it adds no forwarding, installation or enforcement guarantee for any
action.

The following shared surfaces remain **outside v1**:

- VPN FlowSpec families `ADDRESS_FAMILY_L3VPN_IPV4_FLOWSPEC` (13) and
  `ADDRESS_FAMILY_L3VPN_IPV6_FLOWSPEC` (14), and the RD/RT fields on the
  existing add, delete, leased-key, export-disposition
  and route-row messages. They use exact inventory exclusions and do not
  change the existing stable message-graph digests. The
  [VPN API contract](api.md#vpn-flowspec-controller-api) defines their
  scoped identity, single owner lease across RDs, guarded payload changes,
  typed-or-raw RT reinjection and read-only capability probe. The first
  release with this API was **0.82.0**. VPN behavior remains outside v1.
  The config and metric family labels `l3vpn_ipv4_flowspec` and
  `l3vpn_ipv6_flowspec`, policy values `vpnv4-flowspec` and
  `vpnv6-flowspec`, and their CLI surfaces also remain outside v1.
- `ListFlowSpecRequest.received_peer_address` selecting any source other than
  the local `0.0.0.0` sentinel: remote received-candidate inspection and
  receive-side feasibility semantics remain alpha.
- `ReceivedFlowSpecRouteEntry.path_id`, `.validation`, `.reason`, `.pending`,
  and `FlowSpecValidationStatus`: these diagnostic fields and enum are
  explicitly excluded even in a local-intent response. Controllers reconcile
  using `route` and `selected`, not validation diagnostics.
- `Config.flowspec` and RFC 9117 receive-side validation: validation remains
  opt-in and disabled by default. Local injection remains trusted origination.
- FlowSpec CLI commands and output, GR/LLGR retention guarantees, remote
  acceptance, installation, forwarding and enforcement.

The message-graph digest includes the shared messages as a review tripwire;
it does not promote the excluded fields or modes. `OK` means local mutation,
and the advertised view means admission to the destination's outbound channel.
Received selection may be deferred during GR; a full outbound channel leaves
prior committed rows visible until resynchronization. Neither observation
proves remote acceptance. Local intent is process-local and must be
re-injected by the controller after a daemon restart.

The [dated dual-stack qualification](../artifacts/interop/m22-flowspec-controller-20261002/README.md)
supplies the controller lifecycle evidence: 100 rules, 50 per AFI, against
FRR 10.7.1, matching destination prefixes, TCP and destination port 80. It
exercises create/reapply/replace/delete, source precedence, export policy,
peer reconnect and explicit reconciliation after daemon restart, with GR and
receive-side validation disabled. It is functional evidence, with the
[recorded deadline caveat](api.md#flowspec-injection-contract), not a latency,
throughput, scale or forwarding guarantee. Its historical alpha wording
describes the contract at the time of the run; this maintained inventory
records the subsequent scoped promotion under
[ADR-0139](../adr/0139-flowspec-controller-contract.md). ADR-0125 and its dated
unicast receipts remain unchanged and do not supply FlowSpec qualification.

#### Controller upgrade and rollback

Keep desired rules outside the daemon. After upgrade or rollback, require
`received_view` / `advertised_view` on the respective reads, including empty
responses; an older daemon can silently ignore the selector. Require the
explicit mutation outcomes when the controller depends on them. An older
daemon can report `UNSPECIFIED` and ignore `allow_missing`, so use the
[documented legacy behavior](api.md#flowspec-injection-contract) or reject an
unsupported server rather than treating an unknown outcome as unchanged or
absent. After restarting the daemon, re-inject desired rules and verify local
intent separately from committed advertisements and remote observations.

A planned restart (SIGTERM with a Graceful Restart marker in
`runtime_state_dir`) retains the GR peer/family roster of the configured
static and interface-only neighbors. Each family's
selection-deferral roster starts dormant and applies no hold until a roster
peer re-establishes a session for it. Only eligible re-established peers wait
for End-of-RIB; a configured neighbor that stays down or never returns does
not hold selection. New current sessions can join an active family wait.
Once its current waiters are satisfied, excluded or down, the family releases
permanently; a later peer does not re-arm it. See the
[startup selection amendment](../adr/0141-injection-owner-lease.md#amendment-wait-for-re-established-gr-peers-2026-10-27).
Re-injected RTBH unicast and FlowSpec rules are eligible for selection and export during an active hold, subject to ordinary policy
and admission. RTBH eligibility means an IPv4 `/32`, IPv6 `/128`, or any
prefix carrying standard BLACKHOLE `65535:666`, leased or unleased and with
any local `path_id`. A host route qualifies without BLACKHOLE; the
classification promises no remote discard. Other injected unicast, including
untagged defaults and aggregates, waits like received candidates. While
selection is deferred, only eligible local candidates can win a new
selection. Received candidates remain retained but do not compete. That does
not clear earlier winners. A [unicast route selected
before the wait](known-issues.md#open-issues) can stay best even after
withdrawal. A [previously advertised FlowSpec rule](api.md#flowspec-injection-contract)
can stay with a client while its source retains it and validation and export
still allow it. Check the selected and advertised views again after release.
`ListPathExportDispositions` reports local outbound-channel admission as
`COMMITTED`, never remote acceptance or enforcement. Other eligible local
candidates, policy and admission can still
withhold or delay an export. See the API contracts for
[unicast](api.md#unicast-injection-contract) and
[FlowSpec](api.md#flowspec-injection-contract).

`NeighborState.selection_deferral` shows per-family startup state. Ordinary
competition resumes when selection becomes available, including when
collision failback stages selection while completion markers remain held.
The [restart window](configuration.md#planned-restart-window) ends at marker
expiry or the longest neighbor limit, whichever comes first. Count static
Graceful Restart neighbors, both addressed and interface-only, but not
dynamic range members. Each limit is the effective `gr_restart_time`
(default 120 seconds), raised to
at least 30 seconds if `llgr_stale_time > 0`. An eligible
re-established peer missing End-of-RIB still holds selection until that
completion or the bound. End-of-RIB follows release selection and all existing
completion gates; toward Graceful Restart helpers it also
[waits](configuration.md#planned-restart-wait-for-returning-neighbors) for the
configured Graceful Restart neighbors: up to 30 seconds from start for one that
has not returned, and up to the end of the restart window for one that
returned but has not sent End-of-RIB. `MarkReplayComplete` (outside v1)
releases only the separate
[End-of-RIB grace window](configuration.md#planned-restart-end-of-rib-grace-window);
it does not end selection deferral or the other convergence and refresh
holds. Delete and lease expiry withdraw local intent during deferral without
advertising a received fallback.

The unicast RTBH exemption remains a deliberate exception to RFC 4724 §4.1;
see the [ADR-0141 amendment](../adr/0141-injection-owner-lease.md#amendment-limit-unicast-deferral-bypass-to-rtbh-2026-10-27).
To shorten the window, lower the largest `gr_restart_time` across addressed
and interface-only Graceful Restart neighbors before restarting. Any neighbor
with positive `llgr_stale_time` keeps the 30-second floor on that limit.

This promotion changes no configuration shape, default or release anchor.
The existing consecutive-release configuration fixture chain remains the
upgrade check; it is not a FlowSpec RPC qualification receipt. Release
preparation advances that chain normally.

### Injection lease lifecycle

The owner-scoped leases of
[ADR-0141](../adr/0141-injection-owner-lease.md) are inventoried as one
lifecycle in the stable `InjectionService` set: `AddLeasedPath`,
`AddLeasedFlowSpec`, `RenewLease`, `ListInjectionLeases` and the per-owner
key listing `ListLeasedKeys`; the owner-aware delete fields `owner` and
`override_owner` on `DeletePath` and `DeleteFlowSpec`; and the
`injection_owner`, `lease_generation` and `lease_remaining_ms` read-back on
the `Route` rows of `ListReceivedRoutes` and `ListBestRoutes` and on the
`FlowSpecRouteEntry` rows of `ListFlowSpecRoutes` with
`received_peer_address: "0.0.0.0"`. The following semantics are part of the
promise:

| Semantics | Pinned by |
|---|---|
| A renewal never creates or resurrects a lease: an expired, superseded or unknown generation returns `FAILED_PRECONDITION`, including a renewal at exactly the deadline. | `renewal_at_the_deadline_loses_and_never_resurrects`, `expired_renewal_fails_and_readd_starts_a_new_generation` |
| A daemon restart invalidates every generation: a new process refuses a previous process's generation, even at the same sequence. | `incarnations_differ_between_tables_and_fence_generations`, `a_restart_invalidates_every_generation` |
| Expiry removes the expired owner's local intent and nothing else; other owners' and unowned entries stay. | `expiry_withdraws_both_families_and_reaches_the_peer`, `expiry_spares_other_owners_and_unowned_intent` |
| A leased add creates leased state or none. It never becomes a permanent add. After authorization, a server without the leased RPCs answers `UNIMPLEMENTED`. | `leased_adds_never_fall_back_to_permanent_injection` |
| Every ownership or generation refusal is `FAILED_PRECONDITION` with one `google.rpc.ErrorInfo` (`domain: "rustbgpd"`) whose `reason` tells the cases apart: `OWNER_MISMATCH` (held by another owner), `KEY_UNOWNED` (held by no owner) or `GENERATION_NOT_LIVE` (a refused renewal). The reason is contract; the message text is not. | `lease_conflicts_carry_a_machine_readable_reason`, `ownership_mismatches_are_failed_precondition_and_change_nothing` |
| A leased or guarded add past the live-owner or per-owner key limit is `RESOURCE_EXHAUSTED` with `ErrorInfo` reason `LEASE_OWNER_LIMIT` or `LEASE_KEY_LIMIT` and changes nothing. | `guarded_add_reports_the_live_owner_limit`, `key_limit_is_distinct_from_the_owner_limit`, `an_owner_holds_at_most_the_key_cap` |
| `ListLeasedKeys` lists only that owner's keys, in the form `DeletePath` and `DeleteFlowSpec` take, paged in a fixed key order. Each page carries the owner's live generation the walk is bound to, absent when it has no live lease. A later page after a daemon restart, an expiry or a new generation returns `ABORTED` with `ErrorInfo` reason `WALK_INVALIDATED`, never an empty `OK` page; another owner's token returns `INVALID_ARGUMENT`. | `leased_keys_list_only_the_owners_keys_in_order`, `leased_key_pages_report_the_walks_generation`, `a_leased_key_walk_refuses_a_restarted_daemon`, `a_leased_key_walk_refuses_a_new_generation`, `a_leased_key_walk_refuses_a_generation_that_came_and_went`, `a_leased_key_token_from_a_previous_process_is_aborted`, `list_leased_keys_returns_delete_keys_and_resumes_by_token` |

A leased add with an unknown outcome may be retried as the same leased add.
`ListInjectionLeases` lists an owner past its deadline with
`lease_remaining_ms` 0 until the expiry pass takes it; that generation is not
renewable. On `Route` and `FlowSpecRouteEntry`, `injection_owner`,
`lease_generation` and `lease_remaining_ms` are set together or not at all.
`ListAdvertisedRoutes`, `ExplainBestPath`, `LookupBestPath` (outside v1)
and the selected and advertised views of `ListFlowSpecRoutes` leave them
unset: an empty `injection_owner` there does not rule out a lease.
The daemon allows at least 64 live owners, each with at least 16,384 keys
across unicast and FlowSpec together. These are also today's limits. A later
1.x may raise them, so do not use the refusal as a quota.

When peers withdraw an expired entry, and whether any dataplane stops
enforcing it, are outside the guarantee. Expiry removes local intent; the
hosted M22 lease-expiry leg observes FRR 10.7.1 losing both entries within
lease + 5 s of the controller stopping, which is evidence, not a timing
promise. The lease bounds how long a stopped controller's state outlives it,
not how long the daemon outlives the controller.

### Guarded FlowSpec mutations

The guarded mutation contract of
[ADR-0144](../adr/0144-guarded-flowspec-mutations.md) is inventoried in the
stable `InjectionService` set: `IssueMutationWindow`, `AddGuardedFlowSpec`,
`DeleteGuardedFlowSpec` and `RenewGuardedLease`, the `admission_revision`
that the guarded add and delete requests carry and that `FlowSpecRouteEntry`
and `LeasedKey` read back under the same name, and the guarded owner name
`guarded:<owner>` that read-back reports and `ListLeasedKeys` accepts. Like
the [FlowSpec controller boundary](#flowspec-controller-boundary), this pins
the API shape only. The following semantics are part of the promise:

| Semantics | Pinned by |
|---|---|
| A guarded add or renewal commits only inside a live window issued to its owner by this process. An expired, unknown, foreign or previous-process window is `FAILED_PRECONDITION` with `ErrorInfo` reason `WINDOW_NOT_LIVE` and changes nothing, including when the call waited before its handler or in the RIB queue. | `a_guarded_add_stalled_past_its_window_starts_no_lease`, `only_a_live_window_of_the_same_owner_admits`, `a_call_queued_past_the_client_deadline_commits_only_inside_its_window`, `a_call_held_before_its_handler_past_its_window_is_refused` |
| A guarded add sets the owner's deadline to `max(current, min(now + lease_seconds, window expiry))`: never shorter, never extended past its own window. A guarded renewal sets exactly `min(now + lease_seconds, window expiry)`. The lease never outlives the latest-expiring window its owner used. | `the_window_caps_the_deadline`, `a_guarded_add_never_shortens_and_never_passes_its_window`, `delayed_renewals_and_retries_never_outlive_the_latest_window`, `a_shortened_guarded_lease_expires_at_the_new_deadline` |
| For a present rule, guarded adds and deletes check ownership (`OWNER_MISMATCH` or `KEY_UNOWNED`) before revision (`REVISION_MISMATCH`). An add at the same revision is `UNCHANGED` for the same payload and `REVISION_MISMATCH` otherwise. `DeleteGuardedFlowSpec` needs no window, removes only the matching revision and reports `NOT_PRESENT` for an absent rule. Never reuse a revision for the same key: the daemon forgets the revision on deletion, so a late delete could remove the new rule. | `a_present_key_refuses_another_revision_or_payload`, `a_delayed_delete_spares_a_newer_admission`, `a_delayed_guarded_delete_spares_a_newer_admission`, `foreign_and_stale_mutations_are_refused_while_a_sibling_lives` |
| Guarded owners live in their own namespace. `X` and `guarded:X` count separately toward the same limit of live owners. The leased and unleased methods cannot add, renew or delete a guarded owner's state, apart from `DeleteFlowSpec` with `override_owner`. | `legacy_entry_points_cannot_reach_a_guarded_owner`, `legacy_rpcs_cannot_reach_a_guarded_owner`, `guarded_names_are_unreachable_by_legacy_names` |
| `admission_revision` is set with `injection_owner` on guarded local intent and nowhere else; `ListLeasedKeys` walks a guarded owner by its `guarded:<owner>` name. | `admission_revision_reads_back_only_on_guarded_local_intent`, `guarded_read_back_reports_owner_and_revision` |
| Every refusal is definitive and changes nothing: `INVALID_ARGUMENT`; `FAILED_PRECONDITION` with reason `WINDOW_NOT_LIVE`, `REVISION_MISMATCH`, `OWNER_MISMATCH`, `KEY_UNOWNED` or `GENERATION_NOT_LIVE`; and `RESOURCE_EXHAUSTED` with reason `OWNER_WINDOW_LIMIT` once an owner reaches its limit of live windows or `GLOBAL_WINDOW_LIMIT` once the daemon reaches its own. The limits are at least 64 and 4,096; a later 1.x may raise them. | `guarded_rpcs_map_every_definitive_refusal`, `mutation_windows_report_the_global_limit`, `window_caps_refuse_and_change_nothing`, `the_window_cap_is_resource_exhausted_and_changes_nothing` |
| After authorization, a server without the guarded methods answers `UNIMPLEMENTED` and changes nothing. | `an_older_daemon_refuses_every_guarded_method_and_changes_nothing` |

The [injection lease limits](#injection-lease-lifecycle) also apply to guarded
adds: `LEASE_OWNER_LIMIT` and `LEASE_KEY_LIMIT` are definitive refusals
that change nothing.

Any other outcome, such as `DEADLINE_EXCEEDED`, `UNAVAILABLE` or a dropped
connection, is unknown: the controller reads the `admission_revision` back or
retries with the same one under a live window, never through the legacy
methods.
The [dated qualification](../artifacts/interop/guarded-flowspec-qualification-20261030/README.md)
supplies rollback, delay, controller-loss and refusal evidence against FRR
10.7.1 and the 0.80.1 release. It is evidence, not a timing promise. Local
removal after a controller stops takes up to the window lifetime plus the
expiry apply lag. Forwarding, remote acceptance, GR/LLGR retention after a
daemon crash and behavior across a host suspend stay outside the guarantee.

### Bounded reflected-family queries

The scoped L3VPN, labeled-unicast, RT-Constrain and BGP-LS roles use
`RibService.ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes` and
`ListBgpLsRibRoutes`, respectively. Their explicit `FamilyRouteView` selects `BEST`, `RECEIVED` or
`ADVERTISED`; `UNSPECIFIED` and unknown values return `INVALID_ARGUMENT`.
Received and advertised require `neighbor_address`, identifying the source or
destination. Best permits only `source_peer_filter`, selecting the winner's
source; an unknown source returns an empty page, while an unknown received or
advertised neighbor returns `NOT_FOUND`. Labeled-unicast remains separate
from unicast `ListRoutesRequest`.

To inspect a peer's RT-Constrain membership, use `RECEIVED` for that peer
and follow the page tokens. An accepted membership counts even if another
peer won `BEST` for that NLRI.

These calls and the bounded EVPN calls below default `page_size` to 100 and
clamp values above 1000 to 1000. The effective size is an upper bound.
Even after a short page, continue until `next_page_token` is empty.
Paging bounds temporary row storage, not the work of scanning the table.
Their process-local tokens bind scope and filters. A continuation is a live
walk, not a snapshot: a table change between pages does not cause `ABORTED`.
Advertised rows retain their source `peer_address` and prove outbound
admission, not remote receipt. Advertised EVPN and VPN pages can return
`FAILED_PRECONDITION` during outbound recovery. This includes VPN peers
outside a group whose initial admission is incomplete or who are still
owed withdrawals after leaving a group.
The [API reference](api.md#bounded-vpn-labeled-rtc-bgp-ls-and-evpn-best-pages)
defines the typed family selectors, filters and continuation behavior.

These bounded methods replaced the unbounded `ListVpnRoutes`,
`ListLabeledRoutes`, `ListRtcRoutes` and `ListBgpLsRoutes` calls, the
whole-graph `ListTopologyNodes` and `ListTopologyLinks` (replaced by
`ListOrrTopologyNodes` and `ListOrrTopologyLinks`) and `ListEvpnRoutes`
(replaced by `ListBestEvpnRoutes`). Those seven methods were deprecated outside
v1 with a note that none would be removed; that note is withdrawn, and the
seven are removed before the v1 freeze. They had been deprecated for four minor
releases but not 90 days; the removal waives the 90-day half of that notice
under the pre-1.0 rule in [Deprecation floors](#deprecation-floors). The
inventory's `grpc.retired_methods` lists them, and the inventory checker
refuses a `RibService` that defines one of those names again. Existing plain CLI
listings retain their JSON arrays and build them by walking every bounded page: `rbgp rib bgpls`, `rbgp rib vpn`,
`rbgp rib labeled`, `rbgp rib rtc`, base `rbgp evpn`, `rbgp topology nodes`
and `rbgp topology links`. Their rows follow the pages' key order, and no CLI
command calls a whole-table method. Promoting the RPCs
does not promote additional CLI dimensions.

### EVPN route-reflector boundary

The `route-reflector-evpn` role covers an iBGP route reflector that receives,
reflects and queries EVPN Types 1–5. It uses the same scoped RR-only
classification as the other reflected families: the surfaces below follow the
compatibility rules, and no local EVPN service is implied. Relaying Type 1 and
Type 4 routes does not stabilize local Ethernet segment or multi-homing
behavior.

| Surface | Included | Still outside v1 |
|---|---|---|
| Configuration | The `l2vpn_evpn` value in the already inventoried `families` and `required_families` keys of a neighbor or peer group, with the inventoried `route_reflector_client`, `cluster_id`, and GR/LLGR keys. No EVPN-specific key is added. | `Config.evpn_instances`, `Config.evpn_ip_vrfs`, `Config.ethernet_segments`, `Config.evpn_core_isolation`, `Config.managed_netdevs`, and every dataplane key. |
| `RibService.ListReceivedEvpnRoutes`, `RibService.ListAdvertisedEvpnRoutes` | Calls with `route_type_filter` 1–5: accepted post-policy Adj-RIB-In from a source peer, or committed Adj-RIB-Out toward a destination peer, with `rd_filter`, `page_size` (default 100, values above 1000 clamp to 1000) and process-local `page_token` continuation. An advertised row's `peer_address` remains its source peer. | `route_type_filter` 0 (all types) or 6. A committed row proves outbound admission, not remote receipt. |
| `RibService.ListBestEvpnRoutes` | Installed best/Loc-RIB rows with `route_type_filter` 1–5, optional winner-source, typed RD, MAC, ESI and VNI filters, and bounded paging whose continuation is a live walk, not a snapshot. | `route_type_filter` 0 (all types) or 6. This does not promote the base CLI or additional CLI JSON. |
| `EvpnRouteEntry` | Fields 1–16 and 19–21, `route_type` through `tunnel_type`, plus `stale`, `llgr_stale` and `peer_interface`. Labels, gateway and tunnel type are route data for query and reflection, not a programming promise. | Field 17 `prefix_sid` (SRv6 inspection) and field 18 `smet` (Type 6), both explicitly unstable. |
| CLI | Command paths `rbgp evpn received PEER` and `rbgp evpn advertised PEER` used with `--route-type` 1–5, and the `evpn-peer-page-v1` key/type floor of their `--json` page: `view`, `neighbor`, `routes`, `next_page_token`, `total_count`, `page_version` (`epoch`, `generation`), and each row's 17 route keys. The CLI includes `peer_interface` in `peer_address` as `ADDRESS%INTERFACE`, not as a separate key. | Other flags, human-readable output, unfiltered or Type 6 output, the conditional `prefix_sid`, `smet`, `stale`, and `llgr_stale` row keys (omitted when absent/false and outside the `evpn-peer-page-v1` key/type floor), base `rbgp evpn`, `rbgp evpn explain`, and injection, runtime, instance, segment and dataplane commands. |
| Metrics | Names, types and label sets of the nine series in the inventory's `metrics.scoped_rr_only_series`, including `family="l2vpn_evpn"` on `bgp_rib_prefixes`, `bgp_rib_loc_prefixes`, `bgp_rib_adj_out_prefixes` and `bgp_route_refresh_stale_entries`. | The EVPN table gauges count every EVPN route type, including Type 6. `bgp_gr_stale_routes` sums the routes a peer currently holds GR- or LLGR-stale across all families; it falls as routes are re-advertised, withdrawn or swept, while per-route GR and LLGR stale state is reported on `EvpnRouteEntry.stale` and `EvpnRouteEntry.llgr_stale`. VTEP `evpn_*` series stay alpha. |

As a one-time pre-freeze exception, `page_version.epoch` changed in place
from a number to a decimal string in both plain `-j` and `--json-version 1`
for these peer views. Like the extended-communities correction, this keeps
all 64 bits exact in readers that use floating-point numbers. The paged
`received`, `advertised` and `best` views of `rbgp rib vpn`, `rbgp rib labeled`
and `rbgp rib rtc`, and `rbgp evpn best`, later made the same change.
Standard communities also took the one form of the route
views, a well-known name or `ASN:value`, in `rbgp rib received PEER --rejected`,
the VPN, labeled-unicast and RTC rows, and the `rbgp-ribdiff/1` report, where
large communities became `global:data1:data2` strings.

`RibService.ListBestEvpnRoutes` supplies the bounded selected Loc-RIB view.
Base `rbgp evpn` prints the whole best table by walking every
`ListBestEvpnRoutes` page and remains outside v1.
`RibService.ExplainEvpnRoute` references a Type 6 selector and an optional
SRv6 Argument companion, and EVPN events (`EventService.ListEvpnEvents` and
the `BgpEvent.evpn` payload) remain alpha.

The checker computes this method set's message-graph digest after removing
the two excluded `EvpnRouteEntry` fields and the explicitly unstable
`ListPeerEvpnRoutesRequest.mac_filter`, `esi_filter` and `vni_filter` fields.
A change to entry fields 1–16 or 19–21, the inventoried request fields, the
page or `RoutePageVersion` fails it; a change confined to the excluded fields does
not. An excluded entry-field change still trips the stable event
graph's review tripwire, which reaches `EvpnRouteEntry` through the alpha
`BgpEvent.evpn` payload; that does not promote the event. Each EVPN method
set's `stable_request_values` records the 1–5 call profile
and rejects any method that takes a different request message. Best uses a
separate set for `ListBestEvpnRoutesRequest`; its filters are inventoried,
while the additional peer filters remain excluded. A digest cannot verify a
value restriction: the daemon still answers type 0 and 6 calls, as alpha behavior.
`evpn_peer_page_json_matches_inventory_floor` executes the CLI floor. The
metric floor is checked against the metric definitions. Each pinned label value
must be passed by a production call site of that metric's setter, in one of
three forms:

- a literal;
- a label function's match arm;
- a named constant, passed through a wrapper's parameter or a loop over it.

Evidence is functional, on small topologies:
[M122](../artifacts/interop/m122-evpn-rr-gr-20261012/README.md) retains,
sweeps, marks and expires Types 1–5 through graceful restart and LLGR against
GoBGP 4.10.0; the [EVPN fabric RR recipe](../cookbook/evpn-fabric-rr.md) lists
the FRR (M29) and SR Linux 25.10 (M82) reflection legs; and the
[fanout baseline](../perf/evpn-fanout-2026-09-05.md) covers 8–480 receivers of
a synthetic Type 2 workload; and the
[24 h soak](../soaks/soak-evpn-rr-24h-2026-10-12.md) on the v0.77.0 tag holds
150 clients at an exact 37,250 reflected Type 2/5 routes each through 1440
churn epochs, 288 client flaps and 48 reloads. None of these is a scale,
convergence-time or forwarding guarantee. Memory scales with receivers ×
reflected routes, because each receiver keeps its own EVPN Adj-RIB-Out; the
soak receipt records the per-route envelope at its shape.

This boundary changes no configuration shape or default. Bounded RPCs clamp
oversized page requests as described above. Clients that use unfiltered or
Type 6 calls, base `rbgp evpn`, or EVPN events keep alpha behavior; to stay inside the role,
query each of Types 1–5 separately.

## Stable surfaces

The inventory pins individual config fields rather than whole structs. This is
intentional: for example, core `Neighbor` route-server and route-reflector
fields are stable while `Neighbor.tcp_ao`, `Neighbor.bfd`, and
`Neighbor.interface` remain outside v1. The same rule applies to RPCs: the
inventory pins the native gRPC method name, request type, response type, and
streaming mode. Each stable config definition's digest covers the selected
property schemas, its complete (order-independent) required-field set, and its
unknown-field policy. Unselected optional sibling properties and descriptive
prose remain outside that digest, so additive optional siblings stay possible.
The twelve contextual defaults scoped by this contract update
are pinned separately under `config.effective_defaults`. Their named resolver
test loads real TOML and checks omission, peer-group inheritance, derived
values, direct overrides, address-dependent family synthesis, and conditional
route-reflector behavior. This is a deliberately scoped guard, not an exhaustive
catalog of every config omission behavior. Nine values remain description-only
in the JSON Schema. `Global.dynamic_neighbor_limit = null`,
`Neighbor.families = []`, and `Neighbor.min_hold_time = null` are pinned
separately as serialization/schema representations of omission; they are not
the runtime behavior, which is a limit of 100, the address- and
inheritance-dependent family set, and no minimum hold-time floor unless a peer
group supplies one. The Python release checker pins
the exact inventory, those three representation values, the daemon's shared
dynamic-neighbor-limit accessor, and linkage to a live, non-ignored Rust test;
the focused Cargo test executes that test and detects runtime resolver changes.
The inventory also records the expected value of each scalar contextual default
under `config.effective_defaults.values`, and the checker compares it with the
literal that test asserts, so changing a resolver and its test together still
requires an inventory edit and the compatibility review that goes with it.
The RFC 8212 posture pair, `Config.config_epoch` and
`Global.ebgp_requires_policy`, is a stable field pair whose default is
contextual in a different way: omission of the boolean resolves through the
epoch (effective `false` without an epoch or at epoch 1, effective `true` at
epoch 2), while an explicit boolean keeps its stated meaning in every epoch.
The JSON Schema gives `config_epoch` a default of `1`. It gives
`ebgp_requires_policy` no default: filling in `false` on omission would
change the behavior at epoch 2. The pair is pinned
under `config.contextual_posture`, which names the existing epoch/omission/
explicit-value matrix test, the legacy-omission readiness advisory test, and
the schema-representation test; the checker requires each to be live and to
keep asserting its cells, so a resolver change, a dropped advisory, or a
gutted test cannot leave the inventory green. Inventorying the pair does not
promote the rest of `Global` or the document root.
Nested protobuf evolution follows the compatibility rules below. The
message-graph digest is a review tripwire, not an implicit promotion:
experimental fields such as Paths-Limit are explicitly excluded in the
inventory and may evolve under their experimental contract after review. The
new update-group impact projection and alpha EVPN/BFD/dataplane event payloads
are excluded the same way even though they are reachable through otherwise
stable transaction or event envelopes. On `NeighborState`, `authentication`
is stable, but the TCP-AO inspection and rotation fields follow the alpha
TCP-AO lifecycle, and the update-group diagnostics (`update_group`,
`update_group_recovery_fallback`, `prefixes_sent_pending`, the selection
deferral `waiter_session_id` and `ExplainAdvertisedRouteResponse.update_group_id`)
expose process-local identifiers and reasons; all of them are explicitly
unstable. `NeighborState.slow_peer` and `NeighborState.paths_limits` are
also unstable, as is `DiffRuntimeConfigResponse.diff_json`, an unversioned document (including its
live `policy_files.datasets`, `policy_files.rpol_files` and
`token_certificate_and_key_files` entries); automation should read that
response's boolean summary fields. A method set may also name
`excluded_message_fields`; those explicitly unstable fields are removed before
its own digest is computed, as the
[EVPN reflector boundary](#evpn-route-reflector-boundary) does for Type 6 and
SRv6 inspection fields.

The stable CLI set is also explicit. For an inventoried command, the v1 promise
covers only its command path and command name. Flags, positional arguments,
defaults, exit behavior, and human-readable output remain outside v1 unless a
separate inventory entry explicitly pins them. The exit-code entry pins the exit codes of
`config diff`, `config plan`, `config apply`, `config confirm`, `config abort`,
`diff advertised` and `doctor`. Every command reserves 64 for parser and
usage errors, such as an unknown flag or a missing argument. Validation
after parsing, such as checking a combination of `rib` filters, uses the
[command's error code](../../crates/cli/README.md#exit-codes) instead.
`config diff CANDIDATE` and `diff advertised` follow `diff`(1):
0 no differences, 1 differences, 2 an error. For `config diff CANDIDATE`, a
content-only compiled dataset edit or a content-only edit to a `.rpol` file in
the module graph of a named policy is a difference, and a missing or invalid
declared file is an error. `config diff --history N`
returns 0 for no change, 1 for a committable rollback, 2 for an error and
3 for a rejected plan. Its `PreviewConfigRollback` RPC is outside v1.
For `rbgp-json/2.1` (`-j --json-version 2`), v1 covers `neighbor` lists
and detail and the inventoried actions `add`, `delete`, `disable`, `enable`,
`refresh-in`, `refresh-out` and `reset`. Neighbor JSON reports `rib_status`
and allows a null `prefixes_sent` in lists and detail. `summary` is an alias
for `neighbor`, not a separate stable command path. The alias, `neighbor`
actions `prefix-limits` and `replay-out`, and `flowspec` listings, `add` and
`delete` also support version 2, but the inventory does not pin them.
FlowSpec CLI commands and output remain outside v1.

Other versioned formats include `rbgp-json/1.9` (`-j --json-version 1` on
supported paths), `rbgp-rib/1.3` (explicit `--json-lines` accepted-unicast
listings), `rbgp-ribdiff/1`, and `rbgp-ribsnap/2`. The RIB JSON-lines header
declares `format: "rbgp-rib"` and `format_version: "1.3"`. Version 1.3 covers
the optional `route.next_hop_unreachable` and `route.configured` booleans,
whether or not a stream has them. Version 1.2 covers the
optional `route.lease` object, also present in some 1.1 streams. Additive optional
fields increment the minor version, while incompatible types, meaning, or
removal require a major version. Its header, route, and terminal count records
have executable key/type floors. Ordinary `--json` arrays and bounded
envelopes retain their existing contracts. The `rbgp-json` document wraps the
existing command result in `data`, with `format` and `format_version` metadata.
Its inventory pins the outer envelope on the listed stable command paths;
the CLI guide defines the supported command set and version evolution rules.
Versioning a representation does not widen daemon feature support.
See the [CLI guide](../../crates/cli/README.md)
for successful limited walks versus streams missing their terminal record.
The ribdiff report may
gain additive fields, but removing or reinterpreting existing fields is not
compatible. The ribsnap parser is intentionally closed and rejects unknown
fields; changing its record schema requires a new format version rather than an
in-place additive change. Version 2 writes extended communities as strings, and
the parser still accepts version 1 snapshots, whose extended communities are
integers. Version 3, for VPN and EVPN session captures, is not inventoried yet.
Each format inventory names the CLI paths that expose
it. Every pinned ribsnap golden is also linked to the exact BIRD, FRR, GoBGP,
MRT, or BMP producer test that creates it; the executable floor checks every
record in those real goldens and then passes each complete artifact through the
fail-closed parser. The neighbor-detail JSON, neighbor update-group comparison
JSON, support-bundle manifest v2, and the scoped EVPN peer-page JSON pin
required and optional key/type floors, including promised nested object shapes,
in their serializer contract tests while allowing additive fields. The
neighbor-detail floor lists its TCP-AO and update-group keys as explicitly
experimental instead of pinning them.

Prometheus metrics and structured event payloads used by the stable roles are
covered by semantic rules rather than a promise that no new metric, event kind,
or optional field will appear. Consumers must ignore unknown additive fields
and series. Metrics fall into three classes:

- **Floor:** `metrics.stable_series` enumerates the series route-server and
  route-reflector deployments can build dashboards and alerts on. It covers:
  - the running daemon version (`bgp_build_info{version}`, always `1`), as
    shown by `rbgp health`;
  - session state, flaps, teardown reasons, messages and NOTIFICATIONs;
  - received, selected and advertised prefixes for `ipv4_unicast` and
    `ipv6_unicast` (`l2vpn_evpn` is in the separate RR-only floor);
  - max-prefix usage, limits and actions per `family` and `stage`;
  - families withheld from export at session establishment, whose bounded
    `family` and `reason` values can grow;
  - RPKI cache and VRP state;
  - reload and confirmed-transaction outcomes;
  - readiness probe failures.

  The `route-reflector-evpn` role adds its series under
  `metrics.scoped_rr_only_series`. For both lists, the checker compares names,
  types and label sets with the metric definitions, and requires each pinned
  label value at a production emission site.
- **Diagnostic:** series matching a `metrics.diagnostic_series` pattern expose
  internal mechanism and carry no v1 compatibility promise. This covers RIB
  actor slices and work timing, operator and readiness query waits, runtime
  worker and scheduler probes, update-group membership and recovery, policy
  transition actor polls, and dirty-resync, outbound-registration and
  stale-session-message bookkeeping. They can change or disappear in any release with a changelog
  note. The shipped alert rules and dashboards use some of them and change
  with them. A pattern must match a registered series and no floor series.
- **Other series** follow the semantic rules below.

## Compatibility rules

- **Protobuf:** stable RPC names, streaming modes, top-level request/response
  types, existing field numbers/types, and enum numeric values do not change in
  v1. Additive optional fields, appended enum values with new numbers, and new
  RPCs are allowed; existing enum names, numbers and meanings remain unchanged.
  Removed field numbers and names stay reserved.
  If ignoring a new field would change a write's target, preconditions or
  effect, use a new RPC or an opt-in that older servers reject before acting.
  Never retry that write without the opt-in or through the old RPC.
  For example, `AddNeighbor` rejects unknown paths in `intent.override_mask`.
- **Scope:** Without `vrf`, a single-neighbor operation or a unicast route
  query selects the global table. Keep the same table across pages. A
  [VRF neighbor](api.md#neighbors-in-a-vrf) has a separate `vrf` field,
  never a VRF in its address. VRF support is alpha.
  - `ListNeighbors` lists **all** tables. Include `config.vrf` in the
    neighbor key: the same address can appear more than once. Unfiltered
    watches can include session, notification and policy events from VRFs.
    An address filter on `WatchEvents` selects a global peer. Route events,
    policy counters and injection export dispositions remain global.
  - Global peers keep their metric labels and `peer` values. A VRF peer
    uses a distinct value such as `vrf=blue/192.0.2.2`, not a new label.
  - `GetHealth` and `Shutdown` are process-wide. With no `vrf` and both
    address and interface empty, `SetGracefulShutdown` (`rbgp gshut --all`)
    covers every managed peer.
- **Config:** a stable field may gain optional siblings with documented safe
  defaults. Removing, renaming, changing the type, changing the effective
  default, changing required-field membership, or changing whether unknown
  fields are accepted is breaking.
- **rpol:** grammar additions must keep existing v1 programs parseable and
  preserve the golden decision corpus. A change to an existing program's
  accept/reject result or emitted modifications is breaking even if it still
  parses. The construct inventory in the `rpol` section of the machine
  inventory decides which constructs are frozen: `v1` constructs are, and
  the internal `ir.*` compiled kinds are outside v1, though changes to them
  must still preserve the corpus. Lowered term names, which explain, test
  term hits, policy stats and `GetPolicyStats` rows show, are frozen under
  the scoped promise in the
  [term-name rulings](rpol-language.md#term-name-rulings): a lowering change
  that keeps the source term and its final statement never renames the
  bare row or another statement's rows.
- **Metrics:** from 1.0, stable names, types and label meanings stay fixed;
  floor series keep exactly their label keys, so publish new dimensions on
  separate metrics and add bounded values only where documented.
  Other series may gain bounded labels; diagnostic series are exempt.
- **Events / JSON:** existing event kinds and fields retain their meaning. New
  optional fields and event kinds are additive. Ignore unknown fields, keep
  unknown enum numbers when forwarding, and reconcile affected state rather
  than treating an unknown kind or missing `oneof` payload as a known default.
  Check server support before sending new filters. For a new scope filter,
  require acknowledgment of the scope before using rows or counts.

After the v1.0 tag freezes the inventory, breaking changes to that surface
require a new contract major, a CHANGELOG entry, a migration guide, and a
consecutive-release fixture accepted by the new release. Before the tag, a
reviewed 0.x correctness change that narrows accepted configuration is
classified as breaking for the upgrade, with a CHANGELOG entry, migration
guidance, and a check against the new binary. The consecutive-release fixture
chain advances during release preparation.

There is one exception within 1.x: a security fix may break an inventoried
surface if no compatible change can remove the vulnerability. The break is then
limited to what the fix needs, and the security advisory and the CHANGELOG give
the migration steps. Every other breaking change waits for a new major version,
also when it corrects a fault.

What a router sends to its neighbors follows the RFCs, apart from documented
deviations (for example in [RFC notes](rfc-notes.md), [known issues](known-issues.md),
and [ASPA conformance](aspa-conformance.md)). A minor 1.x release may correct
such a deviation; that is not a breaking change to an inventoried surface. Its
CHANGELOG entry and upgrade note then say which routes change and for whom.
Except under the security exception above, the
[route-server attribute table](#route-server-attribute-handling) and the
defaults of stable configuration fields stay as they are for all of 1.x.

Migration compatibility covers the current and immediately previous minor
release. Security fixes support the latest 1.x release; that is a separate
promise and does not extend migration compatibility into security support.

### Ports, paths and environment variables

- The inventory's `installation` section lists the service name, binary
  paths, config file and state directory. The [runtime state migration
  promise](#on-disk-runtime-state) covers only the files listed in that
  promise.
- Stable config fields keep their effective defaults. For example, omitting
  `grpc_uds` enables the owner-only socket at `<runtime_state_dir>/grpc.sock`.
  For `grpc_uds`, the schema's `null` represents omission, not an opt-out;
  `enabled = false` is how to opt out. This differs from the client default
  `unix:///var/lib/rustbgpd/grpc.sock`: `rbgp` does not derive the socket path
  from a custom state directory (though `rbgp doctor` reads the directory for
  local disk checks).
- Environment variable names, client endpoint defaults, example ports and
  file names not listed in the inventory or migration promise are outside
  v1. `[global].listen_port` is required. The daemon connects to peers on TCP
  port 179 unless `remote_port` names another, but that number is neither a
  listener default nor a separate inventory entry.

### Deprecation floors

Two deprecation floors apply, each to a different set of surfaces:

- **Inventoried v1 surface** (everything pinned in
  [`v1-stable-surface.json`](v1-stable-surface.json)): once v1.0 is tagged, an
  item deprecated in 1.x remains functional for the rest of 1.x and is
  removable no earlier than 2.0
  ([ADR-0125](../adr/0125-v1-stability-contract.md) DR7). DR7 supersedes the
  earlier two-minor / 90-day window for inventoried surfaces; there is no
  two-minor removal window for inventoried contracts.
- **Uninventoried and alpha surfaces** (EVPN outside the
  `route-reflector-evpn` boundary, the Linux dataplane, and RPCs,
  fields, configuration keys, and CLI commands absent from the inventory):
  from 1.0, a deprecated item remains functional for at least two minor
  releases and 90 days. Before 1.0, no deprecation window applies: any release
  can remove such a surface if it ships a `Removed` changelog entry, an upgrade
  note, and a loud failure (for example a config key that fails to load with
  an error naming its replacement). The inventory's
  `compatibility.deprecation_window` records the post-1.0 minimum
  (`minimum_minor_releases = 2`, `minimum_days = 90`), and the release checker
  rejects any shorter value. The dated ADRs that describe a 0.x window
  ([ADR-0122](../adr/0122-compatibility-debt-inventory.md),
  [ADR-0125](../adr/0125-v1-stability-contract.md)) are history; this section
  is the current rule.

The [stability guide](stability.md) lists which surfaces are alpha.

### On-disk runtime state

Files under `runtime_state_dir` and the commit-confirm locator beside the
launch config are outside the inventoried v1 surface. No inventory digest pins
their formats: a 1.x release may change one if it still reads what older 1.x
releases wrote, as promised below. The
[persistent-state table](../how-to/deployment.md#persistent-state-on-disk)
lists every file, and [Format and version namespaces](format-version-namespaces.md)
lists each file's version marker and reader behavior.

**From 1.0.0,** a newer 1.x release reads or migrates the durable state that any
older 1.x release wrote for the stable roles:

| State | Files |
|---|---|
| Graceful Restart marker | `gr-restart.toml` |
| Pending commit-confirm transaction | `<config>.commit-confirm-locator.json`, `commit-confirm-v3-metadata.json`, `commit-confirm-v3-prior.toml` |

Give each live daemon its own writable config path and state directory.
While confirmation is pending, restart with the same launch path and keep
its parent pointing to the same directory so the daemon finds the locator.
Before an [upgrade](../how-to/deployment.md#upgrade), confirm or abort first.
The promise does not cover:

- `fib-owned.json` and `fib-owned-vrf-NAME.json`, their deltas and stale
  copies, `blackhole-owned.json`, `evpn-core-isolation-owned.json`,
  `gr-loss-*.toml`, `srv6-v1-*` and `srv6-encap-v1-*`;
- `config-history/`, because the history and rollback commands are outside v1.
  Current releases read every row format back to v2;
- caches, reports and hints: `warm-bundle-v1/`, `stream-plan-v1/`,
  `config-last-persist` and `crash/`;
- retired commit-confirm journals and other files that current releases no
  longer read.

Going back to an older release is not promised. What the readers do today:

- **Upgrade:** a reader accepts the older versions that page lists, such as
  GR marker v1–v3. Global and per-VRF FIB readers accept v5 and v6.
  A format that has had one version
  has nothing older to read. Retired commit-confirm journals refuse boot by
  design; the persistent-state table gives their recovery path.
- **Newer state under an older binary:** a reader that meets a version it does
  not understand refuses or quarantines it, or sets it aside unread; it does
  not decode it as its own. Commit-confirm authority refuses boot with the artifact untouched,
  the GR marker is rejected and the daemon cold-starts, FIB owned state is
  quarantined. A config-history row of a newer format is listed as
  unreadable, keeps its sequence and roster slot, and cannot be a rollback
  target; while one exists, the daemon records no new history and logs a
  warning.
  The BLACKHOLE receipt stays in place and BLACKHOLE kernel mutations are
  disabled.
- **Binary rollback:** follow the
  [rollback procedure](../how-to/deployment.md#rollback). It settles pending
  commit-confirm transactions and moves `config-history/` aside when the
  target release cannot read it.

## Operator-read observation semantics

These meanings are part of the inventoried RPC contract:

- `ListNeighbors` / `GetNeighborState`: `stale=true` is an unavailable session
  observation. The peer remains listed and its placeholder `Idle` is not an
  observed Idle/down state. Consumers must check `stale` before interpreting
  the state.
- `ListNeighbors` and `GetNeighborState` keep managed sessions when the RIB
  times out or is unavailable. Check [`rib_status`](api.md#partial-neighbor-listing)
  on each row and list page. A missing sent count is not zero. A partial
  page excludes retention-only neighbors from its rows and total. A complete
  global RIB response does not guarantee sent counts for VRF rows.
- `GetHealth`: `healthy=true` means the peer manager and global RIB answered,
  not that every session, VRF or the dataplane is healthy. `total_routes`
  counts selected routes across all families of the **global** Loc-RIB at
  the last complete view. `active_peers` counts managed peers across tables,
  including dynamic peers, whose session reports `Established`, from the state each
  session publishes on every FSM transition rather than a per-session query;
  a session that has ended is not counted. Core snapshot failure returns an
  RPC error:
  `UNAVAILABLE` when a core actor misses the probe deadline, which may be
  transient (busy) or persistent (wedged), so a caller may retry once and
  should treat a repeated miss as a failure; `INTERNAL` for every other
  cause. While coordinated shutdown or the settlement recovery fence holds
  `/readyz` at 503, `GetHealth` returns `UNAVAILABLE` with one
  `google.rpc.ErrorInfo` (`domain: "rustbgpd"`) whose `reason` is
  `DAEMON_SHUTTING_DOWN` or `RUNTIME_CONFIG_RECOVERY_FENCE`; it lasts until
  the process exits. The reason is contract; the message text is not.
- `GetPolicyStats`: success means the installed counters were available,
  not that the session command loop is responsive. Peer validation, import
  counters and dataset status are read from the roster the peer manager
  publishes, and export counters from the roster the RIB manager publishes,
  so success also does not show that the peer manager or the RIB manager is
  making progress; readiness and health test that. A request that sees,
  after its capture, that either owner has stopped fails `UNAVAILABLE`.
  Export rows' `policy_generation` is the counter-instance id: nonzero, and
  new whenever the counters restart. Numeric samples are not an atomic fleet
  snapshot. Peer validation and export, import and dataset waits share one
  absolute deadline; errors return no partial response and late capture
  results do not become successful reads. Opt-in `allow_partial` fleet
  import/both reads may skip only selected sessions whose publications close,
  naming them in `incomplete_peers` as sorted unique `peer_address` and
  `peer_interface` pairs. A nonempty list
  means partial, including an all-gone fleet; all other errors still fail
  whole. Peer-filtered and export-only partial requests are invalid.

The [API deadline table](api.md#operator-read-deadlines) distinguishes bounded
operator, summary and statistics waits from general RIB listing/explain reads
that rely on caller deadlines and cancellation and can wait behind consistency
fences. This contract does not give reads priority over route work or add a
blanket server timeout.

Existing regressions distinguish unavailable from fresh down observations in
[`snapshots.rs`](../../src/peer_manager/tests/snapshots.rs), pin neighbor
inventory and staged summary reads in
[`neighbor_service.rs`](../../crates/api/src/neighbor_service.rs), core health
counting in [`control_service.rs`](../../crates/api/src/control_service.rs), and
absolute statistics deadlines and all-or-error responses in
[`policy_service.rs`](../../crates/api/src/policy_service.rs). The
[installed-counter session regression](../../src/peer_manager/tests/policy_stats.rs)
also exercises a successful statistics RPC while the real session is held.

## Mutation and reload model

The canonical live-mutation path in the v1 inventory is:

1. `PlanConfigTransaction` against the current runtime snapshot token.
2. `ApplyConfigTransaction` with that token.
3. For commit-confirmed changes, `ConfirmConfigTransaction` or
   `AbortConfigTransaction` before the deadline.

`rbgp config plan/apply/confirm/abort/status` is the operator CLI for this
lifecycle. `rbgp config plan` and `apply` stream candidates by default.
They fall back to unary RPCs only when an older daemon lacks the streaming
methods. An apply with `--plan-token` never falls back.
Mutation-specific RPCs may remain for focused automation, but they do
not bypass validation, persistence, or the daemon's single-writer planning
boundary.

In 1.x, `SetPeerGroup` and `SetPolicy` replace only the fields their 1.0
definitions cover, including policy statement fields. They are not patches:
omission still clears ordinary optional fields, file-only group settings
survive, and [the MD5 rules](api.md#peergroupservice) stay the same.
Wider writes require a new method or an explicit opt-in that older servers
reject.

`SetNeighborSet` replaces `addresses`, `remote_asns` and `peer_groups`.
If those lists cannot represent an existing set in full, the server must
refuse replacement with `FAILED_PRECONDITION`. Wider sets require a new RPC.

Handler errors from `PlanConfigTransaction`, `ApplyConfigTransaction`,
`ConfirmConfigTransaction` and `AbortConfigTransaction` carry one
`google.rpc.ErrorInfo` (`domain: "rustbgpd"`). Do not expect this detail
on cancellation, authentication or authorization failures before the
handler, or `GetConfigTransactionStatus` errors.
The `reason` names what the client can do next, as
listed in the [API reference](api.md#error-taxonomy). The reason is contract;
the message text is not. Later releases can add reasons: a client handles one
it does not know like an error without a reason.

Unary `PlanConfigTransaction` / `ApplyConfigTransaction` is the permanent
small-candidate path and remains in the frozen inventory. Streaming Plan/Apply,
`ListConfigHistory`, and `RollbackConfigTransaction` remain outside the initial
v1 inventory; production use does not promote them implicitly. Each may be
added deliberately in a later 1.x minor through the inventory review.

A [mixed transaction](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction)
can add, change or delete static and interface-only neighbors together with
groups, named policies, neighbor sets, global chains and `[[networks]]`.
Check the plan for restrictions and session resets. One confirmation
deadline covers the change. Sessions can exchange routes before the file
is written. Rollback cannot undo traffic already sent. Accepting a field
in a transaction does not bring it into the stable inventory.

SIGHUP remains the file-driven compatibility/reconcile path. It uses the same
planner for supported changes, but it is not a general atomic compound-mutation
API: the reload matrix decides which changes hot-apply, reset sessions, require
restart, or are rejected. Operators that need snapshot fencing and
commit-confirmed rollback must use the transaction path.
See [When config changes overlap](operations.md#when-config-changes-overlap)
for the order of file reloads, dataset refreshes and API writes.

## Upgrade receipt

The first pinned exercise archives the complete v0.50.0 route-server example
(`config.toml` plus its referenced `hygiene.rpol`) under
`tests/fixtures/v1-stable/v0.50.0/`. The checker verifies every immutable byte
digest against the v0.50.0 git tag, and one current-parser test
(`v1_stable_archived_fixtures_parse`) loads, compiles, and validates every
archived fixture directory under current code: each directory an exercise
registers, plus everything else under `tests/fixtures/v1-stable/`. A
version-bump PR therefore does not require the not-yet-created target tag;
historical exercises require both release tags. The
inventory records the source/target releases, file and semantic TOML digests,
validation test, and result. The latest exercise must end at the workspace
release-line anchor (`vMAJOR.MINOR.0`); the exact workspace patch remains
recorded separately in `baseline_release`. Exercises form one contiguous chain
of adjacent minor release lines from the canonical `v0.50.0` history origin,
with an explicit transition into a new major. A release candidate such as
`X.Y.0-rc.1` is a step toward `X.Y.0`, not a release line: `baseline_release`
names the candidate, and the latest exercise already ends at `vX.Y.0`, whose tag
is required only once a later release follows. Future stable-surface migrations
add a new consecutive-release fixture rather than overwriting this receipt.

A deliberate release-numbering milestone jump — a target line more than one
step ahead, where the skipped intermediate lines never exist — may be recorded
by annotating that single exercise with `"milestone_jump": true` and a
non-empty `"jump_rationale"` string. The annotated exercise must still advance
to a later release line, keep the chain contiguous, and end at the workspace
anchor. An unannotated gap remains an error, and the annotation is rejected on
an exercise that is actually between consecutive release lines.

The accepted source/target pairs and archived fixture paths are listed in
[`v1-stable-surface.json`](v1-stable-surface.json). The fixture parser test
below covers them as a set. Staging a future source fixture alone does not
advance the accepted release chain; the workspace version and inventory move
together. A staged directory is not editable text in the meantime: the checker
compares every archived directory that no exercise names yet with the same
path at its release tag, byte for byte.

Fixture directories are archived per stable role, as
`tests/fixtures/v1-stable/<tag>/<role>/`, from the first tag that carries that
role's example: `examples/route-server/` from `v0.50.0`, and
`examples/route-reflector/` from the first release that ships it. Earlier tags
owe nothing for a role they never carried; afterwards the checker requires the
role's directory beside every archived tag and the same parser test accepts it.
The `route-reflector-evpn` role is archived from `examples/rr-evpn-fabric/`
starting at `v0.79.0`, the release current when that role was frozen for 1.0;
earlier tags carried the example but owe no fixture for it.

The `flowspec-controller` role is archived from `examples/flowspec-controller/`,
from the first release that ships it: neighbors that carry only
`ipv4_flowspec` / `ipv6_flowspec`, with no keys outside the inventory. Its
gRPC surface is pinned separately, by the signature and message-graph digests
of the inventoried method sets.

## Release gate

Run:

```bash
python3 scripts/check-v1-stable-surface.py
cargo test -p rustbgpctl v1_stable_cli_command_inventory_matches_clap_tree
cargo test -p rustbgpctl evpn_peer_page_json_matches_inventory_floor
cargo test -p rustbgpd --bin rustbgpd v1_stable_archived_fixtures_parse
cargo test -p rustbgpd v1_stable_effective_defaults_match_runtime_resolution
cargo test -p rustbgpd --bin rustbgpd config::tests::rfc8212::
```

Updating a digest is not a mechanical fix. Review the compatibility policy,
classify the change as additive or breaking, and add the required deprecation
(see [Deprecation floors](#deprecation-floors)) or migration evidence first.
