### Upgrade notes

- **gRPC status codes.** Update retry rules. These changes keep `rbgp`
  exit codes.

  | Method | Case | Before | Now |
  |---|---|---|---|
  | `EnableNeighbor` | busy session | `INTERNAL` | `UNAVAILABLE` |
  | `EnableNeighbor` | dampening stop not finished | `INVALID_ARGUMENT` | `UNAVAILABLE` |
  | `EnableNeighbor` | dynamic peer without a matching range or room in dampening | `INVALID_ARGUMENT` | `FAILED_PRECONDITION` |
  | `ResetNeighbor` | busy session; the message says if a pending inbound connection was closed | `INTERNAL` | `UNAVAILABLE` |
  | `AddNeighbor` | RIB too busy for conditional advertisements | `FAILED_PRECONDITION` | `UNAVAILABLE` |
  | `DeleteNeighbor` | dynamic peer | `INVALID_ARGUMENT` | `FAILED_PRECONDITION` |
  | `RefreshOutbound` | RIB does not answer | `INTERNAL` | `UNAVAILABLE` |
  | `ReplayOutbound` | busy RIB, BMP queue or earlier replay | `FAILED_PRECONDITION` | `UNAVAILABLE` |
  | `ReplayOutbound` | not scheduled in 5 seconds; repeat it, because the collector's view may be empty | `INTERNAL` | `UNAVAILABLE` |
  | `SetGracefulShutdown` | a session does not take the setting in time; it is stored, and a repeat is safe | `INTERNAL` | `UNAVAILABLE` |
  | Policy, neighbor-set, chain and peer-group changes | busy session (`policy_preflight_busy`, also in a SIGHUP result) or busy RIB | `FAILED_PRECONDITION` with `policy_preflight_rejected` or another `policy_*` code | `UNAVAILABLE` |
  | `SetPolicy` and other changes that name a neighbor set | the set is not defined | `INVALID_ARGUMENT` | `NOT_FOUND` |
  | Neighbor, dynamic-neighbor, peer-group and policy changes, `SetFibTable`, `DeleteFibTable` | the daemon is stopping | `FAILED_PRECONDITION` | `UNAVAILABLE` |
  | `PlanConfigTransaction` | RIB does not answer | `INTERNAL`, `CONFIG_OPERATOR_REQUIRED` | `UNAVAILABLE`, `CONFIG_RETRY_LATER` |
  | `ApplyConfigTransaction` | busy session or RIB | `FAILED_PRECONDITION`, `CONFIG_OPERATOR_REQUIRED` | `UNAVAILABLE`, `CONFIG_RETRY_LATER` |
  | `ValidateRouteOrigin`, `LookupAspa`, `VerifyAsPath` | no snapshot yet from a configured cache | `FAILED_PRECONDITION` | `UNAVAILABLE` |
  | `ExplainAdvertisedRoute`, `ExplainBestPath` | configured neighbors are still being registered | `NOT_FOUND` | `UNAVAILABLE` |
  | `WatchEvents` | the same, with a link-local neighbor filter | accepted | `UNAVAILABLE` |
  | `ListInjectionLeases` | malformed `owner` | empty answer | `INVALID_ARGUMENT` |
  | Route listings | no match for a link-local neighbor that only the RIB knows, right interface | `NOT_FOUND` | empty answer |
  | Route listings | the same, other interface | could be empty | `NOT_FOUND` |
  | `ApplyEvpnRuntime` | accepted config file replaced on disk, caller below the `operator` role | `INVALID_ARGUMENT` | `FAILED_PRECONDITION` |

- **gRPC refusals that keep their code.**
  - `FAILED_PRECONDITION` with `policy_preflight_rejected` still means an
    Established neighbor without Route Refresh.
  - A change blocked by a config transaction now also has an `ErrorInfo` reason
    such as `CONFIG_TRANSACTION_PENDING`.
  - A FIB table change that reached the kernel and was put back now carries
    `rustbgpd-runtime-config-outcome: fully-compensated`.
  - Without a configured RPKI cache, the message is now
    `no RPKI cache is configured`.
  - `rbgp` falls back to unary config calls only for `UNIMPLEMENTED`
    without a reason or details. For dynamic MD5 or GTSM use SIGHUP,
    as the refusal now suggests.
- **Audit parsers.** `grpc_authz` now names targets in `request_summary`
  even for changes that fail in the handler. Expect canonical prefixes,
  `peer=fe80::1 interface=eth0`, owners and FlowSpec family, RD and prefixes.
  Values with spaces, `=` or quotes can be quoted. Chain names escape commas
  and backslashes. Do not split on spaces. See the
  [queries](../docs/reference/operations.md#grpc-audit-and-resource-guardrails).
- **Export checks.** In `ListPathExportDispositions`, match the injected
  path's `explain_code`, `detail` and `deny_validation`, not
  `per_client_all_denied` or `per_client_none_exportable`. Expect codes
  such as `policy_denied`, `rfc8212_missing_export_policy` and, during
  reload, `outbound_resync`. Older daemons omit `prefix_admission` from
  `ExplainAdvertisedRoute`; absence does not prove admission.
- **gRPC requests and paging.**
  - Set a supported action in each `AddFlowSpecRequest.actions` entry.
    Unset or unknown actions return `INVALID_ARGUMENT` with the index
    instead of being skipped. Empty lists still work.
  - Discard saved `ListRejectedRoutes` page tokens; old ones return
    `INVALID_ARGUMENT`. On `ABORTED` with `WALK_INVALIDATED`, discard all pages
    and start again without a token. A neighbor without a session task returns
    `NOT_FOUND`; an idle one with a task can return an empty list.
  - `ExplainAdvertisedRoute` returns `FAILED_PRECONDITION` (`rbgp` exits 1) for
    a VPN or labeled-unicast route if the neighbor negotiated Add-Path send for
    that family. List the paths with `rbgp rib vpn advertised PEER` or
    `rbgp rib labeled advertised PEER`.
  - `ExplainBestPath` for one neighbor no longer adds to policy hit counters.
    Without Add-Path send, `rbgp` omits the `Adv-PathID` column.
- **Generated gRPC clients.** Existing binaries still work. On regeneration:
  - `SighupReloadRecord` renames `applied_count` and `unapplied_count` to
    `applied_total` and `unapplied_total` (JSON `appliedTotal`,
    `unappliedTotal`). Use Java `getAppliedTotal()`: `getAppliedCount()`
    counts at most 32 listed entries. `rbgp --json config last-reload`
    keys stay the same.
  - The new field `failure_detail` says why the config file did not load.
  - `rustbgpd_dialout.proto` now gives the Go package `gnmidialoutv1` at
    `github.com/lance0/rustbgpd/proto/rustbgpd/gnmi_dialout/v1`, without an `M`
    mapping, and one Java class per file in `com.rustbgpd.gnmi_dialout.v1`. The
    service name and wire format do not change.
- **Events.**
  - Look for a send-hold expiry (code 8, subcode 0) in the reason of
    `SESSION_LOST`, not among sent NOTIFICATIONs.
  - An empty `old_state` in `SESSION_STATE_CHANGED` is not a transition: another
    connection became the neighbor's session, and `new_state` is its current
    state. This can happen on the first inbound connection. gNMI `ON_CHANGE`
    ignores a connection until then.
  - `SESSION_LOST` now also appears when an established neighbor is replaced or
    removed, a disabled dynamic neighbor is released, a session crashes or does
    not stop in time, or a failed TCP-AO key change or full route-flap dampening
    ends it. A late `SESSION_ESTABLISHED` can come just before it.
  - Session events of link-local neighbors now keep the interface.
  - In BFD and FIB route watches, `event bridge lagged` means loss before
    fan-out and `event stream lagged` means a slow reader. `missed_count`
    includes filtered events.
  - `PolicyEvent.affected_peer_count` now counts the neighbors of one edit; zero
    means none. Do not add the counts up: a neighbor can use several objects.
  - In `rbgp config last-reload` with route `generation`, the count of a policy
    or neighbor set includes neighbors that used it before, even removed ones.
    With route `sequential`, it covers the neighbors that each step updated.
