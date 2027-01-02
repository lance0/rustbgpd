# Migrate GoBGP gRPC clients to rustbgpd

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

Keep the key for each route or rule your controller writes. You will need
that key to withdraw it. For reconciliation, read the locally injected
entries, including those that lost best-path selection.

This guide maps [GoBGP v3.37.0](https://github.com/osrg/gobgp/blob/v3.37.0/api/gobgp.proto)
(`apipb.GobgpApi`) and [v4.13.0](https://github.com/osrg/gobgp/blob/v4.13.0/proto/api/gobgp.proto)
(`api.GoBgpService`) to [rustbgpd.v1](../../proto/rustbgpd.proto).
The examples use global IPv4 routes. Run them from the repository root
with `SOCKET` set to the absolute path of your lab daemon's
[Unix socket](../reference/api.md).
`grpcurl` 1.9.2 and 1.9.3 ignore `-unix` when dialing; on those versions,
replace `-unix "$SOCKET"` with `"unix://$SOCKET"`, or upgrade to 1.9.4.
The writes can advertise a route or drop traffic.

If you also replace the BGP speaker, check the
[session and policy defaults](../cookbook/route-server-migration.md)
before comparing the two tables.

## Add and withdraw unicast paths

In both versions, `AddPath` takes `table_type`, `vrf_id` and `path` and
returns a byte string in `uuid`. For global IPv4 or IPv6 unicast, flatten
the path into `InjectionService.AddPath`. It has no table or VRF selector.
Use the global table (`GLOBAL` in v3, `TABLE_TYPE_GLOBAL` in v4) and
an empty `vrf_id` as the source for this mapping.

| GoBGP path | rustbgpd request |
|---|---|
| v3 `nlri` packed as `Any`, v4 `nlri.prefix` | Split `IPAddressPrefix` into `prefix` and `prefix_length` (from `prefix_len`). The address determines the family. |
| v3 `pattrs` entries packed as `Any`, v4 typed `Attribute` entries | Extract `next_hop` from NEXT_HOP or MP_REACH_NLRI. Map supported attributes to `origin`, `as_path` (ASN list), `local_pref`, `med`, `communities`, `extended_communities` and `large_communities`. |
| Either version's `nlri_binary` and `pattrs_binary` | Decode the bytes into those fields before sending. |
| `identifier` | Use `path_id` to distinguish paths for the same prefix. Zero selects the default path. |

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix":"203.0.113.7","prefix_length":32,"next_hop":"192.0.2.1","path_id":7}' \
  -unix "$SOCKET" rustbgpd.v1.InjectionService/AddPath
```

As in GoBGP 4.13.0, origin validation results change the selected path only
through policy, unless `[rpki] rank_by_validation` is set.

Both GoBGP `DeletePath` requests have `table_type`, `vrf_id`, `family`,
`path` and `uuid`. The reply is `google.protobuf.Empty` in v3 and an empty
`DeletePathResponse` in v4. Replace UUID lookups with the saved
`(prefix, prefix_length, path_id)` key. Send withdrawals, including paths
marked `is_withdraw`, to `InjectionService.DeletePath`.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"prefix":"203.0.113.7","prefix_length":32,"path_id":7,"allow_missing":true}' \
  -unix "$SOCKET" rustbgpd.v1.InjectionService/DeletePath
```

For both [unicast](../reference/api.md#unicast-injection-contract) and
[FlowSpec](../reference/api.md#flowspec-injection-contract), inspect
`outcome`. This guide shortens outcome enum names by dropping their
prefixes; for example, `PATH_INJECT_OUTCOME_CREATED` is written
`CREATED`, and `FLOW_SPEC_DELETE_OUTCOME_NOT_PRESENT` appears as
`NOT_PRESENT`. An add creates, replaces or keeps the local entry
(`CREATED`, `REPLACED` or `UNCHANGED`). It returns no UUID. A delete
reports `DELETED`. A missing key returns `NOT_FOUND` by default.
Set [`allow_missing`](../reference/api.md#unicast-injection-contract) for retries
to get `OK` with `NOT_PRESENT` instead.
Success confirms local state only. Check export and peer installation separately.

## Replace ListPath with a paged read

Both versions take `table_type`, `name`, `family` and `prefixes` and stream
`destination` records with `paths`. Choose a unary `RibService` method
by the state you need. Map a peer address in `name` to the peer selector.
Use `page_size` to bound each reply in place of stream `batch_size`.

| View | RPC | Peer selector |
|---|---|---|
| Selected routes from `GLOBAL` / `TABLE_TYPE_GLOBAL` | `ListBestRoutes` | Leave `neighbor_address` empty. |
| Received candidates from `ADJ_IN` / `TABLE_TYPE_ADJ_IN` | `ListReceivedRoutes` | Set `neighbor_address` to the source peer. Use `0.0.0.0` for local paths. Skip `configured = true` for injections only. |
| Advertised routes from `ADJ_OUT` / `TABLE_TYPE_ADJ_OUT` | `ListAdvertisedRoutes` | Set `neighbor_address` to the destination peer. |
| FlowSpec | `ListFlowSpecRoutes` | Omit both selectors for selected rules. Set `received_peer_address` or `advertised_peer_address` for a peer view. |

For unicast, set `afi_safi` to `ADDRESS_FAMILY_IPV4_UNICAST` or
`ADDRESS_FAMILY_IPV6_UNICAST`. Use `prefix_filter` and
`prefix_filter_length` for one prefix per query. Set `longer_prefixes`
to include more specifics.

To reconcile locally injected unicast paths, including non-best paths,
run:

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"neighbor_address":"0.0.0.0","afi_safi":"ADDRESS_FAMILY_IPV4_UNICAST","page_size":100}' \
  -unix "$SOCKET" rustbgpd.v1.RibService/ListReceivedRoutes
```

Read `routes`. Keep `peer_address`, `peer_interface` (for scoped IPv6
link-local peers) and `path_id` with each received prefix to distinguish
candidates. For received FlowSpec, require
`received_view` and read
`received_routes`. Copy each `next_page_token` into `page_token` with
the same method, scope and filters. Stop at an empty token. On `ABORTED`,
discard the partial listing and start over. Do the same on `INVALID_ARGUMENT`
if you sent the previous page's nonempty token with unchanged filters: a
daemon restart invalidates tokens. On page one, fix the request instead.

## Replace WatchEvent with a live subscription

GoBGP v3 and v4 take `peer` or `table` settings, including table
`filters` with `type`, `init`, `peer_address` and `peer_group`. Replies
carry a peer event or a table event with paths. In rustbgpd,
`EventService.WatchEvents` streams one typed `BgpEvent` at a time.
The default includes route and session events. Use session events for
peer changes. Unicast route events report best-route installation,
withdrawal and replacement; a controller tracking every received
candidate must reconcile those candidates with a listing. Re-read the
affected view if you need full paths or receive a
`BGP_EVENT_TYPE_STREAM_LAGGED` warning.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{}' \
  -unix "$SOCKET" rustbgpd.v1.EventService/WatchEvents
```

Narrow the stream with `categories`, `event_types` or `neighbor_address`.
The `afi_safi` filter accepts only unicast families. For initial state
or reconnects, [buffer the stream](../reference/api.md#watch-unified-events),
wait for response headers, then list the RIB and reconcile overlapping
events. There is no `init` snapshot or durable cursor.

## Add and withdraw FlowSpec rules

Keep IPv6 prefix offsets at zero when exchanging rules with GoBGP 4.13.0
because the [wire formats differ](../reference/limitations.md#routing-role).
The optional `[flowspec] validation = "rfc9117"` check applies to received
rules, not to rules your controller injects.

For GoBGP `AddPath` and `DeletePath`, unpack the
[v3 FlowSpecNLRI](https://github.com/osrg/gobgp/blob/v3.37.0/api/attribute.proto)
`rules` from `Any` or read the
[v4 NLRI](https://github.com/osrg/gobgp/blob/v4.13.0/proto/api/nlri.proto)
`flow_spec.rules` entries. Translate matches into `components` in strictly
increasing type order. Translate action communities into `actions` once.
Here type 1 matches the destination and a zero traffic rate drops traffic.

```bash
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"afi_safi":"ADDRESS_FAMILY_IPV4_FLOWSPEC","components":[{"type":1,"prefix":"203.0.113.7/32"}],"actions":[{"traffic_rate":{"rate":0}}]}' \
  -unix "$SOCKET" rustbgpd.v1.InjectionService/AddFlowSpec

grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -d '{"afi_safi":"ADDRESS_FAMILY_IPV4_FLOWSPEC","components":[{"type":1,"prefix":"203.0.113.7/32"}],"allow_missing":true}' \
  -unix "$SOCKET" rustbgpd.v1.InjectionService/DeleteFlowSpec
```

Save `(afi_safi, rd, components)` for deletion. Actions and communities
can change without changing the key. Global IPv4 and IPv6 FlowSpec
(SAFI 133) use `ADDRESS_FAMILY_IPV4_FLOWSPEC` or
`ADDRESS_FAMILY_IPV6_FLOWSPEC` with an empty `rd`. For
[VPN FlowSpec](../reference/api.md#vpn-flowspec-controller-api) (SAFI 134),
map `VPNFlowSpecNLRI` to the corresponding `ADDRESS_FAMILY_L3VPN_IPV4_FLOWSPEC`
or `ADDRESS_FAMILY_L3VPN_IPV6_FLOWSPEC`. Include the route distinguisher
on both calls and at least one supported route target on add.

## Check the same operations with rbgp

The `rbgp` CLI reads `RUSTBGPD_ADDR`, so point it at the same absolute
socket path before running the examples:

```bash
export RUSTBGPD_ADDR="unix://$SOCKET"
```

Use these commands in a lab. The three unicast reads show local
injections, best routes and exports to a peer, in that order.
The watch runs until you stop it.

<!-- rbgp-cli-conformance -->
```bash
rbgp rib add 203.0.113.7/32 --next-hop 192.0.2.1 --path-id 7
rbgp rib received 0.0.0.0
rbgp rib
rbgp rib advertised 192.0.2.2
rbgp rib delete 203.0.113.7/32 --path-id 7 --allow-missing
rbgp flowspec add -a ipv4_flowspec --match dest=203.0.113.7/32 --action drop
rbgp flowspec received 0.0.0.0
rbgp flowspec delete -a ipv4_flowspec --match dest=203.0.113.7/32 --allow-missing
rbgp events watch
```

## Handle controller and daemon restarts

A worked Python controller that keeps the daemon equal to an external desired
list across reconnects, daemon restarts, its own restarts and a clean shutdown
is [`examples/python-client/controller.py`](../../examples/python-client/README.md#keep-routes-equal-to-a-desired-list).
A smaller Go example covers a leased blackhole route and one guarded FlowSpec
rule, with renewal, read-back, replay and clean removal:
[`examples/api-go/controller/main.go`](../../examples/api-go/README.md#what-the-controller-example-shows).
The loop it uses applies to any language:

1. **Own what you write.** Put every route under one lease owner with
   `AddLeasedPath`, list only that owner's keys with `ListLeasedKeys`, delete
   with `owner` and `allow_missing: true`, and renew with `RenewLease`. Another
   controller's keys and unowned routes never appear in that listing and must
   not be withdrawn; an add on a key another owner holds returns
   `FAILED_PRECONDITION` (`OWNER_MISMATCH`). Without a lease, a stopped
   controller leaves its routes behind until the daemon stops. A lease withdraws
   them after its deadline. Treat an empty desired list as a deliberate full
   withdrawal and guard against accidental empty input; an unreadable or empty
   file while running should keep the last good list and keep renewing.
2. **Subscribe before you snapshot.** Open `WatchEvents` first, wait for its
   response headers, check that the stream is active, then read state. Any
   local route event wakes a reconcile. Events are hints and have no durable
   cursor: on `STREAM_LAGGED` or a stream end, reopen the watch and reconcile
   again; keep a timer pass for changes that produced no event and to renew
   leases if the watch cannot open.
3. **Apply only the difference.** Read the owner's leased keys and the local
   routes from `ListReceivedRoutes` with `neighbor_address: "0.0.0.0"`.
   Leave `configured = true` rows to `[[networks]]`.
   Compare each desired `(prefix, prefix_length, path_id)` key and its
   attributes with what the daemon has. Add missing, changed or expired-
   generation keys, withdraw owned keys no longer desired, and leave identical
   keys alone. Repeating an add is safe (`CREATED`, `REPLACED`, `UNCHANGED`).
   Restart an `ABORTED` walk or one with a rejected continuation token
   from page one. A final per-route
   refusal (`INVALID_ARGUMENT`, `ALREADY_EXISTS`, `RESOURCE_EXHAUSTED`, or
   `FAILED_PRECONDITION` other than lease-generation errors) should print the
   route, continue with the other routes, count it in the summary, and retry it
   only when its entry changes or at a slow interval.
4. **Retry what changed nothing; read back what is uncertain.** The
   [error answers](../reference/api.md#injectionservice) distinguish these.
   `UNAVAILABLE` means the RIB did not take the add or delete, so retry it;
   `INTERNAL`, `DEADLINE_EXCEEDED` and a dropped connection can lose the reply
   after a commit, so re-read the key and its attributes before retrying.
   `INVALID_ARGUMENT`, `ALREADY_EXISTS` and `FAILED_PRECONDITION` (other than
   `GENERATION_NOT_LIVE` and `INCARNATION_MISMATCH`) are per-route refusals:
   continue with the other routes and retry only when the entry changes or at
   a slow interval. `PERMISSION_DENIED`, `UNAUTHENTICATED`, `UNIMPLEMENTED` and
   other final errors end the program: do not loop. On `GENERATION_NOT_LIVE`,
   re-add the full desired state.
5. **Pace and page.** Bound listing pages with `page_size` (the daemon caps
   it at 1000) and space unary mutations if a full replay could burst the RIB.
   Keep the reconciliation interval at most one third of the lease, and renew
   well inside it. A leased add extends the deadline to
   `max(current, now + lease_seconds)`, but deletes and retry waits do not, so
   renew inside a long turn whenever a third of the lease has elapsed.
6. **Sign off a daemon restart.** Injected routes and leases are process-local.
   Read `CheckLiveness.incarnation` before replaying, re-add the full desired
   state, then call `MarkReplayComplete(owner, incarnation)` once per
   incarnation after the replay succeeds. On `INCARNATION_MISMATCH`, read the
   incarnation again and replay again. That signal releases only the
   [planned-restart End-of-RIB grace window](../reference/configuration.md#planned-restart-end-of-rib-grace-window)
   when the owner is listed in `gr_eor_replay_owners`; it does not release
   selection deferral or other convergence holds. A signal from an unlisted
   owner returns `NOT_EXPECTED` and changes nothing.
7. **Finish cleanly.** Default to stopping without a withdrawal: the lease
   keeps the routes until the next controller start adopts them or the lease
   expires, so a restart is not an outage. Choose a lease longer than a restart.
   Withdraw only when explicitly asked for a clean exit, and then delete the
   owner's keys with `allow_missing: true`; if the daemon is unreachable, its
   lease deadline is the fallback. A `--dry-run` plan against the same reads
   makes the next reconcile visible before it mutates anything.

- **End-of-RIB.** Unlike GoBGP 4.13.0 with restart disabled, rustbgpd
  sends End-of-RIB even without Graceful Restart, so track controller
  replay separately.
- **Owner leases.** Ordinary injections last until deletion or daemon
  shutdown. For automatic withdrawal, use [leased injection](../reference/api.md#leased-injection)
  and [ADR-0141](../adr/0141-injection-owner-lease.md). Wrap the path or
  rule with an owner and lease duration in `AddLeasedPath` or
  `AddLeasedFlowSpec`. All keys for that owner expire together.
  Pass the full returned generation (`incarnation`, `sequence`) to
  `RenewLease`. Replay all keys if the generation changes or is no
  longer live. Supply the matching owner on delete.
- **Incarnation check.** Read `incarnation` from
  [ControlService.CheckLiveness](../reference/api.md#controlservice)
  before replay. It identifies the daemon process. A change means
  the daemon restarted. Replay the full desired state.
- **Replay completion.** If configured in `gr_eor_replay_owners`, wait
  for all adds and deletes to succeed. Then call
  [InjectionService.MarkReplayComplete](../reference/api.md#replay-complete-signal)
  with the owner and the incarnation read before replay. On
  `INCARNATION_MISMATCH`, read it again and repeat the replay.
  `RECORDED` (`REPLAY_COMPLETE_OUTCOME_RECORDED`) lists outstanding
  owners in `awaiting`. `RELEASED` (`REPLAY_COMPLETE_OUTCOME_RELEASED`)
  lifts only the replay hold on End-of-RIB.
- **Guarded FlowSpec.** To limit when a delayed write can commit,
  [issue a mutation window](../reference/api.md#guarded-flowspec-mutations)
  with `IssueMutationWindow`. Use it for `AddGuardedFlowSpec` and
  `RenewGuardedLease`. Choose a nonzero `admission_revision` on add.
  `DeleteGuardedFlowSpec` checks that revision without a window.
  To change the rule, delete it at its current revision and add it
  with a fresh one. Never fall back to an unguarded write.

## Keep an existing v3 blackhole detector

The separate [GoBGP bridge](../../tools/gobgp-bridge/README.md#supported-subset)
serves only `apipb.GobgpApi/AddPath` for global IPv4 and IPv6 unicast
with an empty `vrf_id`. Send one prefix in `nlri_binary` and one attribute
per `pattrs_binary` entry. It rejects structured paths. It accepts each
of ORIGIN, IPv4 NEXT_HOP, IPv6 MP_REACH_NLRI, COMMUNITIES, four-octet
AS_SEQUENCE AS_PATH, MULTI_EXIT_DISC and LOCAL_PREF at most once.

The bridge preserves `identifier` as `path_id`. Announcements require a
next hop and default to IGP origin. Set `is_withdraw` on the same method
for a delete with `allow_missing`. The reply UUID derives from family,
prefix and path ID. There is no separate DeletePath, listing, watch,
FlowSpec or v4 endpoint.
