# gNMI / OpenConfig Telemetry

> **Document class: REFERENCE.**

Read the supported gNMI and OpenConfig operational-state interfaces.

rustbgpd exposes `gnmi.gNMI` for a strict OpenConfig BGP operational-state
subset. It is intended for collectors and tools such as `gnmic` that already
speak gNMI/OpenConfig.

This is not a full OpenConfig router model, and `gnmi.gNMI` is outside the
narrow [v1 stability contract](v1-stable-contract.md). The current surface is
deliberately narrow: `Capabilities`, `Get`, and `Subscribe` for BGP global and neighbor
state, plus a small `Set` subset for durable static BGP neighbor, peer-group,
and dynamic-neighbor-prefix config. `Set` maps supported OpenConfig mutations onto the ADR-0076 transaction model:
payloads are redacted in audit logs, delete / replace / update operations are
normalized into gNMI application order, and successful mutations build full
candidate TOML before using the same plan/apply/persist/rollback path as native
config transactions.

Design details live in [ADR-0070](../adr/0070-gnmi-openconfig-telemetry.md). The
complete native gRPC surface is in the [native gRPC API reference](api.md).

## Listener Setup

Network gNMI is registered only on TCP listeners with native mTLS enabled. A
plaintext or bearer-token-only TCP listener serves the native `rustbgpd.v1` API
but does not register `gnmi.gNMI`.

The local Unix socket may also expose `gnmi.gNMI` as a same-host convenience for
co-located collectors. That UDS path is a rustbgpd extension, not
standards-compliant network gNMI.

Minimal TCP listener:

```toml
[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
tls_cert_file = "/etc/rustbgpd/certs/server.pem"
tls_key_file = "/etc/rustbgpd/certs/server.key"
tls_client_ca_file = "/etc/rustbgpd/certs/ca.pem"

[security.grpc.roles]
"rustbgpd://observer/collector" = "observer"
```

`[security.grpc].enforcement = "tier"` is the default and, since v0.63.0, the
only accepted mode. For mTLS listeners, the
principal is derived from the verified client certificate in ADR-0064 order:
`rustbgpd:` URI SAN, then email SAN, then Subject CN. The principal must have a
matching `[security.grpc.roles]` entry. `Capabilities`, `Get`, and `Subscribe`
are `sensitive_read`; `Set` is `operator_only`.

## Supported RPCs

| RPC | Status |
|-----|--------|
| `Capabilities` | Returns gNMI version `0.10.0`, the OpenConfig modules backing the supported paths, and `JSON` / `JSON_IETF` encodings. |
| `Get` | Returns the supported OpenConfig BGP global and neighbor `state` subset. A request carries at most 16 paths, as `Subscribe` does; more return `INVALID_ARGUMENT`. Paths that select the same data, after joining the prefix, return one notification. A request whose paths would render more than 65,536 leaf updates returns `RESOURCE_EXHAUSTED` before rendering; a full-state all-neighbors path costs ten updates per neighbor, so one such path serves up to 6,553 neighbors. Rendering runs off the async workers, at most four renders at once per listener, shared with `Subscribe`; further renders wait for a slot. |
| `Subscribe` | Supports `ONCE`, `POLL`, `STREAM SAMPLE`, and `STREAM ON_CHANGE` (the last is scoped to the neighbor session-state leaf — see below). Each snapshot, poll, sample tick, and heartbeat renders the paths that select the same data once and has the same 65,536-update bound as `Get`, counted against the roster at that render; an `ON_CHANGE` path costs one update per neighbor. A subscription over the bound gets `RESOURCE_EXHAUSTED` before any update or `sync_response` (`ONCE` as the RPC status); a stream whose roster grows past it ends with `RESOURCE_EXHAUSTED` at the next render instead of skipping ticks, because gNMI has no non-terminal error notification. Larger renders run on the blocking pool and share `Get`'s render slots. A `SAMPLE` path with `suppress_redundant` or `heartbeat_interval` filters its own copy of the shared render, so one such render can transiently hold up to 16 times the bound. Each open stream's outbound queue admits a new render while queued output is below 1 MiB of encoded protobuf bytes and the 16-message channel has space, bounding queued output to just under 1 MiB plus one full render; once queued bytes reach 1 MiB or the channel is full, further `SAMPLE`, `POLL`, and `ON_CHANGE` heartbeat renders pause before rendering and missed periodic ticks coalesce into one fresh render once the client drains. At most 64 `Subscribe` streams are open at once per listener; one opened beyond that fails immediately with `RESOURCE_EXHAUSTED` (`gNMI Subscribe stream limit reached; try again later`). The slot is taken when the handler starts, before the first request frame; a first frame that does not arrive within the same one-minute idle deadline as streamed config transactions fails with `DEADLINE_EXCEEDED` and releases it. A stream frees its slot when it ends or the client disconnects; a drained `ONCE` response releases its slot even while the client still holds the response handle. |
| `Set` | Operator-only. Supports the static-neighbor, peer-group, and dynamic-neighbor-prefix config subsets below through ADR-0076 transactions; unsupported paths return `UNIMPLEMENTED`, malformed values return `INVALID_ARGUMENT`, and transaction precondition failures return `FAILED_PRECONDITION`. Lower-tier callers receive `PERMISSION_DENIED` before the handler runs. |

The gNMI specification does not require a target to refuse these request
options, so the daemon accepts and ignores them:

- `CapabilityRequest.extension`, `GetRequest.extension`, and
  `SubscribeRequest.extension` (including later `POLL` frames). Only
  `SetRequest.extension` is interpreted: the commit-confirmed extension is
  supported and other Set extensions return `UNIMPLEMENTED`.
- `GetRequest.use_models` and `SubscriptionList.use_models`. The daemon serves
  its fixed model set advertised by `Capabilities` and does not filter by the
  requested model list.
- `SubscriptionList.qos`. Responses use the connection's default DSCP marking.
- `SubscriptionList.allow_aggregation`. The daemon never aggregates updates;
  each update carries one leaf.

Neighbor snapshots for `Get`, subscription bootstrap, periodic sampling, and
heartbeat reconciliation use the peer manager's operator-read lane on TLS and
Unix listeners and for dial-out subscriptions. They report the same live
session observations as native neighbor reads and can complete during policy
waits that admit operator reads; they do not pin peers to a common policy
generation. As for `ListNeighbors`, a snapshot admitted at such a wait does
not hold the transaction: its manager-owned fields are captured at admission
(see the [API reference](api.md#neighborservice)). The existing two-second peer-manager budget covers both queue
admission and reply. An unavailable or timed-out snapshot still fails the
request or terminates the subscription with its error; dial-out reconnects.

Each supported container rejects unexpected keys: `global[...]`, `neighbors[...]`,
and `messages[...]` return `INVALID_ARGUMENT` for both `Get` and `Subscribe`
instead of silently ignoring the key. Unsupported model paths still return
`UNIMPLEMENTED`. A `STREAM` subscription accepts only its initial
`SubscriptionList`; any later request ends that RPC with `INVALID_ARGUMENT`,
while a client that only closes its sending side keeps its stream and continues
to receive data until it closes the response side. When a gRPC listener shuts
down or restarts, open `POLL` and `STREAM` subscriptions end with `UNAVAILABLE`
and release their slots.

When a session doesn't answer in time, the native snapshot marks the neighbor
`stale`. Its `session-state`, `established-transitions`, and negotiated
`peer-as` (`external` or `internal`) are unknown. gNMI never reports the
placeholder `Idle` as an outage. An observed `Idle` still reports `IDLE`.

- `Get`, `ONCE`, `POLL`, and the initial `ON_CHANGE` snapshot return
  `UNAVAILABLE` if they need an unknown leaf.
- `SAMPLE` (including its initial snapshot) and `ON_CHANGE` heartbeats skip
  only the unknown leaves. They send neither updates nor deletes for those
  leaves. The stream stays open, and initial sync still completes even if
  every selected leaf is unknown. Sampling resumes when values are known;
  `suppress_redundant` compares against the last known value.

Other neighbors, global state, and the stale neighbor's `neighbor-address`,
`enabled`, `local-as`, numeric `peer-as`, and message counters remain readable.
The same streaming rules apply to dial-out.

### `Set` static-neighbor scope

The first supported config surface is static, numbered BGP neighbors under:

```text
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/config
```

Supported operations:

- `update` / `replace` the leaf values `neighbor-address`, `peer-as`,
  `description`, and `peer-group`.
- `update` / `replace` `.../graceful-restart/config/enabled`,
  `.../graceful-restart/config/restart-time`, and
  `.../graceful-restart/config/stale-routes-time`, mapped to native
  `graceful_restart`, `gr_restart_time`, and `gr_stale_routes_time`.
  `stale-routes-time` accepts whole seconds only; fractional decimal64
  values are rejected, never rounded. `config/helper-only` returns
  `UNIMPLEMENTED` — rustbgpd GR helper behavior is not a per-session knob.
- Create a new static neighbor by setting `peer-as` under a concrete
  `neighbor[neighbor-address=X]` entry. The list key supplies the durable
  `[[neighbors]].address`; if `config/neighbor-address` is also supplied, it
  must match the key.
- Delete a whole static neighbor list entry by deleting
  `.../neighbors/neighbor[neighbor-address=X]`. Per gNMI, deleting a missing
  entry is silently accepted.

Transaction and validation behavior:

- Set payloads are summarized as operation counts only; values are redacted
  before `grpc_authz` audit logging because future OpenConfig config leaves can
  carry credentials.
- `delete`, `replace`, and `update` are prefix-expanded and forwarded in the
  gNMI-specified application order: all deletes, then replaces, then updates.
- `replace` and `update` require `TypedValue`; the deprecated `Value` field is
  rejected with `INVALID_ARGUMENT`.
- non-empty `union_replace` returns `UNIMPLEMENTED` until dedicated support
  ships.
- the standard gNMI commit-confirmed extension is supported for `commit`,
  `confirm`, `cancel`, and `set_rollback_duration` actions. Unsupported
  extension types return `UNIMPLEMENTED`.
- supported changes translate the live runtime config snapshot into candidate
  TOML and call the ADR-0076 transaction controller. There is no parallel commit
  path.
- If either the running or generated candidate references external `.rpol`
  graphs or `[policy.datasets]` snapshots, a supported non-noop Set is rejected
  before mutation: those bytes are outside the transaction token and rollback
  boundary. A true no-op remains a no-op, but with the commit-confirmed extension
  it returns `FAILED_PRECONDITION` if one of these files is not the accepted one.
  Deploy the TOML and external files together and use SIGHUP. (The native transaction API's targeted pure-
  `[[fib_tables]]` exception is not a gNMI Set surface.)
- unsupported config leaves, including `enabled`, `local-as`, auth, timers,
  transport, BFD, AFI-SAFI, policy, route-reflector/client,
  route-server-client, and Add-Path settings, return `UNIMPLEMENTED`.
- IPv6 link-local / BGP unnumbered neighbor Set is deferred because OpenConfig's
  `neighbor-address` key does not carry the interface identity rustbgpd needs to
  identify those peers safely.
- A static neighbor's `peer-group` must exist in the candidate. You can
  create a group and add the static neighbors that use it in one Set; see
  [what one transaction can combine](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction).
  Creating a group and a dynamic range together still fails.

### `Set` peer-group scope

The supported peer-group config surface is under:

```text
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/peer-groups/peer-group[peer-group-name=NAME]
```

Supported operations:

- `update` / `replace` `.../config/peer-group-name`. The value must match the
  `peer-group[peer-group-name=NAME]` key; setting it creates an empty native
  `[peer_groups.NAME]` entry when one does not already exist.
- `update` / `replace` `.../config/auth-password`, mapped to native
  `md5_password`.
- `update` / `replace` `.../config/remove-private-as`, mapped to native
  `remove_private_as`. The bridge accepts rustbgpd's native values
  (`remove`, `all`, `replace`) and common OpenConfig identity spellings such as
  `PRIVATE_AS_REMOVE_ALL`.
- `update` / `replace` `.../timers/config/hold-time`, mapped to native
  `hold_time`.
- `update` / `replace` `.../graceful-restart/config/enabled`,
  `.../graceful-restart/config/restart-time`, and
  `.../graceful-restart/config/stale-routes-time`, mapped to the native
  inherited `graceful_restart`, `gr_restart_time`, and
  `gr_stale_routes_time` group keys, with the same value rules as the
  static-neighbor graceful-restart scope above.
- Delete a whole peer-group list entry by deleting
  `.../peer-groups/peer-group[peer-group-name=NAME]`. Per gNMI, deleting a
  missing entry is silently accepted.

Transaction and validation behavior:

- Peer-group Set changes use the same candidate-TOML transaction path as native
  config changes. Unused peer-group catalog edits commit as catalog-only
  transactions; edits that affect live sessions use ADR-0076's
  peer-group/session reshape executor — static members are reconfigured in
  place, and live dynamic sessions covered by an affected range are
  gracefully reset after persist to re-accept under the committed config
  (ADR-0086).
- The external-policy-input fence above applies even when the requested
  peer-group leaf itself is unrelated to policy; the executor would otherwise
  adopt the whole generated candidate snapshot.
- A Set can leave a live dynamic session on its old policy or session settings
  ([Which dynamic members are reset](reload-matrix.md#which-dynamic-members-are-reset)).
  `SetResponse` has no field for this, so only the daemon log names the session.
- If a candidate peer-group edit would affect a dynamic-neighbor range in a
  way that the transaction model cannot safely reshape (for example a range
  peer-group reassignment), the transaction is rejected by the native planner
  rather than silently drifting.
- OpenConfig peer-group leaves without a native inherited config model remain
  unsupported, including `config/peer-as`, `config/local-as`,
  `config/peer-type`, `config/send-community-type`, and `config/description`.

### `Set` dynamic-neighbor-prefix scope

The supported dynamic-neighbor-prefix surface is under:

```text
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/global/dynamic-neighbor-prefixes/dynamic-neighbor-prefix[prefix=P]
```

Supported operations:

- `update` / `replace` `.../config/prefix`. The value must match the
  `dynamic-neighbor-prefix[prefix=P]` key.
- `update` / `replace` `.../config/peer-group`, referencing an existing native
  peer group. Creating a range with a peer group, or sending the value the range
  already has, works; changing an existing range to a different peer group is
  refused by the transaction planner (see below).
- Delete a whole dynamic-neighbor-prefix list entry by deleting
  `.../dynamic-neighbor-prefix[prefix=P]`. Per gNMI, deleting a missing entry
  is silently accepted.

Transaction and validation behavior:

- OpenConfig dynamic ranges expose `prefix` and `peer-group` only. rustbgpd maps
  an OpenConfig-created range to native `[[dynamic_neighbors]]` with
  `remote_asn = 0` (accept any ASN from the peer's OPEN) and no description.
- Native config validation still applies: `peer-group` must exist, exact
  duplicate effective prefixes are rejected, IPv4/IPv6 prefix lengths are
  bounded, overlapping different-length ranges are allowed, and BFD-enabled
  peer groups are rejected for dynamic ranges.
- Dynamic range changes use the existing `[[dynamic_neighbors]]` full-set
  transaction family. Creating a peer group and dynamic range in the same Set
  is rejected as `mixed transaction families`; create the peer group first, then
  apply the dynamic range.
- Dynamic-neighbor state paths and native-only fields such as range
  `description` or explicit `remote_asn` are not supported by OpenConfig Set.

### `Set` and edits that wait for a restart

If the config file holds a restart-required edit that the daemon accepted on
SIGHUP but does not run yet, a Set applies its operations to both the running
config and the accepted file. The edit stays in the file and still waits for the
restart. This also holds for a confirmed Set that is canceled or times out. If
the operations are not valid against the accepted file, the Set is refused with
`FAILED_PRECONDITION` and nothing changes.

A Set that affects only settings in the file that are not running yet is refused
with `FAILED_PRECONDITION`, and nothing changes. An example is the deletion of a
neighbor that was added with `tcp_mss` and waits for a restart, or of one that a
partly applied reload left only in the file. `rbgp config last-reload` lists
these settings. Edit the file and reload, or restart the daemon first and retry.
If the same Set also changes the running config, both changes are written. A Set
that changes neither the file nor the running config still succeeds.

### `Set` commit-confirmed workflow

The gNMI `Commit` extension maps onto the same ADR-0076 commit-confirmed
controller used by `rbgp config apply --confirm-id`:

- `CommitRequest` starts a confirmed Set. It must include normal Set operations
  and a non-empty `id`; the optional `rollback_duration` maps to the native
  confirm timeout. If omitted, the native default timeout is used.
- `CommitConfirm` confirms a pending transaction. It must carry only the
  extension, with no delete / replace / update operations.
- `CommitCancel` aborts and rolls back a pending transaction. It must also carry
  only the extension.
- `CommitSetRollbackDuration` resets the rollback timer for the pending
  transaction. Its `id` must match the pending transaction, it must include a
  positive whole-second `rollback_duration`, and it overwrites the current timer
  rather than appending time. After a failed automatic rollback it re-arms the
  retry, and status reports the transaction as pending at the new deadline.

Only one confirmed transaction may be pending at a time. While pending, normal
Set mutations return `FAILED_PRECONDITION` until the transaction is confirmed,
canceled, or auto-reverted.

### `STREAM ON_CHANGE` v1 scope

`STREAM ON_CHANGE` covers the
`…/neighbor[neighbor-address=*]/state/session-state` leaf only.
Both the explicit `*` wildcard (the form gnmic and most OpenConfig
collectors emit) and the no-key shorthand `…/neighbor/state/session-state`
lower to "all configured neighbors"; a concrete address is also
accepted.

- **Source.** `Subscribe ON_CHANGE` follows the peer manager's live
  session-event stream and works with the default configuration; no
  extra config section is needed.
- **Initial sync.** The handler emits one OpenConfig leaf `Update`
  per configured peer (including non-Established peers — `IDLE` /
  `CONNECT` / `ACTIVE` / `OPENSENT` / `OPENCONFIRM` / `ESTABLISHED`)
  followed by `sync_response`. With `updates_only`, it emits the sync
  without an initial peer snapshot; later events and heartbeats remain active.
- **Live stream.** The handler emits a `session-state` leaf `Update` for each
  reported transition of the primary session. Pending inbound connections
  do not change this leaf. On promotion, the leaf follows the new primary
  even if it is still waiting for an OPEN or KEEPALIVE. An authoritative
  peer removal emits that exact leaf in `Notification.delete`; the producer
  emits one removal per managed-peer lifecycle, and a later peer add or state
  transition makes the path present again. Exact deletes are idempotent: an
  event racing a due heartbeat may expose the same delete twice.
  A normal stream seeds presence only after its initial Update is accepted by
  the response channel, so removing a peer absent from that baseline is silent.
  An `updates_only` stream deliberately has no baseline: its first post-sync
  peer-removal event is therefore emitted as a delete, as the next observed
  `ON_CHANGE` transition.
- **Heartbeat.** A nonzero per-path `heartbeat_interval` from 1 second through
  1 hour emits the current leaf value on a fixed monotonic cadence anchored
  after initial sync. Co-due paths share one peer snapshot, missed periods are
  skipped without bursts, and live events neither satisfy nor rearm heartbeats.
  A due snapshot deletes only previously delivered leaves covered by those due
  paths that are now absent. A newer live event cancels any overlapping pending
  actor snapshot before delivery; the still-due heartbeat is then rendered
  afresh, preventing stale state from overtaking the event. Presence tracking
  retains no absent tombstones, so a healthy, event-complete wildcard stream
  scales with its delivered/current roster rather than lifetime address churn.
- **Reconnect.** gNMI carries no cursor on reconnect, so a fresh
  subscription gets a fresh initial snapshot — the disconnect
  window is **not** replayed. For a durable record, pair the stream
  with BMP to a collector, Prometheus, or the daemon logs.
- **Unsupported leaves.** Any other path under `ON_CHANGE` returns
  `UNIMPLEMENTED` with a message naming the supported leaf. The
  counter leaves (`messages/*`) and the `enabled` leaf stay
  SAMPLE/POLL-only.
- **Loss.** If the stream falls behind the live session-event broadcast, it
  closes with `DATA_LOSS`. To repair the gap, reconnect without `updates_only`
  and consume a full initial snapshot. A transition dropped before it reaches
  the peer manager (`bgp_session_event_source_dropped_total`) never enters the
  broadcast; a `heartbeat_interval` re-renders current state on its cadence.
- **Mixed-mode subscriptions.** A `SubscriptionList` that mixes
  `SAMPLE` and `ON_CHANGE` subscriptions is rejected with
  `UNIMPLEMENTED` — the current dispatch picks one mode per stream.
  Configure `SAMPLE` and `ON_CHANGE` in separate collector streams (for
  example, two separate `[[inputs.gnmi]]` blocks in Telegraf, each with
  `encoding = "json_ietf"`; rustbgpd rejects Telegraf's default `proto`
  encoding). Under
  `JSON_IETF`, `uint64` counters (`established-transitions`, `messages/*`)
  are encoded as JSON strings per RFC 7951.

Broad subtree requests are bounded; the current surface does not use gNMI
to stream the full route table.

A concrete keyed-neighbor subscription whose successful peer snapshot does not
contain that neighbor emits no update for the cycle; sync still completes and
POLL/STREAM remain live for later appearances. Concrete neighbor `Get` returns
`NOT_FOUND` for an unknown neighbor, except during startup: until the
configured-peer roster is installed it returns retryable `UNAVAILABLE` (see
[native gRPC API reference](api.md#unknown-peers-in-peer-scoped-views)). Peer-snapshot failures
remain `UNAVAILABLE`.

## Dial-out (device-initiated push)

Everything above is dial-in: a collector connects to the daemon. The
`[gnmi_dialout]` config section inverts only the transport direction —
the daemon opens a persistent gRPC connection to each configured
collector and pushes the exact `SubscribeResponse` stream the dial-in
`Subscribe` server would produce for the same subscription (initial
snapshot, `sync_response`, then SAMPLE ticks or ON_CHANGE events; same
supported paths, same ON_CHANGE scope, same validation). This is the
ingestion model large fleets use: devices behind NAT push to a central
sink instead of every collector dialing every device.

The wire contract is `rustbgpd.gnmi_dialout.v1.GnmiDialout/Publish`
(`proto/rustbgpd_dialout.proto`): the device is the gRPC client and
sends `stream gnmi.SubscribeResponse`; the collector's response stream
is reserved for future flow control and may stay silent. This mirrors
the de-facto vendor dial-out shape without impersonating any vendor
namespace; a collector implements one trivially by serving that proto.
The OpenConfig grpc-tunnel model solves the same reachability inversion
at the transport layer and remains a possible future alternative.

For Go, generate bindings without a separate `M` mapping. The proto sets
`go_package` to `github.com/lance0/rustbgpd/proto/rustbgpd/gnmi_dialout/v1`
with package name `gnmidialoutv1`. Java generates separate classes in
`com.rustbgpd.gnmi_dialout.v1`. These options do not change the wire format.

Subscriptions are declared in config (paths + `sample`/`on_change` mode
per target), TLS uses the standard `tls_ca_file`/`tls_cert_file`/
`tls_key_file` path idiom, reconnects use capped exponential backoff,
and connection state, bounded response-queue depth, resync count, and the last
transport-handoff timestamp are exported as `gnmi_dialout_*{target}` metrics.
Full field reference: `docs/reference/configuration.md` `[gnmi_dialout]`;
operational behavior: `docs/reference/operations.md`.

A subscription error, such as exceeding the 65,536-update bound, ends the
stream and triggers a retry. Check the logs even if
`gnmi_dialout_resync_total{target}` stays flat. Only sessions marked connected
before they end count as resyncs. The daemon marks a session connected when
it receives Publish response headers or at the first 250 ms observation tick
after it hands a response to the outbound stream, whichever comes first.
An initial snapshot can fail before either happens.

The first failure logs at `warn`, repeated failures at `debug`. A subscription
error resets the retry delay and warning if the outbound stream received a
response. Other endings also require the session to have lasted longer than
the preceding delay. Otherwise the delay doubles up to the configured cap.

## Supported Paths

All paths hang under the default network instance and BGP protocol:

```text
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp
```

The default network-instance key is `DEFAULT` (`default` is also accepted). The
protocol identifier accepts `BGP`, `openconfig-policy-types:BGP`, or
`oc-pol-types:BGP`. The protocol name must be `BGP`; any other name returns
`NOT_FOUND`.

Supported global state:

```text
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/global/state
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/global/state/as
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/global/state/router-id
```

Supported neighbor state:

```text
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/state
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/state/neighbor-address
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/state/enabled
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/state/peer-as
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/state/local-as
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/state/session-state
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/state/established-transitions
/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=X]/state/messages
```

A scoped IPv6 link-local neighbor is keyed `neighbor-address=fe80::x%ifname`,
the zone form OpenConfig's `inet:ip-address` type allows, and its
`state/neighbor-address` leaf renders the same scoped value. A `Get` or
`Subscribe` path with a bare link-local key is `INVALID_ARGUMENT`, following the
gRPC API's [neighbor selector rule](api.md#scoped-neighbor-identity); numbered
neighbors keep their bare keys. `Set` does not accept link-local neighbors.

`state/peer-as` is the configured AS for a neighbor with a numeric
`remote_asn`. For `remote_asn = "external"` or `"internal"` it is the AS the
session negotiated, and the leaf is absent, never 0, while the session is not
Established: `Get` omits it, and a `SAMPLE` subscription sends no update for
it until the session comes up and an exact delete for it when the session goes
down after delivering it. A stale observation does not trigger or cancel that
delete: `SAMPLE` waits for a known absence.
`state/local-as` is the session's effective local AS: the neighbor or
peer-group `local_asn` override when set, otherwise the global AS.

`state/established-transitions` counts transitions into `Established`. Unlike
the original mapping in [ADR-0070](../adr/0070-gnmi-openconfig-telemetry.md),
the leaf reports the native flap count (transitions out) plus one while the
session is Established. `ON_CHANGE` covers only `session-state`. An interface-only neighbor
is listed once it has learned its peer's address.

## gnmic Examples

Set these once for the examples:

```bash
export RUSTBGPD_GNMI_ADDR=rustbgpd.example.net:50051
export RUSTBGPD_TLS_CA=/etc/rustbgpd/certs/ca.pem
export RUSTBGPD_TLS_CERT=/etc/operator/collector.pem
export RUSTBGPD_TLS_KEY=/etc/operator/collector.key
export RUSTBGPD_TLS_SERVER_NAME=rustbgpd.example.net
export OC_BGP='/network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp'
```

Capabilities:

```bash
gnmic \
  --address "$RUSTBGPD_GNMI_ADDR" \
  --tls-ca "$RUSTBGPD_TLS_CA" \
  --tls-cert "$RUSTBGPD_TLS_CERT" \
  --tls-key "$RUSTBGPD_TLS_KEY" \
  --tls-server-name "$RUSTBGPD_TLS_SERVER_NAME" \
  capabilities
```

Global state:

```bash
gnmic \
  --address "$RUSTBGPD_GNMI_ADDR" \
  --tls-ca "$RUSTBGPD_TLS_CA" \
  --tls-cert "$RUSTBGPD_TLS_CERT" \
  --tls-key "$RUSTBGPD_TLS_KEY" \
  --tls-server-name "$RUSTBGPD_TLS_SERVER_NAME" \
  get \
  --encoding json_ietf \
  --type STATE \
  --path "$OC_BGP/global/state"
```

One neighbor:

```bash
gnmic \
  --address "$RUSTBGPD_GNMI_ADDR" \
  --tls-ca "$RUSTBGPD_TLS_CA" \
  --tls-cert "$RUSTBGPD_TLS_CERT" \
  --tls-key "$RUSTBGPD_TLS_KEY" \
  --tls-server-name "$RUSTBGPD_TLS_SERVER_NAME" \
  get \
  --encoding json_ietf \
  --type STATE \
  --path "$OC_BGP/neighbors/neighbor[neighbor-address=10.0.0.2]/state"
```

Add and delete a static numbered neighbor:

```bash
gnmic \
  --address "$RUSTBGPD_GNMI_ADDR" \
  --tls-ca "$RUSTBGPD_TLS_CA" \
  --tls-cert "$RUSTBGPD_TLS_CERT" \
  --tls-key "$RUSTBGPD_TLS_KEY" \
  --tls-server-name "$RUSTBGPD_TLS_SERVER_NAME" \
  set \
  --update "$OC_BGP/neighbors/neighbor[neighbor-address=10.0.0.3]/config/peer-as:::uint:::65003"

gnmic \
  --address "$RUSTBGPD_GNMI_ADDR" \
  --tls-ca "$RUSTBGPD_TLS_CA" \
  --tls-cert "$RUSTBGPD_TLS_CERT" \
  --tls-key "$RUSTBGPD_TLS_KEY" \
  --tls-server-name "$RUSTBGPD_TLS_SERVER_NAME" \
  set \
  --delete "$OC_BGP/neighbors/neighbor[neighbor-address=10.0.0.3]"
```

Commit-confirmed Set:

```bash
gnmic \
  --address "$RUSTBGPD_GNMI_ADDR" \
  --tls-ca "$RUSTBGPD_TLS_CA" \
  --tls-cert "$RUSTBGPD_TLS_CERT" \
  --tls-key "$RUSTBGPD_TLS_KEY" \
  --tls-server-name "$RUSTBGPD_TLS_SERVER_NAME" \
  set \
  --commit-id deploy-42 \
  --commit-request \
  --rollback-duration 120s \
  --update "$OC_BGP/neighbors/neighbor[neighbor-address=10.0.0.4]/config/peer-as:::uint:::65004"

gnmic \
  --address "$RUSTBGPD_GNMI_ADDR" \
  --tls-ca "$RUSTBGPD_TLS_CA" \
  --tls-cert "$RUSTBGPD_TLS_CERT" \
  --tls-key "$RUSTBGPD_TLS_KEY" \
  --tls-server-name "$RUSTBGPD_TLS_SERVER_NAME" \
  set \
  --commit-id deploy-42 \
  --commit-confirm
```

To abort the pending change before the timeout, use `--commit-cancel` with the
same `--commit-id`.

Sampled stream:

```bash
gnmic \
  --address "$RUSTBGPD_GNMI_ADDR" \
  --tls-ca "$RUSTBGPD_TLS_CA" \
  --tls-cert "$RUSTBGPD_TLS_CERT" \
  --tls-key "$RUSTBGPD_TLS_KEY" \
  --tls-server-name "$RUSTBGPD_TLS_SERVER_NAME" \
  subscribe \
  --encoding json_ietf \
  --mode stream \
  --stream-mode sample \
  --sample-interval 10s \
  --path "$OC_BGP/global/state/router-id"
```

For STREAM/SAMPLE, a zero/missing `--sample-interval` uses the 1-second floor.
Nonzero intervals from 1 second through 1 hour are retained exactly; sub-second
or above-1-hour requests fail with `INVALID_ARGUMENT`. Multiple SAMPLE paths in
one subscription retain their own accepted intervals; co-due neighbor paths
share one peer snapshot, and delayed ticks skip missed periods without bursts.
A removed neighbor drops out of subsequent wildcard samples. Do not keep
merging those samples into a peer inventory and expect a `session-state`
delete: [gNMI](https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md)
makes explicit deletes optional for SAMPLE. Use ON_CHANGE for session-state
deletes or refresh the inventory with `Get`.

STREAM/SAMPLE also supports per-path `suppress_redundant` and
`heartbeat_interval`. Suppression compares the exact rendered `TypedValue` at
each fully resolved leaf path and emits changed, new, or reappearing leaves at
the next sample deadline. A nonzero heartbeat from 1 second through 1 hour
forces all current leaves on its own fixed monotonic cadence; zero disables it.
Missed heartbeat periods are skipped, and coincident sample/heartbeat deadlines
coalesce into one batch and one peer snapshot. With `updates_only`, suppressed
paths are read into the hidden comparison baseline before `sync_response`, but
their initial values are withheld.

Nondefault controls on ONCE/POLL return `INVALID_ARGUMENT`. ON_CHANGE rejects
`suppress_redundant` with `INVALID_ARGUMENT` but accepts the same nonzero
1-second-through-1-hour `heartbeat_interval` bounds as SAMPLE. STREAM/
TARGET_DEFINED remains unsupported.

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| `gnmi.gNMI` is missing on a TCP listener | The listener is plaintext or bearer-token-only. Configure native mTLS with `tls_cert_file`, `tls_key_file`, and `tls_client_ca_file`. |
| `PERMISSION_DENIED` | The method exceeds the listener `max_tier`, the mTLS principal is not mapped in `[security.grpc.roles]`, or the mapped role is below the method tier. |
| `UNIMPLEMENTED` for a path | The path is valid OpenConfig but outside rustbgpd's supported whitelist. This is expected for per-AFI counters, negotiated capabilities, `last-established`, and unsupported subtrees. |
| `INVALID_ARGUMENT` | The path is malformed, puts keys on an unkeyed container such as `global`, `neighbors`, or `messages`, uses unsupported key syntax, or omits required keys such as `network-instance`, `protocol`, or `neighbor-address`. A `STREAM` subscription that sends more than its initial `SubscriptionList` also returns this. |
| `NOT_FOUND` | The requested keyed object does not exist, such as a neighbor address that is not configured. |
| `UNAVAILABLE` | The daemon is starting and the configured-peer roster is not installed yet (retry), the peer snapshot failed, or `Get`, `ONCE`, `POLL`, or the initial `ON_CHANGE` snapshot needs an unknown session value. |
| `Set` returns `UNIMPLEMENTED` | The path or extension is outside the supported Set subset, such as unsupported neighbor leaves, `union_replace`, or a non-Commit extension. |

## Interop Proof

M54 validates this surface with the real `gnmic` client over mTLS, including
Capabilities, Get, Set add/delete, commit-confirmed Set confirm/cancel,
Set denial for an `observer` principal (`sensitive_read` ceiling),
unsupported-path rejection, and Subscribe SAMPLE:

```bash
bash tests/interop/scripts/gen-m54-certs.sh
containerlab deploy -t tests/interop/m54-gnmi-openconfig.clab.yml
bash tests/interop/scripts/test-m54-gnmi-openconfig.sh
containerlab destroy -t tests/interop/m54-gnmi-openconfig.clab.yml --cleanup
```
