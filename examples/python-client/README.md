# Python gRPC client example

Two worked scripts that drive a running rustbgpd from Python over the native
`rustbgpd.v1` gRPC API.

This is an example, not a package: there is nothing to install beyond the
pinned dependencies in `requirements.txt`, and nothing here is part of the
build.

## When this beats shelling out to `rbgp`

`rbgp -j events watch` already emits NDJSON, so for tailing events on a host
that has the binary, `subprocess.Popen` around `rbgp` is less code than a
hand-rolled gRPC loop. It ends when its stream ends and does not reconnect.
Reach for a Python client when **there is no `rbgp` binary on the host** — a containerized
controller or sidecar that talks mTLS from its own identity, gets typed
protobuf messages instead of parsed JSON, and sets its own per-call deadline
on every RPC. Both scripts here pass an explicit `timeout=` to every call for
exactly that reason.

## Generate the stubs

From the repository root, with `grpcio-tools` installed:

```bash
python -m grpc_tools.protoc -I proto \
  --python_out=examples/python-client --grpc_python_out=examples/python-client \
  proto/rustbgpd.proto
```

The generated `rustbgpd_pb2.py` / `rustbgpd_pb2_grpc.py` are deliberately
**not** committed — a vendored copy goes stale against `proto/rustbgpd.proto`
with nothing to catch it — so `.gitignore` covers them. Regenerate after every
proto change. Run the scripts from this directory so the generated modules are
importable.

VPN and EVPN `prefix_sid.services[].sids[]` preserve the advertised `sid_value`.
Use `sid.HasField("reconstructed_sid")` before reading the optional Function
reconstruction. It is absent for older servers, unavailable or ambiguous label
inputs, and Argument-dependent composition. See the
[Prefix-SID API reference](../../docs/reference/api.md#prefix-sid-inspection-on-vpn-and-evpn-routes)
for the inspection boundary.

For explicit alpha IMET/EAD-per-ES Argument inspection, set
`ExplainEvpnRouteRequest.srv6_argument_companion` to one exact EAD-per-ES
selector (MAX_ET, nonzero ESI; the companion RD may differ). Check
`response.HasField("srv6_argument")` before using the result, and
`response.srv6_argument.HasField("sid")` before reading a candidate SID.
Both routes use the same requested received, committed advertised, or installed
best scope. `association="caller_selected"` does not establish original egress
identity or forwarding; see the
[pair inspection reference](../../docs/reference/api.md#inspect-an-explicit-srv6-argument-pair).

```bash
python -m pip install -r requirements.txt
```

## Deployment shape: mTLS TCP

This is the shape to build against. A TCP listener under the default tier
authorization must authenticate, and mTLS is the recommended default for any
non-loopback gRPC listener. This fragment merges into a complete config; it
omits the required `[global]` keys `asn`, `router_id` and `listen_port`:

```toml
[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
token_file = "/etc/rustbgpd/grpc.token"
tls_cert_file = "/etc/rustbgpd/server.pem"
tls_key_file = "/etc/rustbgpd/server.key"
tls_client_ca_file = "/etc/rustbgpd/client-ca.pem"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"rustbgpd://operator/python-example" = "operator"
```

The daemon derives the principal from the client certificate (a URI SAN with
the `rustbgpd` scheme, then email SAN, then Subject CN) and looks it up in
`[security.grpc.roles]`. A `rustbgpd://` URI SAN keeps the principal string
explicit and greppable.

Native mTLS negotiates TLS 1.3 only, with the `X25519MLKEM768` hybrid
key-exchange group preferred and P-384 as the only classical group; protocol
versions, groups and cipher suites have no configuration overrides. Use grpcio
1.83 or newer, which
[offers the hybrid group by default](https://github.com/grpc/grpc/releases/tag/v1.83.0);
1.83.0 and 1.86.1 connected to this listener. 1.82.3 and 1.80.0 failed with
`SSLV3_ALERT_HANDSHAKE_FAILURE`, and the daemon logged `NoKxGroupsInCommon`.
Other TLS 1.3 clients without ML-KEM support can connect if they offer P-384.
A trusted certificate can complete TLS even without a mapped principal, but
its RPCs then receive `PERMISSION_DENIED` from role authorization.

After staging replacement files, check them on the daemon host as the
service user before SIGHUP or restart. For the packaged service:

```bash
sudo -u rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml
```

Both check modes parse the server certificate, private key, and client CA
bundle and check the cert/key match through startup credential staging,
without binding listeners. This checks the files at that moment; it does not
prove client trust or hostname matching, or cover later file changes.

`connect()` reads credentials once. After renewing the CA, client identity
or token, create a new channel. Daemon reloads leave admitted streams open
but check the current token on each new RPC. In loopback tests with grpcio
1.86.1, RSA and ECDSA identities worked; Ed25519 identities on either end
failed to negotiate. Test the new pair with a fresh channel before cutover.

Rejected TLS handshakes happen before RPC authorization. Monitor
`bgp_grpc_tls_handshake_failures_total{reason}` for certificate rejections and
handshake timeouts; these failures do not increment
`bgp_grpc_authz_decisions_total`. The [operations reference](../../docs/reference/operations.md)
lists the fixed reasons. TLS alert delivery to the client is best effort, so
use the server metric when a client reports only a connection failure.
For example, Python can report `UNAVAILABLE` with `TSI_DATA_CORRUPTED` for
both a missing client certificate and an untrusted issuer. Check the server's
`rejected gRPC mTLS handshake` log: for `missing_certificate`, check that
the client sent its certificate; for `unknown_issuer`, check its chain
against `tls_client_ca_file`. Changing role mappings won't fix either.

For expiry warnings, set `tls_expiry_warning_seconds = 604800` on the daemon's
TCP listener and restart it. The default `0` disables warnings; active
certificate expiry metrics and successful-client leaf metadata logs remain
available. `--check` reports configured warnings with exit 0, while
`--check --strict` returns 1. Successful client-handshake logs describe observed
clients only; the daemon does not maintain a client certificate inventory.
See [native gRPC certificate expiry](../../docs/reference/operations.md#native-grpc-certificate-expiry)
for the active-generation gauges and the limits of supplied bundle minima.

```bash
python explain.py \
  --target rustbgpd.example.net:50051 \
  --tls-ca /etc/controller/server-ca.pem \
  --tls-cert /etc/controller/client.pem \
  --tls-key /etc/controller/client.key \
  --token-file /etc/controller/grpc.token \
  --peer 192.0.2.2 --prefix 198.51.100.0/24
```

```bash
cat >/etc/controller/routes.json <<'EOF'
[
  {"prefix": "198.51.100.0/24", "next_hop": "192.0.2.1"},
  {"prefix": "198.51.100.7/32", "next_hop": "0.0.0.0", "communities": [4294902426]}
]
EOF

python controller.py \
  --target rustbgpd.example.net:50051 \
  --tls-ca /etc/controller/server-ca.pem \
  --tls-cert /etc/controller/client.pem \
  --tls-key /etc/controller/client.key \
  --token-file /etc/controller/grpc.token \
  --owner my-controller \
  --desired /etc/controller/routes.json
```

The bearer token is attached with `grpc.metadata_call_credentials` composed
into the channel credentials via `grpc.composite_channel_credentials`, not as
per-call `metadata=`. The credential then lives on the channel, so no call site
can forget it and no traceback or log line carries it. gRPC only ships call credentials over a
channel with transport security, which is why a token requires TLS (or, on
loopback and Unix sockets, `grpc.local_channel_credentials`).

`controller.py` reuses `add_connection_arguments`, `connect`, and
`parse_prefix` from `explain.py` rather than restating them.

Supply `--tls-cert` and `--tls-key` together with `--tls-ca`; incomplete
combinations and empty credential paths fail before credentials are read or a
channel is created. The daemon's own TLS listener always requires a client
certificate, so `--tls-ca` alone works only with a TLS proxy in front of it.

## Keep routes equal to a desired list

The desired file is a JSON array. Every entry needs `prefix` (CIDR, host bits
are masked) and `next_hop`; the other optional fields are `path_id`, `origin`,
`as_path`, `local_pref`, `med`, `communities`, `extended_communities` and
`large_communities`, matching `AddPathRequest`. A number of the wrong type or
range makes the file invalid. The controller reads the file once on every
reconcile, so editing it changes the next pass without a restart.
An empty array is a valid list that withdraws every owned route; it is refused
unless `--allow-empty` is given. On the first start an invalid, missing or
refused empty file exits nonzero. While the controller is running, an invalid,
half-written, missing or refused empty file keeps the last good list, prints
the reason, continues renewing the lease and reads the file again next pass.

`--owner` is the lease owner for every route this process owns. The controller
adds with `AddLeasedPath`, lists only its own keys with `ListLeasedKeys`,
checks its local routes through `ListReceivedRoutes` with
`neighbor_address = "0.0.0.0"`, deletes only its own keys with `DeletePath`
(`owner` and `allow_missing: true`), and renews with `RenewLease`. Routes from
another owner, or unowned routes, are never listed as this owner's and are
never deleted. Two controllers with different owners and different keys can
run side by side; an add whose key another owner holds fails with
`FAILED_PRECONDITION` / `OWNER_MISMATCH` and is treated as a per-route
refusal. A stopped controller's lease withdraws its routes after
`--lease-seconds` (5-3600, default 60). Keep `--interval` at most one third of
the lease.

On every pass the controller:

1. Reads `ControlService.CheckLiveness.incarnation` before replaying.
2. Lists its leased keys and their generation, and its local owned routes.
   A paged `ABORTED` walk is restarted from an empty token. A walk whose later
   page token is refused with `INVALID_ARGUMENT`, for example after a daemon
   restart between pages, also restarts from an empty token and discards the
   earlier pages; a first-page `INVALID_ARGUMENT` remains final.
3. Applies only the difference: a desired key missing from local routes, with
   different attributes, or held by an expired lease generation is added; an
   owned key not in the desired file is deleted. `--dry-run` prints this plan
   and exits without either mutation or a lease renewal.
4. Renews the lease at the end of the pass, or, on `GENERATION_NOT_LIVE` or
   no live generation, replays the full desired list. A leased add extends the
   deadline to `max(current, now + lease_seconds)`, but deletes, unchanged
   turns and retry waits do not. The controller therefore renews a lease it
   finds at startup at once, and then before any call or wait once one third of
   `--lease-seconds` has passed since the last renewal, also between the pages
   of a listing. One call can block for `--timeout` (default 5 seconds), so
   keep that below half the lease.
5. Signs off the replay with `MarkReplayComplete(owner, incarnation)` once
   per daemon incarnation when every add and delete in the pass succeeded. A
   refused route defers the signal until a later pass applies it. On
   `INCARNATION_MISMATCH`, it reads the new incarnation and replays again.

`UNAVAILABLE` means the RIB did not take an add or delete, so the controller
retries that call with backoff (four attempts) and exits nonzero only on final
errors. A deadline, `INTERNAL`, `CANCELLED` or dropped connection can lose the
answer after a commit. On an add the controller reads the route back and
compares it with the desired attributes and owner; on a delete it reads the key
back and requires its absence. A lost answer that cannot be resolved leaves a
transient failure for the next pass.

A route the daemon refuses (`INVALID_ARGUMENT`, `ALREADY_EXISTS`,
`RESOURCE_EXHAUSTED` for a lease limit, or `FAILED_PRECONDITION` other than the
lease `GENERATION_NOT_LIVE` and `INCARNATION_MISMATCH` cases) does not end the
loop. The controller prints the
route and error, continues with the other routes, counts it in the summary
line as `refused=N`, and retries it only when its desired entry changes or
after `--refused-retry-seconds` (default 300). `--once` returns 1 if any route
was refused. `PERMISSION_DENIED`, `UNAUTHENTICATED`, `UNIMPLEMENTED` and other
final errors still end the program nonzero.

Injected routes are process-local, so a daemon restart loses them. The
controller notices the changed incarnation on every reconnect or timer pass
and replays. To hold a Graceful Restart helper's End-of-RIB while the
controller replays, configure the daemon with the same owner and a window:

```toml
[global]
gr_eor_replay_owners = ["my-controller"]

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
gr_eor_grace_time = 25
```

`MarkReplayComplete` releases only that End-of-RIB grace window, not
selection deferral or other convergence holds. A controller whose owner is not
listed gets `NOT_EXPECTED` and continues; the daemon logs it. Each listed
owner is awaited, so list every replaying controller. Call `--once` for one
pass or `--dry-run` for a plan; the default loop runs until SIGINT/SIGTERM.

The controller opens `WatchEvents` (route category, local peer `0.0.0.0`)
before its first reconcile, waits for `initial_metadata()`, then checks
`is_active()`. Any local route event wakes a reconcile. On
`BGP_EVENT_TYPE_STREAM_LAGGED` it cancels the stream, opens a new watch and
reconciles after the replacement is active; when the stream ends or fails with
`UNAVAILABLE` it reconnects with backoff and does the same. Events are hints,
not a durable cursor, so the timer pass covers missed events too; if the watch
cannot open, the timer pass keeps reconciling and renewing the lease. Listings
use a page size of 200. There is no bulk add RPC: each changed key costs one
unary call, paced by `--mutations-per-second` (default 20; 0 is unlimited).

On SIGINT or SIGTERM the controller cancels the watch and stops without
withdrawing: the lease keeps the routes until the next controller start adopts
them or the lease expires, so a service restart does not withdraw routes. With
`--withdraw-on-exit` it instead deletes its owned keys with
`allow_missing: true`, logs the count and exits 0; if the daemon is unreachable
it logs that the lease will expire instead. Choose `--lease-seconds` longer
than a controller restart, and keep `--interval` at most one third of it.
`--once` applies one pass and leaves the routes in place on exit;
`--dry-run` mutates nothing.

The [GoBGP gRPC client migration guide](../../docs/how-to/migrate-gobgp-grpc-clients.md)
explains the same contract for other clients and the daemon's
[injection reference](../../docs/reference/api.md#injectionservice).

After installing the dependencies and generating the stubs, run the connection
checks from this directory with `python -m unittest -v test_connect`. The
end-to-end Docker proof is
`tests/interop/scripts/test_controller_example.py` and runs against a daemon
built from the tree and FRR 10.7.1.

## The UDS trap

Both scripts also accept a `unix:///var/lib/rustbgpd/grpc.sock` target. With
the daemon's default owner-only listener, a same-user client needs no
credentials at all. That result is misleading, and it is the single easiest
way to ship a controller that has never been authorization-tested.

Under tier enforcement an owner-only UDS socket — no group or world mode bits,
which is the default `0o600`, including the implicit default listener — with
no configured `principal` authorizes its clients as the reserved implicit
`local-operator` principal **at operator tier**, with no
`[security.grpc.roles]` entry required and none consulted. Without a
`token_file`, audit records label this permissions-only path
`authn = "uds_owner"`. A configured `token_file` requires its bearer token in
addition to filesystem access and reports `authn = "bearer_token"`; the
listener's principal and role ceiling stay the same. An explicit UDS principal
without a token reports `authn = "uds"`.

Keep mode `0o600` for ordinary local access. Deliberately shared sockets still
require an explicit `principal` plus a matching role entry: every client
admitted by filesystem permissions receives that listener-wide role. A bearer
token is optional and does not provide per-user roles.

The socket path must be absolute and contain no symlinks or `..` components.
The daemon validates its ancestors and requires an effective-UID-owned
immediate parent with no group/world write bits, so a socket directly in
`/tmp` is rejected — use a private daemon-owned directory beneath it. Missing
parents are created with mode `0700`, so deliberate group access also needs a
pre-created, group-searchable parent with the intended socket group. See
[Unix socket path integrity](../../docs/reference/security.md#unix-socket-path-integrity)
and the [setgid parent recipe](../../docs/reference/configuration.md#globaltelemetrygrpc_uds)
for the complete path rules and shared-access setup.

So a script run against that default local socket exercises the full gRPC surface,
including every `operator_only` RPC, and proves nothing about whether the
identity it will use in production is allowed to call them. Test the
authorization tiers on the listener you will actually deploy against. See the
"Current gaps" section of
[`docs/reference/security.md`](../../docs/reference/security.md) for the full
statement.

One further Unix-socket detail: gRPC defaults the HTTP/2 `:authority` header
to the socket path, which the daemon's HTTP/2 stack rejects as malformed. Both
scripts set `grpc.default_authority` for `unix:` targets; any valid host token
works, since it is never used for routing on a Unix socket.

## Watch events from Python

`stream.initial_metadata()` waits for the response headers of `WatchEvents`,
but returns `()` without an exception if the daemon is unreachable or refuses
the call. Check the stream before you read the state again or reset the
reconnect delay:

```python
stream = events.WatchEvents(request)
stream.initial_metadata()
if not stream.is_active():
    raise ConnectionError(f"{stream.code()}: {stream.details()}")
```

When the daemon stops, the loop over the stream ends without an exception or
with `UNAVAILABLE`. Reconnect in both cases.

## Authorization tiers

`docs/reference/grpc-method-inventory.json` is the machine-readable tier
source, generated from `crates/api/src/authz.rs`. Roles cap the tier a
principal may reach: Observer stops at `sensitive_read`, Automation at
`mutating`, Operator covers the whole surface.

| Script | RPCs | Tier | Minimum role |
|---|---|---|---|
| `explain.py` | `RibService.ExplainAdvertisedRoute` | `sensitive_read` | Observer |
| `controller.py` | `ControlService.CheckLiveness` | `read` | Observer |
| `controller.py` | `RibService.ListReceivedRoutes`, `EventService.WatchEvents` | `sensitive_read` | Observer |
| `controller.py` | `InjectionService.ListLeasedKeys`, `InjectionService.ListInjectionLeases` | `sensitive_read` | Observer |
| `controller.py` | `InjectionService.AddLeasedPath`, `InjectionService.DeletePath`, `InjectionService.RenewLease`, `InjectionService.MarkReplayComplete` | `operator_only` | Operator |

Route injection is `operator_only`, not `mutating`, so `controller.py` needs an
Operator principal. Split the two halves across two principals if listing and
event polling should not carry injection rights.

## Stability

The RPCs in `explain.py` and `controller.py`'s reconciliation path that appear
in `stable_method_sets` in
[`docs/reference/v1-stable-surface.json`](../../docs/reference/v1-stable-surface.json)
are hash-pinned through that inventory; a rename in their message graphs fails
`scripts/check-v1-stable-surface.py` before it can silently break them.
`ControlService.CheckLiveness` and `InjectionService.MarkReplayComplete` are
outside the narrow v1 contract and are used only for restart detection and the
replay hold; older daemons return `UNIMPLEMENTED` for them, which the
controller treats as a final error.
