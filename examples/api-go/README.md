# Go gRPC client examples

Two programs over a rustbgpd Unix socket or TCP listener. `main.go` is a
read-only client: it opens an event watch, pages neighbors, pages filtered
best routes, explains the first match, and then prints events until
interrupted. It reopens the watch and refreshes the snapshot after a stream
gap, a disconnect, or a daemon restart. `controller/main.go` is a controller
that writes: it adds one leased blackhole route and one guarded FlowSpec rule,
renews their leases, reads back after a lost reply, replays after a restart,
and removes its entries on Ctrl-C. Both are examples, not a package, and are
not part of CI.

## Generate the stubs outside the checkout

Start at the checkout root with Go 1.26 or newer and `protoc`,
`protoc-gen-go` and `protoc-gen-go-grpc` on `PATH` (tested with protoc 3.21.12,
`protoc-gen-go` v1.36.12, and `protoc-gen-go-grpc` v1.6.2). The generated
files stay in a temporary module:

```bash
CHECKOUT=$PWD
cd "$(mktemp -d)"
mkdir rustbgpdv1 controller
cp "$CHECKOUT/examples/api-go/main.go" .
cp "$CHECKOUT/examples/api-go/controller/main.go" controller/
cp "$CHECKOUT/examples/api-go/controller/main_test.go" controller/
go mod init example.com/rustbgpd-client
protoc -I "$CHECKOUT/proto" \
  --go_out=paths=source_relative:rustbgpdv1 \
  --go-grpc_out=paths=source_relative:rustbgpdv1 \
  "$CHECKOUT/proto/rustbgpd.proto"
go get google.golang.org/grpc@v1.86.0 google.golang.org/protobuf@v1.36.12
go build -o api-go .
go build -o controller-bin ./controller
go test ./controller
```

For releases before v0.90.4, the schema lacks `go_package`. Add both
`--go_opt=Mrustbgpd.proto=example.com/rustbgpd-client/rustbgpdv1` and
`--go-grpc_opt=Mrustbgpd.proto=example.com/rustbgpd-client/rustbgpdv1`.

## Run

From the same temporary directory, set `SOCKET` to the absolute path of the
daemon's Unix socket. The default filter is `198.51.100.0/24`. It prints the
snapshot and then follows route events until interrupted with Ctrl-C.

```bash
./api-go --socket "$SOCKET"
./api-go --socket "$SOCKET" --filter 203.0.113.0/24
```

### Controller (writes)

Use a lab daemon with operator access. The controller adds
`198.51.100.7/32` with community `65535:666` under the lease owner
`go-controller-example`, and `203.0.113.7/32` with `traffic_rate` 0 as a
guarded FlowSpec rule. The lease lasts 20 seconds and each mutation window
lasts 30 seconds. It exits nonzero on final errors and logs what it is doing
until Ctrl-C or SIGTERM.

Run only one writer per owner. On Linux it locks
`$XDG_CONFIG_HOME/rustbgpd-go-controller/owner-<owner>` (by default under
`~/.config`) and saves the last reserved revision there before sending an add.
Keep that directory across restarts. The lock does not coordinate writers
on different hosts or under different accounts.

```bash
./controller-bin --socket "$SOCKET"
./controller-bin --socket "$SOCKET" --owner my-controller
```

For a loopback TCP listener with a bearer token, the controller accepts only
`localhost` or a loopback address and requires `--token-file`; it deliberately
has no TLS flags. Use `main.go` for the mTLS shape.

```bash
./controller-bin --target 127.0.0.1:50051 \
  --token-file /etc/controller/grpc.token
```

### Read-only client (`main.go`)

Every RPC in `main.go` is read-only, but rustbgpd's default owner-only
Unix socket (`mode = 0o600` without an explicit `principal`) authenticates
local callers as operator-tier `local-operator`. Use that socket only when
operator-level local trust is acceptable; for a least-privilege read-only
client, connect to a dedicated listener capped at `max_tier = "sensitive_read"`
with an `observer` principal.

For TCP with a client certificate, a bearer token, or both:

```bash
./api-go --target rustbgpd.example.net:50051 \
  --tls-ca /etc/controller/server-ca.pem \
  --tls-cert /etc/controller/client.pem \
  --tls-key /etc/controller/client.key \
  --token-file /etc/controller/grpc.token
```

Always give `--tls-ca` with a remote daemon. Without it the connection is
plaintext, so the client then refuses `--token-file` unless the target is
`localhost` or a loopback address.

The bearer token is read once and attached as `authorization: Bearer <token>`
outgoing metadata on every unary call and on the watch stream. With
`--tls-ca`, the transport uses TLS 1.3 with the given CA and, when supplied,
the client certificate and key; `--tls-cert` and `--tls-key` must be supplied
together. The example sets the 30-second / 20-second HTTP/2 keepalive on the
channel. See the [API reference](../../docs/reference/api.md) for the listener
matrix.

## What the controller example shows

- Each lease has its own loop. Every pass has a five-second deadline and
  starts by reading local received routes (`0.0.0.0`). After `ABORTED` the
  walk starts over. Missing entries are added again after a daemon restart.
- If an add or renewal reply is lost, the next pass reads back before
  retrying. Even `UNAVAILABLE` can mean the connection broke after commit.
- Renew at one third of `lease_remaining_ms`, measured from before the read
  or renewal. Get a fresh mutation window for every guarded add or renewal.
- Ctrl-C and SIGTERM stop both loops. The controller tries both withdrawals
  with separate deadlines. A failed withdrawal leaves the lease to expire.
  An in-flight add can still commit after shutdown.

## What to copy into a controller

- Reuse one `grpc.ClientConn` per daemon. Set an explicit `context.WithTimeout`
  on every unary call (5 seconds here); never put a deadline on the
  long-lived `WatchEvents` stream. For TCP listeners enable the 30-second
  interval / 20-second timeout HTTP/2 keepalive, both here and in the daemon.
- Match failures by `status.Code(err)`, and for rich refusals by
  `status.Convert(err).Details()`: the detail is `google.rpc.ErrorInfo` with
  `domain = "rustbgpd"` and a stable `reason`. Do not parse the human-readable
  message.
- The read-only client retries `UNAVAILABLE`, `DEADLINE_EXCEEDED` and
  `RESOURCE_EXHAUSTED` on idempotent reads with backoff (four attempts).
  Except for the page tokens below, `INVALID_ARGUMENT`, `FAILED_PRECONDITION`,
  `INTERNAL`, `PERMISSION_DENIED`,
  `UNAUTHENTICATED` and `UNIMPLEMENTED` are final and exit nonzero. Check the
  per-service error answers in the [API reference](../../docs/reference/api.md)
  when a method lists a transient condition for one of those codes; do not
  retry `INTERNAL` or `FAILED_PRECONDITION` blindly.
- Paged listings return an opaque `next_page_token`. Pass it back verbatim;
  after `ABORTED` (`WALK_INVALIDATED`) discard the partial result and restart
  from an empty token. Do the same for `INVALID_ARGUMENT` on a continuation
  after a daemon restart, but not on the first page.
  Never synthesize or reuse a token across a different
  scope or filter. `ExplainBestPath` can answer `NOT_FOUND` for a route
  withdrawn after the listing; print it as no matching route rather than an
  error.
- A guarded rule's key and revision are separate facts: read the rule's
  `admission_revision` and delete at that revision. To change the payload,
  add the replacement with a new revision. Never reuse a revision, even
  after expiry. `ListLeasedKeys`
  for a guarded owner takes the `guarded:<owner>` name and returns each rule's
  revision.
- `WatchEvents` is a live stream with no backfill or durable cursor. Open it
  and wait for the response headers (sent after the daemon subscribes to every
  requested source) before reading state. On `BGP_EVENT_TYPE_STREAM_LAGGED`,
  reopen the stream and refresh the snapshot. When the stream ends or returns
  `UNAVAILABLE`, reconnect with backoff and refresh the snapshot; do not treat
  any event as a complete history. Final status codes end the program.
