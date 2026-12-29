# Go gRPC client example

One read-only program over a rustbgpd Unix socket or TCP listener: it opens an
event watch, pages neighbors, pages filtered best routes, explains the first
match, and then prints events until interrupted. It reopens the watch and
refreshes the snapshot after a stream gap, a disconnect, or a daemon restart.
It is an example, not a package, and is not part of CI.

## Generate the stubs outside the checkout

Start at the checkout root with Go 1.26 or newer and `protoc`,
`protoc-gen-go` and `protoc-gen-go-grpc` on `PATH` (tested with protoc 3.21.12,
`protoc-gen-go` v1.36.12, and `protoc-gen-go-grpc` v1.6.2). The generated
files stay in a temporary module:

```bash
CHECKOUT=$PWD
cd "$(mktemp -d)"
mkdir rustbgpdv1
cp "$CHECKOUT/examples/api-go/main.go" .
go mod init example.com/rustbgpd-client
protoc -I "$CHECKOUT/proto" \
  --go_out=paths=source_relative:rustbgpdv1 \
  --go-grpc_out=paths=source_relative:rustbgpdv1 \
  "$CHECKOUT/proto/rustbgpd.proto"
go get google.golang.org/grpc@v1.86.0 google.golang.org/protobuf@v1.36.12
go build -o api-go .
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

Every RPC in this example is read-only, but rustbgpd's default owner-only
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

## What to copy into a controller

- Reuse one `grpc.ClientConn` per daemon. Set an explicit `context.WithTimeout`
  on every unary call (5 seconds here); never put a deadline on the
  long-lived `WatchEvents` stream. For TCP listeners enable the 30-second
  interval / 20-second timeout HTTP/2 keepalive, both here and in the daemon.
- Match failures by `status.Code(err)`, and for rich refusals by
  `status.Convert(err).Details()`: the detail is `google.rpc.ErrorInfo` with
  `domain = "rustbgpd"` and a stable `reason`. Do not parse the human-readable
  message.
- The example retries `UNAVAILABLE`, `DEADLINE_EXCEEDED` and
  `RESOURCE_EXHAUSTED` on idempotent reads with backoff (four attempts).
  `INVALID_ARGUMENT`, `FAILED_PRECONDITION`, `INTERNAL`, `PERMISSION_DENIED`,
  `UNAUTHENTICATED` and `UNIMPLEMENTED` are final and exit nonzero. Check the
  per-service error answers in the [API reference](../../docs/reference/api.md)
  when a method lists a transient condition for one of those codes; do not
  retry `INTERNAL` or `FAILED_PRECONDITION` blindly.
- Paged listings return an opaque `next_page_token`. Pass it back verbatim;
  after `ABORTED` (`WALK_INVALIDATED`) discard the partial result and restart
  from an empty token. Never synthesize or reuse a token across a different
  scope or filter. `ExplainBestPath` can answer `NOT_FOUND` for a route
  withdrawn after the listing; print it as no matching route rather than an
  error.
- `WatchEvents` is a live stream with no backfill or durable cursor. Open it
  and wait for the response headers (sent after the daemon subscribes to every
  requested source) before reading state. On `BGP_EVENT_TYPE_STREAM_LAGGED`,
  reopen the stream and refresh the snapshot. When the stream ends or returns
  `UNAVAILABLE`, reconnect with backoff and refresh the snapshot; do not treat
  any event as a complete history. Final status codes end the program.
