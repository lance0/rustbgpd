# Go gRPC client example

One read-only program over a rustbgpd Unix socket: paged neighbor listing,
filtered best-route paging, best-path explanation of the first match, and
metrics. It is an example, not a package, and is not part of CI.

## Generate the stubs outside the checkout

Start at the checkout root with Go 1.26 or newer, `protoc`, `protoc-gen-go`
and `protoc-gen-go-grpc` on `PATH`. The generated files stay in a temporary
module:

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

Set `SOCKET` to the absolute path of the daemon's Unix socket. The default
filter is `198.51.100.0/24`.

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

## What to copy into a controller

- Reuse one `grpc.ClientConn` per daemon and set an explicit
  `context.WithTimeout` on every unary call. Keep `insecure.NewCredentials()`
  strictly for local Unix sockets (never remote TCP). For TCP listeners use
  the 30-second interval / 20-second timeout HTTP/2 keepalive, use the mTLS
  certificate and CA files for TLS/mutual TLS, and attach
  `authorization: Bearer <token>` as outgoing metadata when bearer
  authentication is configured. See
  the [API reference](../../docs/reference/api.md) for the listener matrix and error taxonomy.
- Match failures by `status.Code(err)` and, for rich refusals,
  `status.Convert(err).Details()`: the detail is
  `google.rpc.ErrorInfo` with `domain = "rustbgpd"` and a stable `reason`.
  Do not parse the human-readable message.
- Paged listings return an opaque `next_page_token`. Pass it back verbatim and
  restart from an empty token after `ABORTED` (`WALK_INVALIDATED`); never
  synthesize or reuse a token across a different scope or filter.
- A write client must send an owner on leased-routes withdrawal; an owner
  mismatch is `FAILED_PRECONDITION` with `OWNER_MISMATCH`, and an unowned key
  with a named owner is `KEY_UNOWNED`.
