# TypeScript gRPC client example

One read-only program over a rustbgpd Unix socket or TCP listener: it opens an
event watch, pages neighbors, pages filtered best routes, explains the first
match, and then prints events until interrupted. It reopens the watch and
refreshes the snapshot after a stream gap, a disconnect, or a daemon restart.
It is an example, not a package, and is not part of CI.

## Generate the stubs outside the checkout

Run this from the rustbgpd checkout root. It copies `main.ts` and generates
the TypeScript types in a temporary directory, so no generated file enters the
repository:

```bash
checkout=$PWD
work=$(mktemp -d)
cd "$work"
cp "$checkout/examples/api-ts/main.ts" "$checkout/examples/api-ts/paging.test.ts" .
mkdir -p gen
npm init -y
npm pkg set type=module
npm install @bufbuild/protobuf@2.17.0 @connectrpc/connect@2.4.2 @connectrpc/connect-node@2.4.2
npm install --save-dev @bufbuild/protoc-gen-es@2.17.0 @types/node@24.19.5 tsx@4.23.16 typescript@7.1.2
PATH="$PWD/node_modules/.bin:$PATH" protoc -I "$checkout/proto" -I /usr/include \
  --es_out=gen --es_opt=target=ts "$checkout/proto/rustbgpd.proto"
npx tsc --strict --noEmit --target ES2022 --module NodeNext \
  --moduleResolution NodeNext --skipLibCheck --types node main.ts paging.test.ts
node --import tsx --test paging.test.ts
```

The `-I /usr/include` entry supplies `google/protobuf/field_mask.proto` on
Linux. Keep `@bufbuild/protoc-gen-es` and `@bufbuild/protobuf` at the same
version: the generated code imports runtime helpers that may be newer than an
older minor release.

## Run

From the same temporary directory, set `SOCKET` to the absolute path of the
daemon's Unix socket. The default filter is `198.51.100.0/24`. It prints the
snapshot and then follows route events until interrupted with Ctrl-C.

```bash
npx tsx main.ts --socket "$SOCKET"
npx tsx main.ts --socket "$SOCKET" --filter 203.0.113.0/24
```

Every RPC in this example is read-only, but rustbgpd's default owner-only
Unix socket (`mode = 0o600` without an explicit `principal`) authenticates
local callers as operator-tier `local-operator`. Use that socket only when
operator-level local trust is acceptable; for a least-privilege read-only
client, connect to a dedicated listener capped at `max_tier = "sensitive_read"`
with an `observer` principal.

For TCP with a client certificate, a bearer token, or both:

```bash
npx tsx main.ts --target rustbgpd.example.net:50051 \
  --tls-ca /etc/controller/server-ca.pem \
  --tls-cert /etc/controller/client.pem \
  --tls-key /etc/controller/client.key \
  --token-file /etc/controller/grpc.token
```

Always give `--tls-ca` with a remote daemon. Without it the connection is
plaintext, so the client then refuses `--token-file` unless the target is
`localhost` or a loopback address.

The bearer interceptor sets `authorization: Bearer <token>` on every request,
including the watch stream. With `--tls-ca`, the transport uses an `https://`
base URL and passes `ca`, `cert` and `key` in `nodeOptions`; an `http://` base
URL ignores TLS node options. `--tls-cert` and `--tls-key` must be supplied
together. See the [API reference](../../docs/reference/api.md) for listener
and error details.

## What to copy into a controller

- Reuse one transport per daemon. Set `timeoutMs` on every unary call (5
  seconds here); never set a deadline or `defaultTimeoutMs` on the long-lived
  `WatchEvents` stream. For TCP listeners keep the 30-second interval /
  20-second timeout HTTP/2 keepalive.
- Keep `uint64` and `fixed64` values such as lease generations as `bigint`.
  Convert them to decimal strings for JSON, not to `number`.
- Match failures by `ConnectError.code` and, for rich refusals,
  `error.details` / `error.findDetails(...)`: the detail is
  `google.rpc.ErrorInfo` with `domain = "rustbgpd"` and a stable `reason`.
  Do not parse the human-readable message.
- The example retries `UNAVAILABLE`, `DEADLINE_EXCEEDED` and
  `RESOURCE_EXHAUSTED` on idempotent reads with backoff (four attempts).
  Except for page tokens below, `INVALID_ARGUMENT` is final.
  `FAILED_PRECONDITION`, `INTERNAL`, `PERMISSION_DENIED`,
  `UNAUTHENTICATED` and `UNIMPLEMENTED` are final and exit nonzero. Check the
  per-service error answers in the [API reference](../../docs/reference/api.md)
  when a method lists a transient condition for one of those codes; do not
  retry `INTERNAL` or `FAILED_PRECONDITION` blindly.
- Paged listings return an opaque `next_page_token`. Pass it back verbatim;
  after `ABORTED` (`WALK_INVALIDATED`) discard the partial result and restart
  from an empty token. Do the same on `INVALID_ARGUMENT` if you sent the
  previous page's nonempty token with unchanged filters. A daemon restart
  invalidates old tokens. On page one, fix the request instead.
  `ExplainBestPath` can answer `NOT_FOUND` for a route
  withdrawn after the listing; print it as no matching route rather than an
  error.
- `WatchEvents` is a live stream with no backfill or durable cursor. Start the
  call and wait for its response headers (sent after the daemon subscribes to
  every requested source) before reading state. On
  `BgpEventType.STREAM_LAGGED`, reopen the stream and refresh the snapshot.
  When the stream ends or returns `UNAVAILABLE`, reconnect with backoff and
  refresh the snapshot; do not treat any event as a complete history. Final
  status codes end the program.
