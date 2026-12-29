# TypeScript gRPC client example

One read-only program over a rustbgpd Unix socket: paged neighbor listing,
filtered best-route paging, best-path explanation of the first match, and
metrics. It is an example, not a package, and is not part of CI.

## Generate the stubs outside the checkout

Run this from the rustbgpd checkout root. It copies `main.ts` and generates
the TypeScript types in a temporary directory, so no generated file enters the
repository:

```bash
checkout=$PWD
work=$(mktemp -d)
cd "$work"
cp "$checkout/examples/api-ts/main.ts" .
mkdir -p gen
npm init -y
npm pkg set type=module
npm install @bufbuild/protobuf@2.17.0 @connectrpc/connect@2.4.2 @connectrpc/connect-node@2.4.2
npm install --save-dev @bufbuild/protoc-gen-es@2.17.0 @types/node@24.19.5 tsx@4.23.16 typescript@7.1.2
PATH="$PWD/node_modules/.bin:$PATH" protoc -I "$checkout/proto" -I /usr/include \
  --es_out=gen --es_opt=target=ts "$checkout/proto/rustbgpd.proto"
npx tsc --strict --noEmit --target ES2022 --module NodeNext \
  --moduleResolution NodeNext --skipLibCheck --types node main.ts
```

The `-I /usr/include` entry supplies `google/protobuf/field_mask.proto` on
Linux. Keep the `@bufbuild/protoc-gen-es` and `@bufbuild/protobuf` versions
aligned: the generated code imports runtime helpers from the matching major
version.

## Run

Set `SOCKET` to the absolute path of the daemon's Unix socket. The default
filter is `198.51.100.0/24`.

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

## What to copy into a controller

- Reuse one transport per daemon and set an explicit `timeoutMs` on every
  unary call. Keep `baseUrl: "http://localhost"` with `nodeOptions.path`
  strictly for local Unix sockets (never plaintext remote TCP). For TCP
  listeners use `https://`, pass the CA, client certificate and key in
  `nodeOptions` for TLS/mutual TLS, keep the 30-second interval / 20-second
  timeout HTTP/2 keepalive, and add an interceptor that sets
  `authorization: Bearer <token>` when bearer authentication is configured.
  See the [API reference](../../docs/reference/api.md) for listener and error details.
- Keep `uint64` and `fixed64` values such as lease generations as `bigint`.
  Convert them to decimal strings for JSON, not to `number`.
- Match failures by `ConnectError.code` and, for rich refusals,
  `error.details` / `error.findDetails(...)`: the detail is
  `google.rpc.ErrorInfo` with `domain = "rustbgpd"` and a stable `reason`.
  Do not parse the human-readable message.
- Paged listings return an opaque `next_page_token`. Pass it back verbatim
  and restart from an empty token after `ABORTED` (`WALK_INVALIDATED`); never
  synthesize or reuse a token across a different scope or filter.
- A write client must send an owner on leased-routes withdrawal; an owner
  mismatch is `FAILED_PRECONDITION` with `OWNER_MISMATCH`, and an unowned key
  with a named owner is `KEY_UNOWNED`.
