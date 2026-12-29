# Envoy mTLS Frontend for rustbgpd

This example shows an Envoy-fronted remote-management posture for rustbgpd:

- keep rustbgpd itself on loopback (or a local Unix domain socket when your
  deployment exposes one)
- terminate mutual TLS in Envoy
- expose only Envoy's frontend port to remote operators

rustbgpd also supports native gRPC mTLS on its TCP listener
(`tls_cert_file`, `tls_key_file`, and `tls_client_ca_file`). Use that direct
path when one daemon can own certificate validation itself. Keep this Envoy
pattern when you want a shared proxy layer, central certificate rotation,
extra HTTP/2 controls, or one frontend policy for multiple local daemons.

The included [`envoy.yaml`](envoy.yaml) proxies gRPC over HTTP/2 from
`0.0.0.0:50052` to a local rustbgpd backend on `/var/lib/rustbgpd/grpc.sock`.

## Backend rustbgpd config

Keep the daemon on a local-only listener. No extra gRPC config is
required if you keep the default UDS. These are fragments to merge into a
complete config; they omit the required `[global]` keys `asn`, `router_id`
and `listen_port`:

```toml
[global]
runtime_state_dir = "/var/lib/rustbgpd"

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
```

A loopback TCP backend is also possible, but it must carry its own
credential: `security.grpc.enforcement = "tier"` is the only enforcement
mode, and an unauthenticated TCP listener is rejected at config load. Use a
bearer token (Envoy then has to inject the header itself):

```toml
[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
token_file = "/etc/rustbgpd/grpc.token"
principal = "envoy-frontend"

[security.grpc.roles]
"envoy-frontend" = "operator"
```

## Certificate layout

The example expects these files on the Envoy host:

- `/etc/envoy/certs/ca.crt`
- `/etc/envoy/certs/server.crt`
- `/etc/envoy/certs/server.key`

This sample enforces TLS 1.3, advertises HTTP/2 (`h2`) over ALPN, configures
the `X25519MLKEM768` and `P-384` key-exchange groups to match `rbgp` and native
rustbgpd mTLS (Envoy's default `X25519`/`P-256` list rejects `rbgp` with
`NO_SHARED_GROUP`), and uses static TLS files. Older Envoy builds that do not
recognize `X25519MLKEM768` can keep `P-384` alone.
Replace the complete set, then restart Envoy. Replacing the files alone
leaves even new connections on the old certificate. A daemon SIGHUP cannot
refresh the proxy's credentials. Monitor these files separately from the
daemon's native TLS expiry gauges.

Remote operators need a client certificate and key signed by the same CA. The
client call below runs on the operator host with the CA certificate and the
operator certificate and key installed under `/etc/controller/`.

## Running Envoy

```bash
envoy -c examples/envoy-mtls/envoy.yaml
```

Envoy must be able to open the backend socket. The default UDS is created with
mode `0o600` owned by the daemon user, so run Envoy as that user (or as root);
any other identity gets `EACCES` on connect.

Keep the socket parent owned by the daemon user, with read/write/search access
for that user and no group/world write bits. Current source rejects insecure
parents and ancestor symlinks at gRPC startup; a shared container volume must
meet the same ownership rules. Use a private child directory under `/tmp`,
not a socket directly in `/tmp`. See
[Unix socket path integrity](../../docs/reference/security.md#unix-socket-path-integrity).

## Example client calls

Run either command on the operator host. Replace `envoy.example.net` with the
name of the Envoy host; it must match a name in the server certificate.

With `rbgp`:

```bash
rbgp \
  --tls-ca /etc/controller/ca.crt \
  --tls-cert /etc/controller/client.crt \
  --tls-key /etc/controller/client.key \
  -s https://envoy.example.net:50052 \
  health
```

With `grpcurl` from a rustbgpd checkout:

```bash
grpcurl \
  -cacert /etc/controller/ca.crt \
  -cert /etc/controller/client.crt \
  -key /etc/controller/client.key \
  -import-path . \
  -proto proto/rustbgpd.proto \
  envoy.example.net:50052 \
  rustbgpd.v1.ControlService/GetHealth
```

## Operational notes

- **Every client Envoy admits becomes `local-operator` at operator tier.** The
  default UDS is owner-only, so the daemon authorizes its clients by filesystem
  ownership; the client certificate identity stops at Envoy and never reaches
  the authorization layer. mTLS is an admission gate here, not per-client RBAC
  — a monitoring-only certificate gets full mutating control. A daemon has at
  most one UDS listener and one TCP listener, so tier separation needs two
  different listeners: either cap the Envoy-facing UDS with an explicit
  `[global.telemetry.grpc_uds] max_tier` and do mutating work over a separate
  authenticated loopback TCP listener (`token_file` + `principal`, mapped in
  `[security.grpc.roles]`), or use the native mTLS TCP listener, which derives
  a per-certificate principal that `[security.grpc.roles]` maps to `observer` /
  `automation` / `operator`.
- Firewall the exposed Envoy listener to known management hosts even when mTLS
  is enabled.
- Prefer a dedicated management VLAN/interface instead of `0.0.0.0` where
  possible.
- This example intentionally leaves TLS termination outside rustbgpd itself.
  Native in-daemon mTLS is available for deployments that do not need a proxy.
