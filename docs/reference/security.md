# Security Posture

> **Document class: REFERENCE.**

Protect rustbgpd's privileged management API.

> For the end-to-end install + lifecycle walkthrough (systemd setup,
> Docker, containerlab quick-start), see [`deployment.md`](../how-to/deployment.md).

rustbgpd exposes a privileged gRPC management API for peer lifecycle, route
injection, soft reset, MRT triggers, and daemon shutdown. Treat that surface as
part of your management plane, not as a general-purpose service endpoint.

Today the daemon defaults to a Unix domain socket at
`/var/lib/rustbgpd/grpc.sock`. That local-only default is the safe baseline.
If you enable TCP gRPC access, you are responsible for putting network and
transport controls in front of it.

## Recommended deployment tiers

### Same-host administration

Preferred posture:

- Use the default Unix domain socket (UDS) for local-only access.
  Filesystem permissions give the OS a concrete user/group boundary that
  loopback TCP does not.
- If you need TCP for local tooling or container networking, configure
  `[global.telemetry.grpc_tcp]` on `127.0.0.1:50051` and access it locally via
  `rbgp`, `grpcurl`, or SSH. A TCP listener needs either `token_file` with a
  `principal`, or native mTLS, even on loopback; the daemon refuses a config
  with an unauthenticated one.
- Bearer-token auth is optional on a UDS listener (`token_file`), and
  same-host UDS access is still the preferred local posture.
- For occasional remote administration, tunnel to the local listener or socket
  rather than exposing raw management TCP on a routed interface.

### Unix socket path integrity

UDS startup fails if the socket's immediate parent is not owned by the
daemon's effective UID or has group/world write bits. That directory must also
allow the daemon read/write/search access for locking and socket creation.
Missing parents are created owner-only. The configured path must be absolute,
end in a filename with no trailing slash or final `.`, contain no `..`, and
traverse no symlinks, including ancestor symlinks such as `/var/run` on
systems where it points to `/run`.

Each ancestor must be owned by root or the daemon's effective UID. Group/world
write is allowed on an ancestor only when it is sticky and the next path
component is root- or daemon-owned. This permits root-owned `/tmp` followed by
a private daemon-owned directory, but rejects `/tmp/grpc.sock` and writable
non-sticky ancestors that would let another UID replace the socket's subtree.
Root, the daemon UID, and privileged mount-namespace administrators remain
trusted; use a local filesystem that enforces Linux permissions and sticky
directory semantics.

On Linux, `rustbgpd --check` checks the path and the directories that already
exist, and exits 1 for an invalid path or an unsafe type or mode. A directory
owned by another user, or one it cannot inspect, only prints a note, because
`--check` can run under a different account than the daemon.

Binding, permission changes, stale-socket removal, and cleanup stay relative
to pinned directory or inode descriptors. Linux creates the socket with no
permissions wider than the configured mode, including before its final chmod.
An existing socket is removed only after a nonblocking probe establishes
connection refusal; live or uncertain sockets are retained. A directory lock
serializes cooperating starts through bind and listen, so another daemon's
startup interval cannot be mistaken for a stale socket. Secure binding needs
`/proc/self/fd`; see the [UDS configuration](configuration.md#globaltelemetrygrpc_uds)
for pathname limits.

Keep mode `0o600` for ordinary local administration. Deliberately sharing a
socket requires an explicit principal and role mapping, but does not require
a bearer token: every client admitted by filesystem permissions receives that
listener-wide role. Optional bearer authentication is an additional check;
it does not introduce per-UID roles. Auto-created parents are `0700`, so
deliberate group sharing also needs a pre-created group-searchable parent
without group write and the correct socket group. A setgid parent can supply
that group; see the [UDS configuration example](configuration.md#globaltelemetrygrpc_uds).

### Remote administration

Preferred posture:

- Configure native mTLS on the daemon's gRPC TCP listener. Set
  `tls_cert_file`, `tls_key_file`, and `tls_client_ca_file` on
  `[global.telemetry.grpc_tcp]` — all three are required together; a
  partial config is rejected at `Config::load`. The daemon presents
  the server certificate, requires every client to present a
  certificate signed by `tls_client_ca_file`, and rejects unverified
  clients at the TLS layer before any gRPC handler runs. There is
  no "TLS-without-mTLS" half-mode by design. Set `tls_client_crl_file` to
  check revocation below the first trust anchor. Every certificate in
  `tls_client_ca_file` is an anchor, including an intermediate CA. Listing
  an anchor in a CRL does not revoke it. Remove it from the trust bundle
  and reload. To check an intermediate against the root's CRL, trust the
  root alone and have clients present the intermediate (see
  [client certificate revocation](configuration.md#grpc-client-certificate-revocation)).
  Config loading checks file
  readability and PEM framing. After staging replacement files at the
  configured paths, check them as the service user before SIGHUP or restart:
  `sudo -u rustbgpd rustbgpd --check --strict /etc/rustbgpd/config.toml`
  for the packaged service. Running as root checks against root's group and
  can flag a correct `0640 root:rustbgpd` key. Both `--check`
  modes also run startup credential staging, parsing the certificates,
  private key, and client CA bundle and checking the cert/key match without
  binding listeners. This validates the files at check time; it does not prove
  client trust or hostname matching, or cover subsequent file changes.
  A positive `tls_expiry_warning_seconds` adds expiry warnings from the same
  staged bytes; the default `0` disables those warnings.
- <a id="grpc-tls-protocol-and-key-exchange"></a>Native mTLS negotiates **TLS 1.3 only** and offers two key-exchange groups,
  in this order: the post-quantum hybrid `X25519MLKEM768`, then `secp384r1`
  (P-384). Plain X25519 and P-256 key exchange are not offered. There is no
  configuration setting for the protocol version, the groups, or the cipher
  suites (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
  `TLS_CHACHA20_POLY1305_SHA256`).
  - The listener prefers the post-quantum hybrid whenever the client supports
    it. A client that sends an `X25519MLKEM768` key share — including one that
    also sends a P-384 share, as the default rustls 0.23.49 client does —
    negotiates it without a retry. The retry happens only when the first
    ClientHello has no hybrid key share: a client that lists the hybrid but
    sends only a P-384 share is moved to it with one HelloRetryRequest. A
    P-384-only client negotiates P-384 without a retry.
  - A TLS 1.3 client that sends an X25519 or P-256 share and also lists P-384
    is moved to P-384 with one HelloRetryRequest. Clients without ML-KEM
    support take this path: Go programs built with Go 1.23 or earlier,
    OpenSSL 3.0, and rustls with the ring provider. In a check against this
    listener, gnmic 0.46.0 (Go 1.25) and Python grpcio 1.86.0 negotiated
    `X25519MLKEM768`; grpcurl 1.9.3 built with Go 1.22 and OpenSSL 3.0.13
    negotiated P-384.
  - A client that supports neither group, or only TLS 1.2, fails the
    handshake with a `handshake_failure` or `protocol_version` alert. The
    daemon logs the refusal (`NoKxGroupsInCommon`) and counts it in
    `bgp_grpc_tls_handshake_failures_total{reason="tls_error"}`. Python clients
    need grpcio 1.83 or newer: 1.82.3 and 1.80.0 offer neither group by default.
  - The `grpc_tls_client_certificate` log event carries the negotiated
    `key_exchange_group` of each accepted connection, so a log search shows
    which clients still use P-384.
- **Certificate key types.** Use ECDSA P-384 for broad client compatibility.
  Choose ML-DSA-65 when every client and proxy supports it. Native gRPC
  mTLS accepts ML-DSA-44, ML-DSA-65 and ML-DSA-87 for the CA, server and
  client. ECDSA P-256, P-384 and P-521, and Ed25519 still work.
  The TLS library also accepts RSA keys from 2048 to 8192 bits. The automated
  mTLS test uses 2048-bit RSA for the CA, server and client; larger RSA keys
  are not tested. Negotiating a hybrid key exchange does not imply support for
  ML-DSA signatures.

  With OpenSSL 3.5, generate a server key and send the signing request to
  your CA. Replace `router.example` with the name clients verify.

  ```sh
  umask 077
  openssl genpkey -algorithm ML-DSA-65 -out server.key
  openssl req -new -key server.key -subj /CN=router.example \
    -addext subjectAltName=DNS:router.example -out server.csr
  ```

  These checks used rustbgpd 0.90.4 and OpenSSL 3.5.9 certificates with
  the same key type throughout each chain. All checks passed with P-384.

  | Client or frontend | ML-DSA-65 result |
  |---|---|
  | `rbgp` 0.90.4 | `health` succeeded over native mTLS. |
  | grpcurl 1.9.3 (Go 1.22.2) | Could not parse the client private key. |
  | gNMIc 0.46.0 (Go 1.25.10) | Could not parse the client private key. |
  | Python grpcio 1.86.0 | Rejected the client private key before the handshake. |
  | [Envoy frontend](../../examples/envoy-mtls/) 1.36.3 | Could not load the server certificate chain at startup. |

  [NIST deprecated P-256 and Ed25519 on December 30, 2026](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition)
  and recommends migrating now. Its [transition schedule](https://csrc.nist.gov/projects/crypto-transitions/timelines)
  disallows new signatures with those curves after December 31, 2027.
  Verification of earlier signatures remains a legacy use. NIST schedules
  deprecation of P-384, larger curves and RSA after December 31, 2028
  and plans to generally disallow quantum-vulnerable public-key algorithms
  after December 31, 2032. These dates do not change what rustbgpd accepts.
- Signatures, certificate verification, both key-exchange groups and the
  cipher suites come from rustls with its aws-lc-rs provider, the default
  rustls crypto stack: one BoringSSL-derived C and assembly codebase for the
  whole workspace, built with a plain C compiler on the supported targets.
- <a id="issue-certificates-with-openssl"></a>**Certificates from your own CA.** Every certificate must be X.509
  version 3, which means that it has extensions. OpenSSL 3.0 writes version 1
  when `openssl x509 -req` is given none, and drops the ones in the request
  without `-copy_extensions copy`. The daemon and `rbgp` then refuse the file
  with `is not X.509 version 3`. This works with OpenSSL 3.0 and 3.5:

  ```sh
  umask 077
  # A CA of your own. Keep ca.key offline.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc \
    -keyout ca.key -out ca.crt -days 3650 -subj "/CN=rustbgpd management CA" \
    -addext keyUsage=critical,keyCertSign,cRLSign

  # The daemon. Name every DNS name and address that clients connect to.
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc \
    -keyout server.key -out server.csr -subj "/CN=router.example" \
    -addext subjectAltName=DNS:router.example,IP:192.0.2.1 \
    -addext extendedKeyUsage=serverAuth
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -days 365 \
    -copy_extensions copy -out server.crt

  # One per client. The URI is the name for [security.grpc.roles].
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc \
    -keyout operator.key -out operator.csr -subj "/CN=operator" \
    -addext subjectAltName=URI:rustbgpd:operator \
    -addext extendedKeyUsage=clientAuth
  openssl x509 -req -in operator.csr -CA ca.crt -CAkey ca.key -days 365 \
    -copy_extensions copy -out operator.crt

  openssl x509 -in operator.crt -noout -text | grep Version   # Version: 3 (0x2)
  ```

  Give the daemon `server.crt`, `server.key` and, as `tls_client_ca_file`,
  `ca.crt`; give the client `ca.crt`, `operator.crt` and `operator.key`. With
  this `umask` only the user who ran the commands can read the files: make the
  three files of the daemon readable by its user. Map the name to a role with
  `"rustbgpd:operator" = "operator"` under `[security.grpc.roles]`.
- Connect with `rbgp` using an explicit CA and client identity. The server-name
  override verifies the certificate's DNS name when connecting by IP; it does
  not disable verification. The equivalent `grpcurl` invocation is shown below:

  ```bash
  rbgp -s https://192.0.2.1:50051 --tls-server-name router.example \
    --tls-ca ca.pem --tls-cert operator.pem --tls-key operator.key health
  grpcurl -cacert ca.pem -cert operator.pem -key operator.key \
    -servername router.example -import-path . -proto proto/rustbgpd.proto \
    192.0.2.1:50051 rustbgpd.v1.ControlService/GetHealth
  ```

  `rbgp` requires `--tls-ca`, `--tls-cert`, and `--tls-key` for HTTPS and does
  not load system trust roots. The client certificate's principal must also
  be authorized by
  `[security.grpc.roles]`. See the [CLI connection guide](../../crates/cli/README.md#connection-and-authentication)
  for the matching environment variables and optional bearer authentication.
- For multi-host fan-out, off-host TLS termination, or richer
  authorization fan-out, an Envoy / nginx mTLS sidecar in front of
  the daemon is still a valid pattern; see
  [`examples/envoy-mtls/`](../../examples/envoy-mtls) for a reference
  config. The native path is the default recommendation; the proxy
  path is the multi-tenant / multi-host fallback.
- If you need to expose monitoring directly, prefer a dedicated
  `max_tier = "sensitive_read"` listener over exposing the mutating control
  surface. Such a listener, and observer or automation principals, cannot
  run `rbgp config diff` or `config plan`: those RPCs are `operator_only`
  because they compare caller-supplied TOML with the live config, so a
  changed/unchanged verdict on `md5_password` or `tcp_ao.key` would confirm
  a guessed secret.
- Listener `max_tier` is a listener-level boundary; per-client RBAC is layered on top
  via the ADR-0064 per-method tiers (`read`, `sensitive_read`, `mutating`,
  `operator_only`) cataloged in `docs/reference/grpc-method-inventory.md` and
  `crates/api/src/authz.rs`. The runtime emits `grpc_authz` decision logs and
  `bgp_grpc_authz_decisions_total`; listener `max_tier` caps are enforced, and
  `security.grpc.enforcement = "tier"` (the default since v0.24.0 and the only
  accepted mode since v0.63.0) enforces per-principal role ceilings.
  `docs/adr/0064-grpc-authorization.md` records the
  tier model and which of its slices remain open.
- `[security.grpc.roles]` and listener `principal` labels can be staged now so
  audit records use stable operator-controlled identities on bearer-token TCP
  and UDS listeners. Native mTLS listeners derive audit principals from the
  client certificate (`rustbgpd:` URI SAN, then email SAN, then Subject CN).
  The three roles are fixed. `automation` can change and reset neighbors;
  `rbgp gshut`, route injection and config transactions need `operator`. The
  method inventory lists every method's tier.
  A name longer than 256 bytes or with control characters is skipped, never
  logged, and the next name in that order is used; a certificate with no usable
  name becomes `mtls-unresolved`, which no role can be mapped to. Issue client
  certificates in which every one of these names identifies the same client.
  Roles authorize or deny calls by method tier unconditionally: the former
  Legacy migration mode (roles as audit context only) was removed in v0.63.0;
  v0.65 accepts only `tier` in the typed schema, and the retired value gets
  the ordinary unknown-value load error.
  A trusted client certificate can complete TLS even when its principal has
  no role mapping; each RPC then receives `PERMISSION_DENIED`. The
  handshake-time rejection described in the historical
  [ADR-0064 role-mapping decision](../adr/0064-grpc-authorization.md) does not
  describe this per-request authorization boundary.
- Listener `max_tier` caps are enforced now and should be used to bound remote
  TCP listeners to the smallest required method tier. On a listener capped
  below `mutating`, every mutating handler also refuses the call itself, as a
  second check behind the tier layer. `max_tier = "read"` admits only
  `ControlService/CheckLiveness`; monitoring clients need `sensitive_read`.
  The former `access_mode` key was removed: replace `access_mode =
  "read_only"` with `max_tier` set to the stricter of `"sensitive_read"` and
  any existing `max_tier`, and delete `access_mode = "read_write"`.
- gRPC `grpc_authz` audit records are result-aware for forwarded calls and use
  bounded result labels such as `handler_ok`, `handler_invalid_argument`, and
  `listener_tier_denied`. A mutating handler records its target in
  `request_summary` before validation, for example `peer=192.0.2.10 enabled=true`.
  Values are cut at 128 characters. Authentication, authorization and startup
  refusals leave the summary empty because the handler never reads the request.
  A decode failure or early cancellation can also leave it empty. Use `result`,
  not an empty summary, to identify a denial.
  Free text, such as a shutdown reason, is never logged there.
  Credential-bearing request summaries are masked:
  `DiffRuntimeConfigRequest.candidate_toml`,
  `PlanConfigTransactionRequest.candidate_toml`, and
  `ApplyConfigTransactionRequest.candidate_toml` are never logged verbatim, and
  streamed planning and apply log only bounded frame/byte counts and outcome — never
  candidate bytes, SHA-256, plan token, path, or spool name — and
  `SetPeerGroup` records only MD5 state (`set_redacted`, `preserve`, or
  `clear`) rather than secret material. TCP-AO keys embedded in candidate TOML
  are covered by the same `candidate_toml=<redacted>` summary; transaction
  apply comments are recorded only as present/absent.
- Peer-group read RPCs redact `md5_password` rather than echoing stored
  secret material; they expose only the non-secret `md5_password_set`
  presence flag. The write path preserves an omitted redacted MD5 value by
  default. `md5_password_set=false` creates a new group without a password;
  on an existing group, any change to `md5_password`, `ttl_security`, or
  `ttl_security_hops` returns `FAILED_PRECONDITION`, even when the group has
  no password yet. Edit the configuration file and send SIGHUP (or restart)
  to change these fields.
  Treat the
  remaining peer-group template, policy, and topology data as sensitive
  operational metadata.
- Restrict the exposed listener to a management VLAN/interface or a small set
  of management hosts.
- Even with mTLS in place, treat the API as privileged. Read-only RPCs still
  reveal peer topology, route state, and policy results.

> **Listener shape is restart-required; credential bytes rotate live.** SIGHUP
> atomically reloads token and mTLS material behind unchanged configured paths.
> Existing TLS connections and admitted streams continue; new TLS connections
> and new bearer-authenticated RPCs use the new generation. Path, listener,
> auth-mode, principal, role, and access changes still require restart.

Client processes have their own copies. Start a new `rbgp` command or
restart the MCP server, GoBGP bridge or Birdwatcher adapter after replacing
its token or TLS files. Reconnecting an existing channel does not reread
those files. `rbgp` reports a refused client certificate as a TLS error, but
the alert does not always reach the client. For the exact cause, check the
daemon's `rejected gRPC mTLS handshake` and `timed out gRPC mTLS handshake`
logs and `bgp_grpc_tls_handshake_failures_total{reason}`.

### Direct TCP on a non-loopback address

This is the least-preferred posture.

When `[global.telemetry.grpc_tcp]` is configured on a non-loopback address (for
example `0.0.0.0:50051`), the entire gRPC surface becomes reachable on that
interface.
That includes privileged RPCs such as:

- `Shutdown`
- `PrepareRestart`
- `AddNeighbor` / `DeleteNeighbor`
- `EnableNeighbor` / `DisableNeighbor` / `ResetNeighbor`
- `SoftResetIn`
- `RefreshOutbound`
- `ReplayOutbound`
- `AddPath` / `DeletePath`
- `AddFlowSpec` / `DeleteFlowSpec`
- `AddEvpnRoute` / `DeleteEvpnRoute`
- `TriggerMrtDump`

The daemon logs a warning at startup when a gRPC TCP listener is bound to a
non-loopback address, and the warning for a bearer-token listener says that the
transport is not encrypted. An unauthenticated TCP listener is refused at config
load on any address. Use a bearer-token listener on a non-loopback address only
on a deliberately isolated management network, and prefer native mTLS.

## Firewall guidance

If you do expose the management API on TCP, firewall it to known management
hosts. Examples below assume the daemon or proxy is listening on `:50051`.
Adjust the port if your proxy terminates on a different frontend port.

### `iptables`

```bash
# Allow only the management subnet to reach gRPC.
iptables -A INPUT -p tcp -s 198.51.100.0/24 --dport 50051 -j ACCEPT
iptables -A INPUT -p tcp --dport 50051 -j DROP
```

### `nftables`

```nft
table inet filter {
  chain input {
    type filter hook input priority 0;

    tcp dport 50051 ip saddr 198.51.100.0/24 accept
    tcp dport 50051 drop
  }
}
```

These examples are intentionally minimal. Fold them into your existing
stateful-policy baseline rather than pasting them in isolation.

## Metrics and probe endpoint

The telemetry HTTP endpoint is read-only and unauthenticated. `/metrics`
exposes operational detail, `/readyz` exposes only core actor readiness,
`/dp-readyz` (when enabled) exposes dataplane readiness, and `/livez` exposes
only process liveness. Apply the same loopback-vs-management-network
discipline to `prometheus_addr` that you apply to gRPC.

## Looking glass adapter

The external `examples/birdwatcher-adapter` binary serves a Birdwatcher-shaped read-only
surface over the daemon's gRPC API. Its 15 registered HTTP routes disclose:

- Daemon identity and health through `GET /status`.
- Peer and table identities: `GET /protocols/bgp`, `GET /protocol/{id}`, and
  `GET /symbols`.
- Received and advertised route views through `GET /routes/protocol/{id}` and
  `GET /routes/export/{id}`, plus the global received-candidate table with
  Loc-RIB winner attribution through `GET /routes/table/{table}` and every
  live session's retained rejects through `GET /routes/table/{table}/filtered`.
- Exact-prefix or most-specific-covering route candidates through
  `GET /route/{prefix}/protocol/{id}`, `GET /route/{prefix}/export/{id}`, and
  `GET /route/{prefix}/table/{table}`.
- The literal-peer received-route view through `GET /routes/peer/{peer}`.
- Retained rejects, large-community-selected routes, and export-withholding
  reasons through `GET /routes/filtered/{id}`,
  `GET /routes/lc-zwild/protocol/{id}/{x}/{y}`, and
  `GET /routes/noexport/{id}`.

**Disclosure surface.** Beyond neighbor state, received routes, and peer
addresses, the adapter's `/routes/filtered/{id}` endpoint serves
rejected announcements from `PolicyService.ListRejectedRoutes`: each
retained rejection's prefix, next hop, AS path, communities, RPKI/ASPA
validation state, and the policy rejection reason (canonical reason token,
human-readable detail string, and a synthesized reject-reason large
community). `/protocols/bgp` carries real per-neighbor filtered counts.
`/routes/noexport/{id}` additionally serves a prefix-granular view of returned
Loc-RIB best-route candidates not represented in that peer's Adj-RIB-Out, with
the export gate that stopped each candidate (split horizon, reflection rules,
family, LLGR, ORF, RT membership, or export policy — including the deciding
policy term's detail line). Any advertised path suppresses the whole prefix,
duplicate candidates collapse per prefix, and cross-snapshot churn can omit a
candidate if dry-run explanation says it would now advertise. The view is
sourced from `RibService.ListBestRoutes`, `ListAdvertisedRoutes`, and
`ExplainAdvertisedRoute`. The adapter's HTTP listener is unauthenticated and
has no TLS; it binds `127.0.0.1:8080` by default and listens elsewhere only if
you pass `--listen` / `BIRDWATCHER_ADAPTER_LISTEN`. Its optional gRPC bearer
token authenticates the adapter to rustbgpd, not HTTP clients. Anyone who can
reach it can enumerate daemon and peer identities, route candidates, policy
rejects, and export-withholding reasons — treat that as looking-glass data you
are choosing to publish.

Mitigations, in preference order:

- Keep the loopback default, or bind the adapter to a management network,
  and put an authenticating reverse proxy in front of it before any wider
  exposure — the same network-level discipline as Prometheus.
- Do not expect a listener tier cap to help here. `ListRejectedRoutes` and
  the noexport view's backing RPCs (`ListBestRoutes`,
  `ListAdvertisedRoutes`, `ExplainAdvertisedRoute`) are all
  `sensitive_read`-tier methods — the same tier the adapter's other reads
  need — so no `max_tier` value denies the filtered and noexport views while
  leaving the rest of the adapter working. `max_tier = "read"` denies every
  RPC this adapter uses. That tier serves only `CheckLiveness`, which the
  adapter does not call (see
  [`grpc-method-inventory.md`](grpc-method-inventory.md)); even `GetHealth`
  is `sensitive_read`. A dedicated listener is still worth having, but for
  the network isolation and separate credentials, not for tier filtering.
- Disable retention daemon-side with `[policy.reject_retention]
  enabled = false`: the reject store is never populated, so the filtered view
  and the `{daemon ASN}:1101` rejection-pair behavior of
  `/routes/lc-zwild/protocol/{id}/{x}/{y}` are served empty as a configuration
  fact. This does not disable the adapter's other route, ordinary
  large-community wildcard, or identity disclosures.

## TCP MD5 and GTSM

Per-neighbor TCP MD5 authentication (RFC 2385) and GTSM / TTL security
(RFC 5082) are supported on Linux via `md5_password`, `ttl_security`, and the
optional distance bound `ttl_security_hops`.
These protect BGP transport sessions, not the gRPC management surface.
After MD5 material crosses the protobuf or parsed-configuration boundary,
internal API, peer-manager, and transport owners use a redacting wrapper whose
independent clones zeroize their own allocation on drop. The temporary Linux
`tcp_md5sig` record also scrubs its 80-byte key buffer and key length after
every `setsockopt` attempt, including errors and unwinding. This narrows
runtime retention; it does not erase separately owned parser/config/protobuf
strings, compiler-created copies, or the key copied into the kernel.

## TCP-AO

TCP-AO (RFC 5925) is the intended successor to TCP MD5. It needs mainline
Linux 6.7 or newer, or a downstream kernel with TCP-AO backported, built with
`CONFIG_TCP_AO=y`; the `TCP_AO_*` socket options entered mainline in 6.7.
rustbgpd has an internal Linux socket primitive and capability probe for
TCP-AO (ADR-0062),
plus static-neighbor and direct dynamic-range `tcp_ao` TOML
parsing/validation and startup runtime installation. A selector may configure
an ordered keyring of one to 256 MKTs; the legacy singleton table remains
compatible. Outbound active-open sockets install the selected key before
`connect()` and then install every remaining key. The passive BGP listener
installs every configured peer key before `listen()`. Listener key-install
failures abort startup rather than running a partially protected listener;
active-open key-install failures fail the connection attempt and retry later
without falling back to unauthenticated TCP.
After successor selection and observation-gated predecessor deprecation,
SIGHUP can delete deprecated MKTs that are neither Current nor RNext across the
listener, queued accepted children, and every protected primary/pending
session. The immutable generation preserves owner identity, survivor order,
key definitions, and the selected MKT; any ambiguous partial session mutation
discards the whole changed cohort. Removing a protected neighbor/owner,
editing/reordering keys, or deleting a selected or non-deprecated MKT remains
restart-gated.
Static-neighbor protected interop is validated by M43 against BIRD 3.3.3:
matching keys establish and import a route, a nonpreferred successor is added
with SIGHUP, a later generation selects it and deprecates both predecessors,
and a final generation deletes the deprecated MKTs without flapping the session
while the route remains present at every sample from a 100 ms polling oracle.
The sole survivor remains Current/RNext and carries authenticated post-delete
traffic. A mismatched preferred key then withdraws the route and does not
re-establish within the fail-closed window. The hosted
`kernel-dataplane` workflow includes M43, and the current hosted runner
advertises `CONFIG_TCP_AO=y` and runs the topology. The workflow keeps a
warning-only skip guard for future runner kernels without TCP-AO support.
The [2026-10-05 comparator refresh](../receipts.md#interop-labs--pr-gated-interopyml)
records the exact hosted BIRD 3.3.3 validation revision.
Dynamic prefix MKTs are installed before `listen()` without setting the
listener-wide `ao_required` bit. Protected accepted sockets are discarded
unless `TCP_AO_INFO` and `TCP_AO_GET_KEYS` confirm valid selection state, clean
authentication counters, and the complete configured keyring. Kernel-returned
MKT material is compared only inside zeroizing transport-local buffers and is
never logged or exported. Protected-owner CRUD and key edits/reordering remain
restart-gated. Neighbor API/CLI queries refresh read-only TCP-AO KeyIDs,
redacted MKT inventory, and cumulative verification counters from the live
connected socket without exposing key material. Ordered keyrings are
supported. Static exact owners take precedence over dynamic longest-prefix
matches; accepted sockets must expose the owned union of all covering protected
selectors, while current and RNext selection must belong to the resolved owner.
If a child completed before an add-only listener flip, only the exact
immediately previous inventory may be reconciled forward; arbitrary subsets,
partial successor inventories, and older generations remain fail-closed.
The hosted queued-child receipt uses a dynamic `127.0.0.0/24` owner and proves
its successor is reconciled onto the accepted child with logical owner metadata,
unchanged Current/RNext, and authenticated traffic. Transport-owned TCP-AO key
and TCP-MD5 password allocations are redacted and zeroized when each runtime
clone is replaced or dropped. This does not claim erasure of the TOML parser,
configuration snapshots, API messages, kernel MKTs, allocator copies, or other
process memory outside the transport-owned allocations.
Overlapping TCP-AO owners require directionally disjoint SendID and RecvID sets;
TCP-AO/plaintext and TCP-AO/MD5 overlaps are rejected. Config validation and
transport binding enforce the same 4,096-MKT inspection ceiling independently
for each listener address family, preventing a valid configuration from
exceeding the fail-closed inspection path. SIGHUP can append a globally
preflighted non-preferred successor generation without changing Current/RNext;
a later immutable generation can select that installed successor and deprecate
its predecessor after authenticated peer use is observed across the affected
session cohort; a still-later generation can delete deprecated MKTs that are
neither Current nor RNext. Key edits/reordering, selected or non-deprecated-key
deletion, and protected-owner CRUD remain restart-gated. Prometheus exposure of
additional per-socket inspection remains deferred.

## Shutdown warm-checkpoint confidentiality

The optional shutdown warm checkpoint contains post-import-policy Adj-RIB-In
routing data, peer identity, and digests of the effective configuration and
resolved import policies. Treat `<runtime_state_dir>/warm-bundle-v1` as
sensitive control-plane state: keep `runtime_state_dir` on local trusted
storage, owned by the daemon account, and do not expose or back it up as a
public MRT feed.

Publication is descriptor-relative beneath an owner-verified directory that is
not group/world-writable. Bundle files are owner-only, symlink traversal is
rejected, content is size-bounded and hashed, and `manifest.json` is the atomic
commit point. A descriptor-relative post-commit sweep removes only canonical
superseded snapshot names and recognizable atomic temporary names; it preserves
the manifest's exact current snapshot and ignores unknown entries. Cleanup
continues past entry-local unlink failures in deterministic filename order.
Startup runs the same bounded cleanup, but deletes nothing unless the manifest
is absent or structurally valid and byte-stable through the deletion guard.
Cleanup failure is logged without invalidating the committed generation or
disabling later shutdown publication. Startup does not load the checkpoint, so
a stale or tampered bundle cannot currently inject, select, install, or
advertise a route. The GR
marker carries only an opaque checkpoint generation plus restart-deadline clock
metadata. Marker v3 includes the kernel boot ID and time-namespace
device/inode/offset, which can fingerprint a host or container clock domain;
keep it under the same owner-private `runtime_state_dir` protections. It never
contains key material, routes, or configuration. Checkpoint publication
failure retains a generationless restart marker, while unavailable clock
metadata degrades to a complete wall-only marker rather than publishing a
partial clock identity.

The daemon refuses to start unless `runtime_state_dir` is a real directory
owned by the daemon user and not group- or world-writable, reached only
through directories owned by root or the daemon user that no other user can
write (sticky shared directories such as `/tmp` excepted). Daemon-owned files
beneath it are published by renaming a fresh owner-only file into place, so a
symlink at a state-file path is replaced rather than followed. The general FIB
receipt `fib-owned.json`, which selects the kernel routes the daemon may
replace or delete, is read only when it is a regular file owned by the daemon
user and not group- or world-writable.

<a id="config-directory"></a>The directory of the config file needs the same care: whoever can write there
can replace the config that the daemon loads at the next start or reload. If
the daemon saves changes, the directory should belong to the daemon's user and
not be group- or world-writable; `chmod go-w` is usually enough. A confirmed
change (`--confirm-id`) is refused otherwise, because its rollback record lies
there. Direct changes are still saved, so that existing setups keep working,
and the daemon warns at startup. A directory that the daemon cannot write, for
example one owned by root with mode `0755`, is fine too: then changes come only
from the file and a reload.

Use a separate `runtime_state_dir` for every concurrently running daemon.
The directory is single-writer state for the marker, checkpoint, FIB receipt,
and Unix socket; owner-only permissions do not make cross-process sharing safe.

`StreamPlanConfigTransaction` and `StreamApplyConfigTransaction` use
`<runtime_state_dir>/stream-plan-v1` only
through the already pinned runtime-state directory descriptor. The child is
owner-only (`0700`); each exclusive, no-follow temporary file is regular and
owner-only (`0600`). The daemon unlinks it immediately after open and syncs
the directory before accepting candidate bytes, so those bytes never survive
at a pathname. A crash before the sync can leave an empty owner-only stub.
An unlink or directory sync failure rejects that request before ingress. The RPC is
disabled when its authority is unavailable and admits one active stream
process-wide. Both methods are `operator_only`. If busy, one nonpreemptive
operator Plan or Apply may wait under its original 30-minute deadline; a second
waiter fails with `RESOURCE_EXHAUSTED`. This bounded waiter is not a general
queue.
Listeners without mTLS/bearer or owner-only UDS authentication are rejected
before admission or storage access. A client disconnect after handoff cannot release the admission slot or
candidate before the existing planner replies or the original 30-minute
deadline expires. Streamed Apply shares that admission slot and storage,
requires operator authorization, and consumes a plan token only after the
runtime token, candidate digest, length, and Apply metadata match. Once
consumed, its detached guardian retains the existing apply future and admission
ownership through settlement even if the client disconnects or its response
deadline expires.
The shared 256-entry token store protects operator-issued bindings: lower-role
issuance evicts only the oldest lower-role binding, while operator issuance
prefers a lower-role victim and otherwise evicts the oldest operator binding.
Exact binding consumption is role-agnostic.

## Recorded config history confidentiality

Both v2 and v4 JSON history payloads, ignored retained TOML, the commit-confirm v3 raw prior, and
retired v1/v2 `commit-confirm-journal.json` contain normalized TOML with
credentials/keys. Config-adjacent `<config>.unconfirmed-*` boot-revert backups
use the resolved config target's name, including for a terminal launch symlink,
and also hold the full saved config, including inline secrets. Operator callers
retain their exemption. The accepted target remains authoritative if
the launch symlink is retargeted or removed. A missing or replaced physical
accepted target refuses confined source reads until a reload (SIGHUP) or another
accepted generation re-accepts the file; a candidate that names no `.rpol` or
dataset file reads no source and is not refused. The daemon keeps open
descriptors for the eight most recently replaced config files in each
protected file history. An accepted SIGHUP carries that history forward.
This is not a process-wide limit of eight descriptors: an older snapshot
still in use can hold its own files open. A restart clears the history.
A hardlink to one of the
protected replaced files stays refused after a publish.
A confined candidate load that reads a source inventories the accepted target
directory once, with a limit of 4096 total entries (including dot entries) and
one overflow probe. The inventory needs read permission on that directory only;
ancestors need search permission, and backups are identified without being
opened. An unavailable, unsafe, or oversized directory refuses the load. A
directory change during the load, such as a concurrent config save, returns
`UNAVAILABLE`, and a retry can succeed.
Each source read rechecks the accepted file and parent identity, including when
an ancestor directory is replaced, without repeating the backup inventory.
Candidate-source confinement below `operator_only` refuses these backups, their
hardlink aliases, and hardlinks to the running config or its credential files.
Redacted history/status output does not
make these files safe to publish. The
fixed `commit-confirm-v3-metadata.json` and config-adjacent
`commit-confirm-locator.json` contain no raw TOML but remain confidential
because they carry paths, digests, provenance, and file identities. All pending
files are owner-only (`0600`) under the documented private-parent policy.

Production publishes raw prior, then metadata, then the locator as sole boot
authority. Durable locator unlink and parent `fsync` is terminal; only later
verified exact metadata/raw cleanup and pending-directory `fsync` are
warning-only. Retired authority refuses untouched; v3 is the sole reader/writer.
History does not archive sources; rollback must reproduce their identity.
Keep owner-controlled local storage as secret-bearing configuration, not telemetry.

`ListConfigHistory` exposes explicit provenance status without inferring trust
from a readable file or filename digest. The normalized-TOML hash and byte
count cover the unredacted config, including `md5_password` and `tcp_ao.key`, so
a `sensitive_read` principal could test guesses for a short password; use long
random secrets. Its additive config-source digest is
defined over the normalized-TOML digest plus the canonical accepted rpol/dataset
source roster. Readers with `sensitive_read` access also see the recorded
principal, which may identify a person. Payload rows are `RECORDED`; oversized
snapshots produce `METADATA_ONLY` rows. These rows of at most 64 KiB retain
no TOML, source paths, or source roster: only identity hashes, byte count,
timestamp, principal when recorded, reason and a redacted identity/count summary
of at most 4 KiB.
They remain owner-private and disclose equality between accepted generations.
They are permanently rollback-ineligible. Config history has no authority
over the separate commit-confirm v3 raw prior or cleanup residue.
The retired enum value 2, `LEGACY_TOML_ONLY`, is reserved; the CLI
renders it as `unknown`. Unreadable rows
return `UNREADABLE`, empty TOML and source digests, and a constant summary so
paths, filenames, raw errors, and unverified digest claims do not cross the API
boundary.

## Linux EVPN VTEP — `CAP_NET_ADMIN` requirement

Running rustbgpd in **EVPN VTEP mode** on Linux (a non-empty
`[[evpn_instances]]` or `[[evpn_ip_vrfs]]` configuration) requires the
daemon to hold `CAP_NET_ADMIN` (or run as root) for the kernel-facing
operations the EVPN reconciler issues:

1. **Bridge FDB program / withdraw** (Gate 7b, ADR-0054 — v0.14.0).
   The `crates/evpn-linux` reconciler issues `RTM_NEWNEIGH` /
   `RTM_DELNEIGH` netlink messages to install remote-MAC entries
   into the kernel bridge FDB with `NTF_EXT_LEARNED`.
2. **`RTNLGRP_NEIGH` multicast subscription** (Gate 7b+1,
   ADR-0055 — v0.15.0). The originator's notify task calls
   `Socket::add_membership(RTNLGRP_NEIGH)` on the rtnetlink socket
   to receive unsolicited `RTM_NEWNEIGH` / `RTM_DELNEIGH` events
   for kernel-learned local MACs. This is a kernel-side privilege
   separate from gRPC management security.
3. **IP-VRF / L3 VXLAN link + route dumps + multicast**
   (Gate 9 slice 6, ADR-0058 — v0.18.0). When `[[evpn_ip_vrfs]]`
   is non-empty, the reconcile actor issues `RTM_GETLINK` to
   populate the IP-VRF readiness probe and `RTM_GETROUTE` per
   IP-VRF `table_id` for the slice 6a kernel-route observer.
   The notify task additionally subscribes to
   `RTNLGRP_IPV4_ROUTE` + `RTNLGRP_IPV6_ROUTE` for sub-second
   tenant `ip addr del` withdraw. Slice 6 PR B mutates kernel
   state: `RTM_NEWROUTE` / `RTM_DELROUTE` to program L3 FIB
   entries inside the IP-VRF's `table_id`, plus `RTM_NEWNEIGH` /
   `RTM_DELNEIGH` and bridge FDB ops for the L3 neighbor +
   L3VXLAN FDB rows that resolve the remote Router MAC.
4. **FDB nexthop group programming** (ADR-0059, slices 1-4 on
   `main`). When a multi-homed Type 2 lands, the reconcile actor
   constructs an FDB nexthop group via the `nexthop_raw`
   raw-netlink primitive (`rtnetlink 0.24` /
   `netlink-packet-route 0.34` still expose no typed nexthop
   API) and points an FDB row at it via `NDA_NH_ID`. Requires
   `CAP_NET_ADMIN` for the nexthop add/del + FDB write paths,
   plus a Linux kernel ≥ 5.8 for `NDA_NH_ID` support. The
   apply layer refuses to install on a VXLAN device with
   `learning on` per CVE-2025-39851's mainline fix.

If `CAP_NET_ADMIN` is not granted:

- `LinuxDataplane::connect()` may succeed but FDB program ops fail
  with `EPERM`/`EACCES` → `DataplaneError::PermissionDenied`. The
  reconcile actor's permanent-failure suppression then logs the
  failure and stops retrying that op.
- The dataplane connection logs `rtnetlink multicast subscription
  failed; corresponding upward feed will be silent` at WARN with
  `group_name="RTNLGRP_NEIGH"` (or the IPv4/IPv6 route or link group).
  Downward programming may still work; upward origination won't fire.

**RR-only deployments** (both `[[evpn_instances]]` and
`[[evpn_ip_vrfs]]` empty) need none of this — no netlink socket is
opened, no background reconciler or originator is spawned, and the
daemon runs at the same privilege level as a pure control-plane
speaker.

Recommended deployment posture for EVPN VTEPs:

```bash
# Grant the binary CAP_NET_ADMIN without running as root
setcap cap_net_admin=eip /usr/local/bin/rustbgpd
getcap /usr/local/bin/rustbgpd  # verify
```

Or under systemd, install the shipped drop-in
[`examples/systemd/rustbgpd-dataplane.conf`](../../examples/systemd/rustbgpd-dataplane.conf)
on top of the unprivileged base unit (see
[deployment.md](../how-to/deployment.md#kernel-dataplane-opt-in-privilege-drop-in)):

```ini
[Service]
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
```

This privilege scope is the minimum required for Linux EVPN VTEP
mode; do not grant `CAP_NET_RAW` or `CAP_SYS_ADMIN` for it — neither is
needed. [Interface-only neighbors](configuration.md#interface-only-neighbors)
are the exception: they need `CAP_NET_RAW` for Router Advertisement
discovery, and the daemon refuses to start them without it.

## Interface-only neighbors — `CAP_NET_RAW` requirement

An [interface-only neighbor](configuration.md#interface-only-neighbors) has an
`interface` and no `address`. Configuring even one requires `CAP_NET_RAW` for
the raw ICMPv6 socket used for discovery. This applies with
`[global.unnumbered] router_advertisements = false` too: disabling rustbgpd's
advertisements and solicitations does not disable RA reception. `--check` and
startup report an error naming `CAP_NET_RAW` if that socket cannot be opened.
A reload or config transaction that adds the first interface-only neighbor
probes the same socket before any effect and is refused, naming
`CAP_NET_RAW`, if it cannot be opened. Removing the last one closes the
discovery sockets.

Static link-local neighbors with an explicit `address` and `interface` do not
use this discovery socket. RS/RR deployments without interface-only neighbors
need no `CAP_NET_RAW` capability. Neither mode requires `CAP_SYS_ADMIN`.

For the native systemd service, install the opt-in
[`rustbgpd-unnumbered.conf`](../../examples/systemd/rustbgpd-unnumbered.conf)
drop-in; see [deployment instructions](../how-to/deployment.md#interface-only-neighbors-opt-in-privilege-drop-in).
It adds `CAP_NET_RAW` to both capability sets while keeping the base unit at
`CAP_NET_BIND_SERVICE` only. If the same configuration programs the kernel,
install the dataplane drop-in as well; the two capability additions compose.

## BFD and VPN FlowSpec boundaries

BFD's on-link spoofing risk, TTL / Hop-Limit checks and deferred authentication
are documented in [ADR-0117](../adr/0117-authenticated-single-hop-bfd-decision.md).
VPN FlowSpec's origination-only boundary, receiver validation and RD / Route
Target scope are documented in [ADR-0146](../adr/0146-vpn-flowspec.md), with
controller authorization and guarded mutations in
[ADR-0139](../adr/0139-flowspec-controller-contract.md) and
[ADR-0144](../adr/0144-guarded-flowspec-mutations.md).
These transport and forwarding boundaries sit outside the gRPC threat model.

## Deferred hardening

The following security improvements are intentionally deferred and tracked in
the roadmap:

- A separate in-daemon durable audit sink for `grpc_authz` records (file /
  syslog with defined backpressure and failure semantics). The ADR-0064
  per-method tier matrix itself is fully enforced —
  `enforcement = "tier"` is the **default since v0.24.0**, with runtime
  decision logs/metrics, listener tier caps, mTLS certificate principal
  extraction (URI SAN → email SAN → Subject CN), per-principal role
  enforcement, and result-aware audit records with masked credential-bearing
  request summaries. Structured-log audit collection, retention, query
  examples, and resource-abuse guardrails are documented in
  [`docs/reference/operations.md`](operations.md#grpc-authorization-audit-and-resource-guardrails);
  only the durable in-daemon sink remains deferred until file/syslog
  backpressure and failure semantics are designed.
- Additional TCP-AO per-socket metrics for BGP session protection (ordered
  install, observation-gated selection/deprecation, and deprecated unselected
  MKT deletion are live).

## Current gaps

- Authorization is per-principal tier enforcement
  (`security.grpc.enforcement = "tier"`, default since v0.24.0, mandatory
  since v0.63.0) layered on listener `max_tier` caps.
  `enforcement = "legacy"` was removed in v0.63.0 and from the typed schema in
  v0.65. Boot, `--check`, and reload reject it with the ordinary
  unknown-value error.
  Earlier editions of this document stated a
  two-minor/90-day floor (≈2026-10-09) as removal *eligibility*; that
  guidance is superseded — the removal landed earlier as an explicit owner
  decision under the pre-1.0 alpha stability posture, once the implicit
  `local-operator` identity reduced the migration for local-only deployments
  to deleting the `[security.grpc]` block (named-principal setups keep a
  three-line tier config; once the `legacy` value is gone, the error for a
  listener without a principal or role entry includes the TOML to add).
  Under tier enforcement, an
  owner-only UDS socket (no group/world mode bits, e.g. the default `0o600`)
  with no `principal` — including the implicit default listener — authorizes
  its clients as the reserved implicit `local-operator` principal at operator
  tier: the socket's filesystem permissions are the authentication, so no
  `[security.grpc.roles]` entry is needed. Group- or world-accessible UDS
  sockets still require an explicit `principal` plus a matching role entry,
  and `local-operator` is reserved (rejected in roles and listener
  `principal` fields, like `mtls-unresolved`). Audit records label the
  implicit permissions-only path distinctly (`authn = "uds_owner"`). A UDS
  listener with `token_file` instead reports `authn = "bearer_token"`, while
  preserving the same principal and role ceiling.
- All listeners share the [`WatchEvents` limit](api.md#watch-unified-events)
  (currently 64 calls). HTTP/2 allows 128 concurrent streams per connection
  across all services. Today one client can occupy all watch slots,
  and the daemon does not limit requests per second. Use listener tier caps,
  role enforcement, management-network controls, client deadlines, and the
  documented `grpc_authz` / stream metrics
  to detect or constrain accepted-client abuse in v1.
  TCP clients have 10 seconds to send the full 24-byte HTTP/2 preface,
  starting at accept for plain TCP or after the TLS handshake. Sending
  part of the preface does not extend the deadline. On timeout the daemon
  closes the connection without a gRPC status and logs at debug level.
  Unix sockets have no preface deadline.
  On TCP listeners the daemon sends an HTTP/2 PING after 30 seconds without
  request data and ends every RPC on the connection if the client does not
  answer within 20 seconds, so a client that vanished frees its streams.
- TCP-AO supports ordered static-neighbor and direct dynamic-prefix keyrings,
  add-only non-preferred successor installation on SIGHUP, and a later
  observation-gated SIGHUP generation that selects the installed successor and
  deprecates its predecessor. A still-later SIGHUP can delete deprecated MKTs
  that are neither Current nor RNext. Edits/reordering, selected or
  non-deprecated-key deletion, and protected-owner CRUD require a restart.
  Protected static-neighbor interop is covered by M43 against BIRD 3.3.3 on
  Linux with `CONFIG_TCP_AO=y`, including the full no-flap
  add/select/deprecate/delete lifecycle and authenticated traffic on the sole
  survivor.
- gRPC token and mTLS material behind unchanged paths rotate on SIGHUP as one
  all-listener generation, only after the reload's runtime state is
  acknowledged; a rejected or restored candidate has no credential effect.
  Alert on `bgp_grpc_credential_reloads_total{outcome="failure"}` for
  publication failures and `bgp_sighup_reload_outcomes_total{outcome="rejected_no_effect"}`
  for earlier rejections, including unreadable credential files that the config
  names. Both keep the previous credentials on every listener. A file that only
  the running listeners still name, because its new path waits for a restart,
  counts as a publication failure when it is missing: the other edits apply.
  Logs name the file and never include secret bytes.
  [Native gRPC expiry visibility](operations.md#native-grpc-certificate-expiry)
  exposes active certificate dates and opt-in warning windows. Supplied bundle
  minima are metadata, not effective peer-path cutoffs or client leaf inventories.
