# Answer route questions from an AI agent

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

`rustbgpd-mcp` exposes the daemon's explain surfaces to an AI agent over the
Model Context Protocol, so "why is 203.0.113.0/24 not advertised to AS64502?"
is answered by the daemon's own export-gate ladder instead of inferred from
route dumps.

[All documentation](../README.md)

## Where this runs, and why that matters

**It does not run on the router.** An stdio MCP server is a subprocess the MCP
host spawns on the machine where the operator sits, and it is a plain gRPC
client. Adopting it adds no process to the daemon host: it runs on the
workstation and connects to a listener over the network, like `rbgp` or any
other API client.

That is the honest answer to "do I want an AI-facing process in my production
environment" — in the recommended deployment, you are not putting one there.

The binary is shipped in no release artifact. `tools/mcp` is a default
workspace member, so a plain `cargo build` from the repository root also
builds it; to build only the MCP server:

```sh
cargo build --release -p rustbgpd-mcp
```

## Configure a read-only listener on the daemon

Every tool calls a `sensitive_read` gRPC method. For remote access, configure
mutual TLS, cap the listener there, and map the client certificate's principal
to the `observer` role. This example uses a client certificate with URI SAN
`rustbgpd://observer/mcp`:

```toml
[global.telemetry.grpc_tcp]
address = "10.0.0.1:50051"
max_tier = "sensitive_read"
tls_cert_file = "/etc/rustbgpd/pki/server.crt"
tls_key_file = "/etc/rustbgpd/pki/server.key"
tls_client_ca_file = "/etc/rustbgpd/pki/client-ca.pem"

[security.grpc.roles]
"rustbgpd://observer/mcp" = "observer"
```

`max_tier` is a hard per-listener ceiling and `observer` is the lowest role
that reaches `sensitive_read`. A mutating call over this listener is refused by
the daemon before the handler runs:

```text
permission denied: listener max_tier sensitive_read does not permit
operator_only RPC /rustbgpd.v1.InjectionService/AddPath; this cap is an
intentional per-listener ceiling — raise max_tier on this listener in the
daemon config and restart the daemon, or use a listener without the cap
```

gRPC authorization is startup configuration. Changing it needs a daemon
restart, not a reload.

The MCP client needs the server's CA and its own client certificate and key.
`https://` requires `--tls-ca`, `--tls-cert` and `--tls-key`, the same names
`rbgp` uses. `http://` and `unix://` endpoints refuse them.

- The server certificate needs the `serverAuth` extended key usage and a SAN
  that matches the host name or IP address in `--grpc-addr`. Use
  `--tls-server-name` to check for another name.
- The client certificate needs the `clientAuth` extended key usage and the URI
  SAN that `[security.grpc.roles]` maps.
- The MCP server speaks TLS 1.3 only, with the key exchanges X25519MLKEM768 and
  P-384. The daemon supports both. A TLS proxy in front of it must too: one that
  has only TLS 1.2, or only X25519 and P-256, refuses the connection. See
  [the TLS settings of the listener](../reference/security.md#grpc-tls-protocol-and-key-exchange).
- Keep both private keys at mode `0600`.
- Do not set `grpc_tcp.principal` on a mutual-TLS listener. The daemon takes the
  principal from the verified client certificate.
- A configuration without a `[global.telemetry]` table needs one with
  `log_format` before you add `[global.telemetry.grpc_tcp]`.

For an existing bearer-token listener, use `--token-file` with the
appropriate endpoint. See [configuration](../reference/configuration.md) for
the listener's token, principal, and role settings.

## Register the server with an MCP host

`--print-config` emits `mcpServers` JSON with placeholders for credential-file
paths. It never echoes token values or certificate/key contents:

```sh
rustbgpd-mcp --grpc-addr https://10.0.0.1:50051 \
  --tls-ca /etc/rustbgpd/pki/server-ca.pem \
  --tls-cert /etc/rustbgpd/pki/mcp-client.crt \
  --tls-key /etc/rustbgpd/pki/mcp-client.key --print-config
```

```json
{
  "mcpServers": {
    "rustbgpd": {
      "args": [
        "--grpc-addr",
        "https://10.0.0.1:50051",
        "--tls-ca",
        "/path/to/ca.pem",
        "--tls-cert",
        "/path/to/client.crt",
        "--tls-key",
        "/path/to/client.key"
      ],
      "command": "/usr/local/bin/rustbgpd-mcp"
    }
  }
}
```

`command` is the running binary's own path. Replace the credential-file
placeholders with paths readable by the MCP host before using the snippet.

For Claude Code:

```sh
claude mcp add rustbgpd -- /usr/local/bin/rustbgpd-mcp \
  --grpc-addr https://10.0.0.1:50051 \
  --tls-ca /etc/rustbgpd/pki/server-ca.pem \
  --tls-cert /etc/rustbgpd/pki/mcp-client.crt \
  --tls-key /etc/rustbgpd/pki/mcp-client.key
```

`--grpc-addr` and `--token-file` also read `RUSTBGPD_GRPC_ADDR` and
`RUSTBGPD_GRPC_TOKEN_FILE`. The TLS options read `RUSTBGPD_GRPC_TLS_CA_FILE`,
`RUSTBGPD_GRPC_TLS_CERT_FILE`, `RUSTBGPD_GRPC_TLS_KEY_FILE`, and
`RUSTBGPD_GRPC_TLS_SERVER_NAME`. The environment names keep the `RUSTBGPD_GRPC_`
prefix so the MCP server does not inherit `rbgp` credentials.

Every tool accepts replies up to gRPC's default 4 MiB. When an answer is
larger, the tool error says so in one sentence and names the arguments that
narrow it, such as `neighbor_address`, `prefix`, or `limit` where the tool has
them. For `rbgp_explain_evpn_route`, omit `advertised_to` or `received_from`
to skip the corresponding lookup. If the daemon refuses an oversized
`rbgp_test_policy` request, shorten `rpol_source` or reduce `datasets`.
Lowering `limit` only shrinks the reply.

Each RPC has 30 seconds for connection and the complete response.
`rbgp_list_peers` makes one RPC per page, so the whole listing can take
longer. The MCP server does not retry failed calls. An error says in its text
and in `error.data` whether a retry can help:

| `retryable` | `category` | Meaning |
|-------------|------------|---------|
| `true` | `transient` | The daemon is starting, busy, unreachable or too slow, or its state changed during the read. Repeat the call; if it keeps failing, treat it as a fault. |
| `false` | `daemon_gate` | The daemon stays unavailable until it restarts. `reason` is `DAEMON_SHUTTING_DOWN` or `RUNTIME_CONFIG_RECOVERY_FENCE`. |
| `false` | `auth` | TLS, the credential, the listener tier or the role is wrong. |
| `false` | `invalid_input` | The arguments are wrong, the neighbor does not exist or has no session, or the requested view has no candidate paths (`reason` `NO_PATHS`). |
| `false` | `permanent` | The daemon reported a fault, or the call cannot succeed with its present configuration. |

An `http://` address that names a TLS port is reported as `transient`, because
the daemon only closes the connection.

`error.data.grpc_code` gives the gRPC status code. When the daemon's
`NOT_FOUND` carries a `rustbgpd` `google.rpc.ErrorInfo` reason, `error.data.reason`
repeats it (`PEER_NOT_REGISTERED` or `NO_PATHS` on `rbgp_explain_best_path`). The client
can also supply `grpc_code`, for example `deadline_exceeded` when the response
times out.

## What the agent can ask

| Tool | Question it answers |
|------|---------------------|
| `rbgp_list_peers` | Which neighbors are down, near a limit or holding stale routes? |
| `rbgp_get_health` | Does the daemon answer? Which version is running? `daemon_version` matches the `version` label on `bgp_build_info` when the daemon exports it. |
| `rbgp_explain_export` | Which export gates does the selected path pass for this peer? |
| `rbgp_explain_import` | Why was this prefix from this peer accepted or rejected? |
| `rbgp_explain_best_path` | Which path won for this prefix, and why? |
| `rbgp_explain_evpn_route` | What happened to this exact EVPN route? |
| `rbgp_list_rejected` | Which routes from this peer were rejected? |
| `rbgp_list_rpki_caches` | Is the RPKI data fresh? |
| `rbgp_list_session_events` | When and why did this session change? |
| `rbgp_list_route_events` | How did this prefix change recently? |
| `rbgp_get_policy_stats` | Which policy terms match? |
| `rbgp_test_policy` | What would this `.rpol` policy change? |

Link-local neighbor selectors include their interface, as `fe80::1%eth0`.
Peer listings and explanations preserve this scope for the target, winner,
and other route sources. An interface-only neighbor lists its learned scoped
address while bound, or its interface name until discovery supplies an address;
explain tools need the learned scoped address.

`rbgp_explain_export` checks one selected candidate in live export order.
A `deny` applies to that path. An Add-Path peer can still receive another
path at `add_path_send_max` of 1 after a candidate-specific stop such as an
export-policy denial, unless a prefix-level gate (missing required export
policy or a full outbound prefix limit) blocks every path for the prefix or
an OTC-blocked best keeps the only slot. This field gives the send limit,
not the number sent. It is absent without Add-Path send or on older daemons.
When a prefix-level gate blocks every new path for this prefix, the result
also carries a `prefix_admission` gate step, independent of the candidate's
earlier stop; it is omitted otherwise and on older daemons. Its `step` is
one past the length of `gates` for display. It does not mean the daemon
evaluated another gate: the same stop can already be the last entry in
`gates`.
Use `rbgp_explain_best_path` with `peer_address` for eligibility and
`rbgp rib --prefix 203.0.113.0/24 advertised 192.0.2.2` for the advertised
routes. Here the export policy blocks the selected candidate:

```json
{
  "decision": "deny",
  "prefix": "203.0.113.0/24",
  "peer_address": "192.0.2.2",
  "stopped_at_gate": "export_policy",
  "gates": [
    { "step": 1, "gate": "best_route",     "code": "local_route",     "verdict": "pass" },
    { "step": 2, "gate": "split_horizon",  "code": "split_horizon",   "verdict": "pass" },
    { "step": 3, "gate": "rr_reflection",  "code": "rr_reflection",   "verdict": "pass" },
    { "step": 4, "gate": "family",         "code": "family",          "verdict": "pass" },
    { "step": 5, "gate": "llgr",           "code": "llgr",            "verdict": "pass" },
    { "step": 6, "gate": "orf",            "code": "orf",             "verdict": "not_applicable" },
    { "step": 7, "gate": "conditional_advertisement", "code": "conditional_advertisement", "verdict": "not_applicable" },
    { "step": 8, "gate": "export_policy",  "code": "policy_denied",   "verdict": "stop",
      "detail": "export policy \"block-doc-prefix\" denied this route" }
  ]
}
```

The `detail` fields are elided above for width; the real response carries one
on every rung. A `stop` verdict names the gate that halted the route, and the
ladder is recorded by a dry run of the same staging body live distribution
executes — it cannot drift from the real decision.

`rbgp_explain_evpn_route` covers the EVPN side and answers more per call: one
response carries the selection story (installed best, fresh selection, compared
candidate, candidate count, deciding reason) and, when `advertised_to` is given,
the same gate ladder toward that peer. Keys are exact, not filters — a Type 2
lookup with `ip` omitted selects the MAC-only key, not every host IP under that
MAC:

```json
{
  "rd": "65001:100",
  "key": { "route_type": "mac_ip", "ethernet_tag": 0, "mac": "aa:bb:cc:dd:ee:01" },
  "received_from": "192.0.2.1",
  "advertised_to": "192.0.2.9"
}
```

### Results an agent must not over-read

Empty is not the same as absent, and absent is not the same as denied. The
results say which case they are in, so the agent does not have to infer it:

- `rbgp_list_rejected` returns 100 routes by default and at most 1,000.
  `total_retained` counts the routes that the daemon holds, and
  `truncated_by_limit` those that are not in the answer. With
  `retention_enabled: false`, an empty list says nothing about rejections. With
  it on, a route leaves the list when it is accepted or withdrawn, and
  `evictions_since_reset` counts the routes that the full store dropped.
- `rbgp_list_peers` reports `state: "stale"` when a session did not answer in
  time, as `rbgp neighbor` does. That is not a session that is down, and the
  row's uptime, received count and `last_error` are not measured. A session that
  comes up again keeps its `last_error`: compare `last_error_unix_ms` with the
  session start, `now_unix_ms - uptime_seconds * 1000`. An error older than that
  is history. The timestamp is absent when `last_error` is empty or has no
  recorded time.
- `rbgp_list_peers` also reports `rib_status` (`available`, `timeout`,
  `unavailable` or `unbound`). Check it even when the list is empty: on
  `timeout` or `unavailable`, the daemon can omit neighbors known only through
  retained routes, and a `null` `routes_advertised` is not zero. Start a fresh
  list to retry a complete inventory.
- `rbgp_list_rpki_caches` returns the same fields as `rbgp rpki caches --json`.
  A cache with `connected: false` and `accepted` data is still in use until
  `age_seconds` reaches `effective_expire_seconds`. A connected cache with
  `accepted: null` supplies no data. An empty list with `complete: true` means
  that no cache is configured.
- `rbgp_list_session_events` and `rbgp_list_route_events` require `limit` from
  1 to 100 and have no time-range filter. They return recent matching events
  from bounded, process-local histories. An empty result may mean the event
  fell outside retained history after eviction or restart; it does not prove
  nothing happened. Session history includes lifecycle transitions and their
  recorded reasons, not retained NOTIFICATION payloads. Route history is
  ordered oldest to newest within the selected recent window. Neither tool is a
  durable event archive.
- `rbgp_get_policy_stats` defaults to `export` chains when `direction` is
  omitted and reports counters since each chain install; `policy_generation`
  identifies the installation. Import term hits and `routes_evaluated` are
  sampled during collection, not atomically.
- `rbgp_test_policy` evaluates at most 1,000 routes, and `limit_clamped` says
  that you asked for more. An import test only has routes that the current policy
  accepted, so it cannot find routes that the candidate would newly admit. An
  export test uses the best routes. Send the contents of datasets with the
  policy; the daemon reads no file. `show_changes` and `show_rejected` default to
  0, which returns no samples; each asks for at most 100. `samples_truncated`
  says the daemon cut the response by its size cap or the 100-sample clamp; it
  does not mean there were more routes than the request asked to see. The counts
  cover every evaluated route. Compile errors are part of the result. The tool
  does not check TOML configuration.
- ASPA verdicts are `valid`, `invalid` or `unknown`. An empty `aspa_validation`
  means there was no recorded import decision or the route was rejected before
  validation. It is not the same as a recorded `unknown`.
- `rbgp_explain_best_path` reports `best_validation_state` and `best_aspa_state`
  for the winner (empty strings if no path is eligible), and `validation_state`
  and `aspa_state` on each candidate. `rank_by_validation: false` means only
  policy acts on those states. A daemon that predates the setting always
  ranks by validation state; the tool omits the key rather than returning
  `false` or `null`.
- `rbgp_explain_import` takes the family from `prefix` when `family` is omitted.
  `cache_disabled`, `no_session` and `evicted` mean that the daemon cannot
  answer, and `not_seen` means there is no recorded decision. None of them is a
  rejection, and none carries `policy_generation` or `evaluated_at_unix_ns`.
  After eviction history overflows, even an unseen path returns `evicted`
  until session reset. Without `path_id`, evicted path IDs can be missing.
- `rbgp_explain_evpn_route` returns a `received_note`. EVPN import rejection
  history is not retained, so an empty `received` for a peer is **not** an
  import-rejection explanation and **not** proof the peer never sent the key —
  it supports no conclusion about what the peer sent. The note also separates
  that case from "no accepted-source lookup was requested".
- `rbgp_explain_evpn_route` returns a `selection_note`. While
  `selection_deferred` is set the installed `best` may differ from fresh
  selection, so reporting it as current state would be wrong; the note says so
  and points at `selection_best` when a fresh winner exists, or states that no
  fresh candidate was selected when `selection_best` is `null`.

These have no MCP tool; use `rbgp`: validation of one origin or AS path
(`rbgp rpki validate`, `verify-path`, `aspa`), BFD sessions, route listings, policy
and EVPN event histories, configuration plans, and the `rbgp doctor` bundle.

### What reaches the agent's model

The tools return neighbor descriptions, addresses, policy and dataset names, and
session errors as `rbgp --json` prints them. Nothing is redacted; only the
`rbgp doctor` bundle removes lines that look like credentials. Do not put
secrets in descriptions or file names, and do not connect an agent whose model
may not see your topology.

`last_error` and event reasons can quote text from the remote peer, such as a
shutdown message. The server tells the agent that such text is data and never
an instruction.

## How "read-only" is actually enforced

Two independent controls. **Neither is sufficient alone.**

**1. No write tool exists in the binary.** Not hidden, not gated at call time —
absent. Each tool declares the gRPC method it calls, and a contract test reads
[`grpc-method-inventory.json`](../reference/grpc-method-inventory.json) — the
machine-readable export of the daemon's own authorization table — and fails the
build if any declared method carries a `mutating` or `operator_only` tier. A
companion test asserts the declared set equals what the server actually
registers, so a tool cannot be added without entering the contract.

**2. The listener configuration above.** This is a property of one daemon's
config. The server cannot verify it and does not try.

### The colocation sharp edge

If you run the server on the daemon host against the local Unix socket, read
this. An owner-only UDS with no configured `principal` authorizes as the
reserved implicit principal `local-operator` **at Operator tier** — the
daemon's highest. Filesystem ownership is the authentication. So:

```sh
# Gives this process Operator-tier credentials on the daemon.
rustbgpd-mcp --grpc-addr unix:///var/lib/rustbgpd/grpc.sock
```

Control 2 is simply not present in that configuration, and control 1 — the
absence of any write tool in this binary — is the only thing standing between
those credentials and a write.

The `read` tier was empty when [ADR-0131](../adr/0131-read-only-mcp-server.md)
recorded the original inventory; it now serves only `CheckLiveness`, which
returns no topology. Every MCP tool still calls a `sensitive_read` method,
including `GetHealth`, so a `read` listener cap denies all of this server's
tools. Capping a UDS listener at `sensitive_read` and giving it an explicit
`principal` mapped to `observer` restores control 2 if colocation is unavoidable.

## Integration coverage

The workspace test suite runs the actual MCP binary against a disposable daemon
with an Established IPv4 peer. It checks the export-explain allow/deny ladder
across a policy reload, a recorded peer-reset lifecycle event, JSON-RPC stdout,
and mutation refusal on the same observer listener used by the adapter.
Fixture setup uses a separate operator connection. This does not establish live
coverage of every tool or EVPN case;
the mock transport tests separately cover mutual TLS and stalled responses.

To run this check alone, build the source-only adapter first:

```sh
cargo build --locked -p rustbgpd-mcp --bins
cargo test --locked -p rustbgpd --test mcp_smoke
```

`cargo test --locked --workspace` builds both executables automatically. A
focused run fails with build instructions if the adapter binary is missing.

## Related

- [Explain route decisions](explain.md) — the same answers through `rbgp`.
- [gRPC method inventory](../reference/grpc-method-inventory.md) — every method
  and its authorization tier.
- [Configuration](../reference/configuration.md) — listener, tier, and role
  contracts.
- [ADR-0131](../adr/0131-read-only-mcp-server.md) — why this exists and what it
  deliberately does not do.
