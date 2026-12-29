# Use Cases

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

For release-by-release feature history, see [CHANGELOG.md](../../CHANGELOG.md).

Concrete deployment scenarios for rustbgpd, with architecture, example configs,
and API workflows.

rustbgpd is an API-first BGP daemon. Its default deployment shape is still to
sit alongside your edge router as the programmable layer your automation talks
to. The edge router (FRR, BIRD, Junos, EOS) handles forwarding while rustbgpd
handles control-plane logic that's too dynamic or too complex for static config
files. For Linux edge-router experiments, default-off FIB integrations now
exist for RFC 7999 discard routes and explicit `[[fib_tables]]` unicast route
tables.

Note: rustbgpd defaults to a local UDS gRPC listener. The `grpcurl` examples
below that target `localhost:50051` require an authenticated TCP listener;
complete opt-in `[global.telemetry.grpc_tcp]` recipes appear below. The daemon
does not serve gRPC reflection, so every `grpcurl` call passes the service
definition. The examples below use `-import-path . -proto proto/rustbgpd.proto`
and assume a source checkout. Archive and package users must replace both
`grpcurl` flags before running the commands below: from an extracted release
archive use `-import-path share/proto` and `-proto rustbgpd.proto`; after a
`.deb` or `.rpm` install use `-import-path /usr/share/rustbgpd/proto` and
`-proto rustbgpd.proto`. The release archive and packages ship
`proto/rustbgpd.proto` at those paths.

grpcurl 1.9.2 and 1.9.3 ignore `-unix` when dialing. On those versions,
replace `-unix /var/lib/rustbgpd/grpc.sock` with
`unix:///var/lib/rustbgpd/grpc.sock`, or upgrade to 1.9.4.

---

## Origin Story: Why rustbgpd Exists

rustbgpd was born out of [prefixd](https://github.com/lance0/prefixd), an
open-source BGP FlowSpec policy daemon for automated DDoS mitigation. prefixd
receives attack signals from detectors (FastNetMon, Kentik, Prometheus alerts),
applies policy-driven playbooks, and announces FlowSpec rules to routers.

prefixd originally used GoBGP as its BGP backend — a separate container in
the docker-compose stack, managed via gRPC. This worked but had real pain
points:

- **No state across restarts** — if the GoBGP container restarted, all FlowSpec
  rules were gone. prefixd needed a reconciliation loop to repair state drift
  every 30 seconds. (Injected routes are process-local in rustbgpd too, so an
  integration still re-drives them after a daemon restart.)
- **Extra failure domain** — a separate container that could crash, get OOM
  killed, or lose its gRPC connection independently.
- **`Any`-typed API** — GoBGP's v3 protos carried NLRI and path attributes
  as `google.protobuf.Any`, so clients decoded them by type URL.

After building and operating prefixd, the requirements for a better BGP backend
became clear. rustbgpd is that backend — designed from day one for the
API-driven, FlowSpec-heavy, persistence-required use case that prefixd
represents.

**Future integration:** The long-term goal is for prefixd to link against
rustbgp libraries directly instead of running a GoBGP sidecar:

```
Today:    Detector → prefixd → [gRPC] → GoBGP container → Routers
Future:   Detector → prefixd (with rustbgp libraries) → Routers
```

This removes the separate container and the gRPC hop, and ties BGP state to the
lifetime of the process that owns the mitigations. A single binary that detects
attacks and speaks BGP natively.

---

## 1. DDoS Mitigation (FlowSpec + RTBH)

**The problem:** Your detection system (FastNetMon, Kentik, Prometheus alerts)
identifies an attack. You need to push FlowSpec rules or blackhole routes to
your routers — in seconds, not minutes — with state persistence, guardrails,
and an audit trail.

**The architecture:**

```
Detection system
    |
    v  POST /v1/events (your mitigation platform)
Mitigation platform
    |
    v  gRPC: AddFlowSpec / AddPath
rustbgpd
    |
    v  eBGP with FlowSpec + unicast
Edge routers (Juniper MX, Arista 7xxx, Cisco ASR)
    |
    v  Hardware-rate filtering
Traffic dropped at line rate
```

FastNetMon Community 1.2.10 can use a native rustbgpd action when built with
`ENABLE_RUSTBGPD_SUPPORT`. The official Debian 12 package and older releases
use `rustbgpd-gobgp-bridge`. Either path uses
the injection API; injected routes remain process-local and must be re-injected
after a rustbgpd restart unless your controller reconciles them.

**Why rustbgpd over GoBGP/ExaBGP:**
- Config persistence for neighbor and policy mutations — injected FlowSpec and
  unicast routes are process-local; re-inject them after a restart (for example
  from your mitigation platform's reconcile loop)
- All 13 FlowSpec component types (destination, source, protocol, ports, ICMP,
  TCP flags, packet length, DSCP, fragment, flow label)
- Single binary, no sidecar container needed
- gRPC API designed for automation, not human CLI use

**Switching from GoBGP:** `rbgp config import --format gobgp gobgp.toml --out config.toml`
reports skipped FlowSpec families and exits 2. The output can pass
`rustbgpd --check config.toml` without them. Set `families` on each
`[[neighbors]]` entry by hand, keeping any unicast families you need.
Use `ipv4_flowspec` and `ipv6_flowspec` for global rules. For VPN rules,
add `l3vpn_ipv4_flowspec` or `l3vpn_ipv6_flowspec` and run the
[capability probe](../reference/api.md#vpn-flowspec-controller-api) for each.
Translate policy by hand too. If your controller calls the GoBGP API directly,
see [Migrate GoBGP gRPC clients](../how-to/migrate-gobgp-grpc-clients.md).

**Rule lifetime.** The `AddFlowSpec` and `AddPath` examples below leave
rules in place until deletion or daemon exit, even if the controller stops.
For expiry, use [leased injection](../reference/api.md#leased-injection):
`AddLeasedFlowSpec` and `AddLeasedPath` share one deadline per owner.
Renew with `RenewLease` and the returned generation. After a daemon restart,
replay only still-wanted rules. For protection against delayed writes, see
[guarded FlowSpec mutations](../reference/api.md#guarded-flowspec-mutations).

On sessions that only send mitigations, deny all imports as in
`reject-edge-routes` below. Otherwise a peer can win the same global rule
with a higher `LOCAL_PREF`. rustbgpd then withdraws the rule from that peer
but keeps the controller's copy. Use a separate import policy for sessions
where you need to learn routes.

**Example config** (a simplified excerpt; the full, differently chained file is
[`examples/ddos-mitigation/config.toml`](../../examples/ddos-mitigation/config.toml)):

<!-- use-case-config:ddos-mitigation -->

```toml
[global]
asn = 65500
router_id = "10.255.0.1"
listen_port = 179
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

# Local automation uses the implicit owner-only UDS and local-operator principal.

# Remote mitigation-platform access over TCP. Under tier a TCP listener needs
# a bearer token + matching principal (or native mTLS); create the token file
# first, then uncomment.
# use-case-remote-tcp:begin
# [global.telemetry.grpc_tcp]
# enabled = true
# address = "127.0.0.1:50051"
# token_file = "/etc/rustbgpd/grpc-token"
# principal = "mitigation-platform"
# [security.grpc.roles]
# mitigation-platform = "operator"
# use-case-remote-tcp:end

[policy]
import_chain = ["reject-edge-routes"]
export_chain = ["distribute-mitigation"]

[policy.definitions.reject-edge-routes]
default_action = "deny"

[policy.definitions.distribute-mitigation]
default_action = "permit"

# Edge routers that enforce FlowSpec rules
[[neighbors]]
address = "10.0.0.1"
remote_asn = 65001
description = "edge-router-1"
families = ["ipv4_unicast", "ipv4_flowspec", "ipv6_flowspec"]
hold_time = 30

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
description = "edge-router-2"
families = ["ipv4_unicast", "ipv4_flowspec", "ipv6_flowspec"]
hold_time = 30
```

The commented listener is for a detector on the same host or behind a TLS proxy.
For any other remote detector use native mTLS: set `tls_cert_file`,
`tls_key_file` and `tls_client_ca_file`, leave out `principal`, and map the
identity in the client certificate in `[security.grpc.roles]`. Python clients
need grpcio 1.83 or newer. The
[Python example](../../examples/python-client/README.md) shows the complete setup.

After the session comes up, check `negotiated_session.families` in
`rbgp -j neighbor 10.0.0.1`. The `Tx Pfx` column of `rbgp neighbor` counts
unicast routes only. After injection, check each family and peer:

```bash
rbgp flowspec received 0.0.0.0 -a ipv4_flowspec
rbgp flowspec advertised 10.0.0.1 -a ipv4_flowspec
```

Look for `selected=true` on the local rule and the expected rule in the
[advertised view](../reference/api.md#list-flowspec-routes). Confirm receipt
on the router before cutover. A successful add alone proves neither export
nor enforcement.
For example, OpenBGPD portable 9.3 can originate rules and negotiate
both FlowSpec families, but ignores received rules. Do not use it as
the enforcing edge.

In Python, a `ListFlowSpecRoutes` request with `received_peer_address="0.0.0.0"`
returns local intent in `received_routes`, **not** `routes`. Check `received_view`
before reading each entry's `route` and `selected` fields. With
`advertised_peer_address` the rules are in `routes`, and `advertised_view` is
true.

**API workflow — inject FlowSpec rules and blackholes:**

Component types 1 and 2 (destination and source prefix) take `prefix`; all other
types take `value`.

```bash
# Rate-limit UDP traffic to 203.0.113.10 port 53 at 10 Mbps (1,250,000 bytes/s).
# Component types: 1 = destination prefix, 3 = IP protocol, 5 = destination port.
# A rate of 0 discards the traffic.
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto -d '{
  "afi_safi": "ADDRESS_FAMILY_IPV4_FLOWSPEC",
  "components": [
    {"type": 1, "prefix": "203.0.113.10/32"},
    {"type": 3, "value": "=17"},
    {"type": 5, "value": "=53"}
  ],
  "actions": [{"traffic_rate": {"rate": 1250000}}]
}' -unix /var/lib/rustbgpd/grpc.sock rustbgpd.v1.InjectionService/AddFlowSpec
```

```bash
# Redirect IPv6 traffic to TCP port 80 into a VRF. To redirect to an address, use
# {"redirect_ip": {"address": "2001:db8::20"}} as the action.
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto -d '{
  "afi_safi": "ADDRESS_FAMILY_IPV6_FLOWSPEC",
  "components": [
    {"type": 1, "prefix": "2001:db8:100::10/128"},
    {"type": 3, "value": "=6"},
    {"type": 5, "value": "=80"}
  ],
  "actions": [{"redirect": {"route_target": "65001:999"}}]
}' -unix /var/lib/rustbgpd/grpc.sock rustbgpd.v1.InjectionService/AddFlowSpec
```

```bash
# Blackhole a /32 under attack (RTBH via unicast). Communities are 32-bit
# integers: 65535:666 (BLACKHOLE) is 65535 * 65536 + 666 = 4294902426.
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto -d '{
  "prefix": "203.0.113.10",
  "prefix_length": 32,
  "next_hop": "192.0.2.1",
  "communities": [4294902426]
}' -unix /var/lib/rustbgpd/grpc.sock rustbgpd.v1.InjectionService/AddPath
```

For IPv6 RTBH, add `ipv6_unicast` to `families` on both ends of every
participating session. The examples above enable `ipv6_flowspec`, which
does not carry a blackhole /128. Check the negotiated families before
looking for import rejections. For IPv4 sessions, also set a reachable
`local_ipv6_nexthop` on those neighbors. Without it, `AddPath` succeeds but
the route does not reach them. An eBGP session over IPv4 withholds all IPv6
unicast routes, logs one WARN and increments
`bgp_export_family_suppressed_total`, and `rustbgpd --check` flags the
neighbor. An iBGP or route-server-client session refuses the route alone and
counts it in `bgp_exact_export_rejections_total`. See
[next-hop self](../reference/api.md#next-hop-self).

```bash
# When the attack subsides, remove each mitigation you applied.
# DeletePath removes the blackhole only.
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto -d '{
  "prefix": "203.0.113.10",
  "prefix_length": 32
}' -unix /var/lib/rustbgpd/grpc.sock rustbgpd.v1.InjectionService/DeletePath

# Remove the UDP rate limit with the same family and match, without actions.
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto -d '{
  "afi_safi": "ADDRESS_FAMILY_IPV4_FLOWSPEC",
  "components": [
    {"type": 1, "prefix": "203.0.113.10/32"},
    {"type": 3, "value": "=17"},
    {"type": 5, "value": "=53"}
  ]
}' -unix /var/lib/rustbgpd/grpc.sock rustbgpd.v1.InjectionService/DeleteFlowSpec

# Remove the IPv6 redirect with the same family and match, without actions.
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto -d '{
  "afi_safi": "ADDRESS_FAMILY_IPV6_FLOWSPEC",
  "components": [
    {"type": 1, "prefix": "2001:db8:100::10/128"},
    {"type": 3, "value": "=6"},
    {"type": 5, "value": "=80"}
  ]
}' -unix /var/lib/rustbgpd/grpc.sock rustbgpd.v1.InjectionService/DeleteFlowSpec
```

Repeat the FlowSpec reads above for both families and each peer. The rate
limit and redirect should be absent from both local intent and each peer's
advertised view.

**Operating a detector:**

- **The detector stops.** Rules from `AddPath` and `AddFlowSpec` stay until they
  are deleted or `rustbgpd` stops. Use
  [leases](../reference/api.md#leased-injection) (`AddLeasedPath`,
  `AddLeasedFlowSpec`) to have them withdrawn when the detector no longer renews
  them. After a restart, the detector finds its rules with `ListLeasedKeys`.
- **`rustbgpd` restarts.** All injected rules are gone. `RenewLease` then fails
  with `FAILED_PRECONDITION`; add every rule again that is still needed. A
  detector without leases does this after each reconnect and at regular
  intervals. Adding a rule that is still present changes nothing.
- **A router is down or a rule has no effect.** Call
  `ListFlowSpecExportDispositions` or `ListPathExportDispositions` with
  `include_configured` set. Each router is listed as sent (`COMMITTED`), held
  back with a reason, or without a session (`NOT_ESTABLISHED`). `rustbgpd` sends
  the current rules again when a session returns. BGP does not report whether
  the router accepted or applied a rule, so check that on the router.
- **Two detectors.** Give each its own `owner`. A change to a rule of another
  owner then fails with `OWNER_MISMATCH`. Two copies with the same `owner`
  replace each other's rules without an error. For FlowSpec, the
  [guarded calls](../reference/api.md#guarded-flowspec-mutations) prevent this;
  blackholes have no such call.
- **Many rules.** Each call adds one rule; send calls in parallel on one
  connection. An owner can hold 16,384 leased rules and routes.

**Monitoring:** The full example enables
[post-policy BMP](../reference/configuration.md#rfc-8671-adj-rib-out-monitoring)
to mirror live outbound updates. The default inbound view misses those
updates. BMP cannot show withheld rules or replay missed exports, and MRT
dumps omit FlowSpec. Keep the exact rule and action in the controller's
change log alongside the owner and generation. The [gRPC audit log](../reference/operations.md#grpc-audit-and-resource-guardrails)
identifies the caller and method, not the full rule. Alert on unexpected
increases in `bgp_injection_lease_expiries_total` and check the withdrawal
counts in the log: even a lease with no remaining keys can expire.

**VPN FlowSpec:** controller origination of IPv4/IPv6 VPN FlowSpec (SAFI 134)
with explicit RD/RT scope is opt-in and outside v1. Received VPN FlowSpec is
decoded and discarded, with no VRF import or forwarding. See the
[VPN FlowSpec API](../reference/api.md#vpn-flowspec-controller-api).

---

## 2. IXP Route Server

**The problem:** You operate an Internet exchange and need a route server that
distributes member routes with Add-Path, RPKI validation, Prefix ORF, and
per-member policy — all manageable via API as members join and leave.

**The architecture:**

```
IXP member A (AS 64501) ──┐
IXP member B (AS 64502) ──┤── eBGP ──► rustbgpd (route server, AS 65500)
IXP member C (AS 64503) ──┘
                                          |
                              ┌───────────┼───────────┐
                              v           v           v
                         Prometheus   BMP collector   MRT archive
```

**Key features for IXPs:**
- **Transparent mode** preserves the original NEXT_HOP by default and omits
  the route server's own ASN. Export policy and member control communities
  can still request prepends.
- **Add-Path send** — members see multiple candidates up to configured and
  negotiated limits, enabling their own best-path selection
- **Per-client best-path** (`per_client_best`, RFC 7947 §2.3.2) — the
  path-hiding mitigation for members that cannot do Add-Path: when a
  member's export policy denies the best path, it receives the best
  *permitted* candidate instead of nothing (the BIRD-`secondary`
  equivalent), and `rbgp rib --prefix <prefix> advertised <member> --explain`
  shows the per-candidate verdict ladder
- **RPKI validation** — use import policy to reject Invalid origins and set
  `LOCAL_PREF` to 200 for Valid routes and 100 for NotFound routes
- **Receive-side Prefix ORF** — let members push prefix filters that constrain
  what the route server advertises back to them
- **Policy chains** — per-member import/export filtering via named policies
- **Peer groups** — share config across members with the same policy profile
- **Dynamic member management** — add/remove members via gRPC without restart
- **GR/LLGR** — member sessions survive route server maintenance windows

**Example config:** [`examples/route-server/config.toml`](../../examples/route-server/config.toml)

**API workflow — add a new IXP member at runtime:**

```bash
# Add member at runtime (persisted to config automatically)
rbgp neighbor 198.51.100.10 add --remote-asn 64510 \
  --description new-member \
  --route-server-client --per-client-best --role rs \
  --families ipv4_unicast,ipv6_unicast \
  --max-prefixes 10000 \
  --max-prefix-restart-seconds 30

# Verify the session comes up
rbgp neighbor 198.51.100.10
```

---

## 3. Hosting Provider Prefix Management

**The problem:** Customers buy IP space from you. Their prefixes need to be
announced to your upstreams and IX peers. Today this involves editing config
files, reloading daemons, and hoping nobody fat-fingers a prefix. Customer
churn means constant manual work.

**The architecture:**

```
Customer portal / billing system
    |
    v  gRPC: AddPath / DeletePath
rustbgpd (route injector)
    |
    v  iBGP
Edge routers (FRR/BIRD with FIB)
    |
    ├──► Transit provider A (eBGP)
    ├──► Transit provider B (eBGP)
    └──► IXP route server (eBGP)
```

The conservative model is still that rustbgpd is the **programmable route
injection layer**. Your provisioning system talks to rustbgpd via gRPC.
rustbgpd peers with your edge routers via iBGP, and those routers install
routes into their kernel FIB and announce them upstream. If rustbgpd itself is
running on a Linux edge box, ADR-0061 `[[fib_tables]]` can optionally install
selected unicast best routes into explicit non-reserved kernel tables.

**Why this model works:**
- Customer signs up → automation calls `AddPath` → prefix is announced
  within seconds
- Customer cancels → automation calls `DeletePath` → prefix is withdrawn
- Injected routes are process-local: re-drive `AddPath` from provisioning after
  a rustbgpd restart (neighbor and policy mutations do persist to TOML)
- Import policy rejects Invalid routes received from either edge. It does
  not filter `AddPath` requests. Check customer prefixes before injection.
- The full example sends the collector [Loc-RIB changes](../reference/configuration.md#rfc-9069-loc-rib-monitoring)
  and live post-policy updates toward each edge. The default inbound BMP
  stream alone misses locally injected prefixes. Check the edge's own
  table for acceptance and keep the provisioning log for API requests.
- No config file edits, no SIGHUP, no restart

**Example config** (abridged from
[`examples/hosting-provider/config.toml`](../../examples/hosting-provider/config.toml)):

<!-- use-case-config:hosting-provider -->

```toml
[global]
asn = 65100
router_id = "10.255.0.1"
listen_port = 1179           # non-standard port (edge routers own 179)
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

# Local provisioning uses the implicit owner-only UDS and local-operator principal.

# Uncomment this complete recipe for authenticated remote provisioning.
# use-case-remote-tcp:begin
# [global.telemetry.grpc_tcp]
# enabled = true
# address = "127.0.0.1:50051"
# token_file = "/etc/rustbgpd/grpc-token"
# principal = "provisioning-system"
# [security.grpc.roles]
# provisioning-system = "operator"
# use-case-remote-tcp:end

# Reject Invalid routes received from the edges at import. This does not
# filter local AddPath injections. Check those in the provisioning system.
[rpki]
[[rpki.cache_servers]]
address = "127.0.0.1:3323"

# Reject a route whose RPKI origin or ASPA path validation state is Invalid.
# iBGP routes carry ASPA state "unknown", so that statement covers any eBGP
# neighbor added later; RPKI origin state is checked for both edge sessions.
[policy.definitions.reject-invalid]
[[policy.definitions.reject-invalid.statements]]
match_rpki_validation = "invalid"
action = "deny"
[[policy.definitions.reject-invalid.statements]]
match_aspa_validation = "invalid"
action = "deny"

[policy]
import_chain = ["reject-invalid"]

# iBGP to edge routers
[[neighbors]]
address = "10.255.0.2"
remote_asn = 65100             # iBGP (same ASN)
description = "edge-router-1"
families = ["ipv4_unicast", "ipv6_unicast"]

[[neighbors]]
address = "10.255.0.3"
remote_asn = 65100
description = "edge-router-2"
families = ["ipv4_unicast", "ipv6_unicast"]
```

**API workflow — provision a customer prefix:**

```bash
# Customer buys 203.0.113.0/24 — announce it
rbgp rib add 203.0.113.0/24 --next-hop 192.0.2.1

# Customer buys an IPv6 block
rbgp rib add 2001:db8:1000::/36 --next-hop 2001:db8::1

# Customer cancels — withdraw
rbgp rib delete 203.0.113.0/24

# List best routes
rbgp rib
```

---

## 4. SDN / Network Automation Controller

**The problem:** Your SDN controller or network automation platform needs to
inject routes, apply traffic engineering policies, or react to network events
in real time. You need a BGP speaker that's driven entirely by API — not by
editing config files.

**The architecture:**

```
SDN controller / orchestrator
    |
    v  gRPC (AddPath, SetPolicy, WatchEvents)
rustbgpd
    |
    ├──► eBGP to datacenter fabric (announce service IPs)
    ├──► eBGP to WAN edge (traffic engineering)
    └──► iBGP to route reflector (internal reachability)
```

**Key capabilities:**
- **Route injection** — announce/withdraw prefixes programmatically
- **Policy CRUD** — create/modify/delete policies at runtime without restart
- **WatchEvents unified stream** — one subscription covers route, session lifecycle, BGP NOTIFICATION metadata, policy-mutation audit, and FIB / BLACKHOLE dataplane status; `stream_lagged` signals tell the controller when a slow consumer fell behind
- **Community manipulation** — set communities for traffic engineering
- **AS_PATH prepend** — steer traffic across multiple upstreams

**API workflow — traffic engineering via communities:**

```bash
# Announce a prefix with traffic engineering communities
# (65100:1000 = 4266394600, 65100:2000 = 4266395600 as 32-bit integers)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $(< /etc/rustbgpd/grpc-token)" -d '{
  "prefix": "10.100.0.0",
  "prefix_length": 24,
  "next_hop": "10.255.0.1",
  "communities": [4266394600, 4266395600],
  "local_pref": 200
}' localhost:50051 rustbgpd.v1.InjectionService/AddPath

# Create an export policy that prepends to deprioritize a transit link
# (the transit-b neighbor set must already exist)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $(< /etc/rustbgpd/grpc-token)" -d '{
  "name": "deprioritize-transit-b",
  "definition": {
    "default_action": "permit",
    "statements": [{
      "action": "permit",
      "match_neighbor_set": "transit-b",
      "set_as_path_prepend": {"asn": 65100, "count": 2}
    }]
  }
}' localhost:50051 rustbgpd.v1.PolicyService/SetPolicy

# Apply the policy to the export chain
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $(< /etc/rustbgpd/grpc-token)" -d '{
  "policy_names": ["deprioritize-transit-b"]
}' localhost:50051 rustbgpd.v1.PolicyService/SetGlobalExportChain

# Stream route changes in real time for the controller
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $(< /etc/rustbgpd/grpc-token)" \
  -d '{"categories": ["EVENT_CATEGORY_ROUTE"]}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents
```

---

## 5. BGP Looking Glass / Route Collector

**The problem:** You need to collect routes from multiple peers for monitoring,
analysis, or a public looking glass. You want structured data via API, not
screen-scraping CLI output.

**The architecture:**

```
Upstream A ──┐
Upstream B ──┤── eBGP ──► rustbgpd (collector)
IX peer C  ──┘
                              |
                  ┌───────────┼───────────┐
                  v           v           v
             gRPC queries  MRT dumps   BMP stream
             (looking       (archive)   (OpenBMP /
              glass app)                 pmacct)
```

**Key capabilities:**
- **ListReceivedRoutes / ListBestRoutes** — query Adj-RIB-In and Loc-RIB
- **WatchEvents** — stream route changes to a dashboard in real time
- **MRT TABLE_DUMP_V2** — periodic snapshots for offline analysis (compatible
  with bgpdump, BGPKIT parser, and RouteViews/RIPE RIS tooling)
- **BMP export** — stream to OpenBMP or pmacct for long-term archival
- **RPKI validation state** — each route annotated with Valid/Invalid/NotFound
- **Birdwatcher-shaped REST subset** — the shipped `birdwatcher-adapter`
  binary (one of the four in the release tarball and packages;
  [`examples/birdwatcher-adapter`](../../examples/birdwatcher-adapter) carries
  the source and deployment notes) serves
  accepted-route, filtered-route (with reject-reason communities synthesized
  from `PolicyService.ListRejectedRoutes` structured reasons), noexport
  (best-routes-minus-advertised, each suppression explained by the live
  export ladder), peer (with real filtered counts), and status views from
  the gRPC API
- **Best-path explain** — `rbgp rib --prefix X --explain` shows why a
  route was selected over alternatives

**Example config** (abridged from
[`examples/route-collector/config.toml`](../../examples/route-collector/config.toml)):

<!-- use-case-config:route-collector -->

```toml
[global]
asn = 65534
router_id = "10.255.0.1"
listen_port = 179
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"
principal = "looking-glass"

[security.grpc.roles]
looking-glass = "observer"

# Uncomment this complete recipe for an authenticated remote looking glass.
# Bearer tokens do not encrypt traffic; prefer an mTLS proxy off-box.
# use-case-remote-tcp:begin
# [global.telemetry.grpc_tcp]
# enabled = true
# address = "0.0.0.0:50051"
# token_file = "/etc/rustbgpd/grpc-token"
# principal = "looking-glass"
# use-case-remote-tcp:end

# RPKI — annotate every route with validation state
[rpki]
[[rpki.cache_servers]]
address = "127.0.0.1:3323"

# MRT periodic dumps for archive
[mrt]
output_dir = "/var/lib/rustbgpd/mrt"
dump_interval = 7200           # every 2 hours
compress = true
file_prefix = "collector"

# BMP stream to OpenBMP
[bmp]
sys_name = "rustbgpd-collector"
[[bmp.collectors]]
address = "10.0.0.100:5000"

# Peers — deliberately import everything and export nothing
[policy]
import_chain = ["observe-all"]
export_chain = ["deny-all"]

[policy.definitions.observe-all]
default_action = "permit"

[policy.definitions.deny-all]
default_action = "deny"
[[policy.definitions.deny-all.statements]]
action = "deny"
prefix = "0.0.0.0/0"
le = 32

[[policy.definitions.deny-all.statements]]
action = "deny"
prefix = "::/0"
le = 128

[[neighbors]]
address = "10.0.0.1"
remote_asn = 64501
description = "upstream-a"
families = ["ipv4_unicast", "ipv6_unicast"]
max_prefixes = 1000000

[[neighbors]]
address = "10.0.0.2"
remote_asn = 64502
description = "upstream-b"
families = ["ipv4_unicast", "ipv6_unicast"]
max_prefixes = 1000000
```

**API workflow — looking glass queries:**

```bash
# Query best routes
rbgp rib

# List all routes received from a specific peer
rbgp rib received 10.0.0.1

# Explain why a route was selected as best
rbgp rib --prefix 10.0.0.0/24 --explain

# Stream all route changes (pipe to your analysis tool)
grpcurl -plaintext -import-path . -proto proto/rustbgpd.proto \
  -H "authorization: Bearer $(< /etc/rustbgpd/grpc-token)" \
  -d '{"categories": ["EVENT_CATEGORY_ROUTE"]}' \
  localhost:50051 rustbgpd.v1.EventService/WatchEvents
```

---

## 6. Lab and Testing

**The problem:** You're developing network automation, testing BGP policies, or
studying for a certification. You need a BGP speaker that's easy to set up,
has a clean API, and provides good visibility into what's happening.

**Why rustbgpd for labs:**
- Single binary — `cargo build --release -p rustbgpd && ./target/release/rustbgpd config.toml`
- Structured logging (JSON, or human-readable text with
  `log_format = "text"`, the `lab` profile's default) — see every BGP
  message, FSM transition, and policy decision
- gRPC API — script interactions in Python, Go, or any gRPC-capable language
- Docker support — `docker compose up` for multi-node topologies
- Containerlab interop — tested topologies with FRR and BIRD included
- `--check` flag — validate configs before deploying

**Quick containerlab topology:**

```yaml
name: bgp-lab
topology:
  nodes:
    rustbgpd:
      kind: linux
      image: rustbgpd:latest
      binds:
        # Template + copy, not a read-only bind: config persistence rewrites
        # this file, so runtime mutation needs a writable config directory.
        - config.toml:/etc/rustbgpd/config.template.toml:ro
      exec:
        - cp -n /etc/rustbgpd/config.template.toml /etc/rustbgpd/config.toml
    frr:
      kind: linux
      image: quay.io/frrouting/frr:10.7.1
      binds:
        - frr.conf:/etc/frr/frr.conf:ro
  links:
    - endpoints: ["rustbgpd:eth1", "frr:eth1"]
```

See [`tests/interop/`](../../tests/interop) for complete working topologies.

---

## 7. VXLAN-EVPN DC Fabric Route Reflector

**The problem:** You're operating a VXLAN-EVPN leaf/spine fabric — GPU
cluster, multi-tenant DC, container overlay — and you need an iBGP route
reflector that distributes EVPN routes (MAC advertisements, multicast
memberships, IP prefixes) between VTEPs. The VTEPs themselves (SONiC or
FRR leaves) handle local MAC learning, DF election, and VXLAN encap. You
want a control plane with an API and structured observability. Published
EVPN scale evidence includes the three-peer M33 workload and a
[synthetic fanout baseline](../perf/evpn-fanout-2026-09-05.md) with hundreds of
receivers; it does not establish
capacity for thousands of VTEPs. See the
[EVPN benchmark receipt](../benchmarks.md#evpn-rr-scale-m33).

**EVPN route-reflector behavior** (see the
[EVPN enablement plan](../project/evpn-enablement.md) and ADR-0050):

- **EVPN Types 1–5 route reflection (RFC 7432 and RFC 9136)** — EAD per-ES,
  EAD per-EVI, MAC/IP, IMET, Ethernet Segment and IP Prefix routes
  reflected between VTEPs per RFC 4456 with the
  [EVPN best-path ordering](../reference/rfc-notes.md)
  and source-peer split horizon. Type 6 SMET relay (RFC 9251) is alpha.
- **MAC Mobility handling** — Type 2 best-path honors the MAC Mobility
  sequence number and the sticky flag per RFC 7432 §15.1, so a MAC
  move converges deterministically and sticky MACs aren't displaced.
  Validated end-to-end against FRR via M30 (basic Type 2) and M31
  (mobility + sticky).
- **Multi-homing Type 4 ES reflection** — reflected unchanged with
  RFC 4456 ORIGINATOR_ID + CLUSTER_LIST so downstream VTEPs run DF
  election independently over the same inputs. Validated via M32
  (two FRR VTEPs sharing an ESI + observer). The separate M32b exercises
  Type 1 EAD-per-EVI with synthetic routes, not a third-party peer.
  Both tests are manual.
  As a local VTEP, EVPN multi-homing now originates Type 1/4 routes, runs DF
  election, and can opt into BUM enforcement; the RR role still only
  reflects these routes.
- **GR / LLGR for EVPN** — VTEP restart no longer flaps the rest of
  the fabric: routes are marked stale on `PeerGracefulRestart`,
  promoted to `LLGR_STALE` on GR timer expiry per RFC 9494, and
  swept on EoR. Enhanced Route Refresh marks EVPN routes stale at the
  start of a refresh (BoRR). It withdraws routes the peer has not replaced
  at the end of the refresh (EoRR) or after five minutes.
- **VXLAN encapsulation via RFC 8365** — the BGP Encapsulation extended
  community is decoded and preserved across reflection; `rbgp evpn`
  surfaces `encap=vxlan` for operator visibility.
- **Controller injection** — `InjectionService::AddEvpnRoute` /
  `DeleteEvpnRoute` cover Type 2 MAC/IP, Type 3 IMET, and Type 5
  IP Prefix (RFC 9136, including non-zero Gateway Address for
  targeted overlay-index testing), with display-form RDs
  (`65000:100`, `10.0.0.1:100`, `4200000000:100`); injected
  routes flow through the same reflection pipeline as iBGP-learned
  ones. CLI: `rbgp evpn add-mac-ip / add-imet / add-ip-prefix /
  delete-mac-ip / delete-imet / delete-ip-prefix`.
- **gRPC observability** — bounded `ListBestEvpnRoutes` pages filtered by
  route type, source peer, RD, MAC, ESI or VNI; Prometheus metrics per peer include
  `bgp_rib_adj_out_prefixes{family="l2vpn_evpn"}`. Max-prefix accounting counts
  EVPN keys alongside unicast prefixes.
- **RT-based policy** — existing `match_community` against Route Target
  extended communities filters EVPN routes the same way unicast RT
  matching works elsewhere. Type 5 IP-Prefix routes surface their
  prefix in the policy `RouteContext` so prefix-based clauses work
  on Type 5 too.

The reflector retains eligible routes even when their RTs match no local
VNI or VRF, and preserves the VTEP next hop on iBGP and eBGP export unless
export policy names a replacement address. These defaults need no retention
or next-hop-unchanged knobs. Policy and normal route selection still apply.
Type 6 SMET is alpha relay-only support, with a
[controlled raw-peer proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md) checked by an independent
TShark decoder. Vendor interoperability is unproven; SMET origination,
IGMP/MLD proxy, and multicast forwarding are not implemented.
Unsupported typed NLRIs, including RFC 9251 Types 7–8, are discarded rather
than reflected; see the
[adjacent standards matrix](../reference/rfc-notes.md#later-evpn-standards-against-the-vxlanlinux-lane).

**What rustbgpd does for VTEP-mode operators:**

- **MAC-only Type 2 origination** — EVPN local MAC origination (v0.15.0):
  `RTNLGRP_NEIGH AF_BRIDGE` subscription drives Type 2 origination
  per RFC 7432 §15.1 with full mobility-sequence handling. One
  Type 3 IMET (RFC 7432 §7.3) per L2VNI carries the PMSI Tunnel
  attribute (RFC 6514 §5) for ingress-replication BUM.
- **MAC-with-IP Type 2 origination via ARP/ND suppression** —
  v0.16.0: with `bridge link set dev vxlan<vni>
  neigh_suppress on`, ARP/ND-snooped `(IP, MAC)` bindings on the
  bridge's neighbour table drive MAC+IP Type 2 origination under
  the FRR-style replace model (one Type 2 per MAC at any time —
  `IpAdded` upgrades from MAC-only to MAC+IP, last `IpRemoved`
  downgrades back). SDN controllers can still inject MAC-with-IP
  routes directly via `InjectionService::AddEvpnRoute` (controller injection).

**VTEP responsibilities and support boundaries:**

- **EVPN multi-homing enforcement** — EVPN multi-homing (ESI, Type-1/Type-4)
  (v0.17.0, ADR-0057) shipped the observation half: Type 4 ES + Type 1 EAD-per-ES +
  Type 1 EAD-per-EVI origination, RFC 7432 §8.5 service carving +
  RFC 8584 §3 algorithm negotiation, and the Prometheus
  `evpn_df_role` surface. BUM-flood-suppression + DF-election follow-ups now add ESI Label /
  ES-Import RT origination, DF-role-aware Type 2 ESI attachment,
  kernel BUM-port enforcement via `apply_bum_enforcement` (RFC 7432
  §8.5, default `true` since v0.23.0 after both the BUM-state 24 h
  MAC-churn soak and the M37 local-origination 24 h MAC-churn soak
  passed clean), RFC 7432 §14 aliasing receive-side projection, and
  RFC 7432 §8.4 receive-side EAD-per-ES mass-withdraw filtering.
- **VXLAN data plane** — create the Linux bridge and VXLAN interfaces
  yourself or configure [managed devices](../reference/configuration.md#managed_netdevs)
  to have rustbgpd create them.
- **IRB / L3VNI / Type 5 dataplane** — EVPN symmetric IRB
  (Type-5 / L3VNI), Interface-less, shipped end-to-end in v0.18.0 (ADR-0058):
  `[[evpn_ip_vrfs]]` config schema, `IpVrfStatus` readiness probe,
  Linux IP-VRF / L3 VXLAN netlink dumps, `Dataplane::probe_ip_vrfs`,
  per-IP-VRF kernel-route observation with conservative classifier,
  Type 5 origination via `RibUpdate::InjectEvpn`, remote import +
  L3 FIB programming through the transactional `L3OwnedState` model
  with four-phase apply ordering, sub-second
  `RTNLGRP_IPV4/IPV6_ROUTE` withdraw, `rbgp evpn vrfs` CLI +
  `ListIpVrfs`/`GetIpVrf` gRPC, M39 hosted smoke against FRR 10.7.1.
  ADR-0059 (v0.19.0) adds receive-path aliasing-ECMP via FDB
  nexthop groups (M40 FRR-validated). Shipped since: receive-side
  RFC 9135 overlay-index Type 5 recursion, native GW-IP + ESI
  overlay-index Type 5 origination. Supported decomposable runtime edits
  commit live; L3VNI/device/table IP-VRF identity changes remain restart-required. See the
  [runtime convergence contract](../project/evpn-enablement.md#gate-7b--kernel-reconciliation--origination)
  for dependency-cycle rejection and mid-sequence fail-stop behavior.
  Remaining EVPN work includes Linux softswitch local-bias and
  service-provider route families.

**Why the API-first shape matters for DC fabric:**

- Spin up a VTEP with a templated FRR config + a gRPC call to register
  the new peer — no config-file write dance.
- Pipe EVPN route events into your SDN controller or fabric-observability
  tool via `WatchEvents` (typed `EvpnRouteEvent`
  payloads). BMP route monitoring and MRT `RIB_GENERIC` dumps carry EVPN
  routes as well.
- Inspect EVPN routes with `rbgp evpn --route-type 2 --rd 65000:100`.
  For an exact key, use `rbgp evpn explain` with a
  [typed selector](../reference/api.md#explain-an-exact-evpn-route) and optional
  `--received-from` / `--advertised-to` peers. It separates accepted input,
  installed best, fresh selection, current export gates, and committed output;
  historical EVPN import rejection details remain unavailable.

**Example config:** `examples/rr-evpn-fabric/config.toml` — three VTEP
peers in AS 65000 with `families = ["l2vpn_evpn"]` and
`route_reflector_client = true`. The example below shows one of the three.

<!-- reflector-config:evpn -->

```toml
[global]
asn = 65000
router_id = "10.0.0.100"
listen_port = 179
cluster_id = "10.0.0.100"
ebgp_requires_policy = true

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.1"
remote_asn = 65000
families = ["l2vpn_evpn"]
route_reflector_client = true
```

**Scale validated (M33):** 50,000 Type 2 routes reflected from two
originating peers to a third observer, plus 60 s of 1000/sec
withdraw+re-advertise churn, with no route loss and no session flap.
The load generator is the in-tree `bench/evpn-load` crate built
directly on `rustbgpd-wire` — no third-party daemon in the
measurement path.

**Known gaps:**

- VTEP role is now bidirectional but not feature-complete — the
  **declarative EVPN instance schema landed (ADR-0052)** with
  `[[evpn_instances]]` (vni / rd / route_targets / local_vtep_ip /
  optional bridge / advertise_svi_mac) and the read-only
  `EvpnService.ListEvpnInstances` surface. **The EVPN VXLAN VTEP
  dataplane (Linux FDB reconciler) shipped (v0.14.0, ADR-0054)** —
  rustbgpd programs
  remote-MAC FDB entries from received Type 2 routes via rtnetlink.
  **EVPN local MAC origination shipped (v0.15.0,
  ADR-0055)** — rustbgpd subscribes to `RTNLGRP_NEIGH`, classifies
  bridge FDB events, and originates Type 2 routes per RFC 7432 §15.1
  with full mobility sequencing, plus one Type 3 IMET per L2VNI
  carrying RFC 6514 §5 PMSI Tunnel. M37 validated the loop end-to-end
  when it landed (4/4 PASS, FRR 10.3.1 on Linux 6.17); the topology now pins
  FRR 10.7.1. **Observable DF election +
  Type 1/4 origination shipped with EVPN multi-homing (v0.17.0, ADR-0057)** and is
  validated by M38. **EVPN BUM-flood suppression + DF election (alpha)**
  followed with ESI-aware Type 2 origination, RFC 7432 §14 aliasing
  receive-side projection, RFC 7432 §8.4 mass-withdraw filtering,
  and kernel BUM-port enforcement (RFC 7432 §8.5) via
  `apply_bum_enforcement` (default `true` since v0.23.0).
  **EVPN symmetric IRB (Type-5 / L3VNI), Interface-less,
  shipped end-to-end in v0.18.0**: `[[evpn_ip_vrfs]]` config
  schema, IP-VRF readiness probe, Type 5 origination + remote
  import + L3 FIB programming through the transactional
  `L3OwnedState` model, `RTNLGRP_IPV4/IPV6_ROUTE` multicast,
  `rbgp evpn vrfs` CLI, M39 hosted smoke. **ADR-0059**
  (v0.19.0) adds receive-path aliasing-ECMP via FDB nexthop
  groups (M40 FRR-validated). Shipped since: receive-side RFC 9135
  overlay-index Type 5 recursion, native GW-IP + ESI overlay-index
  Type 5 origination; remaining EVPN work includes
  Linux softswitch local-bias and
  service-provider route families. See
  [docs/project/evpn-enablement.md](../project/evpn-enablement.md)
  for the full enablement ladder and
  [docs/how-to/evpn-alpha-soak.md](../how-to/evpn-alpha-soak.md) for the residual
  alpha-confidence checklist.
- Controller injection covers Type 2 MAC/IP, Type 3 IMET, and Type 5
  IP-Prefix (including non-zero Gateway Address for targeted
  overlay-index testing) via `InjectionService::AddEvpnRoute`. Native
  Type 1/4 multi-homing origination ships through
  `[[ethernet_segments]]`, but controller injection for those route
  types is not exposed.
- Live FRR VTEP flap with tcpdump validation of the reflected
  `LLGR_STALE` community on the wire is the one piece of GR/LLGR
  coverage still tracked as a follow-up — the unit + integration
  pipeline is wired (graceful restart / LLGR), but the lab capture isn't part of CI yet.

---

## Deployment Patterns

### Pattern A: Sidecar route injector

rustbgpd runs alongside your edge router on the same host. Your automation
talks to rustbgpd via gRPC; rustbgpd peers with the edge router via iBGP on
loopback.

```
┌─────────────────────────────────────┐
│  Host                               │
│                                     │
│  Automation ──► rustbgpd ◄──iBGP──► FRR/BIRD (FIB)  ──► network
│                   :50051             :179              │
└─────────────────────────────────────┘
```

Best for: hosting providers, DDoS mitigation, SDN controllers.

### Pattern B: Standalone route server

rustbgpd is the only BGP speaker, peering directly with external neighbors.
No edge router needed — rustbgpd is the control plane.

```
Peer A ──┐
Peer B ──┤── eBGP ──► rustbgpd (route server)
Peer C ──┘              :179
```

Best for: IXP route servers, route collectors, looking glasses.

### Pattern C: Containerized microservice

rustbgpd runs as a container in your orchestration platform. Automation
talks to it via gRPC over the container network.

```
┌─────────────────────────────────────┐
│  Kubernetes / Docker Compose        │
│                                     │
│  ┌──────────┐    ┌──────────────┐   │
│  │ your app ├──► │ rustbgpd     │   │
│  │          │    │ (container)  │──────► eBGP to network
│  └──────────┘    └──────────────┘   │
└─────────────────────────────────────┘
```

Best for: DDoS platforms (like prefixd), Kubernetes service IP announcement,
SD-WAN controllers.

---

## Not a Good Fit

Be honest about where rustbgpd isn't the right tool:

- **Full router** — rustbgpd has default-off Linux FIB integrations for RFC
  7999 discard routes and explicit `[[fib_tables]]` unicast tables, but it is
  not a full FRR/BIRD replacement. Use a full routing suite when you need
  default-on main-table ownership, IGPs, broad policy-driven redistribution,
  or mature multi-protocol forwarding features.
- **EVPN VTEP role — alpha.** rustbgpd-as-RR has been
  the supported deployment since Phase 1 (ADR-0050). Phase 2
  (declarative instance schema, FDB reconciler, local MAC + MAC+IP
  origination, and VTEP convergence; ADR-0052 / 0054 / 0055 /
  0056) added the **bidirectional VTEP loop**: kernel FDB
  programming from received Type 2 routes; local-MAC origination
  via `RTNLGRP_NEIGH` with RFC 7432 §15.1 mobility sequencing;
  Type 3 IMET per L2VNI carrying RFC 6514 §5 PMSI Tunnel for
  ingress-replication BUM; `advertise_svi_mac` originates the
  bridge's own MAC; `sticky_macs` (ADR-0056) marks origination
  with the RFC 7432 §15.2 sticky bit; sub-second mobility
  convergence via the EVPN-keyed `EvpnRouteEvent` broadcast (EVPN VTEP
  convergence); and MAC-with-IP Type 2 origination via ARP/ND suppression
  under the FRR-style replace model (requires
  `bridge link set dev vxlan<vni> neigh_suppress on`). M37 and
  M37+IP smokes validate the MAC-only and MAC+IP loops against
  FRR 10.7.1. Multi-homing **foundation** (observable DF election
  + Type 1/4 origination) shipped with EVPN multi-homing (v0.17.0, ADR-0057),
  validated by M38. **EVPN BUM-flood-suppression alpha enforcement** then landed:
  ESI-aware Type 2 origination, RFC 7432 §14 aliasing receive-side
  projection, RFC 7432 §8.4 mass-withdraw filtering, and kernel
  BUM-port enforcement (RFC 7432 §8.5) via `apply_bum_enforcement`
  (default `true` since v0.23.0). **EVPN symmetric IRB (Type-5 / L3VNI), Interface-less,
  shipped end-to-end in v0.18.0**: `[[evpn_ip_vrfs]]`, IP-VRF
  readiness probe, Type 5 origination + remote import + L3 FIB
  programming through the transactional `L3OwnedState` model,
  sub-second `RTNLGRP_IPV4/IPV6_ROUTE` withdraw, `rbgp evpn
  vrfs` CLI, M39 hosted smoke. **ADR-0059** (v0.19.0) adds
  receive-path aliasing-ECMP via FDB nexthop groups (M40
  FRR-validated). Auto-derived RTs, Type 5 gRPC injection
  including non-zero Gateway Address, receive-side RFC 9135
  overlay-index recursion, native GW-IP overlay-index Type 5
  origination, duplicate-MAC remote suppression +
  manual clear, and production-default DF/non-DF BUM suppression
  have also shipped. **Still missing for full VTEP parity:**
  Linux softswitch local-bias split-horizon,
  optional import-side ES-Import RT filtering, EVPN over MPLS/PBB,
  SMET service procedures, and EVPN route types 7–11. For a single-homed
  L2VNI fabric without
  MPLS/PBB or service-provider EVPN requirements, rustbgpd is a fit today.
- **VPLS fabrics** — No RFC 4761 VPLS address family support.
- **Service provider core** — No Confederation (RFC 5065). VPNv4/VPNv6 and
  labeled-unicast ship only as a route-reflector / controller-feed slice
  (receive, store, reflect, withdraw — see ADR-0077 and
  [gobgp-parity.md](gobgp-parity.md)): no VRF import, no label allocation,
  and no MPLS FIB, so this is not a PE role. Use FRR or commercial NOS for a
  full SP PE.
- **CLI-first operations** — The CLI is a thin gRPC wrapper, not a full
  interactive shell. If you want IOS-style CLI, use FRR.
- **Drop-in BIRD replacement at established IXPs — bounded.** BIRD +
  ARouteServer + IXP Manager is a deep ecosystem, and the integration work is
  now partly done rather than absent: an IXP Manager v7.4 native target
  (Foil render → atomic activate → lock/update lifecycle, see
  [cookbook/ixp-manager-route-server.md](../cookbook/ixp-manager-route-server.md)),
  the `birdwatcher-adapter` looking-glass binary, ARouteServer-shaped
  reject-reason tagging, and `rs-config-render` for member data that lives in
  arouteserver's `general.yml`/`clients.yml`. The looking-glass claim is
  pinned, not open-ended: `runtime_compatibility` in
  [`tests/compat/ixp-manager-birdseye/contract.json`](../../tests/compat/ixp-manager-birdseye/contract.json)
  is `true` — verified IXP Manager 7.4 Bird's Eye API compatibility with
  documented BIRD-internal divergences, covering the Bird's Eye surface IXP
  Manager v7.4.0 consumes, driven by the pinned oracle. The route-count
  endpoints, the table-less `api/route/{net}` lookup, and the whole `lg/`
  looking-glass surface are out of scope, and arbitrary Alice-LG clients are
  not a target; protocol aliases are read at sidecar startup or from a file
  on explicit `SIGHUP`, so adding a member requires republishing the alias
  file and signaling or restarting the sidecar. No external
  production pilot has run. Treat it as a shadow-pilot path
  ([cookbook/route-server-shadow-pilot.md](../cookbook/route-server-shadow-pilot.md)),
  not a swap-in.
