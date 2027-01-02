# IXP route server

> **Document class: CURRENT.**

This recipe builds an IXP route server for transparent member route exchange.

Set [`route_server_client = true`](../reference/configuration.md#transparent-route-server-mode)
on each member to preserve the member's NEXT_HOP and AS_PATH. If export policy
blocks the winning path, use [`per_client_best = true`](../reference/configuration.md#per-client-best-path-rfc-7947-232-path-hiding-mitigation)
to send the best permitted alternative to a member without Add-Path.
[Reject a member's default route](../reference/configuration.md#prefix-length-matching)
on import. For selective peering, see [member-set control communities](#member-set-control-communities).

**Proven by:**
[M83](../receipts.md#interop-labs--pr-gated-interopyml) (RFC 7947
route-server profile against BIRD 2.19.3 + GoBGP 4.11.0 + FRR 10.7.0 +
StayRTR, [ADR-0101](../adr/0101-route-server-profile.md)): byte-level
transparency on the wire (tshark on the RS↔BIRD link — no route-server
ASN in any AS_PATH segment, NEXT_HOP = originator, MED and communities
verbatim), RFC 9234 OTC toward members, per-member export views, ROV
reject-at-import with `rbgp policy explain`, and the §2.3 path-hiding
contrast live (single-best hides / per-client-best advertises the
runner-up / Add-Path carries both). The config
shape is derived from
[`examples/route-server/`](../../examples/route-server/). M83 uses the same
route-server architecture but a pinned, reduced IPv4 lab policy: its
deterministic probes intentionally occupy RFC 6598 Shared Address Space and
TEST-NET-3, so it does not load the public example's dual-stack
special-purpose snapshot.

This is the **hand-written** provisioning mode, for an exchange with no
external member source. If your members live in arouteserver's
`general.yml`/`clients.yml`, use the [IXP filter pipeline](ixp-filter-pipeline.md);
if they live in IXP Manager v7.4 or v7.5, use the
[IXP Manager route server](ixp-manager-route-server.md) — the three-way
fork is in the [cookbook index](README.md#ixp-provisioning-three-modes).

## Quickstart

Start from the route-server starter files. They live at
`examples/route-server/` in a source checkout, at
`share/examples/route-server/` in an extracted release archive, and at
`/usr/share/rustbgpd/examples/route-server/` after a `.deb` or `.rpm`
install:

```bash
# Source checkout (replace with the archive or package path above):
STARTER=examples/route-server
cp "$STARTER/config.toml" ./rs.toml
cp "$STARTER/hygiene.rpol" ./hygiene.rpol
rustbgpd --check --strict rs.toml
rbgp policy check hygiene.rpol
```

The starter already rejects ASPA-invalid paths. For observation first,
[remove that one policy from the chain](#mark-then-reject-aspa-invalid-paths)
before starting.

Edit `rs.toml` for your ASN, router ID, RTR cache, and member addresses.
On an [IPv6-only host](../how-to/deployment.md#run-on-an-ipv6-only-host),
adjust the metrics listener too.

Run the daemon in one terminal as the deployment guide's `rustbgpd` service user
with a writable state directory and permission for port 179 (see
[deployment](../how-to/deployment.md#systemd)), or for a non-root local lab
add a writable state directory and change the listener port before starting,
using the same privilege note as
[quickstart step 3](../tutorials/quickstart.md#3-validate-and-run). The
daemon stays in the foreground. Run the CLI in a second terminal with the
socket exported there.

Service-user path:

```bash
rustbgpd rs.toml
```

For a non-root lab, stop any other lab daemon using port 1179 or
`/tmp/rustbgpd`. In the first terminal, apply these overrides once to a
fresh copy. The last edit handles the explicit socket in the inline config:

```bash
sed -i '/^\[global\]/a runtime_state_dir = "/tmp/rustbgpd"' rs.toml
sed -i 's/^listen_port = 179/listen_port = 1179/' rs.toml
sed -i 's#^path = "/var/lib/rustbgpd/grpc.sock"#path = "/tmp/rustbgpd/grpc.sock"#' rs.toml
rustbgpd rs.toml
```

In the second terminal, export the socket for your path:

Service-user socket:

```bash
export RUSTBGPD_ADDR=unix:///var/lib/rustbgpd/grpc.sock
rbgp health
rbgp summary
```

Local lab socket:

```bash
export RUSTBGPD_ADDR=unix:///tmp/rustbgpd/grpc.sock
rbgp health
rbgp summary
```

For a live exchange, run the shadow trial below before carrying production
traffic.

## Config

The starter file above enables both families for both members. The example
below instead checks `member-alpha`'s next hop against its IPv4 session
address and enables only IPv4 on that session. Only `member-beta` can send
IPv6 here, so there is no second member to receive its IPv6 routes. For
dual-stack exchange with strict checking, add a separate IPv6 session for
`member-alpha` and apply the check there too.

```toml
[global]
asn = 65500
router_id = "198.51.100.1"
listen_port = 179
# RFC 8212: a member direction with no explicit policy carries nothing.
# Startup-only; changing it takes a daemon restart.
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

# Owner-only local socket (default mode 0600): clients are authorized as the
# implicit "local-operator" principal — no [security.grpc] block needed.
[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"

# --- RPKI origin validation ---
[rpki]
[[rpki.cache_servers]]
address = "127.0.0.1:3323"       # Routinator's default RTR port; IP:port or host:port

# --- Import hygiene, applied to every member ---
# reject-rpki-invalid, reject-long-prefixes, and prefer-rpki-valid are TOML
# policies. ixp-hygiene, the dated dual-stack reject-special-purpose starter
# and reject-outside-routing-table live in hygiene.rpol. rpol and TOML
# policies share one namespace and compose in one chain — see
# examples/route-server/ for the prefix sets.
[policy.definitions.reject-rpki-invalid]
[[policy.definitions.reject-rpki-invalid.statements]]
match_rpki_validation = "invalid"
action = "deny"

[policy.definitions.reject-long-prefixes]
default_action = "permit"
[[policy.definitions.reject-long-prefixes.statements]]
prefix = "0.0.0.0/0"
ge = 25
le = 32
action = "deny"
[[policy.definitions.reject-long-prefixes.statements]]
prefix = "::/0"
ge = 49
le = 128
action = "deny"

[policy.definitions.prefer-rpki-valid]
[[policy.definitions.prefer-rpki-valid.statements]]
match_rpki_validation = "valid"
action = "permit"
set_local_pref = 200
[[policy.definitions.prefer-rpki-valid.statements]]
match_rpki_validation = "not_found"
action = "permit"
set_local_pref = 100

# Transparent export (RFC 7947), declared rather than inherited: with
# ebgp_requires_policy = true, a member with no export chain receives nothing.
[policy.definitions.rs-transparent-export]
default_action = "permit"

[policy]
rpol_files = ["hygiene.rpol"]
import_chain = [
    "reject-rpki-invalid",
    "ixp-hygiene",
    "reject-special-purpose",
    "reject-outside-routing-table",
    "reject-long-prefixes",
    "prefer-rpki-valid",
]
export_chain = ["rs-transparent-export"]

# --- Members ---

# Add-Path-capable member: receives up to the eight best export-permitted
# candidates, subject to configured and negotiated Paths-Limit, and runs
# its own best-path selection (the preferred path-hiding mitigation).
# Negotiated Add-Path send uses per-peer distribution. Without it,
# otherwise eligible members group by selection mode (ADR-0126).
[[neighbors]]
address = "198.51.100.2"
remote_asn = 64501
description = "member-alpha"
hold_time = 90
families = ["ipv4_unicast"]
route_server_client = true     # no automatic RS ASN prepend or NEXT_HOP rewrite
# Optional member-compatibility boundary: discard MED after safety checks and
# before import policy. Watch bgp_path_attribute_discarded_total{type_code="4"};
# a config change purge-resets the session so no old-normalized route survives.
# discard_path_attributes = [4]
role = "route_server"          # RFC 9234: attach OTC on egress
# RFC 7948 §4.8 / ADR-0107: reject announcements whose NEXT_HOP is not the
# member's own session address (pre-policy, fail-closed). Leave unset for
# members that legitimately announce another connection's next hop in the
# same AS. Use a separate IPv6 session to apply strict_peer to IPv6 unicast.
next_hop_ownership = "strict_peer"
max_prefixes = 50000

[neighbors.add_path]
send = true
send_max = 8

# Member without Add-Path: per_client_best advertises the best
# export-policy-permitted candidate when the overall best is denied (RFC
# 7947 §2.3.2 per-client best-path, the BIRD-`secondary` equivalent).
# Requires route_server_client. Shareable-chain unicast-only members
# like this one share an update group (the mitigation is computed once
# per group, ADR-0126); VPN/RTC sessions and peer-context chains keep
# the per-peer fallback.
[[neighbors]]
address = "198.51.100.3"
remote_asn = 64502
description = "member-beta"
hold_time = 90
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true
per_client_best = true
role = "route_server"
max_prefixes = 50000
```

Set an inbound prefix limit on each member or its peer group; `rbgp doctor`
warns when an established eBGP member negotiates a family with no effective
bound.

### Before the first RPKI table arrives

Connecting a cache does not reject invalid routes, and does not rank them
lower either. This recipe uses an
[explicit import deny](manrs-ixp-action1.md#rpki-invalid--reject), and
`prefer-rpki-valid` sets the LOCAL_PREF that prefers valid routes. After a ROA
change, check the [age of each cache's last accepted update](../reference/operations.md#rpki-cache-unreachable)
with `rbgp rpki caches`, then run `rbgp rpki validate PREFIX ASN` to check the
[combined result](../reference/configuration.md#multiple-cache-servers-redundancy).

rustbgpd does not wait for the RPKI cache. Until the first table arrives, every
route is `not_found`, so `reject-rpki-invalid` matches nothing and an invalid
route can reach the other members. When the table arrives, this policy
rejects invalid routes on [re-evaluation or replay](../reference/configuration.md#policy-integration).
A cache that accepts TCP but never answers the first query can take five
minutes to time out on RTR v2 and another five on the immediate v1 fallback.
Only then does the retry interval start (`retry_interval`, 600 seconds by
default).

To keep that time short:

- Start the cache first, and start rustbgpd when the cache has data to serve.
- Set a shorter `retry_interval`, for example `retry_interval = 30`, in
  `[[rpki.cache_servers]]`, and configure a second cache.
- After each start, run `rbgp rpki caches`. The cache is ready when it is
  `connected` and shows its VRP counts. Until then, `rbgp doctor` warns.

If no invalid route may pass at all, block the members' TCP port 179 until the
cache is ready. A member without Route Refresh keeps its earlier result until it
announces the route again or reconnects, unless you set
[`local_revalidation`](../reference/configuration.md#local-re-evaluation-rfc-9324)
or retain complete input with
[`retain_pre_policy`](../reference/configuration.md#keep-pre-policy-routes-retain_pre_policy):
retained input replays locally even with `local_revalidation` off.

### Mark, then reject ASPA-invalid paths

1. **Mark locally.** In the starter's `rs.toml`, remove just the
   `"ixp-hygiene",` line from `[policy] import_chain`. In the shipped
   `hygiene.rpol` that policy only rejects ASPA-invalid paths. Keep the
   other filters and leave `[rpki] rank_by_validation` off. If you have
   customized the policy, disable only the `reject-aspa-invalid` term.
   Check member-specific import chains too: they replace the global chain.
   The daemon marks routes with `aspa_state` without adding a community
   that would go to members.
2. **Check the source.** Set `[[rpki.cache_servers]] address` to an RTR v2
   listener, as a numeric `IP:port` or a host name and port. Keep
   `role = "route_server"` and `route_server_client = true`
   on each member. Check and start as in [Quickstart](#quickstart).
   Changing `[rpki]` on a running daemon requires a restart.
   Run `rbgp --json rpki caches`: look for `connected: true`,
   `accepted.protocol_version` of `2` and the expected `accepted.aspa_count`.
   A v1 cache can have VRPs but no ASPAs. A direct path can still be
   `valid` with [no provider records](../reference/aspa-conformance.md#cache-state-and-verdicts).
3. **Inspect before refusing.** For member AS 64501, use the commands below.
   The first command lists only accepted paths. If it returns no rows,
   check `rbgp rib received 198.51.100.2 --rejected` for other filters.
   You need a path that passes those filters and fails ASPA validation.
   Substitute its prefix, customer ASN and path below. In this two-AS
   example the customer is AS 64510 and the proposed provider is AS 64501.

   ```bash
   rbgp --json rib received 198.51.100.2 --aspa-state invalid
   rbgp rib --prefix PREFIX --explain
   rbgp rpki aspa 64510
   rbgp rpki verify-path --role route_server --neighbor-asn 64501 "64501 64510"
   ```

   Check for `Listing: complete` before concluding that the provider is
   absent. A lone `0` means no providers. If the list is incomplete, use
   `verify-path` to check the full path against the current data. The
   recorded verdict can predate a cache change. Do not reject `unknown`
   for lack of coverage.

4. **Reject.** Restore `"ixp-hygiene",` after `"reject-rpki-invalid",`
   in the import chain. Check any member-specific chain overrides too.
   Run `rustbgpd --check --strict rs.toml`, then `rbgp reload`. Verify the
   member replayed its routes or that you retained pre-policy input.
   If neither is available, arrange a session reset. Check
   `rbgp rib received 198.51.100.2 --rejected` for `policy_reject`,
   `ixp-hygiene:reject-aspa-invalid` and `invalid`. Confirm the path no
   longer appears in the accepted view. To revert, remove the same chain
   entry, reload and verify replay again.

For later cache changes, see [local re-evaluation](../reference/configuration.md#local-re-evaluation-rfc-9324)
and its retention limits. A disconnect does not immediately remove the
cache's records. On expiry, paths can become `unknown` and pass the deny
rule again.

<a id="member-set-control-communities-rfc-7947-232--rfc-8195"></a>
## Member-set control communities

RFC 7947 §2.3.2 member-set control communities let a member with a selective
peering policy steer what the route server redistributes on its behalf by
tagging announcements for the *target* member's ASN — the same convention the
major IXPs document. `RS` below is always the route server's `[global].asn`
(including for a client peering via `local_asn`), `PEER` the target
member's ASN. A standard form exists when every ASN in it fits 16 bits: with a
4-byte `RS`, `0:PEER` still works for a 2-byte `PEER`, but `0:RS` and `RS:PEER`
do not exist. The RFC 8195 large-community forms work for 4-byte ASNs.
The route server does not treat extended communities as control commands. The related
[draft-ietf-grow-ixp-ext-comms-03](https://datatracker.ietf.org/doc/html/draft-ietf-grow-ixp-ext-comms-03)
expired on 2026-06-12 without RFC publication. It provides background for this
implementation choice, not an RFC requirement.

| Member intent | Standard | Large |
|---|---|---|
| Do not announce to `PEER` | `0:PEER` | `RS:0:PEER` |
| Announce to no one | `0:RS` | `RS:0:0` |
| …except announce to `PEER` | `RS:PEER` | `RS:1:PEER` |
| Prepend my ASN 1× / 2× / 3× toward `PEER` | — | `RS:101:PEER` / `RS:102:PEER` / `RS:103:PEER` |
| Prepend toward every member | — | `RS:101:0` / `RS:102:0` / `RS:103:0` |

Evaluation follows the deny-specific ladder: a target-specific "do not
announce" always suppresses; otherwise "announce to no one" suppresses
unless a target-specific "announce to" overrides it; otherwise the
route is announced. The largest target-specific prepend count wins.
If none applies, use the largest global target-zero count.

Control prepends repeat the announcing member's leftmost ASN from
before export policy. Those copies come first, followed by any explicit
export-policy prepend and then the original path. For an incoming path
`65010 64510` toward AS 65001:

| Prepend request | Outgoing AS_PATH |
|---|---|
| Export policy adds `64496` | `64496 65010 64510` |
| Member sends `RS:102:65001` | `65010 65010 65010 64510` |
| Both | `65010 65010 64496 65010 64510` |

The server strips control communities from the announcement: standard communities
administered by `0` or `RS` (the `0xFFFF____` well-known space is
never touched) and large communities `RS:{0,1,101,102,103}:*`.
Informational large communities under the RS ASN with other function
values pass through.

Enforcement is per-neighbor via `rs_control_communities` — **default
on for `route_server_client` sessions** (the standard IXP posture),
off otherwise, inheritable from a peer group. On sessions explicitly
set off, control communities reach that member verbatim (full
pass-through). Suppression shows up in
`rbgp rib --prefix <prefix> advertised <addr> --explain` as the
`rs_control` gate rung.

Members can share an outbound table with control communities enabled.
On an ordinary incremental update, one control tag can still make the
server walk the **whole batch of changes** for each enabled member of
the group. That includes copying and encoding untagged announcements in
the same batch. Removing a tag can have the same cost. The server checks
suppression and prepending against each target ASN; it does not make
a permanent copy of the whole table for each member. Test mixed batches
as well as untagged feeds when [sizing the host](../how-to/size-a-host.md).

With `per_client_best`, a member whose best path is suppressed toward it
receives its best eligible candidate instead, exactly as an ungrouped
session does. For a prefix whose candidates carry a suppression form
(`0:PEER`, `0:RS`, `RS:0:PEER`, `RS:0:0`), the shared group walk therefore
goes past the runner-up and keeps the permitted candidates after the best
path, so that prefix costs work and memory in proportion to its permitted
candidates rather than one runner-up entry. Prefixes without a suppression
form keep the two-candidate walk. The kept candidates are not counted in
`bgp_update_group_runner_up_entries`.

### Members with several sessions

The server does not send a route back on the session it came from, but it does
send it to the other sessions of the same AS. The member's routers normally
drop such a route, because their own ASN is in its AS_PATH. To keep it from
being sent at all, use one of these:

- The member tags its routes with `0:PEER` or `RS:0:PEER`, with its own ASN as
  `PEER`. This needs `rs_control_communities`.
- You give every session of that AS an export policy that rejects routes whose
  AS_PATH starts with its ASN, for example with the term
  `if route.as-path matches "^64501_" { reject }`, ahead of the transparent
  export policy. With ARouteServer data, add it as a
  [site-local policy](../../tools/rs-config-render/README.md#local-customization).
  IXP Manager mode accepts no site-local policy.

## Verify

This section assumes the two configured members are already running and
Established and that the example RTR cache at `127.0.0.1:3323` is reachable.
For a runnable local exercise with two FRR members and a StayRTR cache, use the
[IXP operator lab](../tutorials/operator-labs.md#ixp-connected-members-with-rejected-routes)
(`just lab ixp up`).

Offline checks:

```bash
rustbgpd --check --strict rs.toml # config + rpol validate offline
rbgp policy check hygiene.rpol         # rpol in-language tests
```

In the second terminal, use the matching socket export from Quickstart before
running the `rbgp` commands below:

Service-user socket:

```bash
export RUSTBGPD_ADDR=unix:///var/lib/rustbgpd/grpc.sock
```

Local lab socket:

```bash
export RUSTBGPD_ADDR=unix:///tmp/rustbgpd/grpc.sock
```

Then:

```bash
rbgp summary                           # both members Established
```

Check each member's own table too. A transparent route server leaves the
originating member's AS first in the path. On the **member**, allow this
for the route-server neighbor only: `no neighbor 198.51.100.1 enforce-first-as`
on FRR, `enforce neighbor-as no` inside the OpenBGPD `neighbor` block.
Keep the local-AS loop check. FRR's traditional defaults and SR Linux
26.7.2 require explicit import and export policies (RFC 8212). Export
only the member's own authorized routes, not what the server sent it.

On SR Linux, check the group's `transport local-address` against the
member address on the server. In the lab, exporting local routes also
needed `next-hop-self true`. For IPv6 over IPv4, check the resulting
next hop on the receiving member (see [Failure modes](#failure-modes)).

Distribution mode per member — the mitigation each one uses is visible in
the detail view (`single_best` / `add_path` / `per_client_best`):

```bash
rbgp neighbor 198.51.100.2             # add_path if negotiated, otherwise single_best
rbgp neighbor 198.51.100.3             # Distribution Mode: per_client_best
```

`Add-Path Send: true` is the configuration. Check `Distribution Mode`
for the result. The member must offer Add-Path receive for the family
(RFC 7911 §5). Without it, this first member gets one best path.

Check which routes reached the server and which it sent:

<!-- rbgp-cli-conformance -->
```bash
rbgp rib recv 198.51.100.2             # accepted routes
rbgp rib sent 198.51.100.3             # what we advertise, not proof of acceptance
```

Set `PREFIX` to an IPv4 prefix accepted from `member-alpha` in the first
command. The starter rejects documentation prefixes such as
`203.0.113.0/24` before export policy runs.

<!-- rbgp-cli-conformance -->
```bash
rbgp rib --prefix "$PREFIX" advertised 198.51.100.3 --explain
```

For a `per-client-best` member the explain output is a ranked candidate
ladder: each denied candidate names the export-policy term that dropped
it, followed by the runner-up actually advertised — instead of the false
"denied" a single-best dry run would report.

Before changing a member's export policy, compare the candidate with the
chain installed for that member. Only the routes whose outcome would change
are counted: newly rejected, newly accepted, and accepted with different
attributes, with up to 10 samples per class by default. For example, save
this policy as `candidate.rpol` to see which routes the member would lose
if you blocked all exports. The comparison does not install it.

```rpol
policy rs-member-export {
    term block-all { reject }
}
```

<!-- rbgp-cli-conformance -->
```bash
rbgp policy compare candidate.rpol --neighbor 198.51.100.3 --policy rs-member-export --replace rs-transparent-export
```

`--replace` keeps every other member of the installed chain in place. The
comparison covers policy chains only; RFC 7947 transparency, OTC and the
RS control communities apply to neither side. See
[comparing with the installed chain](../reference/rpol-language.md#comparing-a-candidate-with-the-installed-export-chain).

For members without listener settings such as TCP MD5, you can
[remove a peer](../reference/operations.md#remove-a-peer) or add one at runtime:

```bash
rbgp neighbor 198.51.100.4 add --remote-asn 64503 \
    --route-server-client --per-client-best --role route_server \
    --families ipv4_unicast,ipv6_unicast \
    --max-prefixes 50000 --max-prefix-restart-seconds 30
```

To add a member with a new peer group, policy or neighbor set, or with an
import chain or per-family limits that `rbgp neighbor add` cannot set, use
one config transaction ([rules](../reference/reload-matrix.md#adding-static-neighbors-with-their-group-and-policy)).

## Move or renumber a member

For a port move on the same peering LAN, keep the neighbor entry. Check
[each session](../reference/operations.md#check-session-status), including
IPv6. Arrange an alternate path with the member, then follow the
[member maintenance procedure](paired-route-servers.md#taking-a-member-router-offline-when-graceful-restart-is-enabled).
After the move, check the negotiated families and compare the advertised
routes with what the member received.

A new peering address changes the neighbor's identity. Save the old entry,
update the address and any address-based filters, then
[preview the reload](../reference/reload-matrix.md#how-to-verify-a-reload-before-applying).
The server removes the old session and adds a new one. Other members can
see withdrawals before the replacements arrive. Check the new next hop on
a receiving router. To roll back, restore the old address at both ends
and reload the saved configuration.

## Shadow trial

Run rustbgpd beside the incumbent to prove import hygiene and per-member
export views before any member session moves. Give the shadow its own IP
address. A non-production listener or `listen_port = 0` avoids a local bind
conflict, but rustbgpd still connects to each member's TCP/179. With a
shared source address those connections can displace the incumbent's.

- **Replacing the incumbent:** follow the
  [cutover checklist](route-server-migration.md#cutover-checklist) — the
  step-by-step procedure, from shadow-peering through the
  `rbgp diff advertised` gate to cutting sessions in batches. The same
  page maps FRR, BIRD, OpenBGPD, and ARouteServer concepts to rustbgpd.
- **Evaluating with no cutover planned or implied:** run the standing
  [shadow pilot](route-server-shadow-pilot.md) instead — a receive-only,
  non-authoritative deployment shaped for weeks-to-months comparison
  against the incumbent.

## IRR-driven member filters (arouteserver data)

Per-member IRR prefix/origin filters, PeeringDB max-prefix ceilings,
and the shared hygiene chain do not need hand-authoring: keep your
arouteserver `general.yml`/`clients.yml` and render rustbgpd
configuration from its resolved data model with
[`tools/rs-config-render/`](../../tools/rs-config-render/README.md)
(`arouteserver template-context` → `rs-config-render` →
`rustbgpd --check --strict` → swap → SIGHUP, fail-stale at every step). The
end-to-end walkthrough — including the Alice-LG looking glass — is
[ixp-filter-pipeline.md](ixp-filter-pipeline.md). If you write a member's
filter by hand, repeat the shared policies in it: a neighbor's
`import_policy_chain` replaces the global `import_chain`, it doesn't add to it.
For example, `import_policy_chain = ["reject-rpki-invalid", "ixp-hygiene",
"reject-special-purpose", "reject-long-prefixes", "member-alpha-irr"]`. Design and failure
policy:
[ADR-0110](../adr/0110-irr-peeringdb-filtering-pipeline.md).

Every config key the renderer writes, in both arouteserver and IXP Manager
mode, is in the [v1 stable surface](../reference/v1-stable-contract.md), with
one exception: `[rpki] local_revalidation`, which arouteserver mode adds when
a member rejects ASPA-invalid routes on import. The stable keys include the
per-family `max_prefixes_ipv4_unicast` / `max_prefixes_received_ipv4_unicast`
bounds (and their IPv6 siblings), `max_prefix_action`,
`max_prefix_restart_seconds`, `next_hop_ownership`, `rs_control_communities`,
`interpret_rfc1997`, `honor_blackhole` and `listen_addresses`.

The renderer states `rs_control_communities` on every member session: off
when the arouteserver site configures no control community, on only when
it configures exactly the matrix above (the daemon's matrix is fixed; any
other value is refused). IRR white lists render as extra dataset members
and ordered accept terms, tagged with the site's
`route_validated_via_white_list` community when the site configures it and
`irrdb.tag_as_set` is on.

An IPv6-only fleet can carry IPv4 unicast over its IPv6 sessions (RFC 8950):
set arouteserver's `rfc8950` and the renderer emits
`families = ["ipv4_unicast", "ipv6_unicast"]` on each IPv6 session — the
daemon offers Extended Next Hop. Check the capability on **each** member.
A session can carry IPv6 while IPv4 stops at `exact_export_rejected`.

- BIRD 2.19.3 and 3.3.3: set `extended next hop on;` in the `ipv4` channel.
- FRR 10.7.1: on a global IPv6 session, use `neighbor PEER capability extended-nexthop`.
  Check [automatic router advertisements](https://docs.frrouting.org/en/latest/bgp.html#clicmd-bgp-ipv6-auto-ra)
  before enabling it on a shared LAN. A Linux host accepting those
  advertisements can acquire another address and use it on reconnect.
  Check `ip -6 route get PEER` on the server: `src` should match the
  address configured on the member. `no bgp ipv6-auto-ra` affects the
  whole BGP instance, including unnumbered peers.
- OpenBGPD 9.3: `announce extended nexthop enforce` requires the peer to
  offer the capability. Enabling it also requires `fib-update no`, so
  this control-plane test does not provide a forwarding configuration.

Check what each member **sends**, too. With `strict_peer`, the IPv6
next hop must be the session's own address. A member on a shared LAN
usually sends a link-local address beside its global one; the global
address decides, and the link-local one is dropped.
Transparent export hands that IPv6 next hop on verbatim, so the shape holds
only while every member is an RFC 8950 IPv6 session; the renderer refuses it
as soon as an IPv4-session member exists, because that member would need
the next-hop translation
[ADR-0128](../adr/0128-route-server-next-hop-translation.md) keeps
demand-gated.

## Watch

Prometheus (`prometheus_addr`, `/metrics`; dashboards in
[`grafana.md`](../how-to/grafana.md)):

| Metric | Healthy shape |
|--------|---------------|
| `bgp_session_state_transitions_total` | flat outside member churn |
| `bgp_rpki_cache_connected{cache}` | `1` for each configured RTR cache; `0` means that session is down, which shows before the VRP count moves because retained data keeps serving until it expires |
| `sum without (afi) (bgp_rpki_vrps)` | per-target IPv4 + IPv6 total; non-zero once the RTR cache syncs (`rbgp doctor` warns when configured caches have no visible VRPs) |
| `bgp_update_group_fallback_peers` | At least the number of members with **negotiated** Add-Path send. Shareable-chain unicast-only `per_client_best` members can group (ADR-0126). |
| `bgp_update_group_runner_up_entries` | tracks announcement overlap across per-client-best groups (O(overlapped prefixes)); a climb toward the table size means heavy overlap, never member-count growth |
| `bgp_rib_outbound_registered_peers` | outbound registrations; expect the established peer count in steady state, including non-members |
| `bgp_policy_generation_loaded_timestamp_seconds` | recent — ages past your render/SIGHUP cadence when the filter pipeline is stuck; see "Policy artifact freshness" in [`operations.md`](../reference/operations.md) for the alert expressions |

Groups of one are the silent degradation shape: distinct per-member
export-chain *content* — most commonly per-member literal chains from
arouteserver-style expansion — puts every member in its own group, at
full per-peer cost, while `bgp_update_group_fallback_peers` stays 0 and
`bgp_update_groups` climbs toward the session count. On a fleet whose
members should share chains, treat `bgp_update_groups` approaching the
session count as a misconfiguration signal. The fix is one shared
export chain plus the member-set control communities above for
per-member steering — they are evaluated at emit time and work inside
a shared group.

## Member support: the filtered-route view

The de-facto IXP member-support flow (what Alice-LG renders from
arouteserver's `reject_reason` tagging on BIRD) is "show the member
their *filtered* routes, tagged with why". rustbgpd retains rejected
inbound routes per member session with a canonical reason token —
`policy_reject`, `otc_route_leak`, `next_hop_ownership`,
`as_path_loop`, `rr_loop`, `treat_as_withdraw` — queryable without
knowing the prefix in advance:

```bash
rbgp rib received 198.51.100.2 --rejected
```

Before the first RTR transfer, member-alpha's documentation prefix hits
the starter's special-purpose filter. After a transfer, the same direct
path has ASPA state `valid` even if the cache supplies no ASPAs:

```text
Prefix                 PathId   Reason             Detail                                   Next Hop           RPKI       ASPA       AS Path
--------------------------------------------------------------------------------------------------------------------------------------------
203.0.113.0/24         0        policy_reject      reject-special-purpose:reject-non-global 198.51.100.2       not_found  unknown    64501
```

`--json` emits the same rows for a looking-glass or portal backend
(`PolicyService.ListRejectedRoutes` is the underlying RPC — the
structured reject-reason source an Alice-LG-style adapter needs for its
filtered view). Retention is bounded per member
(`[policy.reject_retention] capacity`, default 1024, LRU on recency),
self-cleans when a rejected identity is later accepted or withdrawn,
and `bgp_rejected_routes_retained{peer}` gauges it for proactive "your
filters are eating this member's routes" alerting. For the
statement-level *why* on a specific prefix, follow up with
`rbgp policy explain`. See the runbook in
[`operations.md`](../reference/operations.md).

## Failure modes

**A member's routes never appear (`rbgp rib received <addr>` is empty
but the session is Established).** Check the negotiated family and list
retained rejections:

```bash
rbgp rib received 198.51.100.2 --rejected
```

An empty rejection list does not prove that the member sent the route.
Check what the member advertised, any retention warnings, and the
[inbound limits](../reference/operations.md#peer-max-prefix-exceeded)
in `rbgp neighbor 198.51.100.2`.

For a `policy_reject`, look up the deciding term. This needs
`[policy.explain] enabled = true` — import explain is opt-in and the
route-server starter turns it off explicitly, because the decision cache
is per session and its cost multiplies by member count
([configuration.md](../reference/configuration.md#import-decision-explain-policyexplain)).
Enable it and reload so future sessions adopt the setting; the target
member must then re-establish before you query the statement-level trace.
The rejected-route view above needs no such switch.

After the member sends the route again, use its rejected prefix here:

```bash
rbgp policy explain --neighbor 198.51.100.2 --prefix 203.0.113.0/24 --direction import
```

Here the deciding term is `reject-non-global` in `reject-special-purpose`.
Other routes can hit `reject-rpki-invalid` (check the member's ROA and
your RTR feed) or `ixp-hygiene`'s `reject-aspa-invalid`.
For a TOML policy that falls through to its default
action, the default-action row also lists the tried statements and the first
condition that did not match with both configured and route values, for
example:

```text
  permit
    decision: no policy rejected; chain default permit
    statements:
      [0] policy reject-rpki-invalid default-action permit
        statement 0: rpki invalid does not match route rpki not_found
```

At most 32 tried statements are listed per policy; the rest are counted on a
`... N more statement(s) not shown` line. Values longer than 96 bytes end in
`…`. `rbgp rib --prefix P advertised PEER --explain` prints the same tried
statements under `Policy statements:` when an export policy chain was
evaluated. An announcement carrying an AS_SET never reaches
import policy, so explain names no deciding term: the daemon treats the
UPDATE as withdrawn when it decodes it (RFC 9774, RFC 7606). The
rejected-route view lists such a prefix with reason `treat_as_withdraw`;
the member's `bgp_update_malformed_total{disposition="treat_as_withdraw"}`
and `bgp_update_malformed_causes_total{reason="as_set_prohibited"}`
counters increment, and the log carries a `malformed path attributes`
warning (repeats are logged at power-of-two counts per connection). The
member has to stop sending the AS_SET.

**A prefix is hidden from one member but present in the Loc-RIB.** That
member's [export explanation](../how-to/explain.md#export-explain) shows
which gate stopped the route. If export policy denies the winner in
`single-best` mode, the server withholds the prefix. If the member can't
do Add-Path and you want it to see the
next-best permitted candidate instead, set `per_client_best = true` on
it. Shareable unicast-only sessions can group (`group:N`); VPN/RTC
sessions use per-peer export. The detail view gives one fallback reason:
`policy_peer_context`, for example, takes precedence over `per_client_best`.

**Unexpected prepends in AS_PATH.** Check the member's control communities
and your export policy first. Confirm `route_server_client = true` on the member —
without it, the route server prepends its own ASN and rewrites NEXT_HOP
like an ordinary eBGP speaker.

**The first transparent route resets the session, or the member receives
nothing.** Check the member's first-AS check (RFC 7947 §2.2.2.2).
`rbgp rib advertised` and `already_advertised` report local state. BGP
does not acknowledge acceptance.

- OpenBGPD 9.3 logs `bad path` and `enforce neighbor-as enabled` and
  sends NOTIFICATION 3/11. In this case `Malformed AS_PATH` on the server
  does not mean the path encoding was wrong. Set `enforce neighbor-as no`
  for this neighbor on OpenBGPD and check the table after reconnection.
- FRR 10.7.1 logs `incorrect first AS` and treats the update as withdrawn.
  The session stays Established with `PfxRcd` zero. On the member, use
  `no neighbor 198.51.100.1 enforce-first-as`. The global setting alone
  was insufficient on FRR 10.3.1. Run `rbgp neighbor <member> refresh-out`
  on the server to resend the dropped routes, then check `PfxRcd`.
- On BIRD, check that `enforce first as` is off for this neighbor.
- Nokia SR Linux 26.7.2 and Juniper cJunos Evolved 25.2R1.8-EVO accepted
  transparent route-server paths by default. If `enforce-first-as` was enabled
  on cJunos Evolved, remove it with
  `delete protocols bgp group <group> enforce-first-as`.

**An advertised IPv6 route is missing or hidden on the member.** Check
the next hop in `rbgp rib received <source>`. Over IPv4 transport,
GoBGP 4.12.0, SR Linux 26.7.2 and vJunos-router 25.4R1.12 can originate
IPv6 routes with an IPv4-mapped next hop such as `::ffff:198.51.100.2`.
The server preserves it. BIRD 2.19.3 logs `mismatched address family`
and treats the route as withdrawn. On vJunos, `show route hidden table
inet6.0 extensive` can show `Protocol nexthop is not on the interface`.

On the originator, supply its reachable global IPv6 address (`gobgp
global rib add -a ipv6 PREFIX nexthop ADDRESS`) or use a native IPv6
session. Verify the active route on the receiver. Do not point traffic at
the route server.

**A member leaks transit routes back into the fabric.** The RFC 9234
role guards this: with `role = "route_server"` the route server attaches
OTC on egress and a conforming member drops OTC-marked routes it would
otherwise re-advertise. A member that ignores roles still needs its own
outbound filter — roles are defense in depth, not a substitute for it.
On Juniper cJunos Evolved 25.2R1.8-EVO, negotiate the client role with
`set protocols bgp group <group> otc-local-role route-server-client` (it also
displays received `Only-to-customer` attributes without that setting). Nokia
SR Linux 26.7.2 has no RFC 9234 role setting and retains attribute 35 as an
optional transitive unknown attribute.

**A member's routes vanish after enabling `next_hop_ownership`.** The
strict-peer gate (ADR-0107) rejected them pre-policy: the announced
NEXT_HOP is not that member's session address. A rejecting UPDATE logs at
`warn` with the peer, prefixes, offending next-hop tuple, and a `reason`
token (`foreign_next_hop`, `unscoped_link_local`, or, only on IPv6 link-local
sessions, `unverified_link_local_companion`). Each reason logs only its 1st,
2nd, 4th, 8th, ... rejecting UPDATE per connection, with that count in
`warning_updates`, so expect a handful of lines rather than one per UPDATE. The retained
rejected prefixes are listed by `rbgp rib received <peer> --rejected`. If
the member legitimately points at another of its own connections (same AS,
different port), unset the knob for that member — the strict pilot only
authorizes the session's own address.
