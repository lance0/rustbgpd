# Route-server migration notes

> **Document class: CURRENT.**

Map incumbent route-server concepts to rustbgpd.

For controllers that call GoBGP directly, see
[Migrate GoBGP gRPC clients](../how-to/migrate-gobgp-grpc-clients.md).

This page maps common FRR, BIRD, OpenBGPD, and ARouteServer route-server
concepts to rustbgpd's config and verification surfaces. Structure is
mechanical for BIRD 2/3, FRR, and GoBGP: `rbgp config import` translates their
supported structural subset and refuses to guess at anything else. There is
**no OpenBGPD importer**; use the manual mapping below. In every case, hand-map
untranslated policy and run the shadow trial before carrying production
traffic.

<a id="the-mechanical-first-step-bird-frr-and-gobgp"></a>
## Mechanical import: BIRD, FRR, and GoBGP

```bash
# 1. Translate the structure; the report lists every warning and stanza that
#    needs review, with source line numbers where available (exit 0 only
#    when neither exists; 1 = error: unreadable, unrecognized or
#    unparseable source, or the output could not be written; 2 = translated
#    but needs review; 3 = no usable local AS or neighbors, nothing written).
rbgp config import bird.conf --out config.toml

# 2. Hand-translate the reported policy stanzas to .rpol
#    (docs/reference/rpol-language.md), wire them into import/export chains, then
#    validate — --check also compiles every referenced .rpol file, and
#    warns (exit stays 0) for every eBGP neighbor still resolving no
#    explicit policy, by name and direction.
rustbgpd --check config.toml

# 3. Shadow trial (the cutover checklist below), then compare the
#    advertised view against the incumbent per member:
rbgp diff advertised --neighbor 198.51.100.2 --against bird-member.ndjson
```

The importer covers local AS and modes, router-id, neighbors (address,
remote AS, description), route reflector clients and cluster ID, peer
groups, address families, hold timers, passive mode, remote port, connect
retry, own-AS acceptance, AS override, local address, max-prefix limits and
closest actions (BIRD `block`/`warn`/`disable` and FRR `warning-only`; BIRD
`restart`, other trailing limit options, and conflicting per-family actions
emit a review warning), administrative-down state (BIRD `disabled`, FRR
`neighbor X shutdown [message ...]`, GoBGP `admin-down`). FRR BFD profiles,
BMP collectors and RPKI caches are mapped as described
[below](#frr-bfd-bmp-and-rpki), and so are
[GoBGP BFD, BMP and RPKI and BIRD RPKI](#gobgp-and-bird-session-settings).
BIRD BFD and BMP statements are reported with the rustbgpd settings to apply
by hand. FRR `network` prefixes become
[`[[networks]]`](../reference/configuration.md#networks), with the attributes
of their route-map if it does [nothing else](#frr-ttl-security-networks-and-vrfs).
MD5/auth presence is flagged but secrets are never imported. BIRD filters,
FRR route-maps/prefix-lists, and GoBGP policy-definitions are deliberately
not translated — a wrong mechanical policy translation would be worse than
the honest list; the sections below are the hand-translation map for exactly
those stanzas.

### Imported setting coverage

"Yes" means that the setting is translated, with a warning where the two
daemons differ. "By hand" means that the report lists the statement and names
the rustbgpd setting, if there is one. OpenBGPD has no importer.

| rustbgpd setting | FRR | BIRD | GoBGP |
|---|---|---|---|
| `passive`, `remote_port`, `connect_retry_time`, `local_address` | yes | yes | yes |
| `local_asn`, `local_asn_mode` | yes, except `dual-as` | yes | yes |
| `ttl_security`, `ttl_security_hops` | yes | by hand | by hand |
| `allow_own_as` | yes | yes | yes |
| `as_override` | yes | no such statement | yes |
| `[[networks]]` | `network` lines, with a route-map that only sets fixed values | by hand | no such statement |
| `[[bfd_profiles]]`, `bfd` | yes | by hand | yes |
| `[[bmp.collectors]]` | yes | by hand | yes |
| `[[rpki.cache_servers]]` | yes | yes | yes |
| `[global.next_hop_tracking]` | noted in the report | by hand | by hand |
| `[[fib_tables]]` | by hand | by hand | by hand |
| `[srv6]`, `[[srv6_locators]]` | by hand | not read | not read |
| `[[vrfs]]`, `vrf` of a neighbor | by hand | by hand | by hand |

### FRR BFD, BMP and RPKI

BFD:

- FRR decides per neighbor between single-hop and multihop BFD. With
  `ebgp-multihop` above 1 or `ttl-security`, it uses multihop, and so does the
  output. For a non-link-local iBGP neighbor the choice depends on FRR's interfaces, which
  the file does not show. The importer leaves `bfd` out there and names the
  neighbors: add it by hand, with `multihop = true` unless the neighbor is on a
  connected subnet.
- The result is written on each neighbor, not on its peer group. A neighbor
  added to the group later needs its own `bfd`.
- `shutdown` in a profile becomes `enabled = false` on its neighbors. Echo
  mode, passive mode, `minimum-ttl`, authentication, `bfd strict` and
  `bfd check-control-plane-failure` are reported.

BMP:

- FRR selects views per address family. A rustbgpd `monitor` view covers every
  family, so a collector can receive more than before; the report lists what.
- `max-retry` becomes `reconnect_interval`. The first wait is one second, and
  statistics go out every 60 seconds; neither can be changed.
- Collectors need a numeric address. Host names, listeners and route mirroring
  are reported.

RPKI:

- `polling_period`, `retry_interval` and `expire_interval` become the
  matching intervals. rustbgpd refuses a refresh interval above the expire
  interval, so such a pair is left out and reported.
- rustbgpd connects to all caches and uses the records of all. It has no
  `preference` and no source address per cache. SSH caches are reported.

### FRR TTL security, networks and VRFs

- `neighbor X ttl-security hops N` sets `ttl_security = true` and
  `ttl_security_hops = N` on the neighbor or peer group. As in FRR, the
  `no` form on a member brings back the value of its group.
- `network P route-map NAME` sets `communities`, `med` and `local_pref` of the
  `[[networks]]` entry if `NAME` is one permit entry that only sets fixed
  values: communities, large communities, route targets, metric, local
  preference and `origin igp`. With a `match`, a second entry, a relative
  value such as `set metric +10`, or any other statement, the prefix is left
  out, and the report names the `network` line and the route-map.
- A route-map that is also used elsewhere is still reported, because only its
  use on `network` lines is translated.
- `router bgp AS vrf NAME` is not read. rustbgpd can run
  [BGP neighbors in a VRF](../reference/configuration.md#bgp-neighbors-in-a-vrf)
  (alpha). Add them by hand with `[[vrfs]]`, `vrf` on each neighbor and a
  `[[fib_tables]]` entry for the table of the VRF. If the instance has its own
  AS, set it as `local_asn`.

### GoBGP and BIRD session settings

- rustbgpd accepts `local_asn` on eBGP sessions only. The importer leaves it
  off for iBGP neighbors and reflector clients, and says so. GoBGP looks only
  for the local AS in received paths. rustbgpd also looks for the global AS;
  `allow_own_as` can permit it.
- GoBGP BFD: a neighbor takes each value that it does not set from its peer
  group. The profile has the intervals in milliseconds. rustbgpd takes whole
  milliseconds from 100, a multiplier from 2 to 255, and port 3784, or 4784
  for multihop. With other values the neighbor comes without BFD, and the
  report says why.
- GoBGP `bmp-servers`: `route-monitoring-policy` sets `monitor`. A server with
  `both` is left out, because GoBGP 4 sends it no routes. rustbgpd sends
  statistics every 60 seconds.
- GoBGP `rpki-servers`: address and port. `record-lifetime` is not translated.
  It counts from the loss of the cache, while `expire_interval` counts from
  the last complete update.
- BIRD `protocol rpki`: `remote`, `port`, `refresh`, `retry` and `expire`. A
  cache with SSH, an MD5 password, a VRF or a template is left out, because
  rustbgpd would not reach it in the same way. rustbgpd has one table of
  records for all caches.
- BIRD and GoBGP neighbors in a VRF are left out. See the FRR VRF note above.

Compare the reported neighbor count with your source. A file can translate
even if some sessions do not. For example, an unsupported VRF or address
family appears as a single skipped header, not a list of every line inside it.
Read the defaults section (`defaults` in the JSON report) even if the
command exits 0. It lists up to eight differences for the role found in the
source and names the guide to read (`guide`). A clean translation says nothing
was skipped or flagged, not that neighbors will receive the same routes.
A source line that asks for what rustbgpd always does, such as FRR
`bgp always-compare-med`, is not reported.

- **FRR:** `remote-as external` becomes `remote_asn = "external"` on the
  static neighbor, including members of a peer group. This accepts any
  non-local AS, not just the one currently connected. Use a number to pin
  the peer. Write AS numbers in decimal, not dotted notation. The importer
  does not create dynamic ranges or separate BGP instances for VRFs.
  It also carries over graceful restart and the VPN, labeled unicast and
  EVPN families, and sets `honor_graceful_shutdown = true` because FRR lowers
  `LOCAL_PREF` on eBGP routes tagged `GRACEFUL_SHUTDOWN`. FRR sets `route-reflector-client` per family, rustbgpd per
  neighbor: if the families of a neighbor differ, the importer leaves
  `route_reflector_client` off and reports it.
- **BIRD:** the importer resolves earlier `define` statements with simple
  names and literal decimal AS numbers or IP addresses in `router id`,
  `local ... as` and `neighbor ... as`. It does not evaluate expressions
  or expand filters. Combine a template's `neighbor as N` and each member's
  address into `neighbor ADDRESS as N` before importing. When protocols use
  more than one `local ... as` ASN, the first becomes `[global].asn` and
  others become `local_asn`; unlike BIRD (which checks only each protocol's
  own `local as`), rustbgpd's inbound loop check rejects routes containing
  either `local_asn` or `[global].asn`. Explicit
  `graceful restart on` and `off` carry over; review helper-only mode,
  restart timers and long-lived restart separately.
- **GoBGP:** use TOML with `[global.config]` and `[[neighbors]]` at the
  top level. A `[bgp.*]` wrapper is not recognized. Write `peer-as` as
  an integer, not a quoted string. Translate `defined-sets`,
  `policy-definitions` and `apply-policy` together, including the default
  action. An omitted iBGP import filter can admit routes you used to reject.
- **BIRD and GoBGP reflectors:** both set the cluster ID per client, with
  the router ID as the default. rustbgpd has one `[global] cluster_id`; the
  importer reports clients that need another value.

The importer maps BIRD `local ADDRESS as ASN` and `source address`, FRR
`update-source` and GoBGP `transport.config.local-address` to `local_address`
on a neighbor or group. The address must be a usable IP in the peer's
transport family. Check the report for interface names and incompatible
addresses. If a group cannot supply one address to all members, the importer
writes it on compatible neighbors instead.

Check both directions before bringing up the session. `local_address` binds
outgoing BGP and requires the same destination on incoming connections. It
does not set the BFD source. Use wildcard listeners or include that address
in `[global].listen_addresses`. Explicit listeners need their addresses at
startup.

Static rustbgpd peers also dial out. Set
[`passive = true`](../reference/configuration.md#connecting-to-the-neighbor)
if only the neighbor should open the connection; the importer carries it over.
rustbgpd does not enforce BIRD `direct` or copy a `multihop` TTL to an
inbound GTSM check.
FRR `timers connect` and BIRD `connect retry time` do not set the hold
timer. The importer carries them over as `connect_retry_time`, which rustbgpd
doubles after repeated failures.

Check prefix limits before enabling an imported peer:

- With `action block`, BIRD 2.20.1 stays blocked until the limit resets,
  while BIRD 3.4.1 and rustbgpd accept new prefixes once the count falls
  below the limit.
- For BIRD `export limit` or OpenBGPD `max-prefix N out`, set
  `max_prefixes_out_ipv4_unicast` or `max_prefixes_out_ipv6_unicast`
  by hand and expect excess prefixes to be withheld instead of a shutdown.
- FRR warns above 75 percent by default. rustbgpd has no early warning
  unless you set `max_prefix_warning_percent`, which fires at the threshold.
- GoBGP counts paths **before** import policy. The importer sets
  `max_prefixes_received_ipv4_unicast` or `max_prefixes_received_ipv6_unicast`,
  so even rejected announcements count. Budget memory for rejected prefixes.
  With Add-Path, rustbgpd counts one prefix across all its paths.
  A GoBGP neighbor's own AFI-SAFI entry replaces the peer group's entry.
  If it omits the limit, rustbgpd still inherits the group limit.
  Move that neighbor to a group without the limit.

The importer preserves the hold time offered in OPEN, including BIRD's
240-second default and FRR's 180 seconds (`traditional`) or 9 seconds
(`datacenter`). An explicit neighbor or group timer takes precedence.
BGP uses the lower offer. rustbgpd derives the
keepalive interval from the negotiated hold time. A separate BIRD
`keepalive time` setting cannot override that ratio.
For GoBGP `hold-time = 0`, the importer emits the 90 seconds observed
in GoBGP 4.12.0. Check your source OPEN: `hold_time = 0` in rustbgpd
disables both BGP timers.

A BIRD peer without a channel cannot establish a session. An imported
peer without `families` can. Check channels inherited from templates,
and review iBGP exports: BIRD defaults to `export none`, whereas
rustbgpd permits otherwise eligible iBGP routes without an export policy.

Compare the winning path and next hop, not just the prefix count.
Unlike the defaults in FRR, BIRD, OpenBGPD and GoBGP, rustbgpd always
compares MED across neighboring ASes, so use import policy to set
`LOCAL_PREF` when one member should win regardless of MED.
A missing MED counts as zero, with no equivalent of FRR's `missing-as-worst`.
As with those daemons, an RPKI cache alone does not change the winner;
translate the policies that match validation state.
The [remaining tie-breaks](../reference/limitations.md#routing-role) can
also change the winner.
On a shared link, BIRD and FRR can keep a
third-party next hop where ordinary rustbgpd eBGP rewrites it to self.
GoBGP also avoids sending paths containing the destination AS; check
export policy if the receiver relies on that filter.
When comparing captures, FRR can send a shared update back to the
neighbor that supplied the path. rustbgpd excludes that neighbor.

BIRD and GoBGP accept a different first AS by default. rustbgpd treats
such eBGP unicast announcements as withdrawals. On a **member** facing a
transparent route server, use `role = "route_server_client"`. This is not
the server's `route_server_client = true` setting.

A clean structural import does not guarantee the same BGP OPEN. Compare
negotiated capabilities in the shadow trial, even for peers with no
explicit capability settings:

- FRR 10.7.1 offers Add-Path receive by default. To keep receiving more
  than one path per prefix, set `receive = true` in `[neighbors.add_path]`.
  Sending multiple paths is a separate choice.
- By default, rustbgpd advertises graceful restart with a 120-second restart time and
  lists its supported families, whereas BIRD 2.20.1, BIRD 3.4.1 and FRR
  10.7.1 default to helper-only offers without family entries.
  There is no helper-only setting in rustbgpd; `graceful_restart = false`
  also stops it from retaining a restarting peer's routes.
- To keep routes beyond normal restart as BIRD can by default, set
  `llgr_stale_time` to a positive limit and check the peer's offer.
- FRR starts its stale-path timer at disconnect. rustbgpd bounds the outage
  with `gr_peer_restart_time_max` and the wait after reconnect with
  `gr_stale_routes_time`; the importer sets both to an explicit
  `stalepath-time`.
- GoBGP 4.12.0 defaults to plain route refresh without graceful restart.
  The importer sets `graceful_restart = false` unless the peer or its group
  enables restart. Check restart time and per-family negotiation when enabled.
  rustbgpd also offers enhanced route refresh.
- For IPv4 unicast, GoBGP offers Extended Next Hop even without IPv6
  unicast. rustbgpd offers it with both families. BIRD and ordinary FRR
  IP peers default to off.

GoBGP FlowSpec families are outside the importer's unicast subset. Add
them manually and [check negotiation and export](../explanation/use-cases.md#1-ddos-mitigation-flowspec--rtbh)
before cutover. A clean config check cannot tell you which families a peer
will negotiate.

Because no policy is translated, the emitted `[global]` sets
`ebgp_requires_policy = true` (ADR-0112) — a knob the source config did not
ask for, so the import report says so and why. Every eBGP direction that
resolves no explicit policy runs the RFC 8212 reserved deny until you
configure one: the session establishes and carries nothing in that direction,
rather than silently passing everything. Each direction starts carrying
traffic as its chain lands. Delete the line from the emitted config to run
permit-all instead; it is startup-only, so changing it later needs a restart
rather than a reload.

Either way, `rustbgpd --check` names every eBGP neighbor that still resolves
no explicit policy and the directions it is missing, and summarizes as
`config VALID, <n> WARNINGS — NOT a clean check` rather than `config OK`. It
does not fail: a permit-all route server is a legitimate configuration, and
so is a deliberately empty one mid-migration.

The importer deliberately reads one BIRD source file and does not resolve files
named by standalone `include` statements. Flatten every referenced file into
one source before importing. Standalone `include` statements that remain are
reported with their source line and make the translated skeleton exit 2 for
operator review.

Do not pass an OpenBGPD `bgpd.conf` under another `--format`: its grammar and
semantics are not supported. Start with the baseline below and migrate each
peer and policy explicitly.

## Baseline rustbgpd shape

Start from:

- [`examples/route-server/config.toml`](../../examples/route-server/config.toml)
- [`examples/route-server/hygiene.rpol`](../../examples/route-server/hygiene.rpol)
- [`docs/cookbook/route-server.md`](route-server.md)

Core member shape. The member uses the example's global `import_chain`; a
member's own `import_policy_chain` replaces that chain, so it must name every
policy that still applies:

```toml
[[neighbors]]
address = "198.51.100.2"
remote_asn = 64501
description = "member-alpha"
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true
role = "route_server"
max_prefixes = 50000
```

For path hiding, prefer Add-Path receive on the member. The
`[neighbors.add_path]` table belongs to the `[[neighbors]]` block above it:

```toml
[[neighbors]]
address = "198.51.100.2"
remote_asn = 64501
description = "member-alpha"
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true
role = "route_server"
max_prefixes = 50000

[neighbors.add_path]
send = true
send_max = 8
```

For members that cannot receive Add-Path, use the RFC 7947 §2.3 per-client-best
fallback. `per_client_best` is a per-neighbor key and requires
`route_server_client = true`:

```toml
[[neighbors]]
address = "198.51.100.3"
remote_asn = 64502
description = "member-beta"
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true
per_client_best = true
role = "route_server"
max_prefixes = 50000
```

## FRR

Common FRR route-server member shape:

```frr
router bgp 65500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 route-server-client
 neighbor 198.51.100.2 local-role rs-server strict-mode
 neighbor 198.51.100.2 maximum-prefix 50000
 no bgp ebgp-requires-policy
```

Before enabling exports, review the route-server settings below.
`route_server_client` enables transparent BGP path advertisement for
the whole neighbor. Check every family if FRR set it on only one.
`role` advertises the local RFC 9234 role, and `strict_role` requires a
compatible role from the member. Leave `strict_role` false if the source
omits `strict-mode`. The importer translates the router-level limit as
IPv4 unicast, not as a limit across all families.
FRR and GoBGP pass control communities between clients unless policy
acts on them. Set `rs_control_communities = false` for that behavior.
FRR and rustbgpd preserve the unicast next hop between clients. For routes
from a non-client, FRR drops a learned MED and uses its own next hop unless
the received hop is on the client's subnet. rustbgpd keeps both attributes.

```toml
[[neighbors]]
address = "198.51.100.2"
remote_asn = 64501
route_server_client = true
role = "route_server"
strict_role = true
rs_control_communities = false
max_prefixes_ipv4_unicast = 50000
```

Notes:

- FRR peers receiving transparent route-server paths need first-AS
  enforcement relaxed on the member side, because the route server's AS is not
  first in the AS_PATHs it forwards. The working form is **per-neighbor**:

  ```frr
  ! in the member's own FRR config, once per route-server neighbor
  no neighbor 198.51.100.1 enforce-first-as
  ```

  The global `no bgp enforce-first-as` alone is **insufficient** in FRR 10.3.1.
  FRR 10.7.1 logs `incorrect first AS` and treats the offending updates as
  withdrawn instead of resetting. The session stays Established, but the
  member holds zero routes. `rbgp rib
  advertised` on the route server still shows the routes sent — it reports
  local send-side state, not what the member accepted. Check `PfxRcd` on the
  member. After the fix on the member, run `rbgp neighbor <member> refresh-out`
  on the route server: the routes that FRR dropped do not come back by
  themselves.
- Plain `network` prefixes become
  [`[[networks]]`](../reference/configuration.md#networks). The daemon
  announces them without requiring a matching kernel route, while FRR by
  default waits for one. A `network ... route-map` warns: translate its
  static communities, `local_pref`, `med` and `next_hop` into the
  `[[networks]]` entry and its conditions into export policy by hand.
  For `redistribute`, arrange route injection and withdrawal (`rbgp rib add`).
  Export policy cannot originate a route. `distance` has no rustbgpd
  equivalent; `[[fib_tables]].metric` is a kernel metric, not
  administrative distance. `table-map` warns because
  `[[fib_tables]].policy` filters BGP best routes and does not rewrite
  attributes. GoBGP Zebra integration and BIRD static or kernel protocols
  also warn with the `[[fib_tables]]` and `[[networks]]` fields to copy by
  hand; there is no automatic redistribution.
- Check each `next-hop-self` attachment. Ordinary eBGP rewrites the next
  hop by default. For iBGP, use `set next-hop self` in the appropriate
  export policy and check the advertised next hop.
- `bgp bestpath as-path multipath-relax` becomes `[global]`'s
  `multipath_relax = true`. It does not enable ECMP by itself. Configure
  the path count in `[[fib_tables]]` if you install multiple paths. Otherwise
  remove the line: it has no effect and `--check --strict` reports it.
- FRR route-maps map naturally to TOML policy definitions for simple match/set
  chains, or to `.rpol` for reusable hygiene logic. The M80 receipt proves
  route-for-route parity between `.rpol` and FRR route-maps for the core
  import/export pattern.
- For `addpath-tx-all-paths`, set `send = true` under `[neighbors.add_path]`
  and omit `send_max` unless you want a local cap.
- To match FRR's treatment of `BLACKHOLE` between members, add `NO_EXPORT`
  with `match_community = ["BLACKHOLE"]` and `set_community_add = ["NO_EXPORT"]`
  on import rather than enabling `honor_blackhole`, which stops redistribution.
- Set `[global] honor_graceful_shutdown = true` to match FRR's automatic
  reduction of `LOCAL_PREF` to zero on eBGP routes marked `GRACEFUL_SHUTDOWN`.
- FRR can remove private ASNs toward a route-server client, but rustbgpd
  skips `remove_private_as` for those clients, so arrange any required
  removal at the source.

## BIRD

Common BIRD route-server ideas:

```bird
protocol bgp member_alpha {
  local as 65500;
  neighbor 198.51.100.2 as 64501;
  rs client;
  enforce first as off;
  ipv4 {
    import filter ixp_import;
    export filter ixp_export;
    add paths tx;
  };
}
```

Imported neighbor with Add-Path send configured by hand:

```toml
[[neighbors]]
address = "198.51.100.2"
remote_asn = 64501
hold_time = 240
route_server_client = true
rs_control_communities = false
interpret_rfc1997 = true
families = ["ipv4_unicast"]

[neighbors.add_path]
send = true
send_max = 8
```

Notes:

- BIRD's `rs client` maps to `route_server_client = true`.
- The example caps Add-Path at eight paths per prefix; omit `send_max`
  to send all eligible paths as BIRD does with `add paths tx`.
- BIRD's `interpret communities` is on by default, also with `rs client`: a
  route with `NO_EXPORT`, `NO_EXPORT_SUBCONFED` or `NO_ADVERTISE` then reaches
  no member. rustbgpd passes a member's communities on by default. The importer
  keeps BIRD's behavior and writes
  [`interpret_rfc1997 = true`](../reference/configuration.md#rfc-1997-no_export-egress-enforcement-interpret_rfc1997),
  or `false` if your config has `interpret communities off`.
- The importer turns off built-in route-server control communities. Translate
  any steering rules in the source filters separately.
- BIRD's `secondary` path-hiding mitigation maps to `per_client_best = true`
  for non-Add-Path members.
- BIRD filter functions map best to `.rpol` named policies and parameterized
  policies. Keep prefix/community data in named sets so `rbgp policy check` and
  `rbgp policy test` can validate changes before reload.

## OpenBGPD

OpenBGPD route-server deployments commonly combine global
[`transparent-as yes`][openbgpd-transparent-as] with per-neighbor policy and,
where path hiding must be mitigated,
[`rde evaluate all`][openbgpd-rde-evaluate]. Map those concepts as follows:

- The closest mapping for transparent route-server export is
  `route_server_client = true` on each member; also set
  `role = "route_server"` so RFC 9234 role negotiation is explicit.
  With this role, rustbgpd adds the OTC attribute (35) to IPv4 and IPv6
  unicast routes, even for a member that sends no Role, as RFC 9234 requires.
  OpenBGPD adds none without a `role`, so expect the difference on the
  wire; `rbgp rib sent` does not show OTC.
  The flags are not a complete policy conversion. As with OpenBGPD's
  `transparent-as`, a member's `NO_EXPORT` and `NO_ADVERTISE` pass through to
  the other members by default
  ([`interpret_rfc1997`](../reference/configuration.md#rfc-1997-no_export-egress-enforcement-interpret_rfc1997)).
  One important non-equivalence remains: a route to which rustbgpd's own
  policy or `honor_blackhole` adds `NO_ADVERTISE` reaches no member. Audit any
  site policy that adds that community for members to act on. A member's
  blackhole request with `BLACKHOLE` and `NO_ADVERTISE` also reaches the other
  members while `honor_blackhole` is off. To stop it, set
  `interpret_rfc1997 = true` or deny such routes in export policy.
- Set `rs_control_communities = false` to relay steering communities
  unchanged when the OpenBGPD rules did not interpret them.
- Both daemons pass `GRACEFUL_SHUTDOWN` (`65535:0`) through without lowering
  `LOCAL_PREF` by default. An OpenBGPD rule that lowers `localpref` on
  `GRACEFUL_SHUTDOWN` maps to `honor_graceful_shutdown = true` under
  `[global]`.
- Map inbound and outbound rules to `import_policy_chain` and
  `export_policy_chain`; translate the policy itself by hand to `.rpol`.
- `rde evaluate all` maps to `per_client_best = true` for a member that cannot
  receive Add-Path. Prefer negotiated Add-Path where the member supports it.
  One difference is expected: if a member's own path wins, `per_client_best`
  sends that member the next permitted path. OpenBGPD sends it none.
- `max-prefix N` counts received prefixes before the filters. Map it to
  `max_prefixes_received_ipv4_unicast` and `max_prefixes_received_ipv6_unicast`.
  `max_prefixes` counts accepted prefixes only, so a member that leaks
  prefixes your filters reject would stay up. OpenBGPD counts both families
  of a session together, and gives `restart` in minutes;
  `max_prefix_restart_seconds` is in seconds.
- A neighbor configured `down` maps to `admin_down = true`.
- Translate authentication, timers, max-prefix limits, and address-family
  enablement peer by peer. The importer cannot inventory or warn about omitted
  OpenBGPD-only settings for you.
- To keep an OpenBGPD session up but send nothing to a migrated member, put
  `deny quick to <member>` before the other outbound rules and run
  `bgpctl reload`. Without `quick`, a later `allow` wins.

For an OpenBGPD **member**, put `enforce neighbor-as no` in the neighbor
block for each transparent route server. Otherwise OpenBGPD 9.3 can reset
the session with NOTIFICATION 3/11 on the first path from another member.
See [route-server failure modes](route-server.md#failure-modes).

Validate the completed config with `rustbgpd --check --strict`, then compare
each member's post-filter view manually as described below.

## Origin validation communities

GoBGP 4.12.0 and rustbgpd pass a member's origin validation state to
other route-server clients, unlike FRR 10.7.1, BIRD 2.20.1 and 3.4.1,
and OpenBGPD 9.3.
To keep those states off the wire without losing route targets, set
`set_community_remove = ["OV_VALID", "OV_NOT_FOUND", "OV_INVALID"]`
in the export policy.
Use `match_rpki_validation` for the local cache result rather than
trusting a member's community.

## ARouteServer

ARouteServer 1.27.0 writes `interpret communities off` in BIRD files by default
(`rfc1997_wellknown_communities.policy: "pass"`). The importer sets
`interpret_rfc1997 = false` for those members, so `NO_EXPORT` and
`NO_ADVERTISE` pass between them as before.

ARouteServer-generated configs usually encode member inventory, max-prefix
limits, bogon / hygiene / RPKI policy, route-server transparency, and
path-hiding settings. Most of this does not need hand-migration:
[`tools/rs-config-render/`](../../tools/rs-config-render/README.md) renders
rustbgpd config and `.rpol` filters directly from `arouteserver
template-context` output, keeping the existing `general.yml`/`clients.yml`
workflow — the end-to-end walkthrough is
[ixp-filter-pipeline.md](ixp-filter-pipeline.md). Enabled ASPA verification is
translated when `cfg.rpki_aspas.source` is `rtr` (the daemon reads ASPAs over
RTR version 2); JSON-sourced ASPA, not-performed tagging, and a per-client
`enabled` flag with the general switch off stay refused. With several
candidates for one prefix, validation state does not affect which one is
advertised, as with ARouteServer's BIRD templates. Leave `[rpki]
rank_by_validation` unset during the comparison: it adds a preference that those
templates do not have, and it is for deployments that depend on the order from
earlier releases. An AS that sets it sets it on every router, with equivalent
caches. Blackhole requests are
[checked more strictly](../../tools/rs-config-render/README.md#blackhole-requests)
than by ARouteServer when a client's prefix enforcement is off. The renderer
refuses other knobs it cannot map faithfully (see its
README); a site relying on those, or hand-tuned ARouteServer output, follows
the manual path:

1. Export member inventory to `[[neighbors]]` rows.
2. Convert shared prefix/community lists to `.rpol` `prefix-set` /
   `community-set` declarations.
3. Convert import hygiene to a named `.rpol` policy and keep per-member
   exceptions as parameters or per-neighbor chain overrides.
4. Choose one path-hiding mode per member:
   - Add-Path-capable members: `[neighbors.add_path] send = true`
   - legacy members: `per_client_best = true`
5. Run a shadow trial and compare `rbgp rib advertised` output against the
   incumbent route server's BMP/MRT/looking-glass view.

Minimal generated-neighbor target shape:

```toml
[[neighbors]]
address = "198.51.100.2"
remote_asn = 64501
description = "member-alpha"
route_server_client = true
role = "route_server"
max_prefixes = 50000
import_policy_chain = [
    "reject-rpki-invalid",
    "ixp-hygiene",
    "reject-special-purpose",
    "reject-outside-routing-table",
    "reject-long-prefixes",
    "member-alpha-in",
]
export_policy_chain = ["member-alpha-out"]
per_client_best = true
```

Before a member connects, you can
[check your config against its recorded routes](../how-to/offline-import-check.md).
That covers the import side only.

## Capturing the incumbent's advertised view

One snapshot per member, produced on (or from) the incumbent route
server with the [snapshot adapters](../how-to/ribdiff.md#snapshot-adapters).
They need only Python 3 and its standard library. Set `adapters` for your
installation. With the container image, extract the matching release archive
and run the scripts on the host.

```bash
adapters=/usr/share/rustbgpd/ribsnap  # .deb or .rpm
# adapters=share/ribsnap              # from the extracted archive root
# adapters=scripts/ribsnap            # from the checkout root
```

All converters exit 0 with the snapshot on stdout, or 2 (nothing emitted)
when they detect malformed input. Check the original capture against
the incumbent's export count: a file cut off between routes can still parse.

### BIRD 2/3 (verified: 2.0.12 and 3.3.1)

```bash
birdc show route export <member-protocol> all > bird-<member>.txt
"$adapters/bird2-export-to-ribsnap.py" \
    --peer <member-ip> --peer-asn <member-asn> bird-<member>.txt \
    > bird-<member>.ndjson
```

BIRD prints a blank `BGP.community:` or `BGP.large_community:` line when
filters removed every value, and continues long lists on further lines
(checked with 2.19.3 and 3.4.1). The adapter reads the first as an empty
list, equal to an absent attribute, and joins the second. It refuses a
capture whose last line has no newline, because that file was cut off.

On BIRD 3, enable `export table on` on the member channel and capture the
retained post-policy view with `birdc show route export table
<member-channel> all`. The adapter accepts BIRD 3's lowercase `bgp_*`
attributes while retaining the historical `bird2-export/1` source ID.
Preconfigure the option before shadowing or use a maintenance window: changing
it restarts the channel. If a restart is unacceptable, use the on-the-fly
`show route export <member-protocol> all` view instead; it is less exact.

Prerequisites and limitations:

- `show route export P` computes P's export filters on the fly — no
  config change needed, but it reflects the table *now*, not what was
  actually sent. If the incumbent has `export table on` (an Adj-RIB-Out
  kept per protocol, at ~one table's memory cost per member), capture
  that instead (`show route export table <member-protocol>.ipv4 all`, or
  `.ipv6` for IPv6) for a true sent-view; the converter accepts both
  (same text format).
- The view is pre-encoding: locally-originated routes carry no
  `BGP.as_path` / `BGP.next_hop` / `BGP.origin` — those fields are
  omitted, never fabricated. If your capture includes RS-originated
  routes, add `--ignore-attribute` for the missing fields.
- BIRD shows `BGP.local_pref` for a member route even though the eBGP
  UPDATE omits LOCAL_PREF. The adapter preserves that value, and
  `rbgp diff advertised` leaves it out for eBGP members on both sides.
- `BGP.ext_community` is printed symbolically and is skipped (stderr
  note). Compare these communities on the receiving member before using
  `--ignore-attribute extended_communities`.
- For `BGP.next_hop: 2001:db8::2 fe80::2`, the adapter records only
  `2001:db8::2`. On a shared LAN, BIRD can send both addresses while
  [strict peer ownership](../reference/configuration.md#next_hop-ownership-enforcement-next_hop_ownership-adr-0107)
  keeps only the global one. RFC 2545 §3 calls for both when the server,
  next hop and receiving peer share a subnet. Check that the member
  resolves the global address and forwards traffic without the companion.
  Also inspect Only-to-Customer (OTC) on the wire:
  `role = "route_server"` can add it even when BIRD sent none. Neither
  difference appears in this comparison.

### FRR (verified: 10.3.1)

```bash
vtysh -c "show ip bgp neighbor <member-ip> advertised-routes detail json" \
    > frr-<member>.json
"$adapters/frr-advertised-to-ribsnap.py" \
    --peer <member-ip> --peer-asn <member-asn> frr-<member>.json \
    > frr-<member>.ndjson
```

Prerequisites and limitations:

- The `detail` form is required — the summary form
  (`advertised-routes json`) has no community information at all, and
  the converter refuses it (exit 2) rather than emit a snapshot that can
  never show a communities difference. Both forms are post-policy
  (outbound route-map rewrites are reflected; verified on 10.3.1).
- The detail form lists every RIB path per advertised prefix, including
  paths not advertised to this member; only the
  `bestpath.overall == true` path is converted. Members with
  `addpath-tx-all-paths` are not supported by this converter.
- The view is pre-prepend / pre-nexthop-rewrite: `aspath` excludes FRR's
  own ASN and self-originated routes show next hop `0.0.0.0` (omitted,
  never fabricated). Toward `route-server-client` members there is no
  prepend or rewrite, so member-learned routes compare fully.
- FRR emits `metric: 0` whether MED was absent or zero; both convert to
  an omitted `med` because the incumbent source cannot distinguish them.
- `extendedCommunity` is rendered symbolically and skipped (stderr
  note).

### GoBGP (verified: 3.37.0)

```bash
gobgp neighbor <member-ip> adj-out -j > gobgp-<member>.json
"$adapters/gobgp-adjout-to-ribsnap.py" \
    --peer <member-ip> --peer-asn <member-asn> gobgp-<member>.json \
    > gobgp-<member>.ndjson
```

Prerequisites and limitations:

- `adj-out` is a true post-policy Adj-RIB-Out (own-ASN prepend and
  next-hop rewrite included), so no attribute needs to be ignored.
- With Add-Path send negotiated, `adj-out -j` emits one entry per path
  but no path identifier (verified on 3.37.0): duplicates become
  repeated route records. The diff compares multiplicity and never
  compares path IDs, so this is lossless for the verdict.
- Extended communities are rendered structurally and skipped (stderr
  note).

### OpenBGPD (manual post-filter view)

OpenBGPD's documented [`show rib out`][openbgpd-bgpctl-out] view of the
filtered routes sent to one neighbor is:

```sh
bgpctl show rib out neighbor <member-ip> detail
```

Inspect this per member during the shadow trial. rustbgpd does not ship a
`bgpctl` output adapter, so this text cannot be passed directly to `rbgp diff
advertised` and must not be relabeled as an `rbgp-ribsnap/2` snapshot.

OpenBGPD's generic [`dump table-v2`][openbgpd-dump] is a dump of a named RIB,
not proof of a per-member post-policy Adj-RIB-Out. Likewise, neighbor-scoped
[`dump updates out`][openbgpd-neighbor-dump] records ongoing BGP activity after
capture starts; it is not a complete point-in-time advertised snapshot.
Neither source satisfies
`--view adj-rib-out-capture` on its own. Use the manual `bgpctl` view, or an
independently captured source that can genuinely attest to the MRT/BMP
post-policy boundaries below.

### MRT dumps

If the incumbent's advertised view exists as an MRT `TABLE_DUMP_V2`
file, convert it in-binary:

```bash
rbgp diff snapshot from-mrt capture.mrt --view adj-rib-out-capture \
    --neighbor <member-ip> --neighbor-asn <member-asn> > mrt-<member>.ndjson
```

`--view` is the honesty gate: `TABLE_DUMP_V2` is by default a collector
RIB view, and only a dump you can attest is a per-client post-policy
capture (`adj-rib-out-capture`) is comparable. `--view loc-rib` and
`--view adj-rib-in` are refused with exit 2 — a Loc-RIB compared against
an Adj-RIB-Out reports every export-policy effect as divergence.

### BMP (RFC 8671 post-policy Adj-RIB-Out)

If the incumbent supports BMP with the RFC 8671 post-policy Adj-RIB-Out
view, its BMP feed is a wire-true multi-member capture — no per-member
CLI exports, and it carries attributes no CLI view renders (preserved
as `unknown_attrs`). Point the incumbent's BMP export at a listener,
capture the raw bytes from the **start** of the BMP session, and stop
only after every member's initial dump has completed:

```bash
nc -l 11019 > incumbent.bmp
rbgp diff snapshot from-bmp incumbent.bmp > incumbent.ndjson
```

Prerequisites and limitations:

- The incumbent must be configured to export the **post-policy
  Adj-RIB-Out** monitoring view (O=1/L=1). The default Adj-RIB-In feed
  is skipped with a note; a pre-policy Adj-RIB-Out feed (L=0) is
  refused as non-comparable.
- The capture must include the session start (Initiation and Peer Ups
  carry the negotiated OPENs that drive Add-Path decoding) and each
  member's End-of-RIB. **A peer/family without End-of-RIB is an
  incomplete dump and the conversion is refused (exit 2)** — a
  truncated capture must never read as "in sync". Exclude peers you
  don't care about with `--neighbor` if they never
  completed.
- Live churn during the capture is fine: updates that interleave with
  the initial dump supersede it, and post-End-of-RIB stats (RFC 8671
  types 15/17) are cross-checked against the folded state.
- Offline only: capture to a file first; the adapter does not read from
  a socket. Full contract in [`docs/how-to/ribdiff.md`](../how-to/ribdiff.md).

### Example reports

From the M83 multi-stack lab (FRR member AS 65003 advertising three
prefixes with MED 55 and community 65003:99 toward the route server at
10.83.3.1). The equal outcome, exit 0:

```text
diff advertised: incumbent "frr-advertised/1 view=adj-rib-out-capture m83-frr-member" (generation 7) vs rustbgpd-grpc (adj-rib-out, advertised)
schema rbgp-ribdiff/1; normalization v1; ignored attributes: as_path, next_hop
live-source notes:
  - as_path: the daemon proto exposes a flattened ASN list, so AS_PATH is compared as a single AS_SEQUENCE on both sides; AS_SET structure is not compared
  - unknown attributes: path attributes outside the typed set (origin, as_path, next_hop, med, local_pref, communities, extended/large communities) and the Partial flag of a community attribute are not visible over gRPC and are not compared
  - local_pref: no UPDATE to an eBGP neighbor carries LOCAL_PREF, so it is left out on both sides for eBGP neighbors; every UPDATE to an iBGP neighbor carries it, so there an absent value counts as 100 on both sides
  - encode-time attributes: the transport finalizes each UPDATE after the advertised view is computed — the eBGP local-ASN prepend and remove-private-as, the eBGP next-hop rewrite to the local address (default for peers that are not route-server clients, or `set next-hop self`), and the GRACEFUL_SHUTDOWN community added by `rbgp gshut` — so a BMP rib_out_post capture carries them and the live side does not; a `set next-hop <ip>` is stored and visible. For ordinary eBGP, the live side can show a learned MED and non-transitive extended communities removed on the wire. A MED set by export policy is sent, as are those communities with send_non_transitive_extended_communities = true
  - update groups: a peer sharing an update group has no stored per-peer Adj-RIB-Out; its live view is synthesized from the group table minus its own-sourced routes, exact-export rejections, and outbound prefix-limit exclusions
  - aggregation: AGGREGATOR and ATOMIC_AGGREGATE are exposed over gRPC but rbgp-ribsnap/2 has no field for them, so the live side drops them; a from-bmp snapshot keeps them in unknown_attrs, which diverges unless --ignore-attribute unknown is passed
  - generation: the route-page epoch/generation pair is a process-local consistency fence, compared only across live pages and peers; it is not a RIB snapshot generation and is never compared with the producer-local snapshot header generation
verdict: in_sync
per-peer summary:
  10.83.3.1 AS65500 ipv4_unicast: matched 3, incumbent-only 0, rustbgpd-only 0, attribute-changed 0, multiplicity-changed 0
```

The explained-difference outcome, exit 1: rustbgpd rejected
100.68.0.0/24 at import (RPKI-invalid under the lab's VRP set), so the
incumbent advertises one route the shadow does not — an expected,
explainable divergence during a migration that tightens ROV:

```text
verdict: divergent
per-peer summary:
  10.83.3.1 AS65500 ipv4_unicast: matched 2, incumbent-only 1, rustbgpd-only 0, attribute-changed 0, multiplicity-changed 0
differences (1 total, showing 1):
  - 10.83.3.1 ipv4_unicast 100.68.0.0/24 [incumbent-only]
```

(Header and live-source notes identical to the equal report and elided
here.) Divergences you cannot explain from a deliberate policy delta are
cutover blockers.

## Route-reflector snapshot comparison

For VPNv4, VPNv6 and EVPN types 1–5, [capture the sessions to the same client](../how-to/ribdiff.md#compare-vpn-and-evpn-reflection).
Use the UPDATEs the client received, even if FRR lists more routes as advertised.

For unicast, `rbgp diff snapshots` compares two post-policy BMP-derived snapshots,
including ORIGINATOR_ID, CLUSTER_LIST, and NEXT_HOP. The live advertised
query runs before the transport adds the reflection attributes. The offline
command uses the existing RPC-independent comparison engine and snapshot
schema.

**Two Junos incumbents are recorded.** A
[vJunos-router 25.4R1.12 receipt](../artifacts/interop/rr-vjunos-bmp-20261205T210759Z/README.md)
compares Junos `route-monitoring rib-out post-policy` with rustbgpd 0.85.0
on 300 IPv4 and IPv6 unicast prefixes from two reflector clients, a quarter
of them contested, with both candidates of every contested prefix in each
reflector's input. The equal run is in sync; changing only the cluster ID,
or adding one export community, changes only that attribute on every route.
A [cJunos Evolved 25.2R1.8-EVO receipt](../artifacts/interop/rr-evo-bmp-20261206T012938Z/README.md)
repeats the same comparison with the same results. Neither covers other Junos
releases or platforms, Add-Path, non-client peers, VPN families, churn or
scale. The [Junos trial guide](../../tests/interop/scripts/rr-vjunos-bmp-trial.md)
repeats either with an operator-supplied image.

The pinned FRR 10.7.1 and GoBGP 4.13.0 BMP exporters cannot act as the
incumbent: they provide received-route pre/post-policy views and a local-RIB
view, without the required RFC 8671 Adj-RIB-Out flag.
[GoBGP 4.13.0 source inspection](https://github.com/osrg/gobgp/blob/v4.13.0/pkg/server/bmp.go#L197-L217)
confirms that the newer pin still selects received-route and best-path
events.

A future qualified capture must meet these conditions:

- Both daemons export BMP version 3 **post-policy Adj-RIB-Out** (O=1, L=1)
  toward the same observer address and ASN, with the same families and
  negotiated Add-Path mode.
- Both see the same settled iBGP routes and policies. The observer does not
  use the shadow's routes for forwarding.
- rustbgpd's `[global].cluster_id` matches the incumbent's cluster ID for
  the comparison, so a deliberate cluster-ID difference does not produce
  a CLUSTER_LIST difference. Keep router IDs distinct. This does not cover
  ORR-specific selection or normalize cluster IDs.
- Each selected family has Peer Up and End-of-RIB in the capture. A late
  rustbgpd collector has no automatic outbound reconnect dump; the
  [complete capture/replay procedure](paired-route-servers.md#inter-rs-consistency-rbgp-diff-advertised)
  explains its boundary. `refresh-out` scheduling alone is insufficient.

Given captures that meet those conditions, compare the files offline:

```bash
if rbgp diff snapshot from-bmp incumbent.bmp --neighbor 192.0.2.30 \
       --generation 7 > incumbent.ndjson &&
   rbgp diff snapshot from-bmp rustbgpd.bmp --neighbor 192.0.2.30 \
       --generation 7 > rustbgpd.ndjson; then
    rbgp diff snapshots incumbent.ndjson rustbgpd.ndjson --json > rr-diff.json
    echo $?  # 0 in sync, 1 divergent, 2 refused
fi
```

All attributes remain included. In `attribute_deltas`, `unknown` entries
with `type_code: 9` carry ORIGINATOR_ID and type 10 carries CLUSTER_LIST,
including every value byte. A next-hop change has its own `next_hop` delta.
A generation label is self-attested; it names a capture round without
proving the routers were synchronized. Preserve both BMP files, converted
snapshots, daemon versions/configurations, and report for qualification.

## Cutover checklist

1. Build the candidate config and run `rustbgpd --check --strict`.
2. Run `rbgp policy check` for every `.rpol` file.
3. Use a separate address and safe copies of the member sessions. A
   non-production listener or `listen_port = 0` does not stop outbound
   connections to the members' TCP/179. Keep trial routes out of the
   members' forwarding tables. A single
   [feed from the incumbent](route-server-shadow-pilot.md#b--incumbent-fed-no-member-involvement-at-all)
   cannot test per-member exports: the incumbent has already selected
   and filtered those paths. For the member-session trial, keep
   `route_server_client = true`, `role = "route_server"`, and the same
   import/export chains you intend to use after cutover, so the trial
   exercises the production policy.
4. Compare received and advertised views:

   ```bash
   rbgp rib recv <member>
   rbgp rib sent <member>
   rbgp rib --prefix <prefix> advertised <member> --explain
   ```

   Then run the systematic per-member advertised-view diff: export the
   incumbent's advertised routes to an `rbgp-ribsnap/2` NDJSON snapshot
   with a bundled BIRD/FRR/GoBGP adapter (OpenBGPD is manual unless an
   independently captured MRT/BMP source satisfies the stated boundary;
   format details in
   [`docs/how-to/ribdiff.md`](../how-to/ribdiff.md)) and compare it against the live
   Adj-RIB-Out:

   ```bash
   rbgp diff advertised --against incumbent.ndjson  # peers with route records
   rbgp diff advertised --against incumbent.ndjson --neighbor <member1> --neighbor <member2>
   ```

   Repeat `--neighbor` for every expected member, including those with
   empty exports. Check each family against the matching daemon socket.
   Confirm any ignored attributes independently on the receiving member.

   Exit code 0 means complete inputs with no semantic differences, 1
   means differences (listed in the report), and 2 means the comparison
   was refused (incomplete, stale, or over-limit input or an operational
   error; never treated as equal). Gate each cutover batch on exit code 0
   for its members.

5. Validate the path-hiding mitigation per member: for Add-Path members,
   verify multiple candidate paths are present; for non-Add-Path members,
   verify `Distribution Mode: per_client_best` (`rbgp neighbor <member>`)
   and inspect the candidate ladder with `--explain`.

6. Confirm counters stay quiet after convergence (`--all` includes zero-hit chains and terms):

   ```bash
   rbgp policy stats --direction both
   rbgp metrics | grep -E 'route_refresh|session_state|update_group'
   ```

7. Generate a support bundle before and after the trial:

   ```bash
   rbgp doctor --output ./support-rs-shadow.tar.gz
   ```

8. Cut member sessions in small batches. Keep the incumbent read-only during the
   first batch so advertised-view diffs remain available.

### Replacing one server at the same address

When the address stays with the server, the two daemons cannot keep
simultaneous sessions to the same members at that address. Use the other
[route server](paired-route-servers.md) for continuity. Before stopping
BIRD, save its config and per-member exports. Check on each member that
the other server supplies the expected routes in **both** families.
Start traffic between prefixes learned through the pair, not between
addresses on the peering LAN.

Stop BIRD, start rustbgpd at that address and repeat steps 4–7. Check
that the untouched sessions stayed up and kept their routes. Wait for
the RTR cache to sync and check forwarding before replacing the other
server. To roll back, leave the working server alone, stop rustbgpd on
the replaced server, restore BIRD with the current member filters and
verify the member views again. The batch procedure below requires
separate sessions and does not apply to this address handoff.

### Rolling back a batch

Prepare this before the cutover: add the `shadow-receive-only` policy from the
[shadow pilot](route-server-shadow-pilot.md#the-shadow-config) to the
production config and reload. The command in step 2 attaches an existing policy
and fails if there is none with that name.

While the incumbent still holds Established sessions for the batch (step 8),
return the members in this order, so that they always have a path:

1. **Re-enable export on the incumbent** for the batch members. For BIRD, restore
   `export` on those protocols and run `birdc configure`. Confirm that each
   member receives the incumbent's routes before you change `rustbgpd`.
2. **Stop advertising from `rustbgpd`.** There are two ways:
   - **Keep the session, send nothing.** Both BGP sessions stay up, so diffs and
     `rbgp doctor` remain available. If the neighbor has
     `[[neighbors.export_policy]]` entries, copy them first: this command deletes
     them from the config.

     ```bash
     rbgp policy chain set-export --neighbor <member> shadow-receive-only
     ```

     This saves a chain on the neighbor, in place of an inherited one, and
     rewrites the config file without your comments.

   - **Take the session down:**

     ```bash
     rbgp neighbor <member> disable --reason "rollback to incumbent"
     ```

     This lasts only until the daemon restarts. To keep the member down, also
     set `admin_down = true` on the neighbor in the config and reload.
3. **Verify.** `rbgp rib sent <member>` is empty, or `rbgp summary` shows
   `Idle (Admin)` after `disable`. The member still holds its full route count
   from the incumbent, and that session has not flapped.

Once the cause is fixed, undo the step you chose:

- After `set-export`, run `rbgp policy chain clear-export --neighbor <member>`
  if the member inherited its chain from a peer group or the global chain. If
  it had its own chain, set that one again with `set-export`: clearing it can
  leave the export unfiltered. If it had `[[neighbors.export_policy]]` entries,
  do not clear the chain either. In the config, delete the neighbor's
  `export_policy_chain` and `export_policy = []` lines, put your copy of the
  entries at the end of that neighbor, run `rustbgpd --check`, then
  `rbgp reload`. The session stays up.
- After `disable`, remove `admin_down`, reload, and run
  `rbgp neighbor <member> enable` if it is still disabled.

[openbgpd-bgpctl-out]: https://man.openbsd.org/OpenBSD-7.7/bgpctl.8#out
[openbgpd-dump]: https://man.openbsd.org/OpenBSD-7.7/bgpd.conf.5#dump
[openbgpd-neighbor-dump]: https://man.openbsd.org/OpenBSD-7.7/bgpd.conf.5#dump~3
[openbgpd-rde-evaluate]: https://man.openbsd.org/OpenBSD-7.7/bgpd.conf.5#rde
[openbgpd-transparent-as]: https://man.openbsd.org/OpenBSD-7.7/bgpd.conf.5#transparent-as
