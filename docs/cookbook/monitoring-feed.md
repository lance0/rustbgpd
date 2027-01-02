# Controller / monitoring feed (BMP trio, events, MRT)

> **Document class: CURRENT.**

Export routing state to your monitoring stack.

**When this is you:** Your controller, analytics pipeline, or NOC needs
routing state. It needs to see what this daemon sees — pre-policy,
post-policy, and Loc-RIB route streams into BMP collectors, a live event
stream your controller subscribes to before taking a snapshot, periodic MRT table
archives, and a Grafana dashboard on top. rustbgpd exports the full BMP
monitoring trio on one exporter (RFC 7854 Adj-RIB-In, RFC 8671
Adj-RIB-Out as byte-exact wire PDUs, RFC 9069 Loc-RIB), selectable per
collector.

**Proven by:** [M24](../receipts.md#interop-labs--pr-gated-interopyml)
(BMP Initiation / PeerUp / RouteMonitoring ordering vs a BMP receiver)
and M81 (the three v3 views checked with pmacct and gobmp, plus
raw v3/v4 messages checked under tshark capture). pmacct does not decode
the draft v4 stream. Config shape derived
from
[`tests/interop/configs/rustbgpd-m81-bmp-rr.toml`](../../tests/interop/configs/rustbgpd-m81-bmp-rr.toml)
and [`examples/route-collector/`](../../examples/route-collector/).

## Config

The example is an RR that also feeds the monitoring stack; the same
`[bmp]` / `[mrt]` blocks bolt onto any of the
other recipes unchanged.
For loopback peering, follow the [reflector source-address setup](route-reflector.md#config).

```toml
[global]
asn = 65000
router_id = "10.255.0.1"
listen_port = 179
cluster_id = "10.255.0.1"
# RFC 8212 posture, stated explicitly. It governs eBGP sessions only, so
# these iBGP clients are unaffected; an eBGP neighbor added later needs
# explicit import and export policy.
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

# Owner-only local socket (default mode 0600): clients are authorized as the
# implicit "local-operator" principal — no [security.grpc] block needed.
[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"

# Periodic MRT TABLE_DUMP_V2 snapshots — readable by bgpdump, BGPKIT,
# and the RouteViews/RIPE RIS toolchains.
[mrt]
output_dir = "/var/lib/rustbgpd/mrt"
dump_interval = 3600
compress = true
file_prefix = "feed"
max_files = 24  # keep the newest 24 dumps, including on-demand dumps

[bmp]
sys_name = "rustbgpd-feed"
sys_descr = "fabric RR monitoring feed"

# Production collector: BMP v3 (the default), all RIB views.
# On (re)connect the collector receives Initiation and the cached Peer Up
# state; the loc_rib and rib_in_post views also get a chunked table dump
# closed by End-of-RIB. rib_in_pre gets one for neighbors with
# retain_pre_policy; otherwise it starts at the next UPDATE, as rib_out_post
# always does. A configured collector can (re)connect at any time
# without a daemon restart; adding or changing a [[bmp.collectors]] entry is
# restart-required (see the reload matrix). After a SIGHUP,
# `rbgp config last-reload` lists such an edit as pending a restart.
[[bmp.collectors]]
address = "10.20.0.10:1790"
reconnect_interval = 5
monitor = ["rib_in_pre", "rib_in_post", "rib_out_post", "loc_rib"]

# Optional second collector with BMPv4 TLV framing. Code points follow
# draft-ietf-grow-bmp-tlv-21 and remain pre-IANA. Path Marking is temporarily
# unavailable because its draft type 5 collides with Sequence Number. Keep
# production collectors on v3 (the default); point v4 only at tooling that
# tracks the draft (M81 validates the v4 bytes with a raw oracle and tshark).
#[[bmp.collectors]]
#address = "10.20.0.11:1790"
#reconnect_interval = 5
#version = 4
#monitor = ["rib_in_pre", "rib_in_post", "rib_out_post", "loc_rib"]

[[neighbors]]
address = "10.0.0.11"
remote_asn = 65000
description = "pe-1"
hold_time = 90
route_reflector_client = true
families = ["ipv4_unicast", "ipv6_unicast", "l3vpn_ipv4_unicast"]

[[neighbors]]
address = "10.0.1.2"
remote_asn = 65000
description = "pe-2"
hold_time = 90
route_reflector_client = true
families = ["ipv4_unicast", "ipv6_unicast", "l3vpn_ipv4_unicast"]
```

## Passive iBGP relay

Use a passive relay when two routers feed a collector through rustbgpd and
the relay must advertise nothing. The
[route-collector starter](../../examples/route-collector/config.toml) provides
the same accept-all import and deny-all export posture for eBGP sources. This
minimal IPv4 configuration uses two sources in the relay's own AS and sends
only the pre-policy Adj-RIB-In BMP view:

```toml
[global]
asn = 65001
router_id = "10.255.0.1"
listen_port = 179
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[global.telemetry.grpc_uds]
path = "/var/lib/rustbgpd/grpc.sock"

[bmp]
sys_name = "rustbgpd-passive-relay"

[[bmp.collectors]]
address = "10.20.0.10:1790"
monitor = ["rib_in_pre"]

[policy]
import_chain = ["observe-all"]
export_chain = ["deny-all"]

[policy.definitions.observe-all]
default_action = "permit"

[policy.definitions.deny-all]
default_action = "deny"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
families = ["ipv4_unicast"]

[[neighbors]]
address = "10.0.1.2"
remote_asn = 65001
families = ["ipv4_unicast"]
```

Keep the deny-all export chain attached: an empty iBGP export chain permits
routes. This configuration enables no forwarding backend; received routes
remain available to the daemon's RIB queries and BMP feed.

At the collector, clear that peer's route state on PeerDown, as specified by
[RFC 7854 §4.9](https://www.rfc-editor.org/rfc/rfc7854.html#section-4.9).
Count that state teardown separately from explicit RouteMonitoring withdrawals.
Connect the collector before feeding routes. After a BMP reconnect, cached
PeerUp messages do not rebuild the received table. The post-policy
`rib_in_post` view rebuilds accepted routes with a chunked table closed by
End-of-RIB. The pre-policy `rib_in_pre` view does so only for the IPv4 and IPv6
unicast routes of neighbors with
[`retain_pre_policy`](../reference/configuration.md#rfc-7854-pre-policy-adj-rib-in-monitoring).
See the [BMP reconnect caveat](#failure-modes).

The dated [withdrawal parity receipt](../artifacts/interop/bmp-passive-withdraw-parity-20260930T232148Z/README.md)
and its [runnable lab](../../tests/interop/bmp-passive-withdraw-parity.clab.yml)
prove one bounded shape: eight IPv4 /32s per peer, three announce/withdraw
rounds and two flaps per peer, with 24 matching wire/BMP withdrawals per peer
and zero exported announcements. This is not full-table memory, sustained-load,
backpressure or reconnect-completeness evidence.

## Verify

```console
$ export RUSTBGPD_ADDR=unix:///var/lib/rustbgpd/grpc.sock
$ rbgp health
$ rbgp neighbor
```

**BMP:** on the collector you should see Initiation, the Peer Ups, the
chunked Loc-RIB dump and its End-of-RIB (`loc_rib` only), the per-neighbor
post-policy Adj-RIB-In table and its End-of-RIB markers for the families the
peer negotiated (`rib_in_post` only),
then live RouteMonitoring deltas for every selected view. Changes can also
come between the rows of a table. From the daemon side each collector's
connection state is in `bmp_collector_connected{collector}` (`1` connected, `0`
not connected), in `rbgp bmp` with the last connection error, and in the logs
(`log_format = "json"`). The `collector` label is the configured socket address
including port, and the series is removed when a live change removes the
collector. Periodic peer Stats Reports also carry RFC 9972
post-policy accepted-route gauges, exact type-22 IPv4/IPv6-unicast policy
reject counts, and exact per-path RPKI Invalid/Valid/NotFound types 35/36/37.
The RPKI rows cover negotiated IPv4/IPv6-unicast families, count every
Add-Path identity, and include authoritative zero rows; they are omitted when
no VRP table is installed. Type 22 is present only while the default-on
rejected-route store is authoritative: disabling retention or reaching its
capacity omits the rows after the first eviction instead of publishing a
partial count.

During a Loc-RIB bootstrap or dump, watch
`bmp_loc_rib_dump_live_buffer_depth{collector}` for the current queued live
rows and `bmp_loc_rib_dump_live_buffer_high_watermark{collector}` for the
connection generation's peak. The `collector` value is the configured socket
address including port. A high-water mark near the fixed 8192-row bound means
the collector or dump path needs investigation before the next burst.

**Events (watch, then snapshot):** the event stream is live only. A
controller opens the watch first and buffers it, then reads the state it
needs. The snapshot has no event watermark, so you cannot tell which events
it already reflects. Drain the buffer in arrival order, re-read the affected
prefixes and peers, and replace or remove their cached rows.
Share a watch where you can: all listeners share the
[`WatchEvents` limit](../reference/api.md#watch-unified-events) (currently
64 calls). At capacity the daemon returns `RESOURCE_EXHAUSTED`. Repeat the
sequence after `stream_lagged` or any stream closure, even during the snapshot.

Run this Bash script in a fresh directory. It buffers events in `events.ndjson`,
takes a neighbor snapshot, then keeps recording until the watch ends. It
allows about ten seconds for startup:

```bash
set -eu
: >watch.log
rbgp -j events watch --category route,session >events.ndjson 2>watch.log &
watch_pid=$!
trap 'kill "$watch_pid" 2>/dev/null || true' EXIT
for ((i = 0; i < 100; i++)); do
    grep -Fxq watching watch.log && break
    kill -0 "$watch_pid" 2>/dev/null || break
    sleep 0.1
done
if ! grep -Fxq watching watch.log || ! kill -0 "$watch_pid" 2>/dev/null; then
    cat watch.log >&2
    echo "Watch failed to start" >&2
    exit 1
fi
rbgp -j neighbor >neighbors.json
wait "$watch_pid"
```

`watching` on stderr means the daemon has subscribed, not that an event
has arrived. An idle stream can stay silent on stdout indefinitely. Keep
stderr separate from the event file. This example only records the feed;
a controller must also check for lag and reconcile the snapshot as
[described in the API guide](../reference/api.md#watch-unified-events).
gNMI `Subscribe` ON_CHANGE on neighbor `session-state` does the
subscribe-before-snapshot step internally: every subscription starts with a
fresh snapshot and `sync_response`, then streams changes. Neither replays the
disconnected window. rustbgpd deliberately is not an event bus: the BMP feed
above, Prometheus, and the JSON logs are the durable record.

**MRT:** the dump walks each peer's post-policy Adj-RIB-In in steps, not
at one instant. It includes losing paths, but only for IPv4/IPv6 unicast
and L2VPN/EVPN. A unicast prefix has Add-Path IDs in the dump only when
at least one path has a nonzero ID. See [what one dump shows](../reference/configuration.md#what-one-dump-shows).
Check the [output-directory rules](../reference/configuration.md#output-files)
for symlinks, ownership and permissions before forcing a dump. Leaving
`max_files` unset keeps every periodic and on-demand dump until removed
externally (`rbgp doctor` warns as `mrt.retention`); set `max_files` or mount
`output_dir` on its own filesystem so dumps cannot fill the state disk:

```console
$ rbgp mrt-dump
$ ls /var/lib/rustbgpd/mrt/
feed.20260703.120001.123456789.mrt.gz
```

**CLI health and Nagios-style checks:** `rbgp health -j` reports daemon
readiness (`healthy: true`) even when zero BGP peers are Established; use it
for frequent polls. Run `rbgp doctor -j --output <tmp.tar.gz>` separately,
with a timeout, and remove the temporary bundle afterwards: doctor writes the
support bundle before printing its JSON report, and collecting the effective
config can take over 30 minutes. Individual checks report `status` as `"ok"`,
`"warn"`, or `"fail"`; a down or max-prefix-latched peer can report `"warn"`
or `"fail"` depending on its state and retained history. Red checks report
`"fail"` (exit `2`), a warning-only run exits `0`, and a bundle or report
error exits `1`. A Nagios plugin should map `"fail"` / exit `2` to Critical,
map `"warn"` to Warning only when no check is `"fail"`, and map exit `1` or
any other invocation error to Unknown, not Warning. Note that `rbgp doctor`
opens a brief TCP reachability probe to each configured BMP collector.

**Looking glass (optional):** for status, peer, accepted-route,
filtered-route, and noexport views in an Alice-LG-style frontend, run the
[`examples/birdwatcher-adapter/`](../../examples/birdwatcher-adapter/)
against the local Unix socket, or use its dedicated authenticated `observer`
listener pattern for least privilege. The filtered
view is served from `PolicyService.ListRejectedRoutes` with structured
reject reasons; the noexport view diffs the Loc-RIB best set against the
peer's Adj-RIB-Out and names each suppression's export gate via
`RibService.ExplainAdvertisedRoute` — see the adapter README for exactly
what each view contains.

## Watch

Import the overview dashboard per [the Grafana guide](../how-to/grafana.md).
Open a watch before looking for its subscriber count. **BMP divergence repair**
can stay empty until the first divergence, even with a connected collector.
Check the collector for Peer Up and route messages. Key series:

| Metric | Meaning |
|--------|---------|
| `bgp_event_stream_lagged_total{service,source}` | events missed by a subscriber or shared FIB or BFD bridge; each warned consumer reopens its watch, then re-reads state |
| `bmp_collector_connected{collector}` | per-collector connection state: `1` while connected, `0` at startup and while disconnected; present from startup for each configured collector and removed when a live change removes it. Check `rbgp bmp` for the last connection error |
| `bmp_collector_drops_total` | per-collector queue/dump failures; live fan-out Full/Closed automatically resets only that collector generation, replays cached Peer Up state, and rebuilds configured Loc-RIB state after the one-second reconnect |
| `bmp_source_drops_total` | per-peer BMP events dropped at the source tap: `channel_full` and `channel_closed` for the session and peer-manager channel, `state_query_timeout` and `no_stats_available` for an omitted periodic stats report, `encode_error` for a received route missing from a pre-policy table, and `batch_over_limit` or `rib_in_post_channel_full` for lost post-policy changes (collectors reconnect for a fresh table). `rib_in_post_channel_closed` means the BMP manager stopped. Check the daemon logs and restart rustbgpd to restore collection |
| `bmp_loc_rib_source_drops_total` | Loc-RIB events lost before fan-out. An `encode_error` replaces an announcement with a withdrawal, even on a fresh dump. Check the selected route and the daemon log |
| `bmp_replay_attempts_total` | Peer Up cache replay attempts on first connect and reconnect, even with an empty cache |
| `bgp_rib_outbound_registered_peers` | peers registered for outbound updates, even with no routes or BMP tap |

## Failure modes

**Route selection waits after a planned restart.** If a collector peers over
BGP, advertises Graceful Restart, but never sends End-of-RIB, rustbgpd can
defer route selection until the restart timer expires. Set
`graceful_restart = false` in that collector's `[[neighbors]]` entry to
exclude it from the wait.

**The controller missed events during a burst.** Live streams emit
`stream_lagged` warnings when a subscriber or a shared FIB or BFD bridge
falls behind. gNMI ON_CHANGE ends with `DATA_LOSS` on lag. Either is the
signal to reopen the watch and then re-read state (or resubscribe without
`updates_only`) before trusting later deltas.

**A BMP collector shows nothing after a network blip.** The daemon
waits one second after a failed dial, then doubles the delay up to
`reconnect_interval`. On connection it replays cached Peer Up
state. It performs a fresh EoR-closed table dump for `loc_rib` (the
Loc-RIB instance) and for `rib_in_post` (each live neighbor's accepted
IPv4/IPv6 unicast and VPNv4/VPNv6 routes). Pre-policy `rib_in_pre` gets a table
only for neighbors with `retain_pre_policy`, and post-policy `rib_out_post` never
does. For a late outbound collector, follow the
[outbound capture procedure](paired-route-servers.md#inter-rs-consistency-rbgp-diff-advertised).
Its experimental `replay-out` operation reannounces the selected peer's routes
on the live BGP session; successful scheduling alone does not prove a complete
capture. See [Known issues](../reference/known-issues.md). Check the
collector-side listener first, then the daemon log for connection and
bootstrap failures.

**pmacct rejects the v4 stream (`BMPv4 BGP PDU TLV != 1`).** Known and
expected: pmacct does not decode the draft BMPv4 TLV framing. Per the config
comment above, point v4 only at tooling that tracks draft-ietf-grow-bmp-tlv. Move that collector to
`version = 3` (or drop the `version` key; 3 is the default).
