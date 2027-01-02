# Configuration Reference

> **Document class: REFERENCE.**

This reference documents rustbgpd's TOML configuration.
Pass one TOML file as the first argument to the daemon:

```
rustbgpd /etc/rustbgpd/config.toml
```

The config file defines the initial boot state. The canonical live compound
mutation path is the gRPC config transaction lifecycle (plan, snapshot-fenced
apply, and optional commit-confirmed confirm/abort). Focused RPCs can add,
remove, enable, and disable peers without restarting the daemon and persist
supported mutations back to the config file. Those writes rewrite the file in
canonical form and do not preserve comments or formatting — read
[Config Persistence](#config-persistence) before you make the first runtime
change. `SIGHUP` is the file-driven compatibility/reconcile path; it follows
the reload matrix and is not an atomic compound-mutation API. Starting with
zero `[[neighbors]]` is valid when all peers are managed via gRPC. The exact
compatibility boundary is the narrow
[v1 RS/RR inventory](v1-stable-contract.md), not the full schema.

> **Reload behavior.** For a per-field table of which config keys hot-apply,
> which are restart-required, and which are rejected at parse time, see
> [`reload-matrix.md`](reload-matrix.md). This page documents *what* each
> field means; the matrix documents *when* a change takes effect.
>
> **Deploying it.** For the end-to-end install + lifecycle walkthrough
> (systemd setup, Docker, containerlab quick-start, upgrade, observability),
> see [`deployment.md`](../how-to/deployment.md).

---

## Editor integration (JSON Schema)

A JSON Schema for the full config surface ships as
[`docs/reference/rustbgpd.schema.json`](rustbgpd.schema.json) (also emitted by
`rustbgpd --dump-config-schema`, included in the release tarballs, and
published as a standalone release asset). Any TOML language server that
supports JSON Schema — [taplo] / the VS Code **Even Better TOML**
extension — will give as-you-type completion, inline validation, and
hover docs for every field on this page.

Point your editor at the schema with a directive at the top of the
config file:

```toml
#:schema https://github.com/lance0/rustbgpd/releases/latest/download/rustbgpd.schema.json
[global]
# ...
```

or associate it by path in `.taplo.toml`:

```toml
[[rule]]
include = ["**/rustbgpd*.toml", "/etc/rustbgpd/*.toml"]
url = "https://github.com/lance0/rustbgpd/releases/latest/download/rustbgpd.schema.json"
```

(Use a local `file://` URL or the tarball copy for air-gapped hosts.)

To validate a config from the command line without the daemon:

```
taplo check --schema file://$PWD/docs/reference/rustbgpd.schema.json /etc/rustbgpd/config.toml
```

Note that the schema checks structure, types, and the closed vocabularies for
policy `action` and `default_action` (`permit`, `deny`), `match_route_type`,
`match_rpki_validation` and `match_aspa_validation`, `max_prefix_action`
(`shutdown`, `block`, `warning`), `remove_private_as` (`remove`, `all`,
`replace`), neighbor and peer-group `log_level`, `families` and
`required_families`, TCP-AO `algorithm`, EVPN `df_algorithm` and
`redundancy_mode`, and `[[fib_tables]].families`. It also checks numeric
bounds such as a positive static `remote_asn`, protected attribute codes in
`discard_path_attributes` and the range of `member_vnis`. Leave
`ebgp_requires_policy` unset to inherit the epoch's default. Only
`rustbgpd --check` enforces cross-field rules, name references and the
syntax of addresses and community strings.
Run both for full coverage. To check import policy against recorded routes
before a member connects, see
[offline import check](../how-to/offline-import-check.md).

Every table in the schema rejects unknown keys, and a typo'd key is
diagnosed with the file/line/column, the enclosing table, and the
closest valid key(s):

```
error: failed to parse config
   --> /etc/rustbgpd/config.toml:13:1
   |
13 | route_server_clint = <redacted>
   | ^^^^^^^^^^^^^^^^^^ unknown field `route_server_clint` in [[neighbors]]; did you mean `route_server_client`?
```

If no valid key is close enough, the error says so, and lists the accepted
keys only for a table with few of them. These excerpts show a value only if
the line is one `key = value` setting that the config has and that holds no
secret. Any other value can be one, for example that of a misspelled
`md5_password`, or a comment: the excerpt shows `key = <redacted>`, or no part
of the line if it does not start a setting.

To see what a **running** daemon is actually using — the post-defaults
config, with peer-group inheritance and computed defaults (`hold_time`,
`send_hold_time`, GR timers, address families) materialized on every
static neighbor — dump it live:

```
rbgp config effective            # normalized TOML
rbgp -j config effective         # same document as JSON
```

Secret material (`md5_password`, `tcp_ao` keys) is replaced with
`<redacted>` before it leaves the daemon; a dump containing the
placeholder deliberately fails `rustbgpd --check`, so restore real
secrets before reusing a dump as a config file.

### SchemaStore submission (not yet submitted)

Once submitted to [SchemaStore](https://github.com/SchemaStore/schemastore),
editors pick the schema up automatically with no `#:schema` directive.
The catalog entry to add to `src/api/json/catalog.json` in the SchemaStore
repository:

```json
{
  "name": "rustbgpd",
  "description": "rustbgpd BGP daemon configuration",
  "fileMatch": ["rustbgpd.toml", "**/rustbgpd/config.toml", "**/rustbgpd/*.toml"],
  "url": "https://github.com/lance0/rustbgpd/releases/latest/download/rustbgpd.schema.json"
}
```

(SchemaStore requires the entry sorted alphabetically by `name`, and a
positive + negative test fixture under `src/test/rustbgpd/`.)

[taplo]: https://taplo.tamasfe.dev/

---

## `config_epoch`

`config_epoch` is an optional integer at the document root, before any TOML
table. Omission permanently means epoch 1; the only accepted explicit values
are `1` and `2`. It records config semantics explicitly and never infers
intent from file age or release.

The ADR-0119 RFC 8212 secure default is active for exactly one cell:
`config_epoch = 2` with `[global].ebgp_requires_policy` omitted resolves to
effective `true` (source `epoch_2_default`), so unpoliced eBGP directions on
an epoch-2 config fail closed by default. Epoch-less and epoch-1 omission
remain effective `false` permanently — an untouched pre-epoch config never
changes behavior on upgrade. An explicit `true` or `false` retains its stated
value in every epoch, so `config_epoch = 2` plus
`ebgp_requires_policy = false` is still a supported, deliberate opt-out.
Invalid epochs (anything other than integer `1` or `2`) are rejected.

Leaving the posture at legacy omission has one operator-visible consequence:
`rustbgpd --check` raises the `rfc8212_secure_default_ready` advisory, which
exits 0 ordinarily and exits 1 under `--strict`. It fires when the file sets
neither `config_epoch = 2` nor `ebgp_requires_policy`, however well policed the
config is; setting either one clears it.

Daemon-written canonical config, applied history, runtime snapshot tokens, and
effective config output materialize the effective epoch plus the effective
boolean: epoch-less omission becomes `config_epoch = 1` plus
`ebgp_requires_policy = false`, and epoch-2 omission becomes
`config_epoch = 2` plus `ebgp_requires_policy = true`. Merely booting an
operator file does not rewrite its bytes.

A supported config transaction with a real non-posture mutation atomically materializes the exact unchanged
effective posture (legacy omission becomes epoch 1 plus explicit false; epoch-2 omission becomes epoch 2 plus explicit true). A candidate may leave out either value, or write out only one, as long as its
effective values are the running ones; so you can keep applying your own copy of
the file after rustbgpd has written both values into its own. A changed
effective value is rejected. A file whose only difference from the running
config is how the pair is written plans as `noop`.
Boot, SIGHUP, and general diff candidates remain source-preserving; targeted CRUD is unchanged.

Linux operators can make the representation change explicitly, offline and in
place:

```text
rustbgpd --migrate-config pin-legacy --offline [--dry-run] CONFIG_PATH
rustbgpd --migrate-config prepare-secure --offline [--dry-run] CONFIG_PATH
```

`pin-legacy` writes epoch 1 and explicit `false`. `prepare-secure` writes epoch
2 and explicit `true`. The tool locks and fingerprints the source and any
symlink, validates a 0600 adjacent stage, preserves source ownership and mode,
then performs one rename and directory fsync. Dry-run validates and discards
the stage. The tool does not create a backup. Explicit relative paths resolve
from the invocation directory. Stop or otherwise quiesce the daemon before
invoking the tool. The `--offline` flag records that operator assertion.
The shared stage lock coordinates cooperative persistence only.

---

## `[global]`

Required. Defines the local BGP speaker identity.

| Field               | Type   | Required | Default              | Description                        |
|---------------------|--------|----------|----------------------|------------------------------------|
| `asn`               | u32    | yes      | --                   | Local autonomous system number; AS 0 is rejected at startup |
| `router_id`         | string | yes      | --                   | Non-zero BGP Identifier in IPv4 dotted-quad form; `0.0.0.0` is rejected at startup. No [IPv4 interface address](../how-to/deployment.md#run-on-an-ipv6-only-host) is required |
| `listen_port`       | u16    | yes      | --                   | TCP port to listen on (typically 179). When `listen_addresses` is absent, the daemon uses `0.0.0.0` and `[::]`; an unavailable family is skipped while the other keeps serving, and startup fails only when neither binds. Explicit endpoints instead bind atomically |
| `listen_addresses`  | array of IP strings | no | -- | Exact local BGP endpoints and active-open source addresses. Omission preserves the tolerant dual-wildcard listener (`0.0.0.0` and `[::]`), which is required for incoming connections when neighbors use different per-neighbor `local_address` values within the same address family (outbound active opens bind `local_address` directly). When present, the list must be nonempty with at most one address per family; every listed address must be a usable unicast endpoint (unspecified, multicast, IPv4 broadcast, IPv4-mapped IPv6, and IPv6 link-local are rejected); every configured peer and dynamic range must use a listed family; and every bind is atomic. If a static neighbor sets a `local_address` not present in explicit `listen_addresses`, outgoing connections still bind `local_address` but incoming connections to it can never reach the listener (`--check` emits an advisory); a `[[dynamic_neighbors]]` peer group with an unreachable `local_address` is rejected because dynamic neighbors only accept incoming connections. Scoped IPv6 link-local `[[neighbors]]` and `[[dynamic_neighbors]]` entries are not supported alongside an explicit list — keep those deployments on the default dual-wildcard listener. **Restart-required.** |
| `dynamic_neighbor_limit` | u32 | no     | `100`                | Maximum number of auto-accepted dynamic peers (must be > 0) |
| `max_as_path_length` | u16 | no       | `750`                | Maximum AS numbers in a received `AS_PATH`, including prepends. A longer path carrying reachable NLRI causes RFC 7606 treat-as-withdraw (subcode 11): the routes are withdrawn, the session stays Established, and `bgp_update_malformed_total{disposition="treat_as_withdraw"}` increments. Without reachable NLRI, RFC 7606 section 5.2 requires a session reset. `0` disables only the ceiling: RFC 9774 still prohibits `AS_SET` and `AS_CONFED_SET`. Distinct from the `as_path_length` policy match, which filters without withdrawing. **Restart-required.** |
| `worker_threads`    | usize  | no       | `min(cores, 8)`      | Tokio runtime worker threads. Unset caps to `min(CPU parallelism, 8)` to avoid over-provisioning the async runtime (one worker + stack reservation per core) on a high-core host for this I/O-bound daemon — reduces virtual-address reservation and scheduler footprint (RSS-neutral in benchmarks). `0` means unset. `RUSTBGPD_WORKER_THREADS` overrides. The `prometheus_addr` HTTP listener runs on its own thread outside this runtime and is not counted. **Restart-required** (runtime built once at startup). |
| `runtime_state_dir` | string | no       | `"/var/lib/rustbgpd"` | Absolute directory path without `..` components for daemon-owned runtime state (GR restart marker, optional warm checkpoint, FIB and BLACKHOLE ownership receipts, and gRPC socket) |
| `gr_eor_replay_owners` | array of strings | no | `[]` | Injection controllers whose replay-complete signal releases the [planned-restart End-of-RIB grace window](#planned-restart-end-of-rib-grace-window) early. Release needs every listed controller; the deadline still wins. Names use the lease owner rule (1-64 bytes of `[A-Za-z0-9._-]`), each listed once. Empty keeps the timer-only window. **Restart-required.** |
| `warm_cache_checkpoint_on_shutdown` | bool | no | `false`             | Publish a bounded daemon-private routing checkpoint during coordinated shutdown. **Restart-required.** Publication only; startup does not restore routes. |
| `cluster_id`        | string | no       | `router_id` if there is a route reflector client, otherwise unset | Route reflector cluster ID in IPv4 dotted-quad form, not a bind address. Enables RR mode. **Restart-required.** |
| `honor_graceful_shutdown` | bool | no  | `false`              | Enable RFC 8326 §4 receiver behavior on EBGP imports — see below |
| `honor_blackhole`   | bool   | no       | `false`              | Enable RFC 7999 receiver scoping on EBGP imports — see below |
| `install_blackhole_discard` | bool | no | `false`              | Install kernel blackhole routes for accepted RFC 7999 host routes — see below. **Restart-required.** |
| `allow_blackhole_broad_prefixes` | bool | no | `false`           | Permit non-host BLACKHOLE discard installs when the FIB slice is enabled. **Restart-required.** |
| `blackhole_discard_max_active` | u32 | no | unlimited | Cap receipt-authorized discard rows; existing rows remain installed above the cap. **Restart-required.** |
| `blackhole_discard_install_rate_per_minute` | u32 | no | disabled | Sustained install-attempt rate; requires non-zero burst. **Restart-required.** |
| `blackhole_discard_install_burst` | u32 | no | disabled | Install-attempt bucket capacity; requires non-zero rate. **Restart-required.** |
| `ebgp_requires_policy` | bool | no       | epoch-dependent (`false` at epoch 1, `true` at epoch 2) | RFC 8212: require explicit operator import/export policy on eBGP sessions. Raw omission is retained alongside `config_epoch`: epoch-less/epoch-1 omission remains effective false, while omission under `config_epoch = 2` resolves to the activated secure default, effective true (source `epoch_2_default`). An explicit value always keeps its stated meaning. **Restart-required** — see below |
| `multipath_relax`   | bool   | no       | `false`              | Alpha (ADR-0066): group unicast ECMP candidates by `AS_PATH` *length* instead of an exact `AS_PATH` match (FRR's `bgp bestpath as-path multipath-relax`). Best-path-wide; inert unless a `[[fib_tables]]` sets `maximum_paths`, `maximum_paths_ebgp`, or `maximum_paths_ibgp` above `1` |
| `link_bandwidth_weighted` | bool | no   | `false`              | ADR-0068 weighted multipath: weight unicast ECMP next-hops by the lowest finite nonnegative RFC 10005 Link Bandwidth value when the whole equal-cost group carries a positive one; zero, missing, or unusable values fall back to equal cost. Best-path-wide; inert unless a `[[fib_tables]]` sets `maximum_paths`, `maximum_paths_ebgp`, or `maximum_paths_ibgp` above `1` |
| `fast_external_failover` | bool | no | `true` | Daemon-wide default for [fast external failover](#fast-external-failover): close a directly connected eBGP session as soon as the kernel confirms its interface is down. A peer-group or neighbor value overrides it. Restart-required |
| `next_hop_tracking` | table | no | `{}` (off) | `[global.next_hop_tracking]` Linux route-reflector next-hop watch ranges. Empty lists mean off and the table is omitted from canonical persistence. **Restart-required.** See [Next-hop tracking](#next-hop-tracking) |

Startup validation rejects local AS 0 (RFC 7607 §2) and BGP Identifier zero
(RFC 6286 §2.1) before any listener or peer session starts.
For co-resident daemons, every instance needs distinct exact addresses for
each family it serves. Do not mix a wildcard-mode daemon with an exact-mode
daemon on the same TCP port. Exact addresses must already exist locally at
startup; there is no freebind or wildcard fallback.

This is an excerpt; a complete file also needs
[`[global.telemetry]`](#globaltelemetry):

```toml
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
# Optional for two route-server instances sharing one host:
# listen_addresses = ["192.0.2.10", "2001:db8::10"]
runtime_state_dir = "/var/lib/rustbgpd"
warm_cache_checkpoint_on_shutdown = false
max_as_path_length = 750
honor_graceful_shutdown = true
honor_blackhole = true
install_blackhole_discard = false
allow_blackhole_broad_prefixes = false
# Only when honor_blackhole and install_blackhole_discard are both true:
# blackhole_discard_max_active = 1000
# blackhole_discard_install_rate_per_minute = 60
# blackhole_discard_install_burst = 20
```

`runtime_state_dir` must be writable by the rustbgpd process. In containers or
non-root deployments, override the default to a mounted writable path (for
example `/var/lib/rustbgpd` on a volume, or `/data/rustbgpd`). The daemon
creates a missing directory with mode `0700`. It refuses to start, with exit
code 1, unless the directory is a real directory (not a symlink) owned by the
daemon user and not group- or world-writable. Every directory above it, along
the configured path and its resolved form, must be owned by root or the daemon
user and not writable by other users: world-writable, or group-writable by a
group other than the daemon's, is refused unless the directory is sticky, as
`/tmp` is. The default `/var/lib/rustbgpd`, a systemd `StateDirectory=`, and
the container images satisfy this. After startup, FIB receipts, config history,
commit-confirm pending files, and crash reports use the retained directory
handle. Replacing an ancestor symlink cannot redirect those reads or writes.
The commit-confirm locator records the resolved pending-directory path for
recovery after restart. Confirmed apply refuses if that path no longer names
the retained directory, resolves through a new symlink, or the directory's
ownership or mode is unsafe.

The **directory holding the config file** must also be writable by the
rustbgpd process if you use runtime mutation; write access to the file alone
is not enough. For the packaged service, that is
`sudo chown rustbgpd:rustbgpd /etc/rustbgpd`. A confirmed apply
(`--confirm-id`) also needs a directory that belongs to the daemon's user and
is not group- or world-writable (`0755`, not `0775`). Direct changes are saved
without that, with a warning at startup: the
[rule is meant for every saved change](security.md#config-directory).
`rbgp doctor` reports both as `config_dir.writable`. A directory that is mounted read-only for the
daemon is fine: then only editing the file and `rbgp reload` change the config.
Every accepted `rbgp neighbor ADDRESS add` / `rbgp neighbor ADDRESS delete`,
policy or peer-group edit, dynamic-range change, gNMI `Set`,
and `rbgp config apply` is written back to the config file with a temp-file +
rename, which creates `<config>.tmp` alongside it. Without a writable
directory those RPCs are rejected with `FAILED_PRECONDITION` before they
change anything — the session, its counters, and the wire are untouched. A
config directory that is read-only on purpose (external configuration
management, SIGHUP-only reload) is supported; the rejection is the contract,
not a failure mode to work around.

`warm_cache_checkpoint_on_shutdown` is an opt-in, restart-required publication
step. During a coordinated shutdown, rustbgpd has up to 30 seconds to capture
eligible established static peers' post-import-policy Adj-RIB-In views and
atomically publish a content-addressed MRT artifact plus `manifest.json` under
`<runtime_state_dir>/warm-bundle-v1`. The MRT artifact is capped at 512 MiB and
its manifest at 8 MiB. The bundle binds the exact effective configuration,
resolved import policies, live peer/family identity, and restart-marker
generation, and is readable only through the daemon-private runtime-state
directory. If checkpoint capture or publication
fails, rustbgpd tries to write the Graceful Restart marker without a generation.
After a new manifest is durably committed, rustbgpd removes superseded
content-addressed snapshots and recognizable interrupted-write temporary
files from that pinned private directory. Cleanup failure is logged but does
not invalidate the current manifest or its snapshot; unknown files are left
untouched. Startup also performs the same bounded, descriptor-relative cleanup
before shutdown publication is armed: a structurally valid, byte-stable
manifest always protects its selected snapshot, a missing manifest permits
orphan cleanup, and a corrupt, unsafe, oversized, or changed manifest deletes
nothing. One undeletable stale entry is reported but does not suppress later
entries in deterministic filename order.

Turning `warm_cache_checkpoint_on_shutdown` back off does not remove the last
committed bundle: nothing scavenges `<runtime_state_dir>/warm-bundle-v1` once
the option is disabled. The bundle contains routing table contents (see the
shutdown warm-checkpoint confidentiality note in SECURITY.md), so delete that
directory manually if the cached routing data must not persist.

Every concurrently running rustbgpd daemon must use a distinct
`runtime_state_dir`. Sharing one runtime-state directory between live daemon
processes is unsupported because the restart marker, warm checkpoint, FIB and
BLACKHOLE ownership receipts, and Unix socket are all single-writer state.

This option does **not** make startup restore routes: no cached route is loaded,
selected, installed, or advertised. After a successful checkpoint, rustbgpd
tries to write the GR restart marker with the matching generation. If that
write returns an error, it tries once more without a generation. A write
that starts without a generation has no such retry. Marker v3 protection requires
Linux 5.6+ with `CONFIG_TIME_NS`, a readable valid
`/proc/sys/kernel/random/boot_id`, inspectable `/proc/self/ns/time`
device/inode, readable valid `/proc/self/timens_offsets`, and a sampleable and
representable `CLOCK_BOOTTIME` deadline. When the complete live domain matches
exactly at startup, that deadline is insulated from discontinuous
`CLOCK_REALTIME` steps between shutdown and startup. Otherwise startup uses the
marker's generation-bound wall deadline, capped by the
[restart window](#planned-restart-window); a forward wall-clock step can shorten or expire that fallback.
If publication cannot form a complete v3 marker, it emits generation-bound v2.
Checkpoint failure similarly selects a generationless v3 when available or
wall-only v1 marker. The current boot path still rebuilds all routing state from
peers.

`dynamic_neighbor_limit` caps the number of active peers auto-created from
`[[dynamic_neighbors]]` ranges. When omitted, rustbgpd allows up to 100 dynamic
peers at a time. An idle peer kept while graceful restart retention may still
hold routes counts until it is deleted. One whose routes the RIB retains
holds its slot for as long as that retention lasts: the restart time it
advertised (capped by `gr_peer_restart_time_max`), plus, under LLGR, up to
the stale time both sides advertised, which can be hours or days. One kept
only while it may hold our routes (our restart time, plus our
`llgr_stale_time` when LLGR was negotiated, plus the hold time) gives its
slot to a new address at the limit, oldest first. Size the limit for the
members a restart event can leave idle at once. `rbgp doctor` lists the
retained members and their deadlines as `dynamic_neighbors.retained`.

### `apply_bum_enforcement` — top-level (document-root) key

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `apply_bum_enforcement` | bool | no | `true` (since v0.23.0) | Alpha. Apply Gate 8b BUM-suppression filters to the kernel per-port `IFLA_BRPORT_*_FLOOD` triplet. **Restart-required.** Default flipped to `true` after the Gate 8b 24 h MAC-churn soak (2026-05-16) and the M37 local-origination 24 h MAC-churn soak (2026-05-19) both passed. Operators who need the prior observe-only posture must set `apply_bum_enforcement = false` explicitly. |

This is a **document-root** key — a bare key written outside any `[section]`
header (typically at the very top of the file, before `[global]`), **not** a
`[global]` key. `[global]` is a `deny_unknown_fields` section, so placing
`apply_bum_enforcement` inside it makes the daemon refuse to start with a TOML
parse error.

```toml
# top of file, outside any section header
apply_bum_enforcement = false

[global]
asn = 65001
# ...
```

### `honor_graceful_shutdown` — RFC 8326 receiver behavior

When `true`, rustbgpd appends an implicit chain-tail rule on every
EBGP peer's import chain:

```
match community = GRACEFUL_SHUTDOWN (65535:0) → permit, set local_pref = 0
```

An accepted route carrying `GRACEFUL_SHUTDOWN` gets `LOCAL_PREF = 0`.
It can still win: best-path selection compares LLGR staleness, and with
[`rank_by_validation`](#validation-states) RPKI and ASPA, before
`LOCAL_PREF`, and a zero-preference alternate may lose on `AS_PATH` length or
a later tie-breaker. Check that traffic has moved
before closing the session.

The implicit rule sits at the **end** of the resolved chain so it wins the
last-writer accumulation against any operator policy that also sets
`LOCAL_PREF`. Operator denies still short-circuit normally — denied routes
don't survive to the demotion step. The match sees the received communities
plus any that earlier import policy adds, so a policy that adds
`GRACEFUL_SHUTDOWN` demotes the route too; an add that a later policy removes
does not count.

iBGP peers (`remote_asn == global.asn`) are exempt because `LOCAL_PREF` is
preserved within an AS; re-applying the demotion per iBGP hop would clobber
values set legitimately at the upstream EBGP edge. A client of an accept-any
[dynamic range](#dynamic_neighbors) (`remote_asn = 0`) counts as EBGP for its
whole session, even when its OPEN shows the local ASN. Set `remote_asn` to the
local ASN on the range to exempt its clients. Confederation gating is tracked in
[`docs/project/roadmap.md`](../project/roadmap.md) as a follow-up.

Off by default — the operator opt-in is deliberate, RFC 8326 §4 says receivers
SHOULD apply this, not MUST.

SIGHUP hot-applies this field. When the value flips, rustbgpd recomputes
runtime policies for every EBGP peer and forces a policy refresh so
already-Established sessions see (or stop seeing) the implicit chain-tail
rule without a daemon restart. iBGP peers are skipped — the rule never
applied to them in the first place.

Hot-apply is **best-effort with partial-apply semantics**: the daemon's
working config and the peer manager's current config both advance to the
new value even if the refresh fan-out fails for some peers (channel-full,
session wedged, etc.). A peer left behind (its update or owed Route Refresh
failed) does not abort the reload; the SIGHUP receipt (`rbgp config
last-reload`) reports `known_partial` and names the peer until the next reload
replaces it. The next SIGHUP retries the peer, even with the file unchanged. A
generation-route reload, a per-peer policy apply that reaches it, a later
change to the knob (including a revert), or a restart does too; see
[Honor-knob partial apply](reload-matrix.md#honor-knob-partial-apply) for
the exact triggers and limits.
A SIGHUP that changes this field together with static-neighbor, peer-group,
policy, or dataset changes is rejected before any effect; reload it on its own
([SIGHUP reload routes](reload-matrix.md#sighup-reload-routes)).

The matching initiator-side toggle (`rbgp gshut`) is a runtime gRPC
operation, not a config field; see `docs/reference/operations.md` for the operator
workflow.

The `"GRACEFUL_SHUTDOWN"` alias is also accepted everywhere
`match_community` / `set_community_add` / `set_community_remove` parse
community values, so policies can refer to it by name without repeating
`65535:0`.

### `honor_blackhole` — RFC 7999 receiver scoping

When `true`, rustbgpd appends an implicit chain-tail rule on every
EBGP peer's import chain:

```
match community = BLACKHOLE (65535:666) → permit, add BLACKHOLE + NO_ADVERTISE
```

RFC 7999 deliberately requires an explicit operator directive before a router
discards traffic for tagged prefixes. This knob is that directive for the
control-plane scoping behavior rustbgpd can enforce today: it preserves the
`BLACKHOLE` marker and adds `NO_ADVERTISE` at the chain tail so a blackhole
request is not propagated to other peers. This includes a request that a
route-server client already sent with `NO_ADVERTISE`. RFC 1997 egress enforcement happens
before export policy, so `set_community_remove = ["NO_ADVERTISE"]` cannot make
the scoped route exportable. The match sees the received communities plus
any that earlier import policy adds, so a `BLACKHOLE` added by operator policy
(for example, one translating a customer's blackhole community) is scoped the
same way; an add that a later policy removes does not count. The post-policy
result is checked as well, so a
policy that adds `NO_ADVERTISE` suppresses the modified route instead of
advertising it. Earlier operator denies still short-circuit normally. There
is no per-route escape hatch while the knob is enabled: chain evaluation
accumulates permit modifications, so an earlier operator permit does not
bypass the implicit tail rule, and the added `NO_ADVERTISE` cannot be removed
at export. Deliberately propagating a blackhole request to selected peers
requires leaving `honor_blackhole` off (its default) and scoping the
community in operator policy instead. Between route-server clients, a request
then passes even with
[`NO_ADVERTISE`](#rfc-1997-no_export-egress-enforcement-interpret_rfc1997) on
it.

As for `honor_graceful_shutdown`, a client of an accept-any
[dynamic range](#dynamic_neighbors) counts as EBGP here even when it is in the
local AS. A `BLACKHOLE` route from such a client gets `NO_ADVERTISE`, but is
not installed as a discard route (`not_ebgp`): that step follows the AS in the
client's OPEN.

By default this does **not** install a kernel discard/null route. To turn
local RTBH enforcement on, set both:

```toml
[global]
honor_blackhole = true
install_blackhole_discard = true
```

The discard routes go to the Linux `main` table. If you also use
`[[fib_tables]]`, add the
[rules that check `main` first](#forward-traffic-through-a-table). Otherwise
a route in your table can bypass the discard.

The FIB path is conservative. It only considers accepted best routes that
still carry `BLACKHOLE` after import policy, only installs routes learned
from EBGP, and only installs IPv4 `/32` or IPv6 `/128` host routes unless
`allow_blackhole_broad_prefixes = true` is also set. Existing foreign kernel
routes for the same prefix are treated as install failures rather than
overwritten, so operator/static or other-daemon routes are preserved. A
foreign route added later at another metric beside an owned discard route
does not release it: the discard stays owned, and withdrawal removes only
the daemon's row. The daemon never claims a route that uses a nexthop
object (`nhid`).

The optional guardrails are startup-only and must be positive.
Omit the active cap for no configured limit. It counts unique owned and
adopted-pending rows in the receipt. It blocks only new installs, keeping
existing rows even above the cap. Set rate and burst together or omit both
for no rate limit. The shared token bucket starts full and charges one
token per kernel install attempt, including failed repairs.

The daemon withdraws routes before installs and reaps unclaimed adopted
rows afterwards. Neither removal is limited. Slots freed by reaping are available next
pass. Limited routes remain retryable (`rejected/active_limit_exceeded`
or `rejected/install_rate_limited`). With a guardrail set, route changes
during planning can defer installs and repairs without consuming a token
(`rejected/route_churn_deferred`).

Private `<runtime_state_dir>/blackhole-owned.json` lists the canonical
prefixes this daemon may have installed. It is a superset of the daemon's
kernel discard rows at every instant: each reconcile pass writes its install
candidates into the receipt before installing them, checks a fresh kernel
route dump for our marker (`RTPROT_BGP` + `RTN_BLACKHOLE`, at metric 1024 for
IPv6) before withdrawing or reaping rows, and deletes only rows that the dump
shows. One dump does not prove that a row is gone, because Linux can leave a
live route out while other routes are deleted. The receipt therefore stays
until five dumps in a row lack the marker row, each at least 20 seconds after
the one before. With the 30-second pass this takes about two minutes. The
daemon then logs a warning and forgets the row without a delete, also if a
foreign route has taken its place. A withdrawn row that waits for this shows
`failed/remove_deferred`, and so does an unclaimed one from an earlier run
while the dump lacks it. A wanted row
that is missing is installed again at once, and its receipt stays until the
kernel accepts it. A missing row leaves the active metric, but keeps its slot
under the active cap until its receipt is gone. Before each destructive delete batch, it also verifies that the durable receipt still
matches the last accepted or attempted set; a receipt that disappeared,
changed, or is unreadable fail-stops the batch as `ownership_state_unavailable`
without sending any delete. The receipt is written at most once for the pass's
installs, once for each batch of removals, and once to drop candidates that
were not installed. A crash at any point therefore leaves every daemon row
receipted. Only candidates that can be installed are written ahead: no more
than the active cap still allows, and no more new prefixes than fit the
receipt's limit of 1,000,000, in admission order. The rest report
`rejected/active_limit_exceeded` and retry on the next pass. Before installing,
the daemon reads the receipt back, so it never installs on the strength of a
receipt that was deleted or changed outside it. Restart adopts only
receipt∩marker and forgets receipted prefixes that have no marker row after
the same five dumps; unreceipted marker-identical rows remain foreign. Unclaimed receipt rows stay
`adopted_pending_reap` until the 500 s deferral expires.

If a kernel route dump fails, removals wait for the next event or 30-second
periodic reconcile pass and remain visible in status as `failed/dump_failed`.
An install whose reply is lost stays visible as `failed/install_unknown` until
a fresh dump, including after a failed dump. It then counts as owned, present
or missing like any other row.
Shutdown cleanup is bounded and best effort within one five-second shutdown
deadline covering an in-flight request, the drain's kernel reads, and deletes.
It cancels any in-flight reconcile dump and retires its socket, runs one
kernel route dump for both families, and deletes only rows confirmed as our
marker. If the dump lacks an owned row, it reads up to two more times. A row
that no dump shows, and every row after a failed read, stays in the ownership
receipt without a delete; remaining deletes are capped by the same deadline,
and anything not cleaned stays named in the receipt. The next start reads
again. A replacement between the dump and delete remains possible. The IPv6
delete ignores the route type but names the loopback device, so it cannot take
a unicast route on another device.

A failed receipt write (for example a full disk) refuses that pass's new
installs as `failed/receipt_write_failed` and retries on the next pass.
Withdrawal and shutdown still attempt marker-verified cleanup of owned rows
when the durable receipt is intact, and the receipt keeps naming them until a
write succeeds. A receipt that is unreadable or changed outside the daemon
fail-stops later mutations as `ownership_state_unavailable` until restart.

Live daemons require distinct runtime-state directories. Stopped receipt
deletion and pre-receipt upgrade preserve surviving markers as foreign. Do not
downgrade to marker-only adoption without draining. Exact receipted-prefix
replacement by an identical marker remains the value-identity limit.

`rbgp rib blackholes` shows the current discard status for every
BLACKHOLE-marked best route the daemon has observed: `installed`
(`installed` / `owned` / `adopted` / `adopted_pending_reap`), `rejected`
(`broad_prefix` / `not_ebgp` / `active_limit_exceeded` / `install_rate_limited` /
`route_churn_deferred`), or `failed` (`foreign_route_exists`,
`dump_failed`, `install_unknown`, `remove_unknown`, `remove_deferred`,
`kernel_unresponsive`, `remove_failed`, `reap_failed`, `ownership_state_unavailable`,
`receipt_write_failed`, or the kernel install error). The same surface is available as JSON with
`rbgp -j rib blackholes`. Adoption and reaping are counted by
`bgp_blackhole_discard_adopted_total` and
`bgp_blackhole_discard_reaped_total`.
If the reconciler cannot start at all (for example a netlink setup failure),
the status list is empty and
`bgp_blackhole_discard_kernel_failures_total{action="setup"}` carries the
failure signal.

SIGHUP hot-applies this field with the same best-effort partial-apply
semantics as `honor_graceful_shutdown`: rustbgpd recomputes runtime policies
for EBGP peers and advances the live snapshot; a left-behind peer is named
in a `known_partial` receipt and retried by the next SIGHUP and the other
triggers in
[Honor-knob partial apply](reload-matrix.md#honor-knob-partial-apply). As with
`honor_graceful_shutdown`, combining the change with static-neighbor,
peer-group, policy, or dataset changes in one SIGHUP is rejected before any
effect.

`install_blackhole_discard`, `allow_blackhole_broad_prefixes`, the three discard guardrails, and the
`honor_blackhole` component of an enabled or requested FIB-discard spawn gate
are startup-only in this slice because the kernel-discard reconciler is
spawned once at daemon boot. A SIGHUP that edits those fields logs an error
and pins the live config snapshot back until restart. When FIB discard is not
configured or requested, `honor_blackhole` remains hot-applied through the
peer manager, even if the same reload changes a discard limit.

Turning off `honor_blackhole` or `install_blackhole_discard` does not remove
the discard rows that a crash or an incomplete stop left behind: with either
one off at startup, nothing reads the receipt. Stop the daemon cleanly before
you change them, then check that no row is left with
`ip -4 route show table main type blackhole proto bgp` and
`ip -6 route show table main type blackhole proto bgp`. If there is one that
`blackhole-owned.json` names, delete it:
`ip -4 route del blackhole 203.0.113.66/32 proto bgp`, or
`ip -6 route del blackhole 2001:db8::66/128 dev lo proto bgp metric 1024`.
Keep `dev lo`: without it, Linux can delete another program's IPv6 route with
that prefix, protocol, and metric.

The `"BLACKHOLE"` alias is accepted everywhere `match_community`,
`set_community_add`, and `set_community_remove` parse community values, so
policies can refer to it by name without repeating `65535:666`.

### `ebgp_requires_policy` — RFC 8212 explicit policy on eBGP

RFC 8212 makes an eBGP route without an explicit import policy ineligible for
the decision process, and keeps a route without an explicit export policy out of
that peer's Adj-RIB-Out. rustbgpd's historical behavior is permit-all when a
session resolves no policy chain, so without `config_epoch = 2` the
RFC 8212 boundary is an opt-in knob:

```toml
[global]
ebgp_requires_policy = true
```

When it is on, an eBGP session that resolves no explicit operator policy in a
direction runs a reserved internal deny-all chain in that direction instead of
the permit-all default. A missing import policy makes received routes
ineligible; a missing export policy keeps routes out of that peer's
Adj-RIB-Out. The session stays Established and keeps exchanging keepalives and
withdrawals, so the gap is repairable without transport churn.

The two directions are independent — a peer with an import policy and no export
policy denies only on egress. Any of these counts as explicit policy, and a
chain whose configured result is permit-all counts just as much as a filtering
one:

- a non-empty neighbor `import_policy_chain` / `export_policy_chain`;
- a non-empty neighbor inline `import_policy` / `export_policy`;
- an inherited non-empty peer-group named chain or inline policy; or
- a non-empty `[policy] import_chain` / `export_chain`.

The implicit RFC 8326 `GRACEFUL_SHUTDOWN` and RFC 7999 `BLACKHOLE` import
tails never count: they are daemon-supplied receiver behavior, not an operator
import relationship, so enabling `honor_graceful_shutdown` or `honor_blackhole`
does not satisfy the requirement.

Because rustbgpd's policy model is neighbor-wide, one directional verdict covers
every configured and negotiated family on that peer. iBGP sessions are not
affected. A `[[dynamic_neighbors]]` range with `remote_asn = 0` uses a
wildcard, not AS 0. For RFC 8212, and for the `honor_graceful_shutdown` and
`honor_blackhole` rules, rustbgpd treats every accepted child as external for
the whole session, even if the OPEN reveals the local ASN.
Groups with eBGP-only settings refuse that OPEN. Set `remote_asn` to the
local ASN on a range without those settings if you need iBGP treatment.

`rfc8212_missing_import_policy` and `rfc8212_missing_export_policy` are
reserved policy names. A `[policy.definitions]` entry or `.rpol` policy using
either is rejected at load, so the reserved chain can never be shadowed and
neighbor status and explain output can attribute it unambiguously.

**Before the daemon runs.** `rustbgpd --check` names every configured eBGP
neighbor or dynamic range lacking explicit policy and names the missing
directions. Dynamic rows also name the prefix, peer group, and fixed or
`any AS`; the knob decides whether a missing direction carries no routes or is
unfiltered. It stays a warning — a permit-all route server is a legitimate
configuration — but a check with warnings summarizes as `config VALID, <n>
WARNINGS — NOT a clean check` rather than `config OK`. The exit code is 0
either way; add `--strict` (see [deployment.md](../how-to/deployment.md)) to make any
warning exit 1 in a CI or deployment gate. A config that omits the knob and
does not set `config_epoch = 2` also raises the separate
`rfc8212_secure_default_ready` advisory described under
[`config_epoch`](#config_epoch), which the same `--strict` gate counts.
`rbgp config import` sets the knob
in every config it generates,
since it never translates policy. Its report also lists
[source defaults to check before cutover](../cookbook/route-server-migration.md),
even when no stanzas were skipped. Every shipped starter —
every built-in `--init-config` profile and every config under `examples/` —
sets it too and passes `--check --strict`, so a first run is genuinely clean; where a
starter is permit-all by design it says so in a named chain, because
permit-all by omission is indistinguishable from an oversight.

**Observing it.** Each direction is reported independently — `not_required`
(enforcement off, or iBGP), `present`, `missing`, or `unknown`:

- `rbgp neighbor <addr>` prints an `RFC 8212 Policy` block; `--json` carries
  `rfc8212_import_policy` and `rfc8212_export_policy`.
- `bgp_rfc8212_missing_import_policy{peer}` /
  `bgp_rfc8212_missing_export_policy{peer}` are 0/1 per direction.
- `rbgp doctor` fails `peer.<addr>.rfc8212_policy` for a missing direction.
- `rbgp rib --prefix <cidr> advertised <peer> --explain` reports the reserved export deny
  under the `export_policy` gate with code `rfc8212_missing_export_policy`, not as
  `policy_denied`.

`/readyz` stays green: a peer without operator policy is a configuration state
for `doctor` to fail, not evidence the daemon cannot serve traffic.

**Editing policy while enforcement is on.** Ordinary policy edits stay live.
Moving import *between* explicit policy and the reserved deny requires
replaying the peer's routes. Removing the last explicit import policy must
re-evaluate accepted routes; adding one must recover rejected routes.

Every affected peer is checked before any peer is modified, and one
unqualified peer rejects the whole edit:

- an Established peer that never negotiated RFC 2918 Route Refresh is
  rejected, unless [`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy)
  covers the session. If only End-of-RIB is missing after a graceful restart,
  wait for it and retry. Otherwise run `rbgp neighbor <addr> disable --reason
  "rfc8212 policy transition"`, **apply the edit while the peer is disabled**,
  then run `rbgp neighbor <addr> enable` to relearn routes under the new chain.
- a peer that is down while the RIB still holds its graceful-restart or
  long-lived-graceful-restart stale routes is deferred, so those routes stay
  paired with the verdict they were accepted under. Retry once retention
  expires, or disable the peer to purge them, apply the edit, then enable it.
- a peer whose session cannot report its state in time is rejected rather than
  guessed at; retry the edit.

A rejection changes nothing: chains, verdicts, routes, and sessions are all
left as they were, and a SIGHUP that hits one halts with the reason and the
target named. If a qualified peer flaps before its Route Refresh is delivered,
the edit fails and its prior chains are restored rather than committing a
verdict nothing converged to.

Export-side presence transitions need no capability: they use the same
actor-fenced export replacement as any other export edit, so removing the last
explicit export policy withdraws what was advertised before the edit reports
success.

The effective `config_epoch` and boolean are deliberately
restart-required rather than hot-applied. Enabling it
flips both directions on every eBGP session at once, and recovering a peer's
Adj-RIB-In afterwards depends on negotiated Route Refresh, so a fleet-wide
transition must not hide inside a SIGHUP. A reload that changes the field logs
an `ERROR`, keeps the running value at the startup value, and reports the
candidate as restart-required; `rustbgpd --diff` and the v1 runtime
configuration transaction name `config_epoch` or
`[global].ebgp_requires_policy`, rather than only the `[global]`
section. The v1 transaction rejects such a candidate outright instead of
persisting or partly adopting it. A runtime mutation rewrites the file with the
explicit effective epoch and boolean. That does not change the effective
posture. Neither does a file that leaves them out, if their defaults have the
same effective epoch and boolean: reloading either one keeps the running tuple
and logs nothing, `rbgp config plan` reports no
changes, and `rustbgpd --diff` and `rbgp config diff` print the tuple
transition as information only.

### Next-hop tracking

`[global.next_hop_tracking]` (alpha) watches the Linux routing table for
next hops in the configured prefix ranges. Omitted or empty lists leave
tracking off for that address family; when both are empty the table is also
omitted from canonical persistence. It is an opt-in control-plane ranking
feature and installs no routes.

Use it only where the reflector follows the same IGP as its clients. It judges
each exit from its own position: if only the reflector loses an exit, clients
that can still reach it are moved away from it too. Where clients can take
several paths, sending all of them with [Add-Path](#add-path-rfc-7911) needs no tracking.

```toml
[global.next_hop_tracking]
# Watch only the exit routers' next-hop ranges, not the whole table.
ipv4 = ["10.239.0.0/24"]
ipv6 = ["2001:db8:1::/64"]
```

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `ipv4` | array of strings | no | `[]` | IPv4 CIDR ranges whose next hops are watched. Each entry must be an IPv4 `address/len` with a prefix length from 1 to 32; `/0` and wrong-family entries are rejected. |
| `ipv6` | array of strings | no | `[]` | IPv6 CIDR ranges whose next hops are watched. Each entry must be an IPv6 `address/len` with a prefix length from 1 to 128; `/0`, IPv4-mapped, and wrong-family entries are rejected. |

This setting is **restart-required**. SIGHUP keeps the running ranges and
reports the edit; validation of the combined config still refuses a mixed edit
that leaves the running ranges active with a newly incompatible role.
`[global.next_hop_tracking]` requires Linux and a pure route reflector: it is
refused with any `route_server_client = true` (neighbor, peer group, or dynamic
range), with `[[fib_tables]]`, and with `install_blackhole_discard = true`.
It covers the global table only: routes from the
[neighbors of a VRF](#bgp-neighbors-in-a-vrf) stay neutral.

The reflector watches the global next hop after import policy on received
unicast and VPN routes. The next-hop family chooses the list, even for IPv4
routes with IPv6 next hops. An IPv4-mapped next hop, as on VPN-IPv6 routes
over an IPv4 core (RFC 4659), counts as its IPv4 address. Locally originated
routes, link-local addresses and addresses outside the ranges stay neutral.

Linux must have a unicast route in the main table with a live forwarding
leg, with or without an MPLS or other encapsulation, or the address must be
the host's own. The route's prefix must be at least as specific as the longest
matching watch range:

| Longest main-table route for the next hop | Result with the range `10.239.0.0/24` |
|---|---|
| `10.239.0.7/32` or `10.239.0.0/24` from an IGP, static or connected | reachable, even without a neighbor entry |
| `10.239.0.0/20`, such as an area summary, or a default route | unreachable. Watch `10.239.0.0/20` if the summary is withdrawn with its exits |
| any route with protocol `bgp` | unreachable, so a fabric that carries its loopbacks in BGP cannot use tracking |
| `blackhole`, `unreachable`, `prohibit` or `throw` | unreachable |
| none | unreachable |

The reader uses the longest cover, then the lowest metric, without searching
behind that route. Only a route that Linux itself marks `dead` is passed over,
as in forwarding. A qualifying static route can mask an IGP failure. The
reader ignores policy routing and VRF tables and does not check neighbors,
labels or SIDs.

Linux route, link and nexthop object notifications wake the reader. It groups
changes for 25 ms, then reads the local and main tables. A notification alone
never changes a path. The reader checks again 200 ms after it first sees a
loss. If the route is back by then, clients see no switch. Each further loss
seen during that wait extends it, so that routes do not move to an exit that
is already lost. All of them then count together, about 600 ms after the
first loss at the latest. A next hop that returns after a confirmed loss must
stay up for about five seconds before its routes move back. Another observed
loss starts that wait over; a failed read does not. Neither hold is
configurable.

The loss hold covers a route that is replaced in two steps, not an IGP that
has to find another path. When the reflector itself loses an uplink, Linux
drops the routes over it at once, until the IGP adds them over another one.
With OSPF in a small lab this usually took FRR 10.7.1 10 to 40 ms, and BIRD
2.19.3 between 50 ms and one second. If it takes longer than the hold, routes
move from those exits to reachable ones and return after about five seconds,
although the exits never failed. Equal-cost uplinks avoid the gap: a route
with one live leg stays reachable.

The reader rests at least 100 ms between reads and normally polls after
500 ms without an event. Polling still works if a notification is lost or
the subscription fails. A slow read extends the rest to three times the read
time, up to four seconds, even for a confirmation. A complete read may take
five seconds. Use an IGP-sized main table: a full Internet table can add
seconds to detection. Allow time for IGP convergence, selection, transmission
and installation on the client too. Right after a daemon start, or when
reads work again after an expired answer, the first complete read applies at
once. The RIB coalesces changes during a walk and waits at least one second
after it ends before starting another.

While any next hops are watched, a read failure or reader exit sets
`bgp_next_hop_tracking_degraded` to 1.
The last complete answer expires after ten seconds without renewal. Unknown
ranks with reachable, also after a daemon start until the first complete
read. `bgp_next_hop_tracking_watched` and
`bgp_next_hop_tracking_unreachable` count the next hops. Both give the state
that selection uses: a returned next hop counts as unreachable until its wait
is over, and none does once the answer has expired. Each loss or return logs
up to eight of the addresses; an expired answer logs only how many were
unreachable. A `WARN` says when every watched next hop is unreachable.
This is normal while the IGP starts, and otherwise points at the ranges or at
this host's own routes.

A known-down next hop loses to any reachable path, even one retained by
long-lived graceful restart. If all paths are down, ordinary ranking still
picks a winner. The reflector can still advertise it. This differs from
strict next-hop exclusion under [RFC 4271 §9.1.2](https://www.rfc-editor.org/rfc/rfc4271#section-9.1.2).
See [best-path explanations](../how-to/explain.md).

---

## `[global.telemetry]`

Required. Configures observability and management endpoints.

| Field             | Type   | Required | Default | Description                        |
|-------------------|--------|----------|---------|------------------------------------|
| `prometheus_addr` | string | no       | --      | IP literal and port, e.g. `[::1]:9179`, for Prometheus metrics and HTTP `/livez` / `/readyz` probes (omit to disable) |
| `dataplane_readiness` | bool | no | `false` | Enable alpha `/dp-readyz` on the metrics listener. Startup-only; observes configured FIB/EVPN worker progress, not forwarding or convergence. See [HTTP probes](operations.md#http-probes) |
| `log_format`      | enum   | yes      | --      | `"json"` (one JSON object per line, for log pipelines) or `"text"` (human-readable lines, for a foreground run). Startup-only: a reload keeps the running format |

`prometheus_addr`, when present, must be a valid `ip:port` socket address. The
same listener serves `/metrics`, `/livez`, and `/readyz`.

The gRPC listener subtables are optional. With `enabled = false`, the
listener's fields must still parse, but rustbgpd skips checks on its bind
address or socket path and mode, credentials, and principal. An API candidate
below `operator_only` still cannot introduce a new credential file path,
even on a disabled listener. Check the configuration again with the listener
enabled before deploying it. At least one listener must remain enabled.
The default local socket counts.

### `[global.telemetry.grpc_uds]`

Preferred local-only gRPC transport. Unless this table is declared explicitly
(including `enabled = false` as an opt-out), rustbgpd enables this listener by
default at `<runtime_state_dir>/grpc.sock` — also alongside an explicit
`grpc_tcp` listener, so local `rbgp` access keeps working when TCP is added.

An owner-only socket (no group/world mode bits, e.g. the default `0o600`) with
no `principal` authorizes its clients as the implicit, reserved
`local-operator` principal at operator tier — the socket's filesystem
permissions are the authentication, so no `[security.grpc.roles]` entry is
needed. A greenfield config therefore needs no security block at all for
local operation. Group/world-accessible modes still require an explicit
`principal` plus a matching role entry, and `local-operator` itself is
reserved (rejected in roles and listener `principal` fields).

Keep the socket owner-only unless shared access is intentional. A configured
`token_file` requires its bearer token in addition to filesystem access and
sets the audit label to `authn = "bearer_token"`. It does not change the
listener's principal or role: an owner-only socket without a principal still
uses `local-operator`. Without a token, that implicit identity uses
`authn = "uds_owner"`; an explicit UDS principal uses `authn = "uds"`.

| Field        | Type   | Required | Default | Description |
|--------------|--------|----------|---------|-------------|
| `enabled`    | bool   | no       | `true`  | Enable this listener when the table is present |
| `path`       | string | no       | `<runtime_state_dir>/grpc.sock` | Absolute Unix socket path without symlinks or `..` components. End with a filename, not `/` or `/.` |
| `mode`       | u32    | no       | `0o600` | Filesystem socket mode; creation never grants wider access |
| `max_tier`   | string | no       | `"operator_only"` | ADR-0064 per-method listener cap: `read`, `sensitive_read`, `mutating`, or `operator_only` |
| `token_file` | string | no       | --      | Optional bearer token file for listener auth; see [credential file permissions](#grpc-credential-file-permissions) |
| `principal`  | string | no       | --      | Stable ADR-0064 audit principal label for this UDS listener |

On Linux, `rustbgpd --check` inspects existing socket directories without
creating them. Run it on the daemon host as the service user. An ownership
mismatch or inaccessible path produces a note even with `--strict`. The check
continues past ownership mismatches and rejects unsafe modes regardless of
owner. For a private directory with group or world write access,
run `chmod go-w` on the named directory. Do not change shared directories
such as `/tmp`.
At startup the daemon checks the path again and creates missing directories
owner-only. Unsafe paths fail gRPC startup.
The immediate parent must belong to the daemon's effective UID, allow it
read/write/search access, and have no group/world write bits. Ancestors must
be root- or effective-UID-owned, with group/world write allowed only for
sticky directories whose next path component has a trusted owner. Use a
private child such as `/tmp/rustbgpd/grpc.sock`, rather than a socket directly
in `/tmp`. See [Unix socket path integrity](security.md#unix-socket-path-integrity).

Mode `0o660` alone cannot admit group clients through an auto-created `0700`
directory. For deliberate sharing, pre-create a daemon-owned parent with
search access for the intended group and no group write. For example, with
daemon account `rustbgpd` and an existing `bgp-operators` group:

```bash
sudo install -d -o rustbgpd -g bgp-operators -m 2750 /run/rustbgpd-api
```

With the packaged `rustbgpd.service`, also allow writes to this directory.
The unit's `ProtectSystem=strict` otherwise prevents the bind even when
`rustbgpd --check` accepts the path. Add this drop-in with
`sudo systemctl edit rustbgpd`:

```ini
[Service]
ReadWritePaths=/run/rustbgpd-api
```

`/run` is temporary. To recreate the directory at boot, put
`d /run/rustbgpd-api 2750 rustbgpd bgp-operators -` in
`/etc/tmpfiles.d/rustbgpd-api.conf`. Create the directory now as above
and apply the drop-in at the next planned restart.

The setgid directory makes a socket at `/run/rustbgpd-api/grpc.sock` inherit
`bgp-operators`; configure socket mode `0o660` and the intended principal/role.
All ancestors must also permit those clients to search the path. Without a
setgid parent, the socket uses the daemon's effective group instead.

Secure binding requires Linux with `/proc/self/fd` available. Both the
configured path and `/proc/self/fd/<descriptor>/<socket-filename>` must fit
Linux's 107-byte pathname limit. A live or uncertain existing socket is
retained; concurrent startup in the same parent directory fails instead of
removing another listener's endpoint.

### `[global.telemetry.grpc_tcp]`

Optional TCP gRPC listener for remote or container access. To rotate a
server certificate without resetting BGP sessions, replace the complete
credential set at the same paths, reload, and test a new connection.
Changing the paths requires a restart.

| Field        | Type   | Required | Default | Description |
|--------------|--------|----------|---------|-------------|
| `enabled`    | bool   | no       | `true`  | Enable this listener when the table is present |
| `address`    | string | yes*     | --      | Bind IP literal and port, e.g. `[::1]:50051` (required when `enabled = true`) |
| `max_tier`   | string | no       | `"operator_only"` | ADR-0064 per-method listener cap: `read`, `sensitive_read`, `mutating`, or `operator_only` |
| `token_file` | string | conditional | --      | Bearer token file. Required unless native mTLS is configured; see [credential file permissions](#grpc-credential-file-permissions) |
| `principal`  | string | conditional | --      | Stable ADR-0064 audit principal label. Required with `token_file` on a listener without mTLS, and needs a `[security.grpc.roles]` entry. Refused with mTLS, where the client certificate supplies the principal |
| `tls_cert_file` | string | no   | --      | PEM-encoded server certificate (mTLS — requires the two siblings below) |
| `tls_key_file`  | string | no   | --      | PEM-encoded server private key |
| `tls_client_ca_file` | string | no | --   | PEM-encoded CA bundle that must sign every client certificate |
| `tls_client_crl_file` | string | no | --  | PEM-encoded certificate revocation lists (`X509 CRL` blocks) checked against every client certificate chain; requires the three TLS fields. See [client certificate revocation](#grpc-client-certificate-revocation) |
| `tls_expiry_warning_seconds` | integer (`u32`) | no | `0` | Opt-in certificate expiry warning window in seconds, including past dates; `0` disables warnings only. Restart-required. |

**Native gRPC mTLS.** On an enabled listener, setting any of `tls_cert_file` / `tls_key_file` /
`tls_client_ca_file` requires *all three* together; a partial config is
rejected at `Config::load`. There is no "TLS-without-mTLS" half-mode by
design. When enabled, the daemon presents the server certificate, requires
every client to present a certificate signed by `tls_client_ca_file`, and
rejects unverified clients at the TLS layer before any gRPC handler runs.
If `token_file` is also set, every RPC requires the bearer token **as well
as** a verified client certificate. The certificate supplies the principal.
The listener negotiates TLS 1.3 only, with two key-exchange groups; see
[TLS protocol and key exchange](security.md#grpc-tls-protocol-and-key-exchange).
Config validation, including on SIGHUP, checks the credential files of
listeners enabled in the candidate. File errors, invalid token text or
incorrect PEM block types reject the candidate. Both `--check` modes also
stage the credentials without binding listeners, checking the certificate
and key match, client CA and any CRL.

After SIGHUP accepts the config, the daemon stages credentials from the
paths of listeners enabled **at startup** and publishes them together.
If staging fails (for example, a certificate and key do not match), all
listeners keep their previous credentials but other applied edits stand
(`known_partial` at `grpc_credentials.reload`). Changing a path or TLS/auth
mode requires a restart. Keep the startup files readable until then, even
if the new config no longer names them.

Finish installing the whole set before sending SIGHUP. Write each replacement
to a temporary file on the same filesystem and rename it into place, or switch
a symlink to a prepared directory. Keep the files stable through the reload:
publication is atomic, but the daemon opens each file separately. Test a new
connection afterward. A matching key and a readable bundle do not prove that
the certificate is valid today, that clients trust the chain, or that the
CRLs cover the new issuers.

<a id="grpc-client-certificate-revocation"></a>
**Client certificate revocation.** `tls_client_crl_file` names a PEM file of
one or more CRLs. With this file set, the TLS handshake checks the client
certificate and each intermediate below the first trust anchor. Without it,
the listener does not check revocation.

Every certificate in `tls_client_ca_file` is a **trust anchor**. A CRL does
not revoke an anchor. If you put an intermediate in this file, a client can
still authenticate through it even if the root's CRL lists that intermediate.
To check the intermediate, trust only the root, have clients present the
intermediate, and load CRLs from both issuers. To stop trusting an anchor,
remove it from the bundle and reload.

With CRLs enabled, startup, successful credential reload and `--check` warn
about each anchor whose subject differs from its issuer. The warning names
the listener, certificate position and serial number. It flags the trust
configuration, not a match in a CRL. Plain `--check` still succeeds;
`--check --strict` returns 1 on the warning.

With a CRL file configured:

- a missing, empty, or unparsable CRL file fails startup and `--check`, and
  rejects a SIGHUP credential reload, which keeps the last good generation;
- the handshake fails if a certificate is revoked, its issuer's CRL is
  missing, or the applicable CRL is past its `nextUpdate`;
- the listener offers no TLS session resumption, because a resumed session
  skips the certificate check, so every connection runs a full handshake
  against the current CRL.

SIGHUP re-reads the CRL with the other credential files; replace the file
before its `nextUpdate` and reload. Changing the path, or adding or removing
the field, is restart-required. The file is public material and may be readable
by others, but it must be a regular file, not world-writable, and at most 4 MiB.
Revocation is checked during the TLS handshake only: an already-open mTLS
HTTP/2 connection (kept alive by periodic pings, with no maximum connection
age) continues to serve RPCs — including new mutating or operator-only calls —
until the client disconnects, the daemon restarts, or a firewall drops the
connection.

Expiry metrics and successful-client metadata logs are available independently
of `tls_expiry_warning_seconds`. A positive window adds warnings at startup,
after successful credential reload, during `--check`, and for observed client
leaves after successful TLS handshakes. Plain `--check` keeps exit 0 for these
warnings; `--check --strict` returns 1. No new date-based startup rejection is
introduced. Bundle minima describe supplied certificate metadata, not an
effective path or trust-anchor cutoff. See
[native gRPC certificate expiry](operations.md#native-grpc-certificate-expiry).

Native gNMI / OpenConfig telemetry (`gnmi.gNMI`) is registered on TCP only when
this native mTLS config is present. A token-only TCP listener serves
the native `rustbgpd.v1` API but intentionally does not expose network gNMI;
the UDS listener may serve gNMI as a local-only extension. See
[GNMI.md](gnmi.md) for the supported OpenConfig path subset and `gnmic`
examples.

If either listener subtable is present, at least one gRPC listener must remain
enabled after applying `enabled = false`.

**ADR-0064 listener tier caps:** `max_tier` is a per-listener ceiling based on
the checked gRPC method-tier matrix. Calls whose method tier is higher than the
listener cap return `PERMISSION_DENIED` before the handler runs, after
bearer-token listeners first authenticate the request so missing or invalid
tokens still return `UNAUTHENTICATED` without exposing tier-cap details.
Omitting `max_tier` serves every tier (`operator_only`).

A read-only listener sets `max_tier = "sensitive_read"`. It
permits query and watch RPCs but rejects mutating RPCs such as neighbor
add/delete, route injection, policy changes, peer-group changes, shutdown, and
MRT trigger requests with `PERMISSION_DENIED`. The mutating handlers also
refuse the call themselves whenever the listener ceiling is below `mutating`,
as a second check behind the tier layer. This is intended for monitoring or
dashboard listeners that should not expose control plane writes.
`max_tier = "read"` is a liveness-only ceiling: the only `read`-tier method is
`ControlService/CheckLiveness`, so a monitoring client that queries or watches
daemon state needs `sensitive_read`.

The former `access_mode` key was removed. A config that still sets it fails
to load, and the error names the replacement: `access_mode = "read_only"`
becomes `max_tier` set to the stricter of `"sensitive_read"` and any existing
`max_tier`, and `access_mode = "read_write"` is deleted. Neither change widens
a listener.

**Token file lifecycle:** When `token_file` is configured, the file must exist
and contain a non-empty token at daemon startup. Trailing whitespace is trimmed;
the remaining token may contain only printable ASCII and horizontal tabs.
A file whose text no request can carry — for example non-ASCII text,
invalid UTF-8, or an embedded newline — is refused at config load, startup,
SIGHUP and in `rustbgpd --check`; the error names the listener, the config
field and the file, and never
prints the token text. SIGHUP re-reads the bytes behind the unchanged path as
part of the all-listener credential generation. New RPCs on existing HTTP/2
connections use the new token; already-admitted streaming RPCs continue.
Invalid or missing credential material rejects the credential reload and keeps
the last-known-good generation active. Avoid rewriting the live file in place.
Changing the path or enabling/disabling token auth remains restart-required.

<a id="grpc-credential-file-permissions"></a>
**Credential file permissions.** The same rules apply to every enabled listener's
`token_file`, `tls_cert_file`, `tls_key_file`, `tls_client_ca_file`, and
`tls_client_crl_file` at config load, at startup, on every SIGHUP credential
reload and in both `--check` modes. The same refusal checks
and 4 MiB cap cover gNMI dial-out targets' `tls_ca_file`, `tls_cert_file`, and
`tls_key_file`, including each reconnect. Config load and both `--check` modes
enforce these refusals. Doctor reports nonfatal dial-out permission warnings,
and connection attempts log each one once per target until the target next
connects or the file's mode or owner changes.
Credential reads are capped at 4 MiB. The primary TOML file is capped at
64 MiB and must be a regular file. Canonical persisted documents must also
fit 64 MiB before a candidate is accepted or written. Restricted API
candidates can reuse only the running config's listener and dial-out
credential paths. Symlinks are followed and their target is judged.

| Condition | Files | Result |
|---|---|---|
| The target is not a regular file (directory, FIFO, device) | all listener credential files; dial-out `tls_ca_file`, `tls_cert_file`, `tls_key_file` | Refused: config load and startup fail, and a reload keeps the last-known-good generation |
| World-writable | all listener and dial-out credential files | Refused |
| Readable by every local user | `token_file`; listener and dial-out `tls_key_file` | Accepted with a warning |
| Owned by someone other than the daemon user or root | `token_file`; listener and dial-out `tls_key_file` | Accepted with a warning |
| Readable or writable by a group other than the daemon's | `token_file`; listener and dial-out `tls_key_file` | Accepted with a warning |

Mode `0600` owned by the daemon user, or `0640` owned by `root:<daemon group>`
(the packaged config pattern, `root:rustbgpd`), passes silently. On Linux, the
single ACL exception is a root-owned mode `0440` secret whose
`system.posix_acl_access` contains exactly the read-only entry for the daemon's
uid (the pattern systemd `LoadCredential=` uses under `DynamicUser=`); it
passes silently as an exception to the mode and owner rules above. This is not
a general ACL check: a file that already passes those rules is accepted without
reading its ACL, and a file that fails them with any other ACL (including any
extra user or group entry or write permission) still warns. Container secret
defaults (Kubernetes secret volumes
commonly mount files as 0644 root-owned, and Docker Swarm secrets as 0444) are
readable by every user inside the container, so they warn but are accepted;
prefer a daemon-owned 0600 copy or 0640 owned by `root:<daemon group>`. A warning
names the file, its mode and owner, and the remedy. Listener warnings are
logged once per load or reload as `grpc_credential_file_permissions`, never per
request, and count toward `--check --strict`, which exits 1 on a warning.
For a `unix://` daemon address, `rbgp doctor` checks credential files using
the daemon's effective config or, if unavailable, a local config file.
A verified local daemon supplies its mount namespace, user and group.
Without one, doctor still checks file type, size and mode but cannot
check ownership against the daemon's user and group.
Doctor names listener checks `credentials.<listener>.<field>` and dial-out
checks `credentials.gnmi_dialout.targets[i].<field>`. Dial-out permission
warnings are reported by doctor and connection reads; they do not count toward
`--check --strict`. Certificates, CA bundles and CRLs are public and are
checked for regular-file type, world-writable mode, and size.
Warnings rather than refusals keep existing deployments that mount a shared
token, such as container secret defaults, running while they are tightened.

**ADR-0064 principals:** `principal` gives `grpc_authz` records a stable
operator-controlled identity, and it is
the identity looked up in `[security.grpc.roles]`. On UDS listeners it labels the listener identity
established by filesystem permissions and/or the optional token. On TCP
listeners it is accepted only when `token_file` is configured and native mTLS
is not configured. Native mTLS listeners derive the audit principal from the
peer certificate in ADR-0064 order: first `rustbgpd:`
URI SAN, then email SAN, then Subject CN. A value longer than 256 bytes or with
embedded control characters is skipped and the next one in that order is used.
If a validated client certificate has no usable value, the audit
principal falls back to `mtls-unresolved`, which cannot be mapped in
`[security.grpc.roles]` and is therefore denied.

### `[security.grpc]`

ADR-0064 per-method authorization is `"tier"` — the default since v0.24.0
and the only mode since v0.63.0. Tier
mode enforces `[security.grpc.roles]` for the authenticated principal before
the handler runs, in addition to listener `max_tier` caps; a declared
principal on an enabled listener without a matching `[security.grpc.roles]` entry fails validation at
startup, while owner-only UDS listeners with no principal need no roles block
at all (implicit `local-operator`). The former `"legacy"` migration mode was
removed at runtime in v0.63.0 and from the typed schema in v0.65; the value
now gets the ordinary unknown-value error.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enforcement` | string | no | `"tier"` | ADR-0064 enforcement mode. `"tier"` (default since v0.24.0, the only mode since v0.63.0) enforces per-principal role ceilings in addition to listener `max_tier` caps. The typed schema accepts no other value |

`[security.grpc.roles]` maps an authenticated principal string to one of the
built-in roles:

| Role | Max tier in `enforcement = "tier"` |
|------|------------------------------------|
| `observer` | `sensitive_read` |
| `automation` | `mutating` |
| `operator` | `operator_only` |

These rules apply to enabled listeners:

- TCP listeners without mTLS must set both `token_file` and an explicit
  `principal`; the token value itself is never used as an identity. That
  principal must have a matching `[security.grpc.roles]` entry.
- Owner-only UDS listeners (no group/world mode bits) with no `principal`
  authorize as the implicit `local-operator` principal at operator tier — no
  roles entry needed. Group/world-accessible UDS listeners must set an
  explicit `principal` with a matching `[security.grpc.roles]` entry.
- Native mTLS TCP listeners derive the principal from the verified client
  certificate and do not set `grpc_tcp.principal`; the roles table must map
  each expected certificate principal.
- Unauthenticated TCP listeners are rejected at config load.
- Requests from principals absent from `[security.grpc.roles]` fail closed with
  `PERMISSION_DENIED`.

A config that fails these rules is rejected with a single error listing every
detected problem, ending with a minimal copy-pasteable TOML block that fixes
that specific config.

**Default changed to `tier` in v0.24.0.** Upgrading a deployment that
uses TCP listeners, group/world-accessible UDS sockets, or declared
principals without staging the migration first will fail validation at
startup; the error lists every problem and ends with a paste-ready
fix. Deployments
that only use an owner-only UDS socket (including the implicit default)
boot without any staging via the implicit `local-operator` identity.
Already-staged operators see no behavior change.

**`enforcement = "legacy"` was removed in v0.63.0** and left the typed schema
in v0.65. Boot, `--check`, and reload reject it with the ordinary
unknown-value error. Earlier editions of this document projected a
two-minor/90-day floor (≈2026-10-09) as the earliest *eligibility* for
removal; that guidance is superseded — the removal landed earlier as an
explicit owner decision under the project's pre-1.0 alpha stability posture,
once the implicit `local-operator` identity removed the migration burden for
local-only deployments. If an upgrade hits the rejection, delete the whole
`[security.grpc]` block only when the sole gRPC listener is an owner-only UDS
socket without an explicit `grpc_uds.principal` and no TCP listener is
enabled. Otherwise set `enforcement = "tier"` and keep or add a
`[security.grpc.roles]` entry for each listener principal.

The safe migration sequence (run against a pre-upgrade daemon if
possible):

1. Add `[security.grpc.roles]` entries for every expected gRPC principal.
2. Set an explicit `principal` on each bearer-token TCP listener and each
   group/world-accessible UDS listener. Owner-only UDS listeners (including
   the implicit default listener) need nothing: their clients are authorized
   as the implicit `local-operator` principal.
3. For remote TCP, prefer native mTLS so the principal is derived from the
   client certificate; otherwise use `token_file` plus a non-secret
   `principal` label.
4. Run `rustbgpd --check` against the candidate TOML; a config that fails
   the tier rules is rejected with a single error listing every problem and
   a paste-ready fix.
5. Deploy and monitor `grpc_authz` logs/metrics for
   `principal_unmapped` and `role_tier_denied`.

```toml
# Enforcement defaults to "tier"; the roles table defaults to empty.
[security.grpc]
enforcement = "tier"

[security.grpc.roles]
"observer-readonly" = "observer"
"automation.example" = "automation"
"operator.example" = "operator"
```

```toml
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

# Group-accessible socket (0o660): wider than owner-only, so under tier it
# requires an explicit principal with a matching role entry below. An
# owner-only socket (default 0o600) with no principal would instead ride the
# implicit local-operator identity and need neither. Without `token_file`,
# unary RPCs work while `StreamPlanConfigTransaction` and
# `StreamApplyConfigTransaction` return `UNAUTHENTICATED`.
# Pre-create the group-searchable setgid parent as shown in the UDS section.
[global.telemetry.grpc_uds]
path = "/run/rustbgpd-api/grpc.sock"
mode = 0o660
principal = "local-admin"

# Under tier a TCP listener must authenticate: bearer token + principal
# (create the token file first) or native mTLS.
[global.telemetry.grpc_tcp]
address = "127.0.0.1:50051"
max_tier = "sensitive_read"
token_file = "/etc/rustbgpd/grpc.token"
principal = "observer-readonly"

[security.grpc.roles]
"local-admin" = "operator"
"observer-readonly" = "observer"
```

---

## `[[neighbors]]`

Optional, repeatable. Each entry defines one BGP peer. Omit entirely for a
dynamic-only deployment where peers are added at runtime via gRPC.

The server-side presence-aware `AddNeighborRequest.intent` carrier persists the
same raw `[[neighbors]]` intent described here, then resolves it against the
current peer-group before starting the session. Omitted inheritable fields
retain their unset/inherit semantics across canonical persistence and in the
actor snapshot; canonical TOML may render empty-list sentinels such as
`families = []`. Masked `false`, non-empty family replacement, and an atomic
disabled Add-Path block remain explicit across restart. Requests require the
intent, inner config, and FieldMask; field 1/name `config` are reserved, and
missing components or invalid masks are rejected before mutation.

For `discard_path_attributes`, omission from the FieldMask preserves
peer-group inheritance, a masked empty list explicitly clears inheritance, and
a masked non-empty list replaces it. A non-empty unmasked value is rejected as
contradictory input. The read-side `NeighborConfig` always reports the effective
canonical list; this is intentionally a read-only addition to the existing CLI
neighbor-add surface.

The bundled `rbgp neighbor ADDRESS add` command sends only the presence-aware wrapper,
including an empty mask when every inheritable option is omitted. Its explicit
`--no-route-server-client`, `--no-per-client-best`, `--no-strict-role`, and
`--no-add-path` forms preserve false overrides; any Add-Path option selects the
complete atomic block. There is no probe or automatic legacy fallback.

| Field                  | Type     | Required | Default | Description                                      |
|------------------------|----------|----------|---------|--------------------------------------------------|
| `address`              | string   | yes, unless interface-only | -- | Peer IP address (IPv4 or IPv6). Neither `0.0.0.0` (reserved for locally originated routes) nor `::` is a valid peer address. Omit it only together with `interface` for an [interface-only neighbor](#interface-only-neighbors) |
| `interface`            | string   | IPv6 link-local only | -- | Interface name for `fe80::/10` / unnumbered peers |
| `vrf`                  | string   | no       | --      | Alpha, Linux only: name of the `[[vrfs]]` entry the neighbor is in. Without it, the neighbor is in the global table. See [BGP neighbors in a VRF](#bgp-neighbors-in-a-vrf) |
| `remote_asn`           | non-zero u32 or string | yes | --      | Peer's autonomous system number, or `"external"` (any ASN except `global.asn`, and also except `local_asn` when `local_asn` is set) or `"internal"` (`global.asn`). Both string forms check the peer's OPEN against the running local ASN. A change to `global.asn` takes effect only after restart, even for neighbors added on reload |
| `description`          | string   | no       | --      | Human-readable label (used in logs; defaults to address if absent) |
| `peer_group`           | string   | no       | --      | Named peer-group to inherit transport and policy defaults from      |
| `admin_down`           | bool     | no       | false   | Keep the configured neighbor administratively down: added disabled at startup, no connection attempts, inbound connections refused, still listed in `rbgp neighbor` and metrics. Inherits from the peer group. See [Administrative down](#administrative-down-admin_down) |
| `admin_down_reason`    | string   | no       | --      | RFC 9003 shutdown communication sent with the Cease/Administrative Shutdown when `admin_down` takes an Established session down. UTF-8, at most 128 bytes: RFC 9003 allows 255 octets, but rustbgpd [sends at most 128](rfc-notes.md#rfc-8203--admin-shutdown-communication) so an RFC 8203-only peer still accepts it. Inherits from the peer group |
| `hold_time`            | u16      | no       | 90      | BGP hold timer in seconds (0 or >= 3). A negotiated value of 0 disables BGP Hold and Keepalive timers but enables TCP keepalive on that connection. See [Hold Time Floor](rfc-notes.md#hold-time-floor) for probe timing. |
| `min_hold_time`        | u16      | no       | unset   | Minimum hold time accepted from the peer (3..=65535). The effective local `hold_time` must be non-zero and at least this value; a peer proposal of 0 is rejected. |
| `send_hold_time`       | u32      | no       | (auto)  | [Send hold timer](rfc-notes.md#rfc-9687--send-hold-timer) in seconds per write. Expiry closes the connection without a NOTIFICATION. 0 disables the timer; nonzero must exceed `hold_time`. Default: `max(480, 2 × hold_time)`. Changing the effective value on SIGHUP resets static sessions; connected dynamic peers take the new value on reconnect. The separate [queue admission deadline](operations.md#slow-peers-detection-and-isolation) uses the same interval, or the default interval when set to 0 |
| `slow_peer_threshold_pct` | u8    | no       | 50      | Slow-peer detection: backlog threshold as a percentage (1--100) of the outbound writer buffer. The peer is a slow-peer candidate while its buffered outbound updates stay at or above this fraction of the writer's frame capacity, or its writer's unwritten bytes stay at or above this fraction of the byte admission ceiling. That ceiling is the 655,358-byte writer budget less one maximum-size UPDATE, plus one byte (589,824 B with Extended Messages, 651,263 B without): the level at which admission waits for writes to complete, so 100 means byte-blocked |
| `slow_peer_duration`   | u32      | no       | 30      | How long (seconds) the backlog must persist at or above the threshold before the peer is flagged slow (neighbor status flag, warn log, `bgp_peer_slow` metric). 0 disables detection. Purely observational unless `slow_peer_isolation` is set |
| `slow_peer_isolation`  | bool     | no       | false   | Move a flagged-slow peer onto its own per-peer update path so it stops holding back its update-group's shared encode; it regroups automatically when the flag clears. Only some moves are paged; the others resync the peer's whole table in one RIB turn, which delays other peers on a large table; see [Slow peers](operations.md#slow-peers-detection-and-isolation). Requires detection (`slow_peer_duration > 0`) |
| `fast_external_failover` | bool  | no       | true    | Close this session at once when the kernel confirms the interface carrying it is down, instead of waiting for the hold timer. Applies only to eBGP sessions proven directly connected; see [Fast external failover](#fast-external-failover). Inherits from the peer group, then `[global]` |
| `max_prefixes`         | u32      | no       | --      | Maximum prefixes accepted from the peer, all families together. Crossing it applies `max_prefix_action`: `shutdown` (default) tears the session down with Cease/1 and latches it off until explicit enable or daemon restart, unless `max_prefix_restart_seconds` is set; `warning` logs and keeps accepting. `block` applies only to the per-family bounds and is rejected while this is set |
| `max_prefixes_ipv4_unicast`    | u32      | no       | --      | Maximum unique IPv4-unicast prefixes accepted (after import policy) before `max_prefix_action` applies; under the default `shutdown`, a latched teardown. Without Notification GR, Cease/1 carries RFC 4486 AFI/SAFI/bound data; with the N-bit, RFC 8538 Cease/9 encapsulates that complete Cease/1. Enforced independently of `max_prefixes` — each configured bound applies to its own count, the aggregate stays a global backstop (ADR-0108) |
| `max_prefixes_ipv6_unicast`    | u32      | no       | --      | IPv6-unicast sibling of `max_prefixes_ipv4_unicast` (ADR-0108) |
| `max_prefixes_received_ipv4_unicast` | u32 | no      | --      | Maximum unique IPv4-unicast prefixes the peer may announce, counted **before** import policy: every prefix the peer currently announces counts once whether policy accepts or rejects it, Add-Path identities share one slot, and an explicit withdrawal or an enhanced-route-refresh sweep releases it. Same latched Cease/1 teardown, RFC 4486 data, Notification GR encapsulation, and `max_prefix_restart_seconds` contract as `max_prefixes_ipv4_unicast`, enforced independently of it. Rejected identities are tracked only while this bound is set; enabling it on an Established session requests a route refresh so the peer's existing rejections are recounted; rejected routes kept by `retain_pre_policy` or `[rpki] local_revalidation` count at once, so with `"shutdown"` a bound below that count closes the session at the change. Inherits from the peer group when omitted; a neighbor value overrides the group value (ADR-0108 amendment) |
| `max_prefixes_received_ipv6_unicast` | u32 | no      | --      | IPv6-unicast sibling of `max_prefixes_received_ipv4_unicast`; inherits from the peer group when omitted and may be overridden per neighbor |
| `max_prefixes_l3vpn_ipv4_unicast` | u32 | no | -- | Maximum unique accepted VPN-IPv4 routes (RD + prefix) from the peer, counted after import policy like `max_prefixes_ipv4_unicast`: Add-Path paths of one route share a slot, withdrawals and enhanced-route-refresh sweeps release it, and a session reset clears it. Applies `max_prefix_action`: `shutdown` sends Cease/1 with RFC 4486 AFI/SAFI/bound data (RFC 8538 Cease/9 encapsulation under Notification GR) and latches the peer; `block` withholds net-new routes of this family only; `warning` reports. Enforced independently of `max_prefixes` and every other family bound, so a leak in one family never consumes another family's budget. Inherits from the peer group when omitted; a neighbor value overrides it |
| `max_prefixes_l3vpn_ipv6_unicast` | u32 | no | -- | VPN-IPv6 (AFI 2/SAFI 128) sibling of `max_prefixes_l3vpn_ipv4_unicast` |
| `max_prefixes_ipv4_labeled_unicast` | u32 | no | -- | IPv4 labeled unicast (AFI 1/SAFI 4) sibling of `max_prefixes_l3vpn_ipv4_unicast` |
| `max_prefixes_ipv6_labeled_unicast` | u32 | no | -- | IPv6 labeled unicast (AFI 2/SAFI 4) sibling of `max_prefixes_l3vpn_ipv4_unicast` |
| `max_prefixes_l2vpn_evpn` | u32 | no | -- | EVPN (AFI 25/SAFI 70) sibling of `max_prefixes_l3vpn_ipv4_unicast` |
| `max_prefixes_ipv4_flowspec` | u32 | no | -- | IPv4 `FlowSpec` (AFI 1/SAFI 133) sibling of `max_prefixes_l3vpn_ipv4_unicast` |
| `max_prefixes_ipv6_flowspec` | u32 | no | -- | IPv6 `FlowSpec` (AFI 2/SAFI 133) sibling of `max_prefixes_l3vpn_ipv4_unicast` |
| `max_prefixes_rtc` | u32 | no | -- | RT-Constrain (AFI 1/SAFI 132) sibling of `max_prefixes_l3vpn_ipv4_unicast` |
| `max_prefixes_linkstate` | u32 | no | -- | Maximum distinct accepted BGP-LS objects (AFI 16388/SAFI 71). Inherits from the peer group. In `block` mode set each negotiated family's limit separately; the aggregate is not allowed |
| `max_prefixes_linkstate_vpn` | u32 | no | -- | Maximum distinct accepted BGP-LS VPN objects (AFI 16388/SAFI 72), including the route distinguisher in each key. Inherits from the peer group and is independent of `max_prefixes_linkstate` |
| `max_prefix_action`    | string   | no       | `"shutdown"` | What a crossed max-prefix bound does. `"shutdown"`: Cease/1 teardown and latch (plus the optional `max_prefix_restart_seconds` timed restart). `"block"`: net-new prefixes beyond a full bound are withheld (never installed; the episode is counted once in `bgp_max_prefix_blocked_total`) while the session stays Established; a prefix already accepted still takes attribute changes and new Add-Path identities. Usage falling below the bound, removing the bound, or leaving `block` ends the episode and requests one route refresh so the peer replays what was withheld. Without negotiated route refresh, peer reannouncement or a session reset is required. With [`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy) the session keeps the unicast routes an accepted-prefix bound withholds, and needs neither. `"warning"`: warn once per crossing at the bound and keep accepting. `block` applies to the per-family bounds (unicast and the non-unicast `max_prefixes_<family>` keys) and requires the aggregate `max_prefixes` to be unset; `block` and `warning` exclude `max_prefix_restart_seconds`. Inherits from the peer group (ADR-0108 amendment) |
| `max_prefix_warning_percent` | u8 | no      | --      | Warning threshold as a percentage (1..=100) of every finite inbound max-prefix bound, independent of `max_prefix_action`. The outbound `max_prefixes_out_*` bounds do not use it. Crossing it (usage ≥ percent of the bound) emits one warn log line and increments `bgp_max_prefix_warning_total`. Unset, only `max_prefix_action = "warning"` warns, at 100%. A queued `max_prefix_warning` session event can report several crossings of the same bound; the latch re-arms when usage falls back under the threshold. Never a teardown. Inherits from the peer group |
| `max_prefixes_out_ipv4_unicast` | non-zero u32 | no | -- | Maximum distinct IPv4-unicast prefixes advertised **to** this peer (ADR-0113). Excess prefixes are withheld while the session stays Established; no NOTIFICATION is sent. Counts prefixes, not paths: every Add-Path identity for one NLRI shares a slot |
| `max_prefixes_out_ipv6_unicast` | non-zero u32 | no | -- | IPv6-unicast sibling of `max_prefixes_out_ipv4_unicast` (ADR-0113) |
| `max_prefix_restart_seconds` | non-zero u32 | no | unset | Opt in to one timed restart attempt after max-prefix teardown. Without a timer the latch lasts until explicit enable or daemon restart. Failure to deliver the timed session `Start` command consumes the attempt and leaves the latch in place. A dynamic peer is removed instead of dialed (see [`[[dynamic_neighbors]]`](#dynamic_neighbors)) |
| `md5_password`         | string   | no       | --      | TCP MD5 authentication password (RFC 2385, Linux only; 1..=80 bytes, the kernel `TCP_MD5SIG` key limit). Also accepted on a peer group with the same bound |
| `tcp_ao`               | table or array | no | -- | Ordered TCP-AO keyring for static neighbors (RFC 5925; Linux; append a non-preferred successor, then select it in a later observation-gated SIGHUP generation) |
| `bfd`                  | table    | no       | --      | BFD attachment referencing a `[[bfd_profiles]]` entry (RFC 5880/5881/5882). Set it on a neighbor or its peer group, or on a `[[dynamic_neighbors]]` range (see [Dynamic-range BFD](#dynamic-range-bfd)). Static neighbors with global addresses can select RFC 5883 with `multihop = true`. Interface-only neighbors and ranges use single-hop BFD. Attachments and unused profile edits apply on SIGHUP |
| `tcp_mss`              | u16      | no       | --      | TCP maximum segment size clamp in bytes (`TCP_MAXSEG`, 88..=32767; Linux). Set on the active-open socket before connect; each bound passive listener socket takes the smallest effective value across resolved static neighbors of the same address family before listen, so an IPv4 tunnel constraint does not down-clamp IPv6 sessions. Dynamic-range peer groups cannot set it. Restart-required |
| `ttl_security`         | bool     | no       | false   | Enable GTSM / TTL security (RFC 5082, Linux >= 4.2). Outbound packets use TTL/Hop-Limit 255. Without `ttl_security_hops`, inbound packets must arrive with exactly 255, preserving the historical one-hop policy. Passive-open sessions gate reads until `TCP_INFO.tcpi_bytes_acked` covers our outbound `OPEN`, preventing pipelined pre-`accept()` flights from bypassing post-accept `IP_MINTTL` / `IPV6_MINHOPCOUNT` |
| `ttl_security_hops`    | non-zero u8 | no    | 1 when GTSM is enabled | Maximum expected peer distance for GTSM (1--255). Requires effective `ttl_security = true`; inbound packets below `256 - ttl_security_hops` are dropped by `IP_MINTTL` / `IPV6_MINHOPCOUNT` (and passive-open sessions wait for a filtered ACK of our outbound `OPEN` before reading pipelined input). Inherits from peer groups and may be overridden per neighbor |
| `families`             | [string] | no       | (auto)  | Address families to negotiate (see below)        |
| `required_families`    | [string] | no       | `[]`    | Families that must appear in the final negotiated intersection; must be a subset of effective `families` |
| `graceful_restart`     | bool     | no       | true    | Enable Graceful Restart receiving speaker (RFC 4724) |
| `gr_restart_time`      | u16      | no       | 120     | Restart time advertised in GR capability (seconds, 0--4095; must be positive while GR is enabled); also bounds the [restart window](#planned-restart-window) after a planned restart |
| `gr_peer_restart_time_max` | u16  | no       | 4095    | Local upper bound on the peer-advertised Restart Time used for initial disconnected stale-route retention (seconds, 1--4095); ignored when `graceful_restart` is off; does not change this daemon's OPEN |
| `gr_stale_routes_time` | u64      | no       | 360     | Time to retain stale routes after peer reconnects (seconds, 1--3600); ignored when `graceful_restart` is off |
| `gr_eor_grace_time`    | u16      | no       | 0 (off) | Planned-restart End-of-RIB grace window toward this static neighbor. A nonzero value requires `graceful_restart = true` and must not exceed the effective `gr_restart_time`. Above 240 seconds `--check` warns and `--check --strict` fails. See [End-of-RIB grace window](#planned-restart-end-of-rib-grace-window) |
| `route_server_client`  | bool     | no       | false   | Transparent route-server mode for eBGP peers (see below) |
| `send_non_transitive_extended_communities` | bool | no | false | Permit non-transitive Extended Communities to cross a plain eBGP boundary. iBGP and `route_server_client` sessions always preserve them. Inherits from the peer-group |
| `per_client_best`      | bool     | no       | false   | RFC 7947 §2.3.2 per-client best-path for route-server clients: advertise the best candidate allowed by export policy and the OTC egress rule of the local `role`. Requires `route_server_client = true`; inherits from the peer-group (see below) |
| `next_hop_ownership`   | string   | no       | --      | `"strict_peer"` requires the advertising peer's own address as unicast next hop (RFC 7948 §4.8). On a link-local session a next hop with a companion fails this check (`unverified_link_local_companion`); other sessions drop the link-local companion of a global next hop. Failure means treat-as-withdraw before import policy. Requires `route_server_client = true`; inherits from the peer group (see below) |
| `interpret_rfc1997`    | bool     | no       | (derived) | Honor RFC 1997 `NO_EXPORT`/`NO_EXPORT_SUBCONFED` at egress: routes received with either community are not advertised to this neighbor when it is eBGP. Default: `true` unless `route_server_client = true` (route servers pass communities through transparently and let members enforce them). `false` on a route-server client also passes on a `NO_ADVERTISE` that another client sent. Inherits from the peer-group; set explicitly to override either default (see below) |
| `accept_origin_validation_state` | bool | no | `false` | By default, drop RFC 8097 Origin Validation State communities from ordinary eBGP peers before import policy and RIB insertion. With `true`, as on iBGP, keep only the greatest defined state and log and discard states above `2`. Route-server clients keep all states unchanged. Inherits from the peer-group (see below) |
| `retain_pre_policy` | bool | no | `false` | Keep the IPv4 and IPv6 unicast routes this neighbor sends as import policy receives them, accepted, rejected, or withheld by an accepted-prefix or path limit. While the kept routes are complete, import policy changes run over them instead of asking the neighbor for a route refresh. Costs memory; set a received-prefix limit with it. SIGHUP keeps the session up, except that an interface-only neighbor starts a new one. Changing this setting on a static neighbor with `rbgp config apply` [resets its session](reload-matrix.md#neighbor-fields-that-keep-the-session). Outside the v1 inventory. Inherits from the peer-group (see [below](#keep-pre-policy-routes-retain_pre_policy)) |
| `rs_control_communities` | bool   | no       | (derived) | Obey RFC 7947 §2.3.2 / RFC 8195 route-server control communities on routes sent to this neighbor: announce suppression, announce-only overrides, and prepend, keyed on this neighbor's ASN. The control communities are removed from the routes it is sent. Default: `true` when `route_server_client = true`, `false` otherwise. Inherits from the peer-group; set explicitly to override either default (see below) |
| `role`                 | string   | no       | --      | Local BGP Role for RFC 9234 route-leak protection: `"provider"`, `"route_server"`, `"route_server_client"`, `"customer"`, or `"peer"` (eBGP only; `"rs"` and `"rs-client"` are accepted aliases) |
| `strict_role`          | bool     | no       | false   | Require the peer to advertise a compatible BGP Role capability; `true` needs a `role`, set here or on the peer group |
| `prefix_orf_receive`   | bool     | no       | false   | Advertise receive-side Address-Prefix ORF (RFC 5291/5292); peer-pushed prefix filters constrain outbound advertisements |
| `disable_ipv4_unicast` | bool     | no       | false   | True IPv6-only peering: never negotiate IPv4 unicast on this session (suppresses the RFC 4760 §8 implicit-IPv4 fallback; see below) |
| `link_local_next_hop`  | bool     | no       | false   | Advertise the experimental Link-Local Next Hop capability 77 (`draft-ietf-idr-linklocal-capability-06`). Only valid on interface-bound IPv6 link-local neighbors; inherits from the peer-group (see below) |
| `remove_private_as`   | string   | no       | --      | Remove private ASNs from AS_PATH: `"remove"`, `"all"`, or `"replace"` (eBGP only) |
| `discard_path_attributes` | [u8] | no | `[]` | Inbound attribute filter for route-server clients; a non-empty list requires `route_server_client = true`. Canonicalized by numeric type code; a neighbor `[]` clears an inherited group list. See [Inbound path-attribute discard](#inbound-path-attribute-discard) |
| `route_reflector_client` | bool   | no       | false   | Mark this iBGP peer as a route reflector client (RFC 4456) |
| `orr_vantage`          | string   | no       | --      | RFC 9107 Optimal Route Reflection IGP location: either an IP identifying a node in the BGP-LS-sourced topology, or the literal `"peer_address"` (alias `"peer-address"`) meaning this peer's own peering address — on a `[[dynamic_neighbors]]` peer group that gives every accepted peer its own vantage. This client's best paths use the interior-cost tiebreak from that node's SPF. Requires `route_reflector_client = true` + iBGP; inherits from the peer-group; an unresolved vantage falls back silently to the standard best (see `rbgp orr`). ADR-0095 |
| `local_address`        | string   | no       | --      | Optional local source IP for active opens and required local destination IP for passive opens (inherits from `peer_group`; the neighbor's value wins; dynamic neighbors inherit it from their peer group). Must be a usable unicast IP matching the neighbor's address family (unspecified, multicast, IPv4 broadcast, IPv4-mapped IPv6, and IPv6 link-local are rejected). Refused for IPv6 link-local and unnumbered (interface-only) neighbors. Active opens bind without `IP_FREEBIND` and retry with a readable error if the address is not assigned yet; inbound connections arriving on any other local address are closed, throttled in logs, and counted under `bgp_inbound_connections_dropped_total{reason="unconfigured"}`. Omit `[global].listen_addresses` (wildcard) or include the address in `listen_addresses` so incoming connections can reach it. This option does not choose the source address of BFD sessions (multihop BFD uses the global per-family source; single-hop BFD uses OS selection). See [session reset rules](reload-matrix.md#neighbors). |
| `local_asn`            | u32      | no       | --      | Optional per-neighbor local ASN override (inherits from `peer_group`; the neighbor's value wins; dynamic neighbors inherit from their peer group). eBGP-only: must be non-zero and differ from `[global].asn` and `remote_asn`; refused with `remote_asn = "internal"`, `route_reflector_client`, `orr_vantage`, or an export policy using `prepend as self` (in import policy, `self` stays `[global].asn`). OPEN, RFC 9234 OTC, and `remove_private_as = "replace"` use `local_asn`; `AS_PATH` handling on send and receive is selected by `local_asn_mode` (default `"replace"`). Loop detection applies `allow_own_as` separately to `local_asn` and `[global].asn`; another session does not check this override unless it uses the same local ASN. Changing the effective value resets static sessions immediately (only that neighbor); accepted dynamic members keep their running AS until they reconnect |
| `local_asn_mode`       | string   | no       | `"replace"` | Inherits from `peer_group` and requires `local_asn`. See [local ASN modes](#local-asn-override-local_asn-and-local_asn_mode) for path handling. Route-server clients allow only `"replace"`. An effective mode change resets that static session. Dynamic members adopt the mode on reconnect |
| `allow_own_as`         | u8       | no       | 0       | Accept a received route whose `AS_PATH` holds our own AS, up to this many times (1 to 10); 0 refuses it as a loop. Inherits from `peer_group`; the neighbor's value wins. See [own AS in a received path](#own-as-in-a-received-path-allow_own_as). A change resets that static session. Dynamic members adopt it on reconnect |
| `as_override`          | bool     | no       | `false` | Put our AS in place of the neighbor's in the `AS_PATH` of exported routes, for sites that share an AS. eBGP only; refused with `route_server_client`. Inherits from `peer_group`; the neighbor's value wins. See [AS override on export](#as-override-on-export-as_override). A change resets that static session. Dynamic members adopt it on reconnect |
| `remote_port`          | u16      | no       | 179 | TCP port to dial the neighbor on (1 to 65535). Inherits from `peer_group`; the neighbor's value wins. See [Connecting to the neighbor](#connecting-to-the-neighbor). A change resets that static session |
| `passive`              | bool     | no       | false | Never dial the neighbor, only accept the connection that it opens. Inherits from `peer_group`; the neighbor's value wins. See [Connecting to the neighbor](#connecting-to-the-neighbor). A change resets that static session |
| `connect_retry_time`   | u16      | no       | 5 | Seconds to wait before another attempt to connect (1 to 300), doubled on repeated failures up to 300. Inherits from `peer_group`; the neighbor's value wins. See [Connecting to the neighbor](#connecting-to-the-neighbor). A change resets that static session |
| `local_ipv6_nexthop`   | string   | no       | --      | Override IPv6 next-hop for eBGP and next-hop-self exports (must not be a link-local, loopback, multicast, or unspecified address); also the import `next-hop self` address for IPv6 routes on a session over IPv4 transport |
| `import_policy_chain`  | [string] | no       | --      | Named policy chain for import (mutually exclusive with inline import_policy). Used instead of the peer group and global chains, not in addition; see [Policy resolution order](#policy-resolution-order) |
| `export_policy_chain`  | [string] | no       | --      | Named policy chain for export (mutually exclusive with inline export_policy). Used instead of the peer group and global chains, not in addition; see [Policy resolution order](#policy-resolution-order) |
| `import_policy`        | [table]  | no       | --      | Inline import policy statements (`[[neighbors.import_policy]]`, see [Policy entries](#policy-entries)); mutually exclusive with `import_policy_chain` |
| `export_policy`        | [table]  | no       | --      | Inline export policy statements (`[[neighbors.export_policy]]`, see [Policy entries](#policy-entries)); mutually exclusive with `export_policy_chain` |
| `conditional_advertisements` | [string] | no | `[]` | Names of [conditional advertisement](#conditional-advertisements) definitions attached to this static neighbor. A non-empty list replaces the peer group's list; an empty one inherits it |
| `route_flap_dampening` | bool | no | derived | Alpha, not active yet: a value of `true` is refused. Inherits from the peer group, then `[policy.route_flap_dampening].apply_to_ebgp`. See [Route flap dampening](#route-flap-dampening-preparation-alpha) |
| `llgr_stale_time`      | u32      | no       | 0       | LLGR stale time in seconds (0 = disabled, max 16777215; RFC 9494); ignored when `graceful_restart` is off. Also extends how long a stop still counts as a [planned restart](#planned-restart-window) |
| `add_path`             | table    | no       | --      | Add-Path (RFC 7911) config table (see below)                         |
| `log_level`            | string   | no       | --      | Add logging for this peer: `"error"`, `"warn"`, `"info"`, `"debug"`, or `"trace"`. Events pass if either this level or `RUST_LOG` allows them. To make one peer more verbose, start with a quiet global level. Setting `"error"` here cannot silence global `"info"` |

> **`orr_vantage = "peer_address"` on a dynamic range.** Each accepted peer's
> vantage is its own peering address, so it must resolve in the BGP-LS
> topology — as a link interface/neighbor address (TLVs 259–262) or an
> address covered by a Topology Prefix NLRI. Clients peering from a loopback
> need that loopback advertised as a prefix NLRI. A vantage that does not
> resolve is not an error: the peer falls back to the standard best path,
> counts in the `bgp_orr_unresolved_vantages` gauge, and is listed by
> `rbgp orr`. A literal or derived address is rejected if it is unspecified, loopback,
> or equal to the reflector's own `router_id`. Each ORR peer uses the
> per-peer export path and adds no update group. Look for `orr_vantage`
> unless another [fallback reason](#update-groups-automatic) takes precedence.

Use `rbgp neighbor <addr>` to inspect the actor's current aggregate
max-prefix-counted NLRI identity count and unique IPv4- and IPv6-unicast prefix
counts alongside each effective finite limit and remaining headroom. The
aggregate includes every NLRI family covered by `max_prefixes`; the two family
counts are unicast-only. Human output
prints `unlimited` when a limit is absent, while JSON and gRPC preserve that
state as field absence rather than a synthetic zero. A stale neighbor snapshot
withholds headroom because its zero count is only a placeholder.

For inbound `max_prefixes` and per-family limits, **zero is a limit**.
Omit a neighbor value to inherit the group limit; omit both for no limit.
The aggregate counts each unicast prefix once but VPN and labeled-unicast
Add-Path IDs separately, even when they share a per-family slot. Lowering
only the aggregate below current usage does not trigger shutdown until
the next UPDATE. `block` works on pre-policy received and post-policy
accepted unicast limits, not the aggregate.

If one UPDATE both withdraws and announces the same IPv4 prefix in its
classic body, rustbgpd treats it as a replacement. With Add-Path, the path
ID must also match. The route keeps its slot even if you lowered a `block`
limit below the current count. Withdrawals of other paths still apply.

`max_prefix_restart_seconds` is inheritable and hot-applied. Changing the
effective duration while a countdown is armed reschedules the pending attempt
to `now + new duration`. Removing a neighbor override restores the group
duration; the countdown is canceled if no duration remains. Adding a duration to
an already-indefinite latch, or editing it after a `Start` delivery failure
consumed its one chance, does not retroactively arm another attempt. A change
that replaces the session (a runtime neighbor change or a reload) cancels an
armed countdown and leaves the peer latched until an explicit enable; a
rolled-back change puts the countdown back with its original deadline. An
[interface-only neighbor](#interface-only-neighbors) keeps its countdown when
such a change binds it again. If a
commit-confirm transaction had canceled it, the abort or expiry starts a new one
([exceptions](reload-matrix.md#inbound-limits-and-import-policy)). Clearing
[`admin_down`](#administrative-down-admin_down) does not release the latch.
Before an
explicit enable, inspect `rbgp neighbor <addr>`:
`Max-Prefix Action: shutdown`, `Max-Prefix Restart: ...s configured` and
`Max-Prefix Hold-Down: ... remaining` mean the countdown is active. JSON
reports the effective disposition as `max_prefix_action: "restart"` and the
remaining time in `max_prefix_restart_remaining_millis`. Failure to deliver the automatic
session `Start` command reports `shutdown`, no remaining countdown, and an
actionable `last_error`. Successful delivery clears the latch and returns the
session to ordinary TCP/OPEN retry; it does not assert that establishment
already succeeded. A dynamic peer is never dialed: its `Start` removes it, and
its next connection creates it again.

The unicast bounds follow the `max_prefixes[_received|_out]_<family>` naming
used by every other family bound. The earlier spellings `max_prefixes_ipv4`,
`max_prefixes_ipv6`, `max_prefixes_received_ipv4`, `max_prefixes_received_ipv6`,
`max_prefixes_out_ipv4` and `max_prefixes_out_ipv6` were removed; a config that
still uses one fails to load with an error naming the `_unicast` key.

`max_prefixes_out_ipv4_unicast` / `max_prefixes_out_ipv6_unicast` are the outbound mirror:
they bound what a bad export policy can grow one client's advertised table
to. Only IPv4- and IPv6-unicast are in scope; VPN, labeled unicast, FlowSpec,
EVPN, BGP-LS, and RT-Constrain are neither counted nor gated. There is one
action — withhold excess prefixes — and no warning-only, restart, or
disable mode. Normally the peer keeps routes already advertised. During
recovery, if rustbgpd cannot identify the routes the peer holds, it sends
a withdrawal for each replacement the limit blocks. Otherwise the peer
could keep the old route even after the source withdraws it. In that state a
new maximum below what the peer holds can also be accepted instead of
refused; the peer then ends at the new maximum.
If the first maximum for a peer is set in that state while an address family
waits after a daemon restart, injected host routes can still take the peer over
it, by at most as many routes as the maximum, until the wait is over.

When a source disconnects or restarts, the daemon can process a new route
before it finishes sending the withdrawals and backup routes. A client at
its limit can therefore record a blocked attempt even if those withdrawals
will free space, and the new route can take the last free slot before a
backup route does.
Once a slot opens, the daemon rechecks that client's routes for the
affected family without waiting for another UPDATE.

The same `rbgp neighbor <addr>` output reports one row per unicast family with
its admitted prefix count, effective maximum, remaining headroom, and whether
a blocking episode is open (stable reason `outbound_prefix_limit_reached`).
Usage normally agrees with `rbgp rib advertised <addr>` after policy, OTC
and exact-export checks. During restart recovery a missing sent-route
record can inflate the count. At exactly the limit, blocking can stay on
after the last withheld route disappears. Check the advertised routes and
[known issues](known-issues.md) before lowering the limit or acting on an
alert. Prometheus exposes the
same truth as `bgp_outbound_prefix_usage`, `bgp_outbound_prefix_limit`,
`bgp_outbound_prefix_headroom`, and `bgp_outbound_prefix_blocking`, plus the
`bgp_outbound_prefix_blocked_total` attempt counter — all labeled by peer and
family only. If incomplete recovery loses the exact admission proof,
unique-prefix usage can be unknown while route/path and stale counts remain
exact. The CLI renders `unknown`; API and CLI JSON retain the documented
`UINT64_MAX` usage sentinel. Usage and headroom metric series are absent
until recovery restores a known count; the configured maximum and blocking
state remain visible. An episode logs once when it opens and once when a
recovery resync proves nothing is still withheld, never per prefix.
Raising or removing a maximum for an up-to-date peer with nothing withheld
logs the same recovery line at the time of the edit, even if the peer never
had an episode.

Edits are live and never reset the session. Raising or removing a maximum
sends nothing if the peer is up to date and the limit withheld no routes.
Otherwise rustbgpd can resend the affected family to catch the peer up,
including routes the peer already has. An edit does not cancel pending recovery.
Until the peer's send queue accepts that resend, its usage and advertised
routes show what it was actually sent. You can set a maximum again meanwhile:
it is checked against that usage, and the rest of the resend obeys it.
If you raise or remove a maximum during an Add-Path client's
[paged initial table](rib-lifecycle.md#session-comes-up), the pages cover
the change. If the maximum withheld routes, the scan starts over without
resending unchanged paths. After a raise, the peer still shows as blocking
until the scan finishes without withholding routes.

When you add or lower a maximum, rustbgpd checks every affected live peer
(static or accepted dynamic) against its new maximum after peer-group inheritance.
An unknown count rejects the edit even for a large maximum. If an edit is
rejected because the count is unknown, retry after recovery. While rustbgpd
rebuilds a limited peer's inventory, it checks the largest count it has: the
prefixes counted so far, the count of the peer's update group, or the count of
sent routes kept during selection deferral. If only the first is available, it
can accept a maximum that is too low.
An over-limit family rejects the whole edit and names the peer, family, current usage, and
requested maximum. Reduce the export policy or withdraw routes first; the knob
is not a pruning tool. An edit that keeps or raises a maximum has no usage
condition. A session that establishes, or is still being sent its initial
table, while the edit is being applied takes the new maximum too. If it was
already sent more, the edit still succeeds: the session keeps those prefixes,
net-new ones are withheld until usage drops below the maximum, and one warning
per family names the peer, family, usage, and maximum. For a client whose table v0.61–v0.84 left wrong, see
[Repair after v0.61–v0.84 export-policy reloads](#repair-after-v061v084-export-policy-reloads).
Commit-confirmed transactions may only tighten, because
their automatic undo can only loosen.

A maximum edited on a `[[neighbors]]` row applies in place: the session task,
its TCP connection, and the FSM are untouched. Editing one on a
`[peer_groups.*]` table keeps that property, because a maximum is a
reload-matrix `live` field and a group edit whose every changed field is `live`
is applied in place to each inheriting member, static and dynamic. A group edit
that also moves a session-reset field still reshapes the group's static members
(ADR-0081); set the maximum on the member's neighbor row if such an edit has to
be made without rebuilding its sessions.

IPv6 link-local neighbors (`fe80::/10`) must set `interface`, because a
link-local address is not globally unique (RFC 4007). Numbered IPv4 / IPv6
neighbors must not set `interface`. A name longer than 15 bytes, one that
contains `/` or an embedded NUL, and `.` or `..` are configuration errors,
because no interface can have them. Duplicate numbered peers are rejected by
address, and link-local peers by `(address, interface)`. On SIGHUP, changing
the address or its interface removes the old neighbor and adds a new one. Plan
for a new session, not a daemon restart.

One link-local address may name a neighbor on each of several interfaces, for
example parallel links to a router that uses the same MAC, and so the same
EUI-64 link-local address, on every port:

```toml
[[neighbors]]
address = "fe80::1"
interface = "eth0"
remote_asn = 65101

[[neighbors]]
address = "fe80::1"
interface = "eth1"
remote_asn = 65101
```

Each is its own neighbor: its own routes, which survive the other's session
going down, route refresh, Graceful Restart and deletion; its own metrics
series (`peer="fe80::1%eth0"`); its own entries in MRT dumps. When the two
advertise an equal route, the interface name breaks the tie, compared
bytewise, so the same one wins whatever the configuration or connection
order. Some features still key their state by the bare address and are
refused on neighbors that share one:

- BMP: a `[bmp]` collector is refused while such a pair exists, because a
  collector cannot tell the two sessions apart, unless every collector sets
  `on_identity_conflict = "exclude"`; the second neighbor admitted then
  reports nothing to BMP (see [identity conflicts](#identity-conflicts-on_identity_conflict));
- BFD (`bfd`, directly or inherited);
- TCP MD5 (`md5_password`) and TCP-AO (`tcp_ao`), which the passive listener
  keys by peer address;
- a `log_level` that differs between them, because the per-neighbor log
  directive matches the bare address;
- an effective GTSM policy (`ttl_security`, `ttl_security_hops`, direct or
  inherited) that differs between them, because the passive listener selects
  it by peer address.

`NeighborService/ReplayOutbound`, whose completion BMP reports, also refuses
either neighbor of such a pair.

```toml
[[neighbors]]
address = "fe80::5054:ff:fe00:1"
interface = "eth1"
remote_asn = 65101
families = ["ipv4_unicast", "ipv6_unicast"]
link_local_next_hop = true  # optional, experimental capability 77
```

`link_local_next_hop = true` advertises the experimental Link-Local Next Hop
capability 77 on such a session. When the peer also advertises it, IPv4 and
IPv6 unicast can carry a 16-byte link-local-only next hop; IPv4 additionally
requires Extended Next Hop. It is off by default, inherits from the peer group,
and config load rejects it for any neighbor or `[[dynamic_neighbors]]` range
without an interface-bound link-local address. A toggle resets the session so
the new OPEN can renegotiate it. See the
[RFC notes](rfc-notes.md#link-local-next-hop-capability--draft-ietf-idr-linklocal-capability-06).
On an FRR peer the matching opt-in is `neighbor X capability link-local`.
Whether or not it is enabled, a link-local next hop is advertised only to a
peer on the interface where it was learned, unless the next hop is rewritten
to a local address.

### Repair after v0.61–v0.84 export-policy reloads

Releases v0.61.0 through v0.84.x could leave an outbound-limited client with a
wrong table. The affected shape is an IPv4- or IPv6-unicast client that
received its routes through a shared update group, had an outbound maximum
(`max_prefixes_out_ipv4_unicast` / `max_prefixes_out_ipv6_unicast`, spelled
`max_prefixes_out_ipv4` / `max_prefixes_out_ipv6` before v0.84.0), and went
through an export-policy reload. The reload changed what the client received
without updating the set of prefixes counted against its maximum. Two faults
follow:

- **Dead route.** A prefix the reload newly permitted reaches the client
  uncounted, even far below the maximum. When the source later withdraws it,
  rustbgpd sends no withdrawal, so the client keeps a route that no longer
  exists. On the daemon, `rbgp rib advertised <addr>` omits the prefix and
  the `rbgp neighbor <addr>` usage matches that list; only the client's own
  table shows the route.
- **Missing route.** A prefix the reload newly denied is withdrawn from the
  client but stays counted. The `rbgp neighbor <addr>` usage for the family is
  higher than `rbgp rib advertised <addr> --family ipv4_unicast --count` (or
  `ipv6_unicast`), and once usage reaches the maximum
  (`blocking=outbound_prefix_limit_reached`) a later prefix that passes export
  policy is withheld.

v0.85.0 fixes the reload path but does not rewrite a table that is already
wrong while the session stays up. These repairs were checked against a real
BGP session with a client that did not negotiate graceful restart, on v0.84.0
and on the fixed code, for both faults:

- Restarting the daemon into v0.85.0 or later ends the session; on reconnect
  the client receives a table equal to `rbgp rib advertised <addr>`.
- On an affected release, `rbgp neighbor <addr> reset` does the same for one
  client.
- `rbgp neighbor <addr> refresh-out` repaired neither fault.

A correct client holds exactly the routes in `rbgp rib advertised <addr>` for
each limited family, and for a client without Add-Path send the
`rbgp neighbor <addr>` usage equals
`rbgp rib advertised <addr> --family <family> --count`. A client with graceful
restart can keep routes from the previous session as stale until it receives
End-of-RIB (RFC 4724); that case was not part of the check, so compare its
table after End-of-RIB.

### Scoped neighbor identity

A link-local neighbor's identity is its address plus `interface`. Operator
surfaces keep the two together:

- `rbgp` prints such a neighbor as `fe80::5054:ff:fe00:1%eth1` and accepts that
  form wherever it takes a neighbor address.
- The gRPC API reports the address as a bare IP literal with a separate
  interface field, except for `OrrVantageStatusEntry.peers`, whose link-local
  entries include their scope (`fe80::1%eth0`). Every request that selects a
  neighbor by address needs the scope: a bare link-local selector is
  `INVALID_ARGUMENT`, even when only one neighbor uses the address. See
  [scoped neighbor identity](api.md#scoped-neighbor-identity) in the API
  reference.
- Prometheus labels it with the same scoped value, `peer="fe80::5054:ff:fe00:1%eth1"`;
  see [the `peer` label](operations.md#the-peer-label).

A static link-local neighbor follows the interface by name, not by the index
it had when the configuration was loaded. Every outbound attempt and inbound
match resolves `interface` to its current index, from the link monitor's
snapshot when it has a complete one and from the kernel otherwise. An
interface that is deleted and recreated under the same name is therefore
dialed and accepted at its new index without a reload, and a configured BFD
session moves to the new index when the link monitor sees the change. A
strict neighbor accepts a connection or redials only when BFD permits BGP
on that index. If the monitor shows that the old index now belongs to a
different interface, BFD stops sending there, including any `AdminDown`
retries. If the configured name is absent, BFD waits for it to return.
A missing index alone does not retire the BFD session. While no interface
has the configured name, connection attempts fail as
unreachable and are retried on the normal timer, and inbound connections for
the neighbor are not matched. At startup, a static link-local neighbor whose
interface is not present yet is deferred with a warning rather than failing
daemon startup, so other configured peers come up while that neighbor keeps
retrying until the interface appears. A link-local neighbor with BFD enabled
also starts: its IPv6 BFD socket is opened, a strict-BFD BGP session stays
down, and the session begins when the interface appears. The abort or timeout
of a confirmed config transaction accepts a missing interface in the same way.
SIGHUP, `AddNeighbor` and new config transactions still require a resolvable
interface for new or replaced sessions.

RFC 4007 §11.6 permits a default zone for an unscoped link-local address;
rustbgpd does not assume one, so a selector keeps its meaning when another
neighbor is added on the same address. That is a product contract rather than
a standards requirement.

BMP keeps its existing per-peer header encoding for these neighbors: the
global-instance peer type with a zero peer distinguisher. A BMP collector
cannot tell apart two neighbors that share an address. By default a `[bmp]`
collector therefore refuses such a pair; with `on_identity_conflict = "exclude"`
on every collector both run, and only the first one admitted is monitored
([identity conflicts](#identity-conflicts-on_identity_conflict)).

TCP-AO (RFC 5925) `tcp_ao` is accepted directly on static `[[neighbors]]` and
on `[[dynamic_neighbors]]` ranges. It is an ordered keyring containing
one to 256 Master Key Tuples (MKTs). The legacy singleton table remains valid
and is also the canonical serialized shape for a one-key ring. Configure two or
more keys as an ordered array of inline tables.

TCP-AO needs mainline Linux 6.7 or newer, or a downstream kernel with TCP-AO
backported, built with `CONFIG_TCP_AO=y`. The `TCP_AO_*` socket options
rustbgpd uses entered mainline in kernel 6.7 (released 2024-01-07). On Linux,
rustbgpd installs every configured key on outbound
active-open sockets before `connect()` and on the passive BGP listener
before `listen()`
when the peer address family matches the configured listener socket. If any
listener key cannot be installed, startup fails closed instead of running a
partially protected listener. Any active-open installation or kernel-inventory
reconciliation failure fails that session connect attempt and retries later;
it never falls back to an unauthenticated session. `rbgp global` /
`GlobalService.GetGlobal` expose the host capability probe so operators can
verify kernel support before enabling the field.

Exactly one non-deprecated key is selected for startup transmission: the key
marked `preferred`, or the first declared non-deprecated key if none is marked.
Active-open sockets install that selected key first as Linux `current_key` and
`rnext_key` so the initial SYN is signed, then install the remaining MKTs in
declaration order. Listener sockets install every MKT in declaration order
without `current_key` / `rnext_key`; Linux rejects those flags on listening
sockets. After accept, rustbgpd preserves the peer-selected current key, sets
the receive-next key to the locally selected key's `recv_id`, and reconciles
the complete configured keyring. rustbgpd does not set the socket-wide
`ao_required` bit because a shared BGP listener may also serve non-TCP-AO
neighbors.

Passive-open ownership is deterministic: an exact static neighbor takes
precedence over every dynamic selector; otherwise the longest matching dynamic
prefix owns the session (including dynamic `/32` and `/128` selectors). Because
Linux may inherit MKTs from every protected selector covering an accepted peer,
rustbgpd verifies the configured union of all such owners while requiring the
current and RNext selection to belong to the resolved owner. Overlapping
TCP-AO owners must have pairwise-disjoint SendID sets and pairwise-disjoint
RecvID sets. Any overlap between TCP-AO and plaintext or MD5 configuration is
rejected. Across all static and dynamic owners, each address family may install
at most 4,096 listener MKTs; larger configurations are rejected before listener
startup so accepted-socket inventory inspection remains complete.

Linux TCP-AO MKTs are socket state. On SIGHUP, rustbgpd can live-install a
strict add-only successor generation when every protected static and dynamic
owner is unchanged, every existing key remains byte-for-byte in declaration
order, and every appended key has `preferred = false`. The daemon globally
preflights capacity and every managed protected session, adds keys without
changing Current/RNext, verifies the complete listener and connected-socket
inventories, and generation-fences newly accepted protected sockets until all
managed sessions converge. A child that completed in the kernel accept queue
before the listener flip still has the exact immediately previous inventory;
rustbgpd adds only that generation's missing suffix, requires an exact final
current inventory, and then stamps the current generation. Arbitrary subsets,
partial successor inventories, and children older than the immediate previous
generation are rejected.

After that successor is installed everywhere, a later SIGHUP may select it as
local RNext and mark its predecessor deprecated in one immutable generation.
The reload must keep the exact owner union, MKT order, keys, IDs, and
algorithms; adding and selecting in the same generation is rejected. Selection
never sets Linux Current. The daemon captures the successor's per-key
`pkt_good` and `pkt_bad` immediately before setting RNext on an existing
connection. A replacement connection opened with the pending selection
counts from zero, including packets before the next SIGHUP. It observes each
affected session once and commits deprecation only when all report the
successor as both Current and RNext, with `pkt_good` higher and `pkt_bad`
unchanged. Earlier failures and socket-wide counts of unsigned or unknown-key
packets do not block this proof. If a peer is not
ready, status remains `awaiting_peer` with `desired=N`, `applied=N-1`; a later
SIGHUP must carry the identical full desired config and retries the same N.
The reload receipt reports `known_partial` at `tcp_ao.awaiting_peer`.
The rotation error describes the last attempt, not the current socket.
Check the live Current/RNext and per-key counters with `rbgp neighbor`.
There is no actor-side polling. After that selection/deprecation generation
commits, a later SIGHUP may remove one or more deprecated MKTs that are neither
Current nor RNext on any affected listener, queued child, primary session, or
pending session. The survivor keyring must be nonempty and preserve the exact
owner set, declaration order, key definitions, and selected MKT. Editing,
reordering, or moving a key, deleting a non-deprecated or selected key, or
changing a protected owner remains restart-required and pinned.

`rustbgpd --diff` and `rbgp config diff` show an eligible static or dynamic
keyring rotation under `Reload-applied changes`. This previews the SIGHUP
step, not the peer's readiness. `config plan` and `config apply` cannot
perform the rotation. If you add and select a key in one edit, SIGHUP can
report `complete` with `tcp_ao` pending restart and leave the old keys active.

For a static neighbor, `--diff` and the SIGHUP error list the same
changes under `Held until restart` (`restart_required.neighbor_tcp_ao_held`
in `--diff --json`). The list names fields and definitions, not passwords
or keys. A change to `peer_group` or `md5_password` alongside a pinned
key edit stays pending too. A newly selected policy or newly inherited
global chain can change on the same reload. The pin holds dependencies
the same neighbor uses both before and after the edit, including those
needed by a restored peer group.

If a live TCP-AO generation fails before listener mutation, after an exact
prior-inventory restoration, or after the listener already reached the desired
inventory, the same immutable desired generation is retryable with another
SIGHUP. Some successor MKTs may already be present; retries accept them only
when their kernel-normalized key material is identical. If partial listener
deletion cannot restore the exact prior inventory, a retry must re-prove that
exact inventory before another mutation; otherwise it is rejected and the
daemon must be restarted. An intermediate kernel subset is not a resumable
generation. Affected protected passive accepts may reject until an eligible
retry or restart, and a fully installed but globally uncommitted generation
remains fenced. A deletion that
may have changed any protected session closes the whole
changed session cohort before reporting failure; failure to reset every affected
task aborts them all. Established sessions otherwise retain their prior
selectable keys. Inspect per-neighbor
`tcp_ao_desired_generation`, `tcp_ao_applied_generation`,
`tcp_ao_rotation_phase`, and `tcp_ao_rotation_error` in JSON, or the equivalent
`TCP-AO Rotation` rows in human output.

`tcp_ao` is mutually exclusive with `md5_password`, including an inherited
peer-group MD5 password. It is not available in `[peer_groups.*]`; dynamic
ranges configure their prefix keyring directly. The legacy singleton form is:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002

[neighbors.tcp_ao]
key = "secret"
send_id = 1
recv_id = 1
algorithm = "hmac(sha256)"
preferred = true
deprecated = false
```

A two-key rollover can be staged as an ordered array. First append the
non-preferred successor with SIGHUP; after that generation commits, make the
successor preferred and the predecessor deprecated, then SIGHUP again:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
tcp_ao = [
  { key = "old-secret", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)", deprecated = true },
  { key = "next-secret", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)", preferred = true },
]
```

For new TCP-AO keys, set `algorithm` to `"cmac(aes128)"` or `"hmac(sha256)"`
to match the peer. Use `"hmac(sha1)"` for older peers that require it.
`key` must be 1--80 bytes. `send_id` and `recv_id` are
TCP-AO KeyIDs (`0..=255`). They are directional: this neighbor's `send_id`
must equal the peer's `recv_id`, and this neighbor's `recv_id` must equal the
peer's `send_id`. For the example above, the peer must therefore configure
RecvIDs 1 and 2, and SendIDs 11 and 12, for the corresponding secrets.

Within one keyring, every `send_id` must be unique and every `recv_id` must be
unique. At most one entry may be `preferred`; a preferred key cannot also be
`deprecated`; and at least one entry must be non-deprecated. If there is no
preferred entry, declaration order is significant because the first
non-deprecated key is selected. Reordering is therefore a restart-required
configuration change. Appending a non-preferred successor can be installed
live on SIGHUP; a later SIGHUP can select that installed successor and
observation-gate predecessor deprecation in the same immutable generation.
A still-later SIGHUP can delete deprecated MKTs that are not selected, provided
the owner set, survivor order, and key definitions are unchanged; deleting a
non-deprecated or selected key remains restart-required.

### Host IPv6 prerequisites for link-local neighbors

Static link-local and interface-only neighbors both need IPv6 enabled on their
port (`net.ipv6.conf.<interface>.disable_ipv6=0`) and at least one usable `fe80::/10`
address. With `addr_gen_mode=1` (no automatic address generation), configure a
link-local address explicitly. An address marked `tentative` is still undergoing
Duplicate Address Detection (DAD); `dadfailed` means the duplicate must be resolved.
Inspect these flags with `ip -6 address show dev <interface>`.

Startup and the running daemon report these conditions as structured warnings,
once when a condition appears or changes; checks repeat every second and recover
without a restart. `rustbgpd --check` reports them as advisories; add `--strict`
to fail a deployment check. `rbgp doctor` reports unusable addresses as failures
when run through a local Unix socket in the daemon's network namespace. An absent
interface-only port can still appear after startup.
If the daemon is unavailable, doctor reports host IPv6 state as unavailable.
Monitoring follows the running interface-only neighbors: a reload or config
transaction that adds or removes one updates the monitored ports without a
restart. A neighbor kept until restart because of a `tcp_mss` change stays
monitored.

On dedicated interface-only fabric ports, disable kernel RA default-route learning
with `net.ipv6.conf.<interface>.accept_ra=0` or
`net.ipv6.conf.<interface>.accept_ra_defrtr=0`. Otherwise `accept_ra=1` with IPv6
forwarding off, or `accept_ra=2` even with forwarding on, lets a peer's non-zero
Router Lifetime install a kernel IPv6 default route outside BGP. That route can
persist after the peer withdraws its BGP default. These sysctls control kernel
route learning; rustbgpd's raw-socket RA discovery still receives advertisements.
Doctor and `--check` warn about this combination. See the
[Linux IPv6 sysctl reference](https://www.kernel.org/doc/html/v6.12/networking/ip-sysctl.html).

RFC 8950 **transit** requires IPv4 forwarding (`net.ipv4.ip_forward=1`); IPv6
transit separately requires IPv6 forwarding. Linux 5.2 or later is required for
IPv4 routes through IPv6 gateways
([`RTA_VIA` support](https://github.com/torvalds/linux/commit/d15662682db2)).
Enabling BGP or discovery alone
does not enable host forwarding, configure addresses, or change these sysctls.

### Interface-only neighbors

An interface-only neighbor names a port and no address, as FRR's
`neighbor swp1 interface remote-as external` does
([ADR-0142](../adr/0142-interface-only-unnumbered-neighbors.md)). rustbgpd learns
the peer's IPv6 link-local address from the Router Advertisements it sends on
that link, or from the peer's own BGP connection arriving on that interface,
and opens an ordinary scoped link-local session to it.

```toml
[global.unnumbered]            # optional
router_advertisements = true   # default
ra_interval_secs = 10          # default; 4..=1800

[[neighbors]]
interface = "swp1"
remote_asn = "external"
families = ["ipv4_unicast", "ipv6_unicast"]
```

**Check next hops in both directions.** Discovery and family negotiation
alone do not make this example dual-stack. Without a usable global
`local_ipv6_nexthop` or negotiated Link-Local Next Hop, rustbgpd withholds
IPv6 unicast export (`missing_ipv6_next_hop`). IPv4 over IPv6 also needs
Extended Next Hop (RFC 8950).

On link-local-only ports with FRR 10.7.1, set `link_local_next_hop = true`
on this neighbor and `neighbor swp1 capability link-local` on FRR, using
its interface name. Both ends must offer experimental capability 77.
Without it, FRR's pair of link-local addresses works for IPv4 over IPv6
but not native IPv6. A single 16-byte link-local next hop, as sent by
GoBGP 4.12.0, needs the capability for either family. That version did
not offer it in the interface-only lab. Assigning a global next hop on
rustbgpd fixed export to GoBGP, not the reverse direction. These invalid
next hops are treated as withdrawals, not policy rejections. BIRD's unspecified
address followed by a link-local address is accepted on a scoped session.
See the [wire formats and limits](rfc-notes.md#link-local-next-hop-capability--draft-ietf-idr-linklocal-capability-06).

- **Privilege.** Router Advertisements are received on a raw ICMPv6 socket, so
  the daemon needs `CAP_NET_RAW` whenever an interface-only neighbor is
  configured. `rustbgpd --check` and startup fail with an error naming
  `CAP_NET_RAW` when it is missing; the daemon never runs such a neighbor
  without discovery. Linux only.
- **Sending.** The daemon advertises itself on these interfaces, and only
  these, so the peer can discover it, and sends one Router Solicitation when
  the link comes up. `ra_interval_secs` is RFC 4861 `MaxRtrAdvInterval`; the
  advertised Router Lifetime is three times it (30 s by default). **A non-zero
  Router Lifetime advertises this router as eligible to be an IPv6 default
  router (RFC 4861), even though the advertisement carries no prefix.** That
  is intended for dedicated fabric links. `router_advertisements = false`
  stops sending (RAs and the link-up RS); reception stays on, so `CAP_NET_RAW`
  is still required.
- **Inbound learning.** A peer that sends no Router Advertisements, such as
  FRR with `no bgp ipv6-auto-ra` and a static `neighbor fe80::…%eth1` toward
  this router, is learned from its connection instead. A BGP connection from
  a link-local address that arrives on the interface is matched by that
  interface, never by its address, and binds the neighbor to its source. It
  is accepted while the neighbor has no Established session; it is dropped
  while a live Router Advertisement binding or an opening session holds a
  different address (a second router on the link), during a NOTIFICATION
  reconnect wait, and when another neighbor has the same address and the two
  cannot share it (see [scoped neighbor identity](#scoped-neighbor-identity)).
  The connection then passes the same checks as any configured neighbor's.
- **Binding.** The neighbor binds one learned address at a time. If the
  interface name moves to another port, the old session ends. The neighbor
  must learn an address on the new port before it can dial there, even if
  the address is unchanged. On the same port, discovery never ends an
  Established session. An address change takes effect only after the
  session fails (hold timer, BFD, NOTIFICATION or TCP close). The peer
  then moves to the new address,
  purging the routes learned from the old one. When the address expires with
  no replacement and the session is down, the neighbor keeps redialing it,
  and holds it against other neighbors, only while Graceful Restart or LLGR
  stale routes from it are retained; after that the peer is removed and the
  address released.
- **Carrier.** Confirmed carrier loss, admin down or removal of the interface
  ends the session at once and purges its routes; there is no Graceful
  Restart retention for them. The interface need not exist when the
  configuration loads. An operator disable and a max-prefix shutdown belong
  to the neighbor, not to one learned address: they stay in force across
  carrier loss, interface recreation and a change of address, until the
  restart hold-down expires or the neighbor is enabled. A hold-down that
  expires while no address is bound starts the neighbor at its next address;
  until then a change of `max_prefix_restart_seconds` or `admin_down` still
  moves or cancels it. While no address is bound, setting `admin_down` and
  clearing it again keeps an operator disable, which it would end on a bound
  neighbor.
- **One per interface.** Use only one name per port, including static
  link-local entries. Validation compares names, not interface indexes.
  Aliases can select the wrong neighbor. The primary Linux name or an
  alternative name (`altname`) must be 1–15 bytes, not `.` or `..`, without `/`,
  `:` or whitespace. Discovery follows the configured name across primary
  renames. Moving that name to another port ends the old session.
- **BFD.** Single-hop BFD (`bfd = { profile = "..." }`, own or inherited) runs
  on the learned endpoint: binding an address creates the session to it on
  the interface, a new address or a recreated interface replaces it, and
  losing the binding removes it. There is no session before a binding. With
  `strict = true` the BGP session is held until BFD is Up or the peer reports
  remote `AdminDown` on the current binding; a BFD down tears it down as for
  any neighbor.
- **Outbound maxima.** `max_prefixes_out_ipv4_unicast` and
  `max_prefixes_out_ipv6_unicast`, on the neighbor or its peer group, apply to
  every address learned on the interface: the limit belongs to the
  interface, so it carries across rebinds, and a family the neighbor leaves
  unset takes its peer group's. An edit on the neighbor or its peer group
  reaches bound sessions on reload, and lowering one below what a bound
  session already advertises is refused, as for any neighbor.
- **Conditional advertisements.** `conditional_advertisements`, own or
  inherited, apply to the learned endpoint: the export gate is installed for
  each binding before its session starts, so the first UPDATE is already
  gated, and it is retired with the binding. A binding is not admitted until
  the gate is installed.
- **Log level.** `log_level`, on the neighbor or its peer group, applies to
  the session at every address learned on the interface: its filter matches
  the session span's `peer=interface:<name>` field, not the learned address.
  As for every neighbor, a reload applies an edit to the running session.
- **Rejected** on an interface-only neighbor, directly or through its peer
  group: `md5_password` and `tcp_ao`, `bfd.multihop`, `ttl_security_hops` above 1,
  `fast_external_failover = false`, and explicit `[global] listen_addresses`.
  These sessions therefore have no TCP-layer authentication; what protects
  them is the link itself, OPEN validation against `remote_asn`, and optional
  GTSM.
- **GTSM.** `ttl_security = true` (RFC 5082) applies to the learned
  endpoint. When the neighbor binds an address, the BGP listener enforces
  Hop Limit 255 on connections from that address on that interface before
  the peer can be matched, and the selector is removed only after that
  endpoint's peer is retired. A connection learned from an inbound SYN gets
  the same check, and active opens send Hop Limit 255. When any
  interface-only neighbor runs GTSM, the IPv6 listener answers with Hop Limit
  255, from startup or from the reload or config transaction that introduces
  it, before the neighbor can bind; it is never lowered. A GTSM peer that
  sends no Router Advertisements and dials in therefore completes its
  handshake and is learned. The selector is matched by address and interface,
  so it never applies to a neighbor on another link that shares the address.
  Turning `ttl_security` on or off reloads like any other session-settings
  edit (see **Reload** below).
- **Same address on two links.** Neighbors on different interfaces may
  learn the same address, for example parallel links to one device that
  reuses a router MAC on every port, or `fe80::1` on every port. Each is its
  own neighbor with its own routes. While `[bmp]` collectors are configured,
  a collector cannot tell such sessions apart, so a learned address that
  another neighbor already holds (bound, retained by Graceful Restart, or a
  static neighbor) is refused before the session starts, logged with reason
  `bmp_identity_conflict`; the neighbor admitted first keeps its session,
  and a reload or transaction adding a static neighbor at an address a
  learned neighbor holds is refused before any effect.
  When every collector sets `on_identity_conflict = "exclude"`, the link
  establishes instead and reports nothing to BMP (see
  [identity conflicts](#identity-conflicts-on_identity_conflict)). After a
  restart, which link is admitted first depends on timing. Whether or not BMP
  is configured, a learned address is also refused (`shared_address_feature`)
  when a neighbor at that address uses BFD, TCP MD5 or TCP-AO, or a GTSM
  policy or `log_level` that differs from the other neighbors there, whose
  state is keyed by the bare address, and so is a static neighbor added at
  runtime with one of them beside a learned address. Interface-only
  neighbors alone at an address may differ in GTSM and `log_level`: each
  one's GTSM selector matches its arrival interface as well as the address,
  and its level matches its `interface:<name>` session label. A static
  neighbor at the address must still agree with them. A reload, config
  transaction or peer-group RPC (`SetPeerGroup`, `SetNeighborPeerGroup`,
  `ClearNeighborPeerGroup`) that would give neighbors already sharing an
  address such a feature is refused before any effect, the RPC with
  `FAILED_PRECONDITION`, and one that removes it rechecks the refused links.
  A refused neighbor, whether the address came from an RA or from an inbound
  connection, reports the reason as its last error in `rbgp neighbor`, and
  `rbgp doctor` reports it as `interface_only.<if>.bmp` or
  `interface_only.<if>.admission`; the report clears once a binding is
  admitted or the conflict ends. A refusal is not sticky: once the holder's
  peer goes, the refused link is admitted on its next binding.
  Collectors count while disconnected. If a new collector would refuse
  a pair already running, the daemon refuses the change, not the sessions.
- **Reload.** SIGHUP and config transactions add, remove and edit
  interface-only neighbors without a restart, and the other neighbors keep
  their sessions. A removed neighbor's session ends, its routes are purged and
  the learned address it held is released. An edit that changes its session
  settings, directly or through its peer group, rebinds the session under
  them; a policy-only edit applies live. The change that adds the first one is
  refused before any effect without `CAP_NET_RAW` or the link monitor.
  `[global.unnumbered]` and a change to the neighbor's effective `tcp_mss`
  still take a restart. See the
  [reload matrix](reload-matrix.md#interface-only-neighbors). A runtime
  `SetPeerGroup` edit also rebinds interface-only members whose session
  settings change; unchanged members keep their sessions.
  While an address is bound, inbound sessions are accepted from it. See
  Inbound learning above for when a connection from another address can bind
  the neighbor.
- **Operator removal.** Delete the configured neighbor live, bound or unbound,
  with `rbgp neighbor swp1 delete`, or `DeleteNeighbor` with an empty address
  and `interface = "swp1"`. Deleting only its learned endpoint by scoped
  address, such as `fe80::2%swp1`, is refused with `FAILED_PRECONDITION`.
  Removing the `interface` stanza and reloading also works.

### Administrative down (`admin_down`)

`admin_down = true` keeps a configured neighbor down across restarts without
deleting it, so it stays visible in `rbgp neighbor`, the looking glass and the
per-peer metrics:

```toml
[[neighbors]]
address = "192.0.2.10"
remote_asn = 64510
admin_down = true
admin_down_reason = "quarantined pending abuse review"
```

At startup, and whenever the neighbor is added, the peer is added disabled. It
makes no connection attempts, refuses inbound connections and reads 0 in
`bgp_peer_admin_enabled`. On `SIGHUP`, setting the key on a running peer sends
Cease/Administrative Shutdown carrying `admin_down_reason` (inside a Cease /
Hard Reset when the peer negotiated RFC 8538 Notification Graceful Restart),
and clearing it enables the peer. The
[reload matrix](reload-matrix.md#administrative-state)
classifies both, and says what the reload reports when a busy session has not
taken the stop yet.

The runtime `rbgp neighbor <addr> enable|disable` toggle stays transient (it
is not persisted to the file). A reload acts only when the resolved
`admin_down` changes; otherwise it keeps the runtime state. A runtime `enable`
of a config-down peer therefore lasts until the next restart or a reload that
changes `admin_down`. To bring the peer up permanently, remove the key and
reload; if its peer group sets `admin_down = true`, set `admin_down = false` on
the neighbor instead.

Clearing `admin_down` is not an incident acknowledgement. A peer held down by a
max-prefix latch, a session-crash latch or a dampening capacity block stays
disabled after the reload, with `rbgp neighbor <addr>` still showing the latch
and its error, until `rbgp neighbor <addr> enable`. A max-prefix latch also
ends when an armed `max_prefix_restart_seconds` countdown runs, but setting
`admin_down` on a latched peer cancels that countdown, so after a set and a
clear only the enable recovers it. The reload logs a warning that names the
enable command, whether it applies in place or rebuilds the session. A peer
with crashes below the latch threshold starts, and keeps its crash record:
only an explicit enable forgets it.

`admin_down` can be set on a peer group and overridden per neighbor
(`admin_down = false`). `admin_down = true` is rejected on a group referenced by
`[[dynamic_neighbors]]`; remove the range to stop accepting its peers.

### TCP MSS clamp

`tcp_mss` clamps the TCP maximum segment size (`TCP_MAXSEG`, in bytes) for a
session that crosses a tunnel or another reduced-MTU path. It is inheritable
from a peer group and accepts the kernel range 88..=32767. Omit it to leave the
socket unclamped:

```toml
[peer_groups.tunnel]
tcp_mss = 1360

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "tunnel"
```

The value is installed on the active-open socket before connect, so it applies
to that neighbor's SYN. Passive opens use startup listener state rather than a
per-neighbor socket option: rustbgpd computes the smallest effective
`tcp_mss` per address family across resolved static neighbors — the smallest
IPv4 clamp is applied to the IPv4 listener, and the smallest IPv6 clamp to the
IPv6 listener — so an IPv4 tunnel constraint does not down-clamp IPv6 sessions
below the IPv6 minimum MTU. Every passive accepted child inherits its
family's clamp, including dynamic-range peers and static neighbors without
their own value. A peer group referenced by a dynamic-neighbor range cannot set
`tcp_mss`, so dynamic ranges cannot request a different clamp. The field is
restart-required; SIGHUP retains the startup clamp until the daemon restarts.

### eBGP multihop and distance-aware `ttl_security`

There is no `ebgp_multihop` key, because there is nothing to enable. rustbgpd
never lowers the outbound TTL / Hop Limit on a BGP socket, and it has no check
that refuses an eBGP peer for not being directly connected. A neighbor several
hops away is configured exactly like an adjacent one — an address, a
`remote_asn`, and whatever policy the session needs — and the outgoing
connection carries the kernel default TTL like any other TCP connection. The
same is true in the inbound direction: nothing inspects the arriving TTL unless
`ttl_security` is set.

Use GTSM when the distance should also be bounded. Both speakers must transmit
GTSM packets with TTL / Hop Limit 255. On each speaker, a configured maximum
distance of `N` hops sets that speaker's receive floor to
`255 - (N - 1)`, equivalently `256 - N`. `ttl_security = true` without an
explicit hop count therefore preserves the one-hop policy: rustbgpd sends 255
and accepts only 255. Add `ttl_security_hops = N` for a peer up to N hops away;
rustbgpd still sends 255 while the kernel rejects packets arriving below the
receive floor:

```toml
[[neighbors]]
address = "192.0.2.9"
remote_asn = 64496
ttl_security = true
ttl_security_hops = 9
```

`ttl_security_hops` changes only rustbgpd's inbound floor. It does not rewrite
packets received from the peer and cannot make a peer whose packets arrive
below the configured floor compatible with GTSM; configure distance-aware GTSM
on both sides. A neighbor setting `ttl_security = false` ignores the group's
hop count. Setting its own `ttl_security_hops` with GTSM off is an error.

There is no separate `ebgp_multihop` path that disables GTSM. Bounded multihop
is the same GTSM path with a larger hop count. Without GTSM, multihop eBGP uses
the kernel's default outbound TTL. With or without GTSM, rustbgpd attempts
TCP even for an off-subnet address typo. GTSM checks the received TTL, not
whether the address is directly connected. Pin the family's
active-open source with `[global].listen_addresses` when a multihop session
needs a stable local address.

GTSM failures are scoped to the affected socket. An active open fails before
`connect(2)` when its TTL policy cannot be installed. A passive accepted socket
that cannot receive the required minimum is discarded. A listener-family
socket whose GTSM policy cannot be installed is rejected; daemon startup fails
only when no listener family remains usable, or when strict explicit endpoint
binding requires the failed socket. The per-implementation comparison and its
sourcing live in [COMPARISON.md](../explanation/comparison.md).

### Fast external failover

A directly connected eBGP session does not have to wait for its hold timer
when its link fails. rustbgpd keeps the kernel's interface and address state
from its link and address notifications. Whenever that state changes, each
eligible session checks its own connection against the current state and
closes at once if the interface that carries it:

- has no carrier (`IFF_LOWER_UP` clear while the interface is up);
- is administratively down (`IFF_UP` clear);
- no longer exists; or
- no longer holds the local address the session is sourced from.

This is on by default, like FRR's `bgp fast-external-failover` and Cisco's
`bgp fast-external-fallover`. Turn it off with `fast_external_failover = false`
in `[global]`, a peer group, or a neighbor; the most specific value wins.

A session is affected only when its own TCP connection proves it is directly
connected. The connection's local address must be configured on the interface,
and the peer must be inside that address's connected prefix (the remote end on
a point-to-point address). For a [link-local neighbor](#scoped-neighbor-identity),
the socket's interface scope must be that interface. Nothing is inferred from
TTL, GTSM, or eBGP status. Multihop sessions, sessions sourced from a loopback,
iBGP sessions and sessions on other interfaces are untouched. A bond or VLAN
interface is judged by its own carrier, so losing one bond member does not stop
a session while the bond stays up. An accept-any dynamic neighbor is affected
only once its OPEN shows an external AS.

The check is against the state at the moment it runs, not against a queue of
past events. This differs from FRR, which queues `BGP_Stop` from its
interface-down callback, so every confirmed down resets the session.
rustbgpd evaluates the current link and address state when the session
checks. A down that has already recovered by then, with the TCP connection
still up, does not force a reset: there is no current local failure requiring
teardown. That does not prove forwarding is healthy, and BFD and the session
hold timer still apply independently and catch failures this check does not.
There is no fixed threshold for how short an outage is absorbed; it depends on
scheduling, and the check normally runs within milliseconds of the kernel
notification.

The stop is local. No NOTIFICATION is sent, because the link it would travel on
is gone, and anything still queued for the peer is discarded: the socket is
reset rather than drained. Routes from the session are withdrawn rather than
retained under Graceful Restart or LLGR, because their next hop sits behind
the dead link. If the TCP connection already failed on its own (for example
with "network unreachable" after its address was removed) and its routes are
being retained, they are purged once that connection's interface is down, even
while a replacement connection is still being set up; a replacement whose
interface shows no current local failure is left alone. The neighbor stays enabled and reconnects on
its normal retry timer when the link returns. The teardown cause names the
interface and the reason, for example
`fast external failover: interface eth1 (ifindex 4) carrier lost`. It appears
as the neighbor's last error and as the `reason` of the session-lost event,
and `bgp_session_down_total` counts it under `reason="local_no_notification"`.

Unknown state is never down. The state is trusted only after a complete dump
of interfaces and addresses. After a netlink receive-buffer overrun (counted by
`bgp_netlink_subscription_overruns_total{actor="fast_external_failover"}`), or
while a dump fails, nothing is stopped until a fresh dump succeeds; then
sessions check against it. There is no debounce. A flapping link flaps its
sessions, so dampen carrier at the link (for example the bond's `downdelay`).
The monitor runs on Linux only.

### BFD (RFC 5880 / 5881 / 5882 / 5883)

Asynchronous BFD (ADR-0067) gives sub-second peer-failure detection
and, via RFC 5882, tears the BGP session down on a BFD-down event before the
hold timer expires. Timers live in named profiles; neighbors (or peer groups)
attach to a profile.

```toml
# A named timing profile. Intervals are milliseconds.
[[bfd_profiles]]
name = "fast"
min_tx_interval = 300   # default 300, range 100–4,294,967 ms
min_rx_interval = 300   # default 300, range 100–4,294,967 ms
multiplier = 3          # default 3, range 2–255 (detection ≈ interval × multiplier)

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
# Attach BFD. `strict` is optional (default false).
bfd = { profile = "fast" }

# A routed-loopback peer uses RFC 5883 over UDP/4784. When configured, the
# family's `[global].listen_addresses` entry is also the transmit source.
[[neighbors]]
address = "192.0.2.9"
remote_asn = 65002
bfd = { profile = "fast", multihop = true }

# Peer groups can carry a default; a neighbor can override it off:
[peer_groups.edge]
bfd = { profile = "fast" }

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "edge"
bfd = { profile = "fast", enabled = false }   # opt this neighbor out

# Link-local BGP and BFD use the neighbor's required interface scope.
[[neighbors]]
address = "fe80::2"
interface = "eth1"
remote_asn = 65002
families = ["ipv6_unicast"]
bfd = { profile = "fast" }
```

`[neighbors.bfd]` / `[peer_groups.<name>.bfd]` fields:

| Field     | Type   | Default | Description                                                       |
|-----------|--------|---------|-------------------------------------------------------------------|
| `profile` | string | --      | Name of a `[[bfd_profiles]]` entry (must exist)                   |
| `enabled` | bool   | true    | Set `false` to disable BFD (e.g. override an inherited group block) |
| `strict`  | bool   | false   | RFC 5882 strict mode: withhold BGP until BFD is Up or the peer reports AdminDown |
| `multihop` | bool  | false | RFC 5883 over UDP/4784; rejected for an IPv6 link-local peer |

In **non-strict** mode (default) BGP establishes normally and a later BFD-down
tears it down faster than the hold timer; recovery re-establishes. In **strict**
mode both incoming and outgoing BGP connections wait for BFD to reach `Up`,
except during a remote administrative shutdown. This setting is local
pre-connect gating, not the BGP BFD Strict-Mode draft
(`draft-ietf-idr-bgp-bfd-strict-mode-19`). The draft negotiates BGP Capability
74 in OPEN and requires BFD hold-down not to prevent BGP from establishing a
connection; rustbgpd advertises no Capability 74 and withholds or closes the
BGP connection locally when BFD does not permit it. Strict mode is not
negotiated with the peer.

A **remote `AdminDown`** — the peer *administratively disabling* BFD — is treated
per RFC 5882 §4.1 as administrative, not a liveness failure: the BGP adjacency is
**allowed in both modes**. An established session stays up; a withheld strict
session is released. (BGP keeps its own hold-timer liveness; BFD is simply not in
use while the peer has it administratively down. Our local BFD session state
stays `Down` in this case — the remote-AdminDown cause is tracked separately — so
`GetBfdSessions` still shows `Down` and reports
`remote_administrative_down = true`; the BGP coupling uses that cause to permit
BGP.) In non-strict mode, a detection timeout or remote-signaled `Down` tears
BGP down only after BFD reached `Up`; a handshake timeout does not. An `Up`
packet that arrives after the peer's `AdminDown`, because it was delayed or the
peer has just enabled BFD again, does not count as a failure in either mode.
If a configuration change or rollback replaces the BGP session without
changing its BFD settings, a BFD failure still holds BGP down in both modes
until BFD reports `Up` or remote `AdminDown`.
In non-strict mode, `rbgp neighbor PEER enable` also allows incoming and
outgoing connections until the next BFD failure (`Up` followed by `Down`).

A BFD failure ends an Established session without Graceful Restart or LLGR
retention. It also removes the routes that either keeps for a static neighbor
whose session is already down, without waiting for the stale timers. If its BFD
runs in the restarting process and times out, the restart is not graceful for
those routes. Leave BFD off for a neighbor where keeping routes matters more
than fast failure detection. A strict BFD admission hold alone stops a new
connection attempt but leaves retained routes in place. The
[RFC notes](rfc-notes.md#rfc-9384--bfd-down-cease-subcode) give the reason.

When the peer ends `AdminDown` and BFD enters `Init`, strict mode applies
again:

- New incoming connections are refused and outgoing attempts stop.
- A primary BGP handshake in `OpenSent` or `OpenConfirm` closes with
  Cease/BFD Down (6/10, wrapped in Hard Reset if Notification GR was
  negotiated). A pending collision candidate uses Cease/Connection
  Collision Resolution (6/7) instead.
- An `Established` session stays up. If it disconnects, it waits for BFD
  `Up` or another remote `AdminDown` before reconnecting. If BFD times out
  in `Init`, the session closes with Cease/BFD Down.

A local operator disable or delete stops BGP through the normal neighbor
lifecycle. Disabling a neighbor also drains BFD, even if a busy BGP session
has not taken the stop yet or the stop fails. The command reports either. A
disabled neighbor
retains no BFD hold across reload. On re-enable, strict mode waits for a
fresh BFD handshake, unless the peer reports AdminDown.

A control packet selects its session by Your Discriminator (RFC 5880 §6.8.6),
whatever its source address. Local discriminators are random, unique and
non-zero, so a configured peer cannot guess another session's discriminator
from its own. A packet with Your Discriminator zero, which the peer sends
before it has learned ours, is matched by source address. A Down session
accepts it as the bootstrap. An Init or Up session accepts it only when its
My Discriminator is the one already learned from the peer. Link-local and interface-only sessions also drop packets that
arrive on any interface other than their own. This is not authentication:
an unauthenticated sender that can observe a session's packets on the same
segment can still forge that session's state (RFC 5880 §9).

A single-hop session to an IPv4 or global IPv6 address is not tied to an
interface, although RFC 5881 §3 asks for that. If more than one interface
reaches the neighbor, BFD can stay `Up` while its packets move to another
link, so `Up` means that the neighbor answers, not that a particular link
works. To watch each link on its own, give each one its own subnet and
neighbor address, or use link-local or interface-only neighbors.

Single-hop sessions use UDP/3784 and require received TTL/Hop-Limit 255.
Multihop sessions use UDP/4784 and do not enforce a receive minimum TTL. Both
modes transmit with TTL/Hop-Limit 255; there is no BFD receive minimum-TTL
knob. Set `[global].listen_addresses` when a multihop session must originate
from a routed loopback. BFD authentication is not supported.

Peers must send from UDP source ports **49152–65535** in both modes.
rustbgpd shares a transmit socket across sessions of the same address
family and hop mode. The source port stays stable but is not unique per
session as RFC 5881 §4 recommends for single-hop BFD.
BIRD can use the system's ephemeral port range, which may start below
49152. If BIRD stays in `Init` while rustbgpd stays `Down`, check the
source port: rustbgpd discards packets from lower ports.

A peer can request no periodic packets by advertising Required Min RX
of zero. After a full detection time without a control packet, rustbgpd
discards the old receive interval and resumes sending at the slow rate,
even if the session was already `Down`.

If a UDP socket cannot send immediately, BFD drops that control packet and
continues with the next scheduled transmission. Removing BFD repeats
`AdminDown` for the remote peer's detection window (at the larger of the
negotiated interval and the remote's current Required Min RX, with jitter),
up to five minutes. For longer windows this falls short of the full
detection time recommended by RFC 5880 §6.8.16, so a removed session cannot
hold resources for days. If no retry fits before the deadline or the peer
requested zero Required Min RX, only the immediate send is attempted.
If all attempts are lost, the peer can report a timeout instead of an
administrative shutdown. Check `bfd_transmit_drops_total` for local send failures.

Detection time follows RFC 5880 §6.8.4: the peer's multiplier times the larger
of our `min_rx_interval` and the peer's advertised Desired Min TX. The peer's
Desired Min TX can stretch that window only up to the larger of five minutes
and our `min_rx_interval` times the peer's multiplier. A peer that really
transmits more slowly than that ceiling allows keeps the session up while its
packets arrive inside the window, but tolerates fewer missed packets than its
multiplier promises, and is declared down once a gap exceeds the window.

After a Final, rustbgpd waits for a later accepted Control packet with Final
clear before starting another Poll sequence. A detection timeout clears that
requirement. In either case, the new sequence also waits until two seconds
after the last successful Poll transmission. This protects against late replies
on paths with a Poll round trip under two seconds. Periodic packets continue
at the negotiated rate. See the
[RFC notes](rfc-notes.md#rfc-58805883--bfd-for-bgp-sessions).

Static neighbors attach BFD through their own or their peer group's `bfd`. A
`[[dynamic_neighbors]]` range attaches it on the range instead (see
[Dynamic-range BFD](#dynamic-range-bfd)); a range whose peer group enables BFD
is rejected at config time. IPv4, IPv6 global, and IPv6
link-local neighbors are supported for single-hop; multihop is rejected for an
IPv6 link-local peer. A link-local neighbor already requires a
unique bare address plus `interface`; startup resolves that interface to the
BFD transmit scope, or waits for it when it does not exist yet (see
[scoped neighbor identity](#scoped-neighbor-identity)).
Receive-side `IPV6_PKTINFO` must report the same interface for every link-local
control packet, including zero-discriminator bootstrap packets. If an
interface-only binding times out while registering BFD, the daemon retries
cleanup even if the endpoint disappears. Its BFD events cannot stop a BGP
session on another interface that uses the same address. The public BFD
status reports the bare peer address beside its `peer_interface`;
`GetBfdSessions` selects a link-local session by its scoped address (see
[scoped neighbor identity](#scoped-neighbor-identity)). The BFD metrics' `peer` label is the scoped value
(`fe80::1%eth0`), as for every other per-peer metric; see
[the `peer` label](operations.md#the-peer-label).

Neighbor and peer-group `bfd` attachments apply on **SIGHUP**, including BFD
on a newly added neighbor or the first BFD session in the process. Removing a
neighbor or disabling its BFD attachment removes the BFD session. Unchanged
members keep their sessions; enabling non-strict BFD does not reset BGP.
Strict mode can withhold BGP until BFD is Up or the remote reports AdminDown.
Socket preparation and configuration validation precede peer mutation, and the
BFD actor acknowledges the new session set before the runtime snapshot advances.
Config transactions do not apply BFD attachment changes.
Peer-group RPC edits preserve the group's file-defined BFD attachment. RPCs
that would change a neighbor's effective BFD membership reject before effects;
edit the configuration file and use SIGHUP instead.

Apply BFD attachment edits separately from TCP-AO keyring rotation or changes
to existing listener MD5/GTSM settings. A combined candidate is rejected before
runtime changes because those authentication edits use a separate reload path.
Adding or removing a static neighbor with its own authentication remains
supported by the generation executor.

To add a profile and attach it in one step, use SIGHUP. To change a
profile in use without a restart, move its users first. `rbgp config diff`
names the profiles and their users. Check `rbgp config last-reload` before
reloading again. See [BFD profile reloads](reload-matrix.md#bfd_profiles)
for the transaction and second-reload rules.

Apply a profile edit on its own, and first, if other edits touch
`[[dynamic_neighbors]]` (other than `bfd`), `[[fib_tables]]`, EVPN tables,
`honor_graceful_shutdown`, `honor_blackhole`, a TCP-AO keyring or listener
MD5/GTSM settings. SIGHUP refuses the combination as a whole and names the
profile.

Inspect sessions with
`rbgp bfd` / `BfdService.GetBfdSessions` (see [API.md](api.md)); an older daemon
that omits the optional cause field is shown explicitly as unknown rather than
silently treated as a genuine failure.

### Address families

The `families` field controls which AFI/SAFI combinations are negotiated with
the peer via MP-BGP capabilities. Supported values:

- `"ipv4_unicast"` — IPv4 Unicast (AFI 1, SAFI 1)
- `"ipv6_unicast"` — IPv6 Unicast (AFI 2, SAFI 1)
- `"ipv4_flowspec"` — IPv4 FlowSpec (AFI 1, SAFI 133, RFC 8955)
- `"ipv6_flowspec"` — IPv6 FlowSpec (AFI 2, SAFI 133, RFC 8956)
- `"linkstate"` — BGP-LS (AFI 16388, SAFI 71, RFC 9552). Learned BGP-LS
  routes are stored in the RIB, exposed through `RibService.ListBgpLsRibRoutes` /
  `rbgp rib bgpls`, reflected to eligible negotiated peers, and can feed RFC
  9107 ORR topology. rustbgpd does not originate local BGP-LS objects or
  negotiate BGP-LS Add-Path. GR / LLGR stale preservation for BGP-LS and
  BGP-LS VPN is implemented through the RR-family stale pipeline.
- `"linkstate_vpn"` — BGP-LS VPN (AFI 16388, SAFI 72, RFC 9552), with
  the same controller-feed / reflection scope as `linkstate`.
- `"l2vpn_evpn"` — L2VPN EVPN (AFI 25, SAFI 70, RFC 7432). Two
  deployment modes share the family:
  - **RR mode (Phase 1):** the daemon reflects EVPN Types 1–6, including
    alpha Type 6 SMET relay, between iBGP-speaking VTEPs configured as
    `route_reflector_client = true`, with no local EVI state. Empty
    `[[evpn_instances]]` selects this mode. Type 6 does not add SMET origination,
    IGMP/MLD proxy, or multicast forwarding; see the
    [SMET boundary](rfc-notes.md#type-6-smet-reflection).
  - **Bidirectional VTEP mode (Phase 2 — Gates 7a / 7b / 7b+1 / 7b+2 / 7c / 8 / 8b):**
    populating `[[evpn_instances]]` (see § *EVPN VTEP instances*
    below) makes the daemon program remote-MAC FDB entries from
    received Type 2 routes (downward), originate local MAC-only and
    MAC+IP Type 2 routes plus one Type 3 IMET per L2VNI (upward),
    and optionally run Gate 8/8b multi-homing enforcement when
    `[[ethernet_segments]]` and `apply_bum_enforcement` are
    configured. Linux-only; requires `CAP_NET_ADMIN` for the
    rtnetlink subscription and FDB program path.
  See [docs/explanation/use-cases.md](../explanation/use-cases.md) § "VXLAN-EVPN DC Fabric"
  for a worked example and `examples/rr-evpn-fabric/config.toml`
  for a copy-paste-ready starting point.
- `"l3vpn_ipv4_unicast"` — VPNv4 (AFI 1, SAFI 128, RFC 4364)
- `"l3vpn_ipv6_unicast"` — VPNv6 (AFI 2, SAFI 128, RFC 4659)

  rustbgpd receives and stores VPN routes with their RD, labels, next hop
  and Route Targets. Reflection requires a single label and support for
  the next-hop encoding at the receiving peer. A multi-label replacement
  withdraws the previously advertised copy, even without RT-Constrain.
  The single-label export limit also applies to labeled unicast. rustbgpd
  supports RFC 8277 §2.4 withdrawals and Enhanced Route Refresh, but does
  not allocate MPLS labels or program an MPLS FIB. VRF import requires the separate
  [SRv6 edge](../how-to/srv6-vpn-edge.md) (see
  [docs/explanation/gobgp-parity.md](../explanation/gobgp-parity.md)).
- `"ipv4_labeled_unicast"` — IPv4 labeled-unicast (AFI 1, SAFI 4, RFC 8277)
- `"ipv6_labeled_unicast"` — IPv6 labeled-unicast (AFI 2, SAFI 4, RFC 8277)
- `"rtc"` — Route Target Constrain (AFI 1, SAFI 132, RFC 4684). Strict
  per-peer VPN and EVPN reflection filtering: a negotiated peer with empty
  RTC interest receives no VPN or EVPN routes. A default RTC NLRI (`/0`)
  lets even a route without Route Targets through this filter. Otherwise
  the gate checks the route's received Route Targets against that peer's
  accepted RTC prefixes before export policy, for grouped and private
  peers alike. Other extended communities do not count as Route Targets.
  Use `rbgp rib rtc received PEER` and follow the page tokens to see all
  subscriptions, including paths that did not win best-path selection.
  EVPN routes are filtered by their Route Targets (RFC 7432 §7.10), and
  Type 4 Ethernet Segment routes by their ES-Import RT (§7.6).
- `"l3vpn_ipv4_flowspec"` — IPv4 VPN FlowSpec (AFI 1, SAFI 134, RFC 8955 §8)
- `"l3vpn_ipv6_flowspec"` — IPv6 VPN FlowSpec (AFI 2, SAFI 134, RFC 8956)

  Both families originate controller-injected rules with an explicit RD and
  scope RTs for a PE's VRF import policy. They share the
  [ADR-0146 contract](../adr/0146-vpn-flowspec.md); the IPv6 family extends
  its original IPv4 scope. VPN FlowSpec does not program local VRFs. Received rules are decoded, then discarded and counted in
  `bgp_vpn_flowspec_nlri_discarded_total`; they are never stored, reflected or
  validated. Neither family has a per-family `max_prefixes` key. The daemon
  never requests their routes through route refresh; it does replay its
  advertised rules when a peer requests a refresh.

  Export-policy `ipv4-flowspec` and `ipv6-flowspec` predicates match SAFI 133
  only. Use `route.family == vpnv4-flowspec` or
  `route.family == vpnv6-flowspec` for VPN rules. Neither VPN family is enabled
  by default, and neither is gated by RT-Constrain. The
  [VPN controller example](../../examples/vpn-flowspec-controller/config.toml)
  enables both families with an explicit export policy for TRANSIT's scope RT.
  Peer receipt does not establish VRF installation or traffic enforcement.

**Family names across products.** Every `rbgp` command that takes an address
family accepts the config labels and the CLI aliases below. A name that the
command does not support is an error that lists the names it does. The config
file accepts only the config label. JSON values and metrics use that label;
some log lines print the AFI and SAFI instead, as in `Ipv4/MplsVpn`. The last
two columns name the same family in FRR 10.7 and GoBGP 3.34 (a dash: no such
family there):

| rustbgpd config | rustbgpd CLI aliases | FRR `address-family` | GoBGP family |
|---|---|---|---|
| `ipv4_unicast` | `ipv4` | `ipv4 unicast` | `ipv4-unicast` |
| `ipv6_unicast` | `ipv6` | `ipv6 unicast` | `ipv6-unicast` |
| `ipv4_flowspec` | — | `ipv4 flowspec` | `ipv4-flowspec` |
| `ipv6_flowspec` | — | `ipv6 flowspec` | `ipv6-flowspec` |
| `l3vpn_ipv4_unicast` | `vpnv4`, `vpn_ipv4` | `ipv4 vpn` | `l3vpn-ipv4-unicast` |
| `l3vpn_ipv6_unicast` | `vpnv6`, `vpn_ipv6` | `ipv6 vpn` | `l3vpn-ipv6-unicast` |
| `l3vpn_ipv4_flowspec` | — | — | `l3vpn-ipv4-flowspec` |
| `l3vpn_ipv6_flowspec` | — | — | `l3vpn-ipv6-flowspec` |
| `ipv4_labeled_unicast` | `labeled-v4`, `labeled-ipv4` | `ipv4 labeled-unicast` | `ipv4-labelled-unicast` |
| `ipv6_labeled_unicast` | `labeled-v6`, `labeled-ipv6` | `ipv6 labeled-unicast` | `ipv6-labelled-unicast` |
| `l2vpn_evpn` | `evpn` | `l2vpn evpn` | `l2vpn-evpn` |
| `linkstate` | `bgpls`, `bgp_ls` | `link-state` | `ls` |
| `linkstate_vpn` | `bgpls_vpn`, `bgp_ls_vpn` | — | — |
| `rtc` | — | — | `rtc` |

**Defaults:** If `families` is omitted or empty, a non-empty peer-group list is
inherited. If the group sets none either, the default depends on the neighbor
address type:

- IPv4 neighbor address → `["ipv4_unicast"]`
- IPv6 neighbor address → `["ipv4_unicast", "ipv6_unicast"]`

Set `required_families` when partial negotiation is unsafe for a particular
session. The list defaults to empty, preserving ordinary RFC 4760 partial
intersection. A non-empty neighbor list overrides the peer-group list; an
empty or omitted neighbor list inherits a non-empty group list (an explicit
empty list cannot clear it). Every required family must remain in the effective
configured set after `disable_ipv4_unicast` is applied. If the peer's OPEN does
not negotiate every required family, rustbgpd sends OPEN Message Error /
Unsupported Capability (2/7); Data contains only the missing six-byte
MultiProtocol capability TLVs, in configured order. Capability-less legacy
IPv4 peers still satisfy a required `ipv4_unicast` through RFC 4760 §8.
This check is local. Configure the same requirement on the other speaker
if it must also refuse a partial session.

```toml
[peer_groups.dual-stack]
families = ["ipv4_unicast", "ipv6_unicast"]
required_families = ["ipv6_unicast"]
```

### IPv6-only peering (`disable_ipv4_unicast`)

The default families of an IPv6 neighbor address include IPv4 unicast. While
they do, RFC 4760 §8 also gives IPv4 unicast to a peer that sends no
MultiProtocol capability at all. That is correct for backward compatibility but
wrong for an IPv6-only fabric (including ADR-0069 link-local unnumbered peering)
where the peer genuinely refuses IPv4 unicast.

An explicit `families = ["ipv6_unicast"]` already keeps IPv4 off the session.
`disable_ipv4_unicast = true` on a neighbor or peer group does the same whatever
the family list, the group or the default says:

- IPv4 unicast is excluded from the MultiProtocol capability rustbgpd
  advertises in OPEN (and from every family-derived capability: GR,
  LLGR, Add-Path, ORF, extended next-hop), regardless of what
  `families` resolves to.
- The RFC 4760 §8 implicit-IPv4 fallback is suppressed during
  negotiation — IPv4 unicast is never added behind the operator's back.
- If the resulting family intersection with the peer is empty (for
  example the peer advertises only IPv4 unicast, or sends no
  MultiProtocol capability at all), rustbgpd rejects the session with
  NOTIFICATION OPEN error / Unsupported Capability (2/7) — the same
  behavior FRR exhibits when configured AFI/SAFIs do not overlap.

```toml
[[neighbors]]
address = "fd00:64::2"
remote_asn = 65002
families = ["ipv6_unicast"]
disable_ipv4_unicast = true
```

With `disable_ipv4_unicast = true`, at least one other family must remain.
Validation checks static neighbors, each dynamic range and any peer group
with explicit `families`, even if unused. When a group omits `families`, the
peer address or range prefix determines its defaults: an IPv4 range would
have no family left and is rejected; an IPv6 range keeps `ipv6_unicast`.
This also suppresses the RFC 8950 capability for IPv4 unicast. The separate
VPNv4 capability and unnumbered peering are unaffected.

### Local ASN override (`local_asn` and `local_asn_mode`)

```toml
[peer_groups.migration]
# Present the old AS to these eBGP peers without adding the global AS.
local_asn = 64521
local_asn_mode = "replace"

[[neighbors]]
address = "192.0.2.20"
remote_asn = 64520
peer_group = "migration"
local_address = "192.0.2.1"  # Bind here and accept connections only here.
```

| `local_asn_mode` | Outbound eBGP `AS_PATH` | Stored / import-policy `AS_PATH` | Equivalents |
|---|---|---|---|
| `"replace"` (default) | `[local_asn, ...]` | received unchanged | BIRD `local ... as X`; FRR `local-as X no-prepend replace-as` |
| `"keep-global"` | `[local_asn, global.asn, ...]` | received unchanged | FRR `local-as X no-prepend` |
| `"prepend-both"` | `[local_asn, global.asn, ...]` | `[local_asn, ...]` | FRR plain `local-as X` |

The table shows automatic prepends for ordinary eBGP. A [route-server client](#transparent-route-server-mode)
allows only `"replace"` and skips the automatic prepend and private-AS removal.
For other peers, enabling `remove_private_as` omits a private `[global].asn`
from both two-AS prepends.

When migrating from another router:

- Each session checks for its own `local_asn` and `[global].asn` on import.
  A different neighbor's override alone does not cause a loop rejection.
- `"prepend-both"` makes stored `AS_PATH` values one AS longer and presents `local_asn` first to import policy (for example, regexes anchored at the peer's AS see `local_asn` in front).
  First-AS, loop, RPKI origin and ASPA checks (including revalidation),
  `ListPrePolicyRoutes`, BMP `rib_in_pre` and MRT `BGP4MP_MESSAGE` still
  use the received path. If two ordinary eBGP neighbors share `local_asn`
  and both use `"prepend-both"`, the second can receive
  `[local_asn, global.asn, local_asn, ...]`.
- iBGP over the old AS and `dual-as` are not supported.
- A member of a peer group that sets `local_asn` cannot override back to `[global].asn`; put that neighbor in a separate peer group.

### Own AS in a received path (`allow_own_as`)

A route that already went through our AS is a loop, and rustbgpd refuses it.
Two sites that use the same AS and reach each other only through a provider
need those routes. Accept them per neighbor or peer group:

```toml
[[neighbors]]
address = "192.0.2.1"
remote_asn = 64500
allow_own_as = 1
```

The value is how often each of our AS numbers, `[global].asn` and the
session's `local_asn`, may appear in the received `AS_PATH`: 1 to 10. Use the
lowest value that works, because this check is what stops a route from going
around. The default, 0, refuses every such route. A neighbor can write 0 to
leave a group's setting.

- It applies to every address family of the session.
- An accepted route looks like any other in `rbgp rib`, `rbgp policy explain`
  and the policy's view. Our AS stays in the path that is stored and sent on.
- Our own routes can come back this way too, when the provider has more than
  one router. Do not let import policy give them a higher `LOCAL_PREF` than
  the original has: the returned route then wins, we withdraw the original, the
  returned route disappears, and this repeats without end. Refuse our own
  prefixes in the import policy of the session, or leave `LOCAL_PREF` alone.
  The shorter path of the original then wins.
- A route over the limit is refused as before. `rbgp rib received PEER
  --rejected` lists it with the reason `as_path_loop`, and it counts in
  `bgp_as_path_loop_detected_total`. Import policy does not run for it, so
  `rbgp policy explain --direction import` answers `not_seen`.
- The option also works on iBGP sessions. Other routers in our AS see the same
  path and refuse it too, so each of them needs its own setting for the
  session that brings the route.
- The reflection checks on `ORIGINATOR_ID` and `CLUSTER_LIST` do not change.
- If you run the provider, [`as_override`](#as-override-on-export-as_override)
  on its side does the same without any setting at the sites.

Other names for it are `allowas-in` (FRR; 3 when no number is given),
`allow local as N` (BIRD), `allow-own-as` (GoBGP and SR Linux) and Junos
`loops N`. The [importer](../cookbook/route-server-migration.md) translates
FRR, BIRD and GoBGP. On Junos, `autonomous-system ... loops N` and
`local-as ... loops N` count one higher (`loops 2` is `allow_own_as = 1`),
while `family ... loops N` uses the same count (`loops 1` is
`allow_own_as = 1`). That is a count conversion only: `allow_own_as` applies
to every address family on the session, so a single setting cannot preserve
different Junos per-family limits (for example, `allow_own_as = 1` on a
dual-stack session allows one occurrence for both IPv4 and IPv6).

### AS override on export (`as_override`)

A provider that connects two sites in the same AS can rewrite the path, so
that each site accepts the other's routes without a setting of its own:

```toml
[[neighbors]]
address = "192.0.2.10"
remote_asn = 65010
as_override = true
```

Every occurrence of the neighbor's AS in an exported `AS_PATH` becomes our AS,
the one that this session uses: `local_asn` when it is set, else
`[global].asn`. The path keeps its length, so best-path selection at the site
does not change. The steps run in this order:

1. Export policy, with its `prepend`, sees and changes the original path.
2. `remove_private_as` takes out or replaces private AS numbers. A private
   neighbor AS that is removed here is not there for the next step.
3. `as_override` replaces the neighbor's AS.
4. The automatic prepend of the [local AS mode](#local-asn-override-local_asn-and-local_asn_mode)
   goes in front.

With `[global].asn = 64500` and neighbor AS 65010, a route with the path
`65010 3333` leaves as:

| `local_asn` | `local_asn_mode` | Path sent |
|---|---|---|
| not set | | `64500 64500 3333` |
| 64510 | `"replace"` | `64510 64510 3333` |
| 64510 | `"keep-global"` or `"prepend-both"` | `64510 64500 64510 3333` |

- The option needs eBGP and cannot be used with `route_server_client`, which
  sends the path unchanged. A group member can write `false` to leave its
  group's setting. A wildcard dynamic range whose group sets it accepts only
  external AS numbers.
- The neighbor's own routes can come back to it with the same path that
  another site's routes have, because the override removes what its loop check
  looks for. Where a site has two links to the provider, mark its routes with
  a community on import and refuse that community on export to the same site.
- It applies to every address family of the session.
- The rewrite happens when the message is written. `rbgp rib advertised`,
  explain output and export policy show the path before it. BMP `rib_out_post`
  shows the path as sent.
- A route that starts in the neighbor's AS arrives with our AS as its origin.
  A site that drops RPKI-invalid routes then needs a ROA for our AS as well.

The option is called `as-override` in FRR and `replace-peer-as` in GoBGP; BIRD
has no equivalent. FRR differs in two points: it always puts in the AS of its
`router bgp` line, also on a session with `local-as`, and its
`remove-private-AS` leaves the neighbor's AS in the path.

### Connecting to the neighbor

rustbgpd dials every enabled neighbor and also accepts the connection that the
neighbor opens, whichever comes first. These keys change that for one neighbor
or a peer group:

```toml
[[neighbors]]
address = "192.0.2.20"
remote_asn = 64520
remote_port = 1179
connect_retry_time = 10  # Initial retry interval in seconds.
# To accept incoming connections only, remove remote_port and set:
# passive = true
```

- `remote_port` is the TCP port to dial, 179 unless it is set. A connection
  that the neighbor opens is matched by its address alone, so its source port
  does not matter. Our own port is `[global].listen_port`.
- `passive = true` never dials. The session waits in `Active` until the
  neighbor connects. Use it behind a firewall that only lets the neighbor
  connect, or when its address is not reachable from here. If both ends are
  passive, the session never comes up. If the neighbor has a
  `local_address`, `[global].listen_addresses` must contain it or be absent. In
  a [VRF](#bgp-neighbors-in-a-vrf) that list does not apply.

  Graceful restart can keep a passive session down for longer. While FRR keeps
  the routes of a restarting neighbor, it waits for that neighbor to connect.
  After rustbgpd stops, FRR dials once at most. If rustbgpd is not back within
  a second or two, or the connection broke without a NOTIFICATION, FRR dials
  again only after our `gr_restart_time`, 120 seconds by default. That is also
  how long it keeps the routes. For such a neighbor, set a short
  `gr_restart_time` or `graceful_restart = false`.
- `connect_retry_time` is the number of seconds before another attempt, 5
  unless it is set. Repeated failures double the wait up to 300 seconds, and
  each wait is shortened by up to 25% at random. After a refused connection
  the first two attempts follow after one second each, whatever this is set
  to. The same time and doubling apply before a session restarts after an
  error; see [the retry rules](operations.md#debugging-a-session-that-wont-establish).

Members of a dynamic range are never dialed, so these keys change nothing for
them. A config transaction that edits their group still
[resets them](reload-matrix.md#which-dynamic-members-are-reset).
`rustbgpd --check` reports a `remote_port` that no session uses, as with
`passive = true`. FRR and BIRD call these settings `port` and `passive`, GoBGP
`remote-port` and `passive-mode`. `connect_retry_time` is `timers connect`
(FRR), `connect retry time` (BIRD) and `connect-retry` (GoBGP), all without
the doubling.

There is no key for the keepalive interval. It is always a third of the hold
time that both sides agree on, so set `hold_time`.

### Coming from FRR, SR Linux, or Junos

Verified against FRR 10.7.1, Nokia SR Linux 26.7.2, and Juniper cJunos Evolved
25.2R1.8-EVO. Differences to account for when translating neighbor settings:

- **Default `local_asn` mode:** `rustbgpd` defaults `local_asn_mode` to
  `"replace"` (sends `[local_asn, ...]`, leaves received paths unchanged). FRR,
  SR Linux, and Junos Evolved default plain `local-as` to `prepend-both` (sends
  `[local_asn, global, ...]` and prepends `local-as` on receive).
- **`as_override` with `local_asn`:** `rustbgpd`, SR Linux (`replace-peer-as`),
  and Junos Evolved (`as-override`) substitute `local_asn` for the peer's AS.
  FRR 10.7.1 `as-override` substitutes its global `router bgp` AS.
- **Retry timers:** On TCP refusal, `rustbgpd` retries twice after ~1 s, then
  doubles `connect_retry_time` up to 300 s with 0.75–1.0× jitter. FRR
  `timers connect` uses a fixed interval without doubling; SR Linux
  `timers connect-retry` jitters without doubling; Junos Evolved has no
  connect-retry setting.
- **Remote port:** `rustbgpd` (`remote_port`) and FRR (`port`) dial a custom
  TCP port; SR Linux 26.7.2 and cJunos Evolved 25.2R1.8-EVO have no equivalent.
- **Junos `loops` counts:** `routing-options autonomous-system ... loops N` and
  `local-as ... loops N` count one higher (`loops 2` allows one occurrence),
  while `family inet unicast loops N` uses the same count as `allow_own_as`
  (`loops 1` allows one occurrence; with `local-as`, `family inet unicast loops 1`
  capped `local-as` at one while permitting two occurrences of the global AS).

Commands as tested (SR Linux under `/network-instance default protocols bgp group <g>`,
Junos Evolved under `protocols bgp group <g>`, FRR under `router bgp 65000` or
its `address-family ipv4 unicast` for `allowas-in` and `as-override`):

| Setting | rustbgpd | FRR 10.7.1 | SR Linux 26.7.2 | cJunos Evolved 25.2R1.8-EVO |
|---|---|---|---|---|
| `local_asn` replace | `local_asn = 65001`<br>`local_asn_mode = "replace"` | `neighbor <ip> local-as 65001 no-prepend replace-as` | `local-as as-number 65001`<br>`local-as prepend-global-as false`<br>`local-as prepend-local-as false` | `local-as 65001 private no-prepend-global-as` |
| `local_asn` keep-global | `local_asn = 65001`<br>`local_asn_mode = "keep-global"` | `neighbor <ip> local-as 65001 no-prepend` | `local-as as-number 65001`<br>`local-as prepend-global-as true`<br>`local-as prepend-local-as false` | `local-as 65001 private` |
| `local_asn` prepend-both | `local_asn = 65001`<br>`local_asn_mode = "prepend-both"` | `neighbor <ip> local-as 65001` | `local-as as-number 65001` (`prepend-global-as true`, `prepend-local-as true`) | `local-as 65001` |
| `allow_own_as` | `allow_own_as = 1` | `neighbor <ip> allowas-in 1` | `as-path-options allow-own-as 1` | `family inet unicast loops 1`, `local-as 65001 ... loops 2`, or global `routing-options autonomous-system 65000 loops 2` |
| `as_override` | `as_override = true` | `neighbor <ip> as-override` | `as-path-options replace-peer-as true` | `as-override` |
| `passive` | `passive = true` | `neighbor <ip> passive` | `transport passive-mode true` | `passive` |
| `remote_port` | `remote_port = 1179` | `neighbor <ip> port 1179` | — | — |
| `connect_retry_time` | `connect_retry_time = 10` | `neighbor <ip> timers connect 10` | `timers connect-retry 10` | — |

### Peer groups

Peer groups are reusable neighbor templates defined at the top level under
`[peer_groups.<name>]`. A neighbor can reference one with `peer_group = "..."`.
The group name must contain a non-whitespace character and fit in 1,024 UTF-8 bytes.
Explicit neighbor settings win over peer-group settings. Peer-group definitions
can also be managed at runtime through the gRPC `PeerGroupService`; successful
mutations persist back to TOML.

```toml
[peer_groups.rs-clients]
hold_time = 90
min_hold_time = 30
families = ["ipv4_unicast", "ipv6_unicast"]
required_families = ["ipv6_unicast"]
route_server_client = true
export_policy_chain = ["tag-ixp"]

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rs-clients"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "rs-clients"
hold_time = 45  # neighbor override beats peer-group default
```

Peer-group fields mirror every neighbor setting except `address`,
`interface`, `remote_asn`, `description`, `peer_group`, and `tcp_ao`.
That covers `admin_down` / `admin_down_reason` (static members only), timers, families,
prefix limits (`max_prefixes`, `max_prefixes_ipv4_unicast`, `max_prefixes_ipv6_unicast`,
`max_prefixes_received_ipv4_unicast`, `max_prefixes_received_ipv6_unicast`, the non-unicast
`max_prefixes_<family>` keys, `max_prefixes_out_ipv4_unicast`, `max_prefixes_out_ipv6_unicast`) and
`max_prefix_restart_seconds`,
GR/LLGR, Add-Path, route-server / RR flags, BGP Role / strict-role defaults,
receive-side Prefix ORF, `disable_ipv4_unicast`, `link_local_next_hop`,
private-AS handling, MD5/GTSM, BFD, `tcp_mss`, `local_address`,
`local_asn`, `local_asn_mode`, `allow_own_as`, `as_override`, `remote_port`, `passive`, `connect_retry_time`, `local_ipv6_nexthop`, `log_level`,
`route_flap_dampening`, slow-peer
detection (`slow_peer_threshold_pct`, `slow_peer_duration`, `slow_peer_isolation`),
`fast_external_failover`, and import/export inline policy or named chains, and
`conditional_advertisements` (static members only). TCP-AO is intentionally not inherited through peer groups; static
neighbors and dynamic ranges configure their startup key directly.

For `next_hop_ownership`, `role`, `orr_vantage` and `remove_private_as`,
omitting the neighbor key inherits the group setting. None has an explicit
off value. To exempt one member, use a group without that setting or move
the setting to the members that need it.

A gRPC `SetPeerGroup` replaces only the fields its definition carries; the
config-file-only group fields (such as `role`, `strict_role`,
`prefix_orf_receive`, `disable_ipv4_unicast`, `link_local_next_hop`, `bfd`,
`fast_external_failover`, `conditional_advertisements`, and the per-family
prefix limits) keep their
configured values. See [PeerGroupService](api.md#peergroupservice).

`conditional_advertisements` follows the `export_policy_chain` rule: a static
member that sets a non-empty list of its own uses that list instead of the
group's. Dynamic neighbors that use the group do not inherit it. A SIGHUP
reload that changes the group value runs on the generation route (see
[Conditional advertisements](#conditional-advertisements)).

`discard_path_attributes` is inherited too. A peer-group replacement supplies
the complete list (an empty or omitted list clears the group value); a neighbor
can replace it or use an explicit empty list to clear that inheritance.

### Inbound path-attribute discard

For route-server clients, `discard_path_attributes = [4, 8]` removes MED and
Communities from accepted routes. The filter runs after decode and RFC 7606
fault handling, and after first-AS, OTC, next-hop ownership, AS-loop, and
route-reflector-loop safety checks. It runs before import policy, import explain
caching, and every RIB route view. The RFC 7854 pre-policy BMP tap is earlier
and retains the byte-exact UPDATE. Discarding Communities (8) or Large
Communities (32) also removes the member's
[route-server control communities](#route-server-control-communities-rfc-7947-232--rfc-8195-rs_control_communities),
so they have no effect even with `rs_control_communities = true`.

With `[global] honor_blackhole = true`, keep Communities (8) out of the
effective discard list. Otherwise the filter would remove `BLACKHOLE` before
the import rule sees it. Check inherited lists as well as neighbor overrides.

Type code 0 and route-safety/framing attributes 1, 2, 3, 6, 7, 14, 15, 17,
18, 33, and 35 are protected and rejected at config validation. The feature
requires effective `route_server_client = true`. Malformed attributes already
removed by RFC 7606 do not count as configured discards.

Independently of this list, a well-formed ORIGINATOR_ID (9) or CLUSTER_LIST
(10) received from any external neighbor is discarded, as RFC 7606 §7.9 and
§7.10 require (one with a wrong Optional/Transitive flag class is
treat-as-withdraw instead). That removal needs no configuration, the
route-reflector-loop check does not act on those attributes for an external
neighbor, and each removal is counted in the same
`bgp_path_attribute_discarded_total` series.

```toml
# IPv4 peer with dual-stack
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "upstream-provider"
hold_time = 90
max_prefixes = 10000
# Optional: make one restart attempt 300 seconds after a max-prefix breach.
# Omit this to require an explicit `rbgp neighbor <addr> enable`.
max_prefix_restart_seconds = 300
md5_password = "s3cret"
ttl_security = true
# Optional for a non-adjacent peer; omission means one hop / exact 255.
# ttl_security_hops = 9
families = ["ipv4_unicast", "ipv6_unicast"]
local_ipv6_nexthop = "2001:db8::1"

# IPv6 peer (defaults to dual-stack). IPv4 export may need Extended
# Next Hop: --check warns and --check --strict fails. See below.
[[neighbors]]
address = "fd00::2"
remote_asn = 65003
description = "ipv6-peer"
```

**Extended Next Hop (RFC 8950):** When both `"ipv4_unicast"` and
`"ipv6_unicast"` are configured for a neighbor, rustbgpd automatically
advertises the Extended Next Hop capability. If negotiated, IPv4 unicast
routes may be exchanged via `MP_REACH_NLRI` / `MP_UNREACH_NLRI` using an
IPv6 next hop. When rustbgpd advertises its own address (ordinary eBGP,
next-hop self or injected self routes), IPv4 transport uses the local IPv4
socket address in classic `NEXT_HOP`, even if `local_ipv6_nexthop` is set.
If that IPv4 address is invalid as a BGP next hop (for example, in
`127.0.0.0/8`), rustbgpd can fall back to `local_ipv6_nexthop` **only
if Extended Next Hop was negotiated**. Without that fallback it can still
send the invalid address in `NEXT_HOP`; a rustbgpd receiver treats
the announcement as a withdrawal.
IPv6 transport, including unnumbered sessions, uses `local_ipv6_nexthop`
when configured, otherwise the local IPv6 socket address. To advertise a
specific IPv6 next hop for IPv4 routes over IPv4 transport, set it explicitly
with `set_next_hop` in export policy.

Without Extended Next Hop, an IPv6-transport session has no local IPv4
address. An IPv4 unicast route that needs one (the eBGP rewrite, next-hop
self, or an injected next-hop-self route) is withheld from that peer and
counted in `bgp_exact_export_rejections_total{reason="missing_ipv4_next_hop"}`;
a copy already advertised is withdrawn. The router ID is never sent as
`NEXT_HOP`. Routes whose export policy sets an IPv4 `set_next_hop`, and routes
that keep a third-party IPv4 next hop (iBGP, route-server clients), are still
sent. Other families are unaffected. `rustbgpd --check` warns about static
eBGP neighbors on IPv6 transport that carry `ipv4_unicast`, conditionally,
since only the peer's OPEN shows whether Extended Next Hop is negotiated. It
does not warn about route-server clients, link-local or interface-only
neighbors, or a neighbor whose export policy denies everything.

An eBGP session without a usable IPv6 next hop (for example IPv6 unicast
over IPv4 transport) withholds the IPv6 unicast family from export until a
reload supplies `local_ipv6_nexthop`, which restores the family without a
session reset. It logs one WARN and counts the session in
`bgp_export_family_suppressed_total`, and `rustbgpd --check` warns about the
neighbor, unless it is a route-server client or its export policy denies
everything.
For link-local eBGP this warning applies when neither `local_ipv6_nexthop`
nor `link_local_next_hop = true` is set. The latter only offers capability
77. If the other end does not offer it, `rbgp neighbor` and `rbgp doctor`
report the withheld export once the session is Established.

iBGP and route-server-client sessions keep the family and send the stored next
hop, so they need an IPv6 address of their own only for next-hop self: export
policy `set_next_hop = "self"` or an injected next-hop-self route. Without a
usable one, each such IPv6 route is withheld from that peer and counted in
`bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}`; a copy
already advertised is withdrawn. The received next hop is never sent instead.
The first refusal of each cause in a family logs one WARN per session. An
interface-bound link-local
session has a usable address only with `local_ipv6_nexthop` or negotiated
capability 77. `rustbgpd --check` warns when a TOML export policy sends an
ordinary external IPv6 route to such a neighbor on IPv4 transport with
`"self"`. It does not warn about a policy that sets `"self"` only on particular
IPv6 routes, such as those with a community or learned from iBGP, and does not
judge a chain with an `.rpol` policy. Neither this warning nor the eBGP one
covers `[[dynamic_neighbors]]` ranges, so check their peer groups by hand.

The missing-next-hop configuration is valid: plain `--check` exits 0 with the
warning, while `--check --strict` exits 1 because the check is not warning-free.
Fixtures that deliberately exercise `family_suppressed:missing_ipv6_next_hop`
should run plain `--check` and assert the warning. To clear this warning, set
`local_ipv6_nexthop` on the neighbor or its peer group, or remove
`ipv6_unicast` from that neighbor's families.

Configuring `"l3vpn_ipv4_unicast"` also advertises IPv6 next-hop receive
support for VPNv4 (AFI 1, SAFI 128, next-hop AFI 2), independently of the
unicast families and `"l3vpn_ipv6_unicast"`. Reflected VPNv4 routes retain
their original next hop, including the IPv6 link-local companion when present.
An IPv6 next-hop VPNv4 announcement is exported only to a peer advertising
that exact receive capability; IPv4 next-hop VPNv4 routes and VPN withdrawals
do not require it. For local VPN origination, see the separate
[SRv6 VPN edge](../how-to/srv6-vpn-edge.md).

`"ipv4_labeled_unicast"` does not advertise IPv6 next-hop support (AFI 1,
SAFI 4, next-hop AFI 2). Labeled IPv4 routes therefore use IPv4 next hops: one
with an IPv6 next hop is not exported, and a peer that sends one has its
session reset (see the
[RFC 8950 notes](rfc-notes.md#rfc-8950--extended-next-hop)).

---

## `[[dynamic_neighbors]]`

Optional, repeatable. Defines prefix ranges for auto-accepting inbound BGP
connections. When an inbound TCP connection arrives from an address inside the
configured prefix, rustbgpd creates an ephemeral peer using the referenced peer
group.

A new connection takes a slot before the neighbor sends its OPEN. If the TCP
connection stays open but no OPEN arrives, the initial Hold Timer expires
after 240 seconds. After a valid OPEN the negotiated Hold Time applies, even
while waiting for the first KEEPALIVE. A negotiated zero disables that timer.
TCP keepalive can detect a dead connection, not a live host that sends no BGP
messages. Set `min_hold_time` to reject zero.

When all dynamic slots are in use and none can be reclaimed, rustbgpd
refuses new dynamic neighbors rather than queuing them. Static neighbors
do not need a slot. The optional
[inbound rate limit](#inbound_admission) also drops excess connections
instead of spacing them out.

Dynamic peers:

- inherit transport and policy defaults from the referenced peer group
- never initiate outbound TCP connections. If the connection closes before
  the peer sends its OPEN, the member releases its slot unless it was already
  retained for graceful restart. A failed reconnect does not extend that deadline.
- stay listed, with their slot, while disabled or latched, and refuse
  connections. `rbgp neighbor <addr> enable`, or the timed restart from
  `max_prefix_restart_seconds`, then removes the peer as a normal close does;
  its next connection creates it again. `enable` on a peer with a live session
  leaves that session up.
- the ephemeral peer entry is not written back to `[[neighbors]]` (the *range*,
  however, is persisted to `[[dynamic_neighbors]]` when added at runtime — see
  "Runtime management" below)
- the ephemeral peer is removed automatically when its session returns to Idle
  (the range itself persists), unless graceful restart retention may still
  hold routes on either side: then the idle peer keeps its identity, and its
  slot, until that retention lapses. At the limit, one kept only while it may
  hold our routes gives its slot to a new peer, oldest first (see
  `dynamic_neighbor_limit` under [`[global]`](#global))
- count against `global.dynamic_neighbor_limit`, including idle peers kept
  for graceful restart retention
- give way to a static neighbor at the same address. When a reload or a config
  transaction adds one, or a rollback puts one back, the dynamic session ends,
  its routes go, and the static neighbor starts with its own settings.
  If the dynamic peer appears between the plan and the apply of a transaction that
  [adds static neighbors with a new group, policy or set](reload-matrix.md#adding-static-neighbors-with-their-group-and-policy),
  you may have to plan again. A runtime
  graceful-shutdown drain on the dynamic peer carries over. It belongs to that
  session, so undoing the change does not drain the router's next dynamic peer.
  A prefix-limit or crash latch on the dynamic peer ends, and undoing the change
  does not bring it back: the router can connect again.
  A dynamic peer that an operator disabled gives way only to a rollback, and the
  static neighbor is then disabled too. A new static neighbor there is refused:
  enable the dynamic peer first.
  `AddNeighbor` refuses the address with `ALREADY_EXISTS` while the dynamic peer
  is connected

| Field         | Type   | Required | Default | Description |
|---------------|--------|----------|---------|-------------|
| `prefix`      | string | yes      | --      | IPv4 or IPv6 prefix range in CIDR notation |
| `peer_group`  | string | yes      | --      | Peer group whose settings dynamic peers inherit |
| `remote_asn`  | u32    | no       | `0`     | Expected remote ASN. `0` accepts any valid ASN except the local ASN when the group requires eBGP |
| `description` | string | no       | `dynamic:<peer_group>` | Optional description applied to accepted dynamic peers |
| `tcp_ao`      | table or array | no | -- | Direct ordered TCP-AO prefix keyring; Linux; append a non-preferred successor, then select it in a later observation-gated SIGHUP generation |
| `bfd`         | table  | no       | --      | Single-hop BFD for every accepted session, `{ profile = "..." }`; see [Dynamic-range BFD](#dynamic-range-bfd) |

With `remote_asn = 0`, a group that sets `route_server_client = true`,
`role`, `next_hop_ownership`, `remove_private_as`, `local_asn`, or
`as_override = true` accepts only external ASNs. An OPEN with `[global].asn` (or with `local_asn` when
`local_asn` is set) gets **Bad Peer AS**. Without these settings the
wildcard still accepts the local ASN. A nonzero `remote_asn` always
requires an exact match.

Adding `role`, `route_server_client = true`, `next_hop_ownership`,
`remove_private_as`, `local_asn`, or `as_override = true` to a wildcard group through SIGHUP or
`SetPeerGroup` leaves existing same-AS sessions up. The new OPEN check
refuses them on their next connection.

The range keeps its wildcard, but each session uses the ASN learned from
the peer's OPEN. Peer snapshots, gRPC state, BMP peer state, and RIB peer-up
metadata therefore report the learned ASN rather than the sentinel `0`.
For operator attribution, live dynamic-peer snapshots also retain the
canonical prefix and peer group that accepted the connection. That captured
provenance does not change if a more-specific range is later removed while the
session remains established; it is not recomputed from the current
longest-prefix matcher.

This example shows range matching only. It leaves the eBGP policy posture
and both policy chains implicit, so `--check` warns and `--check --strict`
fails. Set the posture and attach import and export policies before use.

```toml
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
dynamic_neighbor_limit = 500

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix-members]
hold_time = 90
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "ix-members"
remote_asn = 0
description = "IXP auto-accept"
tcp_ao = { key = "secret", send_id = 1, recv_id = 1, algorithm = "hmac(sha256)" }

[[dynamic_neighbors]]
prefix = "2001:db8::/32"
peer_group = "ix-members"
```

Validation rules:

- `peer_group` must reference an existing `[peer_groups.<name>]`
- `prefix` must be valid CIDR with a family-appropriate prefix length
- static `[[neighbors]]` cannot use `remote_asn = 0`; that sentinel is reserved for `[[dynamic_neighbors]]`
- inherited RR/ORR settings require a fixed local-AS `remote_asn`; wildcard
  `0` is external and cannot form an iBGP route-reflector session
- inherited route-server mode, BGP Roles, `remove_private_as` and `as_override`
  require eBGP
  (`0` remains valid, but a range pinned to the local ASN is invalid);
  `per_client_best` and `next_hop_ownership` require route-server mode, while
  `strict_role` requires a role
- two ranges covering the **identical** effective prefix (same masked network
  and length) are rejected; overlapping ranges of *different* lengths
  resolve by longest-prefix-match at accept time, subject to authentication
  restrictions
- a static neighbor inside an MD5-protected range must also have an effective
  `md5_password`. A more-specific range inside it cannot be plaintext. An
  MD5-protected range inside a broader plaintext range is allowed
- a TCP-AO-protected range must satisfy the TCP-AO keyring validation above;
  static exact ownership precedes dynamic longest-prefix-match; every covering
  protected owner's keyring is reconciled as one inherited union; overlapping
  protected owners require disjoint SendID and RecvID sets; TCP-AO/plaintext or
  TCP-AO/MD5 overlaps are rejected; and its peer group must not configure MD5
- static and dynamic TCP-AO keyrings may contain at most 4,096 listener MKTs
  per address family in aggregate
- IPv4-mapped IPv6 prefixes (for example `::ffff:192.0.2.0/120`, whose masked
  effective prefix has length >= 96 in `::ffff:0:0/96`) are rejected because
  the IPv6 listener is `V6ONLY` and range matching is family-exact; write the
  IPv4 form instead (the same rule rejects IPv4-mapped IPv6 static neighbor
  addresses)
- a host-length (`/32` or `/128`) range equal to a static neighbor's address
  is rejected because the range can never accept it and its MD5 kernel key
  would shadow the neighbor's; remove the range or widen its prefix
- an MD5 or TCP-AO range that intersects `fe80::/10` is rejected while any
  interface-only neighbor is configured, because interface-only sessions
  arrive unsigned from `fe80::/10` and their inbound SYNs would be dropped by
  the range's kernel key without a log; move the range off link-local

### Dynamic-range BFD

A range's `bfd` block gives every session accepted through it single-hop
asynchronous BFD (RFC 5880/5881) to the session's source address, with the
timers of the referenced `[[bfd_profiles]]` entry:

```toml
[[bfd_profiles]]
name = "fast"
min_tx_interval = 300
min_rx_interval = 300
multiplier = 3

[[dynamic_neighbors]]
prefix = "10.0.0.0/24"
peer_group = "fabric"
bfd = { profile = "fast" }
```

- **Inheritance.** Configure `bfd` on the range for all accepted sessions.
  A range whose peer group enables BFD is rejected.
  `bfd = { profile = "...", enabled = false }` runs no BFD session.
  TCP MD5 works differently: the peer group's `md5_password` protects the
  entire range on the listener. To use `tcp_ao` on the range, choose a
  peer group without `md5_password`.
- **Scope.** IPv4 and IPv6 global sessions, single-hop only: `strict = true`
  and `multihop = true` are rejected on a range. A connection from an IPv6
  link-local source is never accepted through a range, so there is no
  link-local dynamic session to run BFD for. Echo, demand mode and
  authentication are not supported, as for static neighbors.
- **Lifecycle.** The accepted session registers its BFD session when the
  connection is accepted and removes it when the session ends: on its
  automatic removal at Idle, when graceful restart retains its routes after
  the session ends (the retained identity has no session; a reconnect
  registers again), and when a rolled-back config transaction reaps it. A
  connection refused at `dynamic_neighbor_limit` registers nothing. The
  registration never waits on the BFD actor; a connection that arrives while
  a BFD membership change is in progress is dropped, and the peer retries;
  it is counted in
  `bgp_inbound_connections_dropped_total{reason="bfd_unavailable"}`.
- **BFD Down.** A detection timeout or a remote-signaled `Down` tears the
  session down with Cease/10 (RFC 9384) before the hold timer, exactly as for a
  non-strict static neighbor, including the purge of routes retained for
  graceful restart. Because the BFD session ends with the BGP session, the
  hold that keeps a static neighbor down until BFD is Up again or the peer
  reports remote `AdminDown` does not carry over: the peer's next connection is
  accepted as a new session and registers a new BFD session.
- **Reload.** Adding or removing a range that runs BFD is an ordinary
  range edit, applied in one SIGHUP. A new range has no session yet: the
  reload opens its BFD socket family before its first effect, so the first
  accept registers without waiting. A family that cannot open rejects the
  reload with no effect, and an unacknowledged opening fences it. Removing a
  range stops future accepts only; its running sessions keep their BFD
  sessions until they end.
- **Editing `bfd` on an existing range** is a BFD member attachment change:
  SIGHUP applies it with the reload generation, like a static neighbor's
  `bfd`, without resetting BGP. Adding it registers the running sessions'
  BFD sessions, changing the profile replaces them, and removing it removes
  them. A socket preflight failure rejects the reload with no effect, and an
  unacknowledged change fences it. Because a generation cannot carry other
  `[[dynamic_neighbors]]` edits, a candidate that edits an existing range's
  `bfd` together with another range change, such as its description, is rejected
  with a message naming the range `bfd` edit; reload the two separately.
- **Runtime CRUD and transactions.** Runtime range CRUD cannot add BFD to a
  range or delete a range that runs it, and config transactions cannot
  change a range's `bfd`; edit the file and use SIGHUP.
- **Status.** Each session appears in `GetBfdSessions` and `rbgp bfd` under
  its source address, and in `bfd_session_up` / `bfd_session_flaps_total`
  with the bare address as the `peer` label. The series are removed with the
  session, so their number is bounded by the live dynamic sessions, as for
  the other per-peer dynamic-neighbor metrics.

The setting is outside the v1 inventory, like every other BFD attachment.

### Runtime management (gRPC / `rbgp`)

Ranges can be added and removed at runtime without a restart, in addition to
the static TOML form above:

```sh
rbgp dynamic-neighbor list
rbgp dynamic-neighbor add 10.0.0.0/24 --peer-group ix-members [--remote-asn 65010] [--description "..."]
rbgp dynamic-neighbor delete 10.0.0.0/24
```

- Backed by `NeighborService` (`AddDynamicNeighbor` / `DeleteDynamicNeighbor` /
  `ListDynamicNeighbors`); add/delete are tier `mutating`.
- Runtime add/delete serialize with SIGHUP and wait for config publication.
  A final write failure after the matcher changes **does not roll it back**.
  The daemon exits 70; see [Config Persistence](#config-persistence).
- A SIGHUP that edits `[[dynamic_neighbors]]` in the TOML together with
  static-neighbor, peer-group, policy, or dataset changes is rejected before
  any effect; reload the range change on its own
  ([SIGHUP reload routes](reload-matrix.md#sighup-reload-routes)). The exception
  is an edit of only the `bfd` of existing ranges, which can share that reload.
- Delete stops future accepts through that range. Established peers keep
  running until they return to Idle. Disabled and GR-retained idle members
  lose their reservations when the accepting range disappears, except for
  disabled members still held for dampening recovery.
- Add is rejected for an unknown or BFD-enabled peer group, incompatible
  peer modes, an invalid prefix, or a duplicate effective prefix.
  Runtime add carries no `bfd`, and delete is
  rejected for a range that runs BFD. Delete matches by effective prefix, so a
  host-bit variant of the same network (e.g. `10.0.0.7/24`) removes the
  `10.0.0.0/24` range.
- Protected ranges cannot be added or deleted through runtime CRUD. Adds that
  overlap a protected range are also rejected. To add or remove an MD5 or GTSM
  range, edit the TOML and send SIGHUP. Adding or removing a TCP-AO range needs
  a restart.
- A runtime `AddNeighbor` whose address falls in a `[[dynamic_neighbors]]`
  range whose peer group applies `md5_password` or `ttl_security` on the
  startup-pinned BGP listener is refused with `FAILED_PRECONDITION` naming the
  covering range; add the neighbor through the config file and SIGHUP instead.

Operational note:

- disabling a dynamic peer keeps the peer entry in memory but prevents reconnect

### Graceful Restart (RFC 4724)

Graceful Restart is enabled by default. rustbgpd implements:

- **Helper mode (receiving speaker):** when a peer with GR capability
  restarts, routes for families listed in its GR capability are preserved as
  stale during the restart window, including IPv4/IPv6 FlowSpec. IPv4 and
  IPv6 VPN FlowSpec also participate in GR negotiation, though received VPN
  rules are currently discarded. A Restart Time of zero or an unlisted family
  skips this window: routes are withdrawn immediately unless
  [LLGR](#long-lived-graceful-restart-rfc-9494) applies. Re-advertisements replace
  stale routes; each End-of-RIB marker removes the remaining stale routes
  for that family. If the timer expires first, remaining stale routes are swept.
  A family that the peer's new OPEN omits, or lists with the Forwarding State
  bit clear, loses its stale routes as soon as the session is back. Such a peer
  says that its forwarding did not survive. Many send that after every
  connection loss unless they are configured otherwise; the log then records
  `peer did not preserve`.
- **Minimal restarting-speaker mode:** after a coordinated daemon restart,
  rustbgpd can temporarily advertise `restart_state = true` to static peers
  restored from config, using a marker file under `runtime_state_dir`.
  This helps peers retain our routes while we reconnect, but
  `forwarding_preserved` remains false for families with configured kernel
  installers and for families with startup withdrawals after a FIB table or
  one of its families was removed. Control-plane-only families advertise
  F=1, independently of R,
  under the [per-family role rules](rfc-notes.md#3--graceful-restart-capability).
  A warm checkpoint does not restore the RIB. The unicast FIB checks
  [recorded routes against Linux](#recovering-kernel-routes), but cannot
  prove forwarding survived the outage.

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
graceful_restart = true      # default: true
gr_restart_time = 120        # seconds, advertised in GR capability (max 4095)
gr_peer_restart_time_max = 300 # cap the peer's advertised time while disconnected (max 4095)
gr_stale_routes_time = 360   # seconds, how long to wait for EoR after reconnect (max 3600)
```

The three timers are directional and apply at different stages.
`gr_restart_time` is advertised in this daemon's OPEN for peers helping this
daemon restart and does not bound how long rustbgpd retains a peer's routes.
`gr_peer_restart_time_max` is not advertised: the initial disconnected
stale-route timer runs for the smaller of the Restart Time received from this
peer and this cap. Its default `4095` preserves the full RFC 4724 wire range,
so by default the peer's advertised value is never shortened. After the peer
reconnects, `gr_stale_routes_time` bounds the wait for its per-family End-of-RIB
markers; it does not change the initial disconnected timer. The cap inherits
from a peer group and a neighbor value overrides the group.

On SIGHUP, changing `gr_peer_restart_time_max` or `gr_stale_routes_time`
alone does not reset the session. The daemon takes both values at the
next peer-down event; neither changes a wait already in progress.
Changing effective `graceful_restart`,
`gr_restart_time` or `llgr_stale_time` rebuilds a static session. Connected
dynamic peers take new OPEN settings on reconnect.

**Detection comes first.** If the peer goes silent and nothing else
closes the session, the remaining hold time comes **before** any GR
retention. The negotiated hold time is the smaller of `hold_time` (default
90 seconds) and the peer's offer. Zero disables the BGP hold timer.
For example, with a 90-second hold, a peer advertising 120 seconds of
Restart Time and the default cap, a GR-eligible path can remain preferred
for about 210 seconds from the last KEEPALIVE or UPDATE. A cap of 3
seconds reduces that to about 93 seconds, not 3.

Check the family and the reason the session ended. A TCP reset skips the
hold wait but can still start GR. A Hard Reset, a NOTIFICATION without
negotiated Notification GR, or [fast external failover](#fast-external-failover)
skips retention.

GR-stale routes keep their normal best-path rank, including ECMP grouping,
Add-Path and per-client ordering, and EVPN Type 2 sticky selection. Marking
a route GR-stale and then refreshing it unchanged sends no UPDATE to clients.
While the route is stale, the stale flag stays set and `bgp_gr_stale_routes`
counts it. Only LLGR-stale routes, and routes that arrive with
`LLGR_STALE`, rank least preferred; see
[Long-Lived Graceful Restart](#long-lived-graceful-restart-rfc-9494).

If the neighbor never returns, its routes can keep attracting traffic through
the hold timer and the initial disconnected retention timer, even when another
neighbor has a working path. To shorten that, run
[BFD](#bfd-rfc-5880--5881--5882--5883) with the neighbor, lower
`gr_peer_restart_time_max`, or shorten the negotiated `hold_time`.

An [import policy rollback](reload-matrix.md#import-replay-and-graceful-restart)
withdraws GR and LLGR routes if the peer could have sent them under the
discarded policy. A live peer must replay under the restored policy before
a disconnect can retain routes again. A peer that stayed down throughout
the change and rollback keeps its routes and their original deadlines.
A withdrawal already due from an earlier commit still applies.

The stale-route timers, the long-lived stale timer and the Enhanced Route
Refresh timeout sweep at their deadline, after the input the RIB had already
received by then. They do not wait for input still unread in the peer's
socket. A session leaves its socket unread while 1,536 routes it already sent
are unfinished in the RIB, so a route the peer re-advertised just before the
deadline, behind a larger burst the RIB had not finished, is swept and then
announced again when it is read. An End-of-RIB marker is unaffected: it
follows the peer's routes in the stream and ends the wait itself.

To disable GR for a specific peer:

```toml
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
graceful_restart = false
```

**Implementation note:** restarting-speaker mode is deliberately honest. The
daemon may advertise `R=1` after a planned restart, but configured kernel
installers still advertise `forwarding_preserved = false`. The daemon never
restores route state from the optional shutdown checkpoint. During that
marker-backed startup it
captures the effective GR peer/family roster of the configured neighbors,
static and interface-only, but waits for EoR only from sessions that have
re-established since the restart. For each negotiated family, rustbgpd
waits if it advertised GR for that family and the neighbor sent a GR
capability with Restart State clear. The neighbor can list other families
or none at all (helper-only). Its list governs which routes rustbgpd keeps
stale when **the neighbor** restarts. For example, if IPv6 unicast lacks a
local next hop, rustbgpd suppresses IPv6 export but still waits for the
neighbor's IPv6 End-of-RIB.

An interface-only neighbor joins the roster by interface. Its first
session after the restart binds it. An
interface-only neighbor added at runtime is not in the roster and, like a
static neighbor added at runtime, advertises `R=0`. Each family's
selection-deferral roster starts dormant and applies no hold until a roster
peer re-establishes a session for it. A configured neighbor that stays down or never returns does
not hold selection. New current sessions can join an active family wait;
once all current waiters are satisfied, excluded or down, that family
releases permanently and a later peer does not re-arm it. An eligible
re-established session missing EoR still holds selection until completion or
the restart window expires. See the
[startup selection amendment](../adr/0141-injection-owner-lease.md#amendment-wait-for-re-established-gr-peers-2026-10-27).
The [restart window](#planned-restart-window) also bounds the process-start
selection deferral.

**The timer bounds the wait for input, not the time to deliver the table.**
The log `received End-of-RIB` records a session reading a marker.
`RFC 4724 route-selection deferral released` reports why the wait ended
*after* the RIB has processed the deferred routes. For unicast that includes
selecting routes and offering them to receivers in batches. A slow or
disconnected receiver can still need a replay. Neither log proves that all
receivers have their routes.

Dynamic neighbors never join this wait, even if they negotiate Graceful
Restart. They can still receive the released routes. For example, if only the
two sources of a reflector are static, the RIB can hold both full feeds
until the sources send End-of-RIB. With static clients too, a client can
return and finish the wait before either source connects. In that case the
same feeds arrive as ordinary updates. The difference depends on connection
order, not a timer on the dynamic range.

If a neighbor withdraws a route selected before the wait or disconnects,
[the route can stay best](known-issues.md#open-issues) until the wait ends.
To avoid this, enable `graceful_restart` on that neighbor if it supports it.

API-injected RTBH unicast routes (`/32`, `/128` or standard BLACKHOLE `65535:666`) and
FlowSpec rules are exceptions: only those local candidates compete while
selection is deferred, subject to the existing export policy and admission
checks. Other injected unicast, including untagged defaults and aggregates,
waits like received candidates. No new received candidate wins during the
hold. A client can keep a [FlowSpec rule advertised before the hold](api.md#flowspec-injection-contract)
while the source retains it and validation and export still allow it.
Family EoR still waits for
release selection and the existing completion gates. See the ADR-0141 amendments for
[unicast](../adr/0141-injection-owner-lease.md#amendment-limit-unicast-deferral-bypass-to-rtbh-2026-10-27)
and [FlowSpec](../adr/0141-injection-owner-lease.md#amendment-injected-flowspec-skips-selection-deferral-2026-10-26).

During a same-address collision, ordinary replacement still re-arms the
replacement session as an EoR waiter and stale predecessor EoR is rejected. If
the replacement then loses and registration fails back to the exact nonzero,
unambiguous survivor, only that survivor enters `awaiting_refresh` — and only
when it owes a table for the family, negotiated Enhanced Route Refresh
and rustbgpd requests a refresh for that family. Other waiters continue to block.
Once ordinary waiters finish, the current Loc-RIB is staged immediately, but
family EoR and route-refresh responses remain held. A post-failback BoRR arms
the waiter and only the matching peer EoRR releases it. An ordinary EoR, stray
EoRR, or the local five-minute refresh timeout cannot declare convergence.
The original marker-bounded timer remains the overall fallback.

Family release finishes selection and shared-table staging before pending
resyncs run, and keeps End-of-RIB behind the released routes. A receiver can
be caught up for available families while still marked dirty or forced because
a unicast or VPN family remains selection-deferred. If another family, such as
FlowSpec, EVPN, labeled unicast or BGP-LS, releases first, each such receiver
that sends that family gets a full peer resync instead of an incremental delta.
Each staging or release pass adds at most one full resync attempt per affected
receiver. Completing collision-failback staging with the matching EoRR does not
repeat an admitted replay; the timer fallback can rebuild a staged family.
Writer refusals retain the normal recovery retries, and the later release of
the held family still owes its own resync. A single-family release keeps its
usual resync work.

The release retains its readiness owner and checkpoints per member. General
queries and mutations remain queued until it completes; the replay-count bound
does not bound actor-turn duration. See the
[RIB architecture](../../crates/rib/README.md#architecture) for checkpoint scope.

`rbgp neighbor <address>` shows per-family `Selection Deferral` rows.
A dormant roster has `active = false`, zero remaining time and no release
reason. Released rows retain their `all_eor`, `collision_refresh`, `all_excluded` (the gate
completed without a current waiter delivering a completion marker), or `timer` release reason afterward. Metrics are
`bgp_selection_deferral_active`, `bgp_selection_deferral_waiters`,
`bgp_selection_deferral_releases_total`, and
`bgp_selection_deferral_timeouts_total`. The process-wide deferred-identity
ledger has two independent limits: one million distinct keys and 64 MiB of
deterministic logical retained-key data. The byte limit counts inline key data,
nested FlowSpec numeric/bitmask terms, and each BGP-LS key payload; it is not a
process-RSS, allocator-capacity, or hash-table-overhead limit. If retaining a
new identity would exceed either process-wide limit, that identity's family
enters overflow fallback and
`bgp_selection_deferral_ledger_overflows_total` increments once for each
affected family and release sweeps the complete Adj-RIB-In plus Loc-RIB family
so an already-withdrawn identity cannot remain stale. All labels are bounded by
configured family and release reason.
See [ADR-0024](../adr/0024-graceful-restart.md).

#### Planned-restart window

On a clean stop with Graceful Restart enabled, rustbgpd tries to write
`gr-restart.toml` and renews it just before closing sessions. If the write
fails or times out, check the shutdown logs. Without a valid marker the
next start is cold. With a valid marker, rustbgpd sets Restart State (`R=1`)
in its OPEN and waits as described here and in the next two sections.

- **How long the marker is valid.** For `gr_restart_time` plus
  `llgr_stale_time` after the stop, the longest such sum of one configured
  Graceful Restart neighbor. That is as long as a neighbor may keep
  rustbgpd's routes (RFC 9494 §4.2). Peer-group values count, and so do
  changes made at runtime. With `llgr_stale_time = 0`, the default, it is the
  largest `gr_restart_time`.
- **How long the restart window lasts.** Until the marker expires, but at most
  the largest `gr_restart_time` in the startup configuration after the start.
  For this limit, count at least 30 seconds for a neighbor with a positive
  `llgr_stale_time`. Changing the configuration while stopped can shorten
  the window but cannot extend the marker's recorded expiration.
- **What keeps the routes at the neighbor.** The marker cannot make a neighbor
  keep routes. An ordinary stop sends a NOTIFICATION, after which only
  neighbors that negotiated RFC 8538 keep them. For eligible neighbors
  with plain Graceful Restart, use
  [`rbgp prepare-restart`](operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors).
  If rustbgpd cannot renew the marker, it sends Cease to all neighbors
  even after preparation. Long-lived retention also needs the neighbor's
  LLGR capability.
- **A crash after the start.** The marker file stays until the restart window
  ends. If rustbgpd crashes or fails to start before that, the next start is a
  planned restart again with a new window, as long as the marker is valid:
  neighbors with LLGR must keep the routes across restarts in a row
  (RFC 9494 §4.2). The running daemon removes the file when the window
  ends. If the marker expires while the daemon is down, the next start
  is cold even if the file remains. To force a cold start, delete the file
  while rustbgpd is stopped.
- **Clocks.** After a host reboot only the wall clock can tell how long the
  stop took. If it is wrong at the start, the marker can expire early or late.
  The window keeps its limit in either case.

#### Planned-restart wait for returning neighbors

A Graceful Restart helper keeps rustbgpd's routes from before a planned
restart as stale and removes every one that has not been sent again when
End-of-RIB arrives (RFC 4724 §4.2). A helper that reconnects before the
neighbor its routes came from would lose them until that neighbor is back.
After a planned restart, rustbgpd therefore holds End-of-RIB for a family
toward helpers until every configured Graceful Restart neighbor of that
family has returned and sent its own End-of-RIB. This needs no setting.

- **Limits.** A neighbor that has not returned is waited for until 30 seconds
  after daemon start. One that is back is waited for until its End-of-RIB, at
  the latest until the [restart window](#planned-restart-window) ends, so a
  large table is not cut off.
  A session that drops before its End-of-RIB counts as missing again; the 30
  seconds do not start over, and past them the neighbor is no longer waited
  for.
- **Per family.** The wait is separate for each family, with two exceptions.
  With `[flowspec] validation = "rfc9117"`, received FlowSpec rules are
  checked against the unicast routes. End-of-RIB for IPv4 FlowSpec therefore
  also waits for the IPv4 unicast routes and that check, and IPv6 FlowSpec for
  the IPv6 ones. If validation is still running when the restart window ends,
  that family's FlowSpec End-of-RIB waits at most 10 seconds longer; the
  unicast End-of-RIB still goes out when the window ends. The
  second exception is
  [conditional advertisements](#conditional-advertisements).
- **Conditional advertisements.** Toward a helper with
  `conditional_advertisements`, IPv4 and IPv6 unicast End-of-RIB also waits
  for the neighbors of each condition's family and until the condition has
  applied, normally `settle_time` later. The helper therefore gets the routes
  that the condition allows before End-of-RIB. The restart window
  bounds this wait too: with a `settle_time` that runs past its end, the
  helper still deletes the routes and gets them again later.
- **Cost.** A route that a neighbor withdrew while rustbgpd was down, or that
  export policy now denies, stays at the helpers until End-of-RIB. **When one
  configured Graceful Restart neighbor of the family does not return, that is
  up to 30 seconds after daemon start, where it used to be about one second,
  and it happens at every planned restart while that neighbor is down.**
  Traffic for such a route can be lost for that time. A neighbor that returns
  but never sends End-of-RIB extends it to the end of the restart
  window. **Slow or staggered reconnects can also hold back a family's route
  selection and End-of-RIB until the end of that window:** while selection
  waits for one returned neighbor's End-of-RIB, another can return and be
  waited for too. During the selection wait, no received routes of that family
  are announced to any neighbor, with or without Graceful Restart. Another
  family that is ready is still announced. To avoid the wait for a
  neighbor that is known to be away, set
  [`admin_down = true`](#administrative-down-admin_down) or
  `graceful_restart = false` on it, or delete it, before the restart.
- **Not waited for.** Dynamic neighbors, neighbors with `admin_down = true` at
  startup, and neighbors deleted during the wait. Once a session returns,
  the same rule applies as for selection: no wait if the family was not
  negotiated, rustbgpd did not advertise GR for it, or the neighbor sent
  no GR capability or set Restart State. A helper-only neighbor still owes
  End-of-RIB. After a collision, the older session may have sent it already
  and rustbgpd has dropped the routes it sent, so rustbgpd waits only for a
  family it can refresh with Enhanced Route Refresh (RFC 7313), until that
  refresh ends. A neighbor that is deleted and added again counts as new, also
  when the undo of a failed reload or of a config transaction adds it: not
  waited for, no grace window, Restart State 0.
- **RPKI and ASPA are not waited for.** Until the first table from a cache is
  loaded, every route is `not_found` (ASPA: `unknown`). A policy that rejects
  only `invalid` loses no routes, but lets invalid ones through until then. A
  policy that requires `valid` or rejects `not_found` leaves nothing to send,
  so helpers delete the routes at End-of-RIB. They come back once the table is
  loaded; with an import policy, the neighbors must send their routes again
  or the daemon must recheck the input it kept with `[rpki] local_revalidation`
  or `retain_pre_policy`.
- **Optimal Route Reflection does not wait for BGP-LS.** Until the topology is
  back, clients with `orr_vantage` get the standard best path. A client whose
  own route is that best path can miss its backup path for that time.
- **Changed during the wait.** The neighbors and families to wait for are
  fixed at startup. A reload that removes a family from a neighbor ends the
  wait for that family only once the neighbor returns with the new families;
  until then it counts as missing, for up to 30 seconds after daemon start. A
  neighbor or family added by a reload is not waited for.
- **Disabled during the wait.** Disabling a neighbor does not end the wait for
  it: it counts as missing until 30 seconds after daemon start.
- **Not held.** Announcements and withdrawals, End-of-RIB toward a neighbor
  that is itself restarting (Restart State) or with which rustbgpd did not
  exchange Graceful Restart capabilities, and the RT-Constrain family's
  End-of-RIB, because a neighbor can hold back its VPN routes until it
  arrives. `/readyz` does not depend on the wait. A cold
  start has none.
- **During the wait.** A ROUTE-REFRESH from a helper is kept and answered
  right after End-of-RIB, as whenever End-of-RIB is held (RFC 7313 §4), so the
  answer can take as long as the wait. Changed routes are still sent
  meanwhile. Operator outbound replay is refused. A policy reload is applied,
  but without the pacing that otherwise splits its work for these helpers, so
  it can take one longer turn. An injected blackhole or FlowSpec rule that is
  deleted while a helper reconnects is still withdrawn from it, within the
  limits described [below](#planned-restart-end-of-rib-grace-window). A second
  planned restart sends no held End-of-RIB.
- **Log.** Startup logs that End-of-RIB waits. When a limit ends the wait for
  a neighbor, or its session drops after the 30 seconds and before its
  End-of-RIB, a WARN line reports the number of distinct names in `count`
  and the first 16 in lexical order in `neighbors`. Configured link-local
  addresses are printed without the interface, so two neighbors with the
  same address on different interfaces can count as one in this log. When
  `count` exceeds 16, a missing name does not mean that neighbor returned.

Other holds apply to individual receivers. If a neighbor negotiates
RT-Constrain, starts with no membership and does not set Restart State,
rustbgpd can wait up to 60 seconds for its RT-Constrain End-of-RIB
before sending VPN and EVPN End-of-RIB.
This does not hold back ordinary unicast. A receiver still owed an initial
EVPN table gets its marker only after rustbgpd admits the complete table
to the writer. That work has no separate timer. A full writer can delay
the marker until a resync succeeds or the session ends.

#### Planned-restart End-of-RIB grace window

After a planned restart, an injection controller (for example a DDoS detector
feeding blackholes through `rustbgpd-gobgp-bridge`) re-adds its routes only
once it notices the restart. Without a window, rustbgpd sends End-of-RIB with
its initial table, about a second after the session returns, unless it still
[waits for a neighbor](#planned-restart-wait-for-returning-neighbors). The
upstream helper then removes every stale route it kept from the previous
session, and a blackhole stays missing until the controller replays it.

`gr_eor_grace_time` holds End-of-RIB toward one static neighbor (or the static
members of a peer group) for that many seconds after daemon start:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
gr_eor_grace_time = 25   # off by default
```

- **Activation.** A usable [restart marker](#planned-restart-window) starts
  the grace window, even after a crash during an earlier restart. Without
  one, `gr_eor_grace_time` adds no delay to End-of-RIB.
  The window applies only while the neighbor's current session
  advertises a Graceful Restart capability, including a helper-only one with
  no families, without Restart State. It covers the families this daemon
  advertises in its own GR capability. A family advertised with the
  Forwarding State bit clear (configured kernel installers) is flushed by the
  helper as soon as the session returns (RFC 4724 §4.2), so the window cannot
  keep those routes. Neighbors for which `gr_eor_grace_time` is unset or 0 get
  no such window.
- **What is held.** Only the End-of-RIB marker. Route announcements and
  withdrawals keep flowing, so replayed routes reach the helper fresh and
  always arrive before the released marker. Route refresh responses, operator
  outbound replay (refused while held), resyncs and families that become
  sendable mid-session all respect the hold.
- **Deadline.** One absolute deadline per neighbor, counted from daemon start
  and never later than the [restart window](#planned-restart-window). A reconnect inside the window
  does not restart it. At the deadline End-of-RIB is released, the log records
  `End-of-RIB grace window ended at its deadline`, and
  `bgp_gr_eor_grace_released_total{peer,reason="deadline"}` increments. The
  release is timer-driven: rustbgpd does not know whether replay finished, and
  a route not re-injected by then is removed by the helper at that End-of-RIB.
  When listed controllers have not signaled (below), the release is a WARN
  log whose `awaiting` field names them. Either release log lists the held
  families in `held_families` and, in `pending_families`, those whose
  End-of-RIB did not leave with the release: another hold still keeps it
  (the selection gate, the RT-Constrain membership hold, the EVPN feed), or
  its table is still owed to the neighbor (a resync, or the released table
  of a receiver outside an update group after a selection release). Such an
  End-of-RIB leaves when that hold ends, or follows its table from the
  resync ticks, later still for a neighbor that has stopped reading.
- **Replay-complete signal.** List the controllers in `[global]
  gr_eor_replay_owners`. Each one reads the daemon incarnation
  (`CheckLiveness`) before it replays, re-adds its full desired state, then
  calls [`InjectionService.MarkReplayComplete`](api.md#replay-complete-signal)
  with its name and that incarnation. Once every listed controller has
  signaled, every held End-of-RIB is released at once (a neighbor that
  establishes later gets End-of-RIB right after its initial table) and
  `bgp_gr_eor_grace_released_total{peer,reason="replay_complete"}`
  increments. The signal travels through the RIB queue behind the
  controller's earlier injections, so the replayed routes reach the helper
  first. A signal for an older incarnation is refused, so a replay into a
  previous process never counts. `rustbgpd-gobgp-bridge` signals as
  `gobgp-bridge` after its post-restart reconcile pass finishes without a
  failure.
- **Scope of the guarantee.** The window closes the gap when every listed
  controller signals before the deadline: release then follows the
  controllers' replay, not a timer. The signal proves that each controller
  replayed its own desired state, nothing more; behind the GoBGP bridge
  that is the bans the bridge tracks, not the detector's view. With no
  listed controller, or when one stays silent, release falls back to the
  deadline, which closes the observed gap only when replay completes before
  it.

```toml
[global]
gr_eor_replay_owners = ["gobgp-bridge"]
```

**Choosing the value.** Set the window a few seconds beyond the controller's
measured replay time after a restart. End-of-RIB is per address family, so the
hold also delays cleanup of every other stale route in that family toward that
peer. That includes a ban lifted while rustbgpd was down: the restarted daemon
has no record of it and cannot withdraw it, so the upstream keeps the stale
route until End-of-RIB is released or its own timer expires. A ban that the
controller re-adds and then lifts during the hold is withdrawn at once.
Whether keeping stale routes longer is the right trade during an attack is an
operator decision.

**A helper that flaps during the hold.** The helper keeps the ended
session's routes stale until End-of-RIB. While End-of-RIB toward it is held,
by selection deferral, the wait for returning neighbors or this grace window,
rustbgpd withdraws an RTBH or host route deleted since then, but not one whose
prefix still has another route, local or received from another peer, even if
this peer's export policy denies it. The helper keeps that RTBH until an
ordinary route for the prefix is advertised to it at the same key, or until
End-of-RIB, whichever comes first. An RTBH controller that replaces a
blackhole with an ordinary route at the same prefix should expect the RTBH to
stay while that replacement is export-denied, held by selection deferral or an
ORF gate, or advertised to an Add-Path receiver under a different path ID, and
should keep `gr_eor_grace_time` short. End-of-RIB is released only when every
hold on it has ended, and those three are not the only ones: for a family the
new session negotiated Outbound Route Filtering for, the initial End-of-RIB
also waits up to 60 seconds for the peer to request the table with
ROUTE-REFRESH. The clock starts at session registration for a Graceful Restart
helper that may hold this daemon's routes stale, otherwise at the first hold.
If the request is already queued, the marker still
follows the table. Once released, the marker is still queued behind earlier
updates to the peer. The end of this window is therefore not a withdrawal
deadline, and prompt revocation of such an RTBH is not guaranteed. See
[Known Issues](known-issues.md#open-issues) for the full scope.

**Restart Time and helper limits.** `--check` rejects a window longer than
the effective `gr_restart_time`, because the hold belongs to the restarting
window this daemon advertises. That bound is not sufficient. Once the session
is back, RFC 4724 §4.2 lets the helper limit how long it waits for End-of-RIB
with its own stale-route timer, and the GR capability does not carry that
value (RFC 4724 §3). If the helper's timer runs out first, it removes every
stale route of the family before rustbgpd releases End-of-RIB. FRR 10.7.1's
default `bgp graceful-restart stalepath-time` is 360 seconds, and Junos
documents a `stale-routes-time` default of 300 seconds. Check the upstream's
configuration and leave a margin. `--check` warns above 240 seconds as a
heuristic only; it cannot see the upstream's real limit. The local
`gr_stale_routes_time` is the opposite direction (how long rustbgpd keeps a
restarting peer's routes) and does not bound this window.

This window is independent of RFC 4724 selection deferral (see the
implementation note under [Graceful Restart](#graceful-restart-rfc-4724)).
Deferral holds selection of received candidates and ordinary injected unicast;
local RTBH unicast (`/32`, `/128` or standard BLACKHOLE `65535:666`) and
FlowSpec rules are exempt. The grace window holds only the End-of-RIB
marker. `MarkReplayComplete` and
`gr_eor_replay_owners` release the grace window and never shorten selection
deferral, the wait for returning neighbors or other convergence and refresh
holds. End-of-RIB leaves only when all applicable gates have released.

A reload stores a new `gr_eor_grace_time` for the next planned restart; it
does not change a window already running. `gr_eor_replay_owners` is read once
at startup; a change waits for the next restart.

### Long-Lived Graceful Restart (RFC 9494)

LLGR extends Graceful Restart with a second stale-timer phase. When the GR
timer expires, routes for LLGR-negotiated families are promoted to LLGR-stale
(with the `LLGR_STALE` well-known community added) instead of being purged.
Routes carrying `NO_LLGR` are purged at the GR-to-LLGR transition.

A Restart Time of zero skips the GR phase, even for a family listed in
the GR capability. RFC 9494 §4.2 also treats an unlisted family as having
a Restart Time of zero. If both sides allow a positive Long-Lived Stale
Time for the family, its routes become LLGR-stale on disconnect. Otherwise
they are withdrawn. A reconnect does not extend the LLGR deadline. When the peer
re-establishes, a retained family that its new OPEN no longer lists, or lists
with the forwarding bit clear (in the GR capability for a family still in the GR
phase, in the LLGR capability for a family already LLGR-stale), has its stale
routes removed at once instead of at End-of-RIB.

A non-zero `llgr_stale_time` advertises LLGR for every family this speaker
lists in its own GR capability. It retains every family the peer lists in its
GR capability, and enters the LLGR phase only for families the peer lists in
its LLGR capability with a non-zero Long-Lived Stale Time. A family with a zero
stale time is purged when its GR phase ends, or at session down if the GR
capability does not list it. There is no per-family LLGR switch (see
[RFC notes](rfc-notes.md#rfc-9494-5--per-afisafi-configuration)).

A peer that advertises both GR and LLGR can receive `LLGR_STALE` routes
from other peers for every negotiated family, even with an empty LLGR list.
An LLGR capability without GR is ignored. On reconnect, omitting a family
from the LLGR list or clearing its F bit removes its long-lived stale routes
immediately. Listing it with the F bit and a zero time leaves the original
timer running until End-of-RIB or
expiry. If both times are zero for that family and the session drops again
before End-of-RIB, rustbgpd withdraws all its routes from that peer at once.

If the session drops again before End-of-RIB, a family with a positive
effective stale time keeps the routes that the peer has not sent again. The
first `gr_stale_routes_time` deadline and a running long-lived timer stay as
they are, so repeated drops extend neither. Without LLGR, the second drop
removes those routes unless both sides support Notification GR (RFC 8538).

Promotion also applies to a neighbor that is connected again. If it sends no
End-of-RIB before `gr_stale_routes_time` ends, a family with LLGR does not lose
the routes that the neighbor has not sent again. They become LLGR-stale and
can stay for up to the effective LLGR stale time longer, until End-of-RIB or
that timer removes them. Without LLGR they are removed when
`gr_stale_routes_time` ends.

The effective LLGR stale time is `min(local llgr_stale_time, peer's per-family minimum)`.
If that timer expires during replay, rustbgpd removes every route that the
neighbor has not sent again in the current session, even if an earlier session
that dropped before End-of-RIB did send it. If the startup selection timer has
already synchronized the family for this session, its GR-stale routes stay until
End-of-RIB or `gr_stale_routes_time` instead: RFC 9494 section 4.2 removes them
only during synchronization.
Refreshed routes stay usable, but another reset before the family synchronizes
(End-of-RIB or expiry of the applicable selection deferral timer) withdraws
them immediately instead of starting a new retention period.
If the session drops before synchronization and is still down when the
original timer expires, rustbgpd withdraws all remaining stale routes of
that family, including routes refreshed during the interrupted replay.
Other families keep their own deadlines.

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
graceful_restart = true
llgr_stale_time = 3600    # seconds (0 = disabled, max 16777215)
```

To disable LLGR for a specific peer, set `llgr_stale_time = 0` (the default).

`llgr_stale_time` also decides how long rustbgpd's own stop may last and still
be a planned restart; see [Planned-restart window](#planned-restart-window).

Best-path selection leaves ordinary GR-stale routes at normal rank. A route
this speaker holds LLGR-stale, or any route that carries `LLGR_STALE`, is
least preferred at step 0 (before `LOCAL_PREF`), in every
address family. LLGR-stale routes still participate in best-path selection
until the LLGR timer expires. Two least-preferred routes compare by the
remaining steps. ECMP grouping uses the same rank, so an LLGR-stale route
leaves an equal-cost set that a fresh route keeps.

See [ADR-0024](../adr/0024-graceful-restart.md) for the two-phase timer design.

### Add-Path (RFC 7911)

Add-Path allows accepting and advertising multiple paths per prefix.
A neighbor's `[neighbors.add_path]` table replaces the **whole** group
table. For example, `add_path = { receive = true }` turns off inherited
sending, and `add_path = {}` disables both directions. Remove the table
to inherit again. Changing the effective table on SIGHUP resets a static
session, even for a change to `send_max` alone.

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002

[neighbors.add_path]
receive = true    # accept multiple paths per prefix from this peer
send = true       # advertise multiple paths per prefix to this peer
send_max = 4      # limit to top 4 candidates (omit for unlimited)
receive_max = 3   # advertise and locally cap received paths per prefix
```

| Field      | Type    | Required | Default | Description                                |
|------------|---------|----------|---------|--------------------------------------------|
| `receive`  | bool    | no       | false   | Accept multiple paths per prefix from peer  |
| `send`     | bool    | no       | false   | Advertise multiple paths per prefix to peer |
| `send_max` | u32 | no       | —       | Max paths per prefix. Omit or set to 0 for no local limit. A peer's Paths-Limit still applies |
| `receive_max` | integer | no    | —       | Experimental Paths-Limit preference and local Add-Path receive cap per prefix (unicast, VPN and labeled unicast; 1..=65535); omit or set 0 to advertise nothing and apply the default local cap of 1024 |

When `receive` is true, the Add-Path capability (code 69) is advertised in
OPEN with `Receive` mode. When `send` is true, `Send` mode is advertised.
If both are enabled, `Both` is advertised.

`receive_max` enables the experimental Paths-Limit capability (code 76,
draft-ietf-idr-addpath-paths-limit-01). rustbgpd advertises the value only
for families where Add-Path receive is enabled. A remote Paths-Limit tuple caps
the corresponding outbound Add-Path family at the smaller of `send_max` and
the peer's value; it does not affect other families. Each cap applies from
the session's first table, before that family's initial End-of-RIB. Every
family Add-Path receive is advertised for (IPv4/IPv6 unicast, VPNv4/VPNv6
and IPv4/IPv6 labeled unicast) also gets `receive_max` applied locally to the path IDs
retained per prefix (per RD + prefix for VPN). Accepted IDs count; for
unicast, rejected IDs also count when `max_prefixes_received_ipv4_unicast` or
`max_prefixes_received_ipv6_unicast` enables received identity tracking for
that family. A replacement of an existing ID needs no new slot, and a
withdrawal releases one.

These receive counters belong to the current session. With LLGR enabled,
stale IDs from earlier sessions can remain alongside newly received IDs,
so the retained RIB can exceed this per-session cap. Repeated reconnects do
not restart the original LLGR stale deadline; End-of-RIB or that deadline
removes unrefreshed stale paths. The RIB uses logarithmic per-key indexes
for these accumulated IDs, but does not impose an additional retained-path
memory cap. Account for this retention when enabling LLGR on Add-Path peers.

If a peer reannounces a stale path during GR or LLGR and a path or prefix
limit blocks it, rustbgpd withdraws that exact stale path before End-of-RIB.
Other path IDs for the prefix are unaffected.

Past the cap, `max_prefix_action = "block"` withholds a net-new ID and
counts it as `"block"`. `"shutdown"` sends Cease/1, latches the peer and
counts the attempt as `"shutdown"`, at any `receive_max` you set above 0.
`"warning"` admits the ID and counts it as a warning, but only below a hard
ceiling of
`max(receive_max, 1024)` path IDs per prefix: at the ceiling the excess is
withheld and counted as `"block"`. So `"warning"` warns only for IDs between
`receive_max` and 1024; with `receive_max` of 1024 or more it blocks at the
cap and never warns. An operator-set `receive_max = 65535` admits up to
65,535 paths per prefix.

Changing the action to `"shutdown"` also covers paths from before: the session
closes if a prefix has more path IDs than `receive_max`, or if
[`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy) keeps one that
`"block"` withheld. If kept routes are being evaluated again, that finishes
first. An open route refresh does not delay it, and accepted paths that the peer
has yet to send again count. A path that `"block"` withheld counts in an open
refresh once the peer sends it again.

If the same or a later edit changes the import policy and the peer has to send
its routes again, the new policy may refuse some of them. A path that `"block"`
withheld and `retain_pre_policy` keeps is evaluated with the new policy first,
and closes the session if its prefix still has no room. For paths that
`"warning"` let in, the session closes only when the peer announces a further
path ID over the cap. With a received-prefix limit, refused paths count too, so
a new policy does not delay the close.

Selection cost per UPDATE. Each UPDATE that touches an Add-Path key
re-selects that key, and the RIB actor handles one message at a time. Figures
come from the `addpath_selection_rescan` bench target (see
[benchmarks](../benchmarks.md)); they show shape, not capacity. Each was taken
on a lab host with no receivers registered, in the `ci` profile rather than the
LTO release build:

- One UPDATE carrying as many NLRI as fit in 4,096 bytes, every key holding the
  default 1,024 paths, with the best path withdrawn or made worse (after the
  VPN and labeled slab storage change): VPN 5.1 ms, labeled 9.0 ms. With an
  interleaved fill: VPN 6.8 ms, labeled 17.4 ms. Unicast (unchanged code):
  about 11 ms, or about 36 ms interleaved.
- The same UPDATE changing only non-best paths (after the slab change): VPN
  announce about 0.10 ms (unchanged by the slab change), VPN withdraw 0.058 ms,
  labeled announce 0.15 ms, labeled withdraw 0.090 ms. One key at 65,536 stored
  paths costs about 0.0005 ms for a non-best change.
- Before the VPN and labeled slab change, one key and one UPDATE that withdraws
  or worsens the best path: VPN 0.031 ms at 1,024 stored paths and 2.80 ms at
  65,536; labeled 0.024 and 2.45 ms; unicast 0.014 and 0.78 ms. The slab change
  brought VPN and labeled to 0.35 to 0.75 times these; the post-change
  absolutes were not recorded.
- LLGR cycling with 1,024 fresh path IDs per cycle, then a one-path UPDATE, at
  64 cycles (65,536 stored): VPN 2.87 ms, labeled 2.50 ms, unicast 0.77 ms.

A peer can send UPDATEs of the first kind back to back, so unicast
best-affecting and interleaved labeled UPDATEs are the largest stalls at the
default cap. Raising `receive_max` or enabling LLGR on an Add-Path peer grows
the stored paths per key, and these costs with them.

Without `receive_max` (or with 0), rustbgpd advertises no Paths-Limit
capability but still caps each prefix at 1024 retained path IDs, and past
that default it always withholds the excess as `"block"` does, whatever
`max_prefix_action` says, so the session stays up. Set `receive_max`
explicitly for a peer that legitimately sends more paths per prefix. Changing
`receive_max` rebuilds the session to renegotiate OPEN; the replacement starts
with fresh accounting. Zero tuples and tuples without matching Add-Path negotiation are
ignored. The draft is still work in progress in the IETF IDR working group, so
confirm that the peer supports it before you use it. rustbgpd doesn't send the
draft's new Cease subcode, which has no assigned value yet. `rbgp neighbor <address>` reports configured,
advertised, received, and effective values per family in stable numeric
AFI/SAFI order. Effective send renders as `inactive`, `unlimited`, or a finite
cap. JSON pairs `effective_send_active` with optional `effective_send_limit`;
protobuf uses the same encoding: absent is inactive, present zero is active and
unlimited, and present non-zero is active with that finite limit.

**Multi-path send (route server mode):** When `send = true`, the RIB
distributes multiple candidate paths per prefix to this peer, sorted by
best-path preference. Rank picks which `send_max` paths are sent. Split
horizon, iBGP suppression and export policy apply to each candidate.
Local paths match by injection path ID and received paths by source peer
and inbound path ID. A rank swap or a sibling's withdrawal alone does not
renumber surviving paths.

A send ID identifies neither rank nor a permanent source. A replacement
can reuse an ID freed in the same pass before a lower ID left vacant
earlier. To keep discard coverage continuous, a new BLACKHOLE path takes
a departing BLACKHOLE ID in preference to its own ordinary ID. A path
that loses its BLACKHOLE tag may therefore change IDs too.

Both IPv4 and IPv6 unicast are supported. See [ADR-0033](../adr/0033-add-path.md).

### Transparent Route Server Mode

For IX route-server clients, you can make eBGP export transparent by setting
`route_server_client = true` on the neighbor:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true
```

When enabled:

- outbound **unicast** advertisements to that peer preserve the original next
  hop by default
- outbound **unicast** advertisements skip the automatic local-AS prepend
  normally applied on eBGP export
- outbound **FlowSpec** advertisements skip the automatic local-AS prepend
- explicit export-policy next-hop rewrites (`set_next_hop`) still win for
  unicast
- `LOCAL_PREF` is still stripped, because the peer is still eBGP

This applies to:

- classic IPv4 unicast (`NEXT_HOP`)
- IPv4 unicast over IPv6 next hop (RFC 8950)
- IPv6 unicast (`MP_REACH_NLRI`)
- IPv4 and IPv6 FlowSpec export (`AS_PATH` transparency only; FlowSpec has no
  wire-level `NEXT_HOP`)

The automatic local-AS prepend is also skipped for VPN, labeled unicast,
EVPN, BGP-LS and RT-Constrain. Explicit export-policy prepends still apply.

Route-server transparency also preserves transitive and non-transitive
Extended Communities as required by RFC 7947 §2.2.4. On ordinary eBGP
sessions, non-transitive Extended Communities are removed after export policy
and before UPDATE encoding. This prevents attributes such as RFC 8097 origin
validation state and non-transitive RFC 10005 Link Bandwidth from crossing an
AS boundary by default. To preserve them toward one ordinary eBGP neighbor,
opt in explicitly:

```toml
[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
send_non_transitive_extended_communities = true
```

The knob inherits from `[peer_groups.<name>]`, and a neighbor-level value wins.
It has no effect on iBGP or `route_server_client` sessions because those paths
always preserve the attributes. Filtering retains the original normal or
Partial attribute form when any transitive values remain and removes the
attribute when none remain.

Transparent export does not by itself verify that an inbound unicast next hop
belongs to the advertising route-server client — a next-hop rewrite alone is
not ownership validation. Enable the ownership gate below where members must
not announce third-party next hops.

`route_server_client` is only valid for eBGP neighbors. Config validation
rejects it on iBGP peers.

#### NEXT_HOP ownership enforcement (`next_hop_ownership`, ADR-0107)

RFC 7948 §4.8 describes next-hop hijacking on a shared IXP fabric: a member
announces a route whose `NEXT_HOP` points at another member, blackholing or
intercepting that traffic through the transparent route server. The opt-in
strict-peer mode closes this:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
route_server_client = true
next_hop_ownership = "strict_peer"
```

With `"strict_peer"` set, an inbound unicast announcement is accepted only
when its decoded wire next hop is the advertising session's own address. The
check runs **before** import policy, on the immutable wire value — a policy
rewrite can never launder an unauthorized next hop — and it is fail-closed:

- classic IPv4 `NEXT_HOP`, IPv6 global, and RFC 8950 IPv4-over-IPv6 forms
  must equal the session address exactly;
- address-family differences are literal mismatches: for example, an IPv6
  `MP_REACH_NLRI` next hop on an IPv4 session is always foreign. Use same-AF
  sessions when applying `strict_peer` to both IPv4 and IPv6 unicast;
- a global next hop with a link-local companion, which BIRD and FRR send on a
  shared IPv6 LAN (RFC 2545 §3), is judged by the global address alone. An
  accepted route keeps only that address: the companion is removed before
  import policy and is not stored or sent to other members, whether or not it
  belongs to the member. RFC 8950 IPv4 routes follow the same rule;
- on an IPv6 link-local session (`interface` set), a global + link-local pair
  is rejected as `unverified_link_local_companion`: the companion could be
  forwarded on that interface and cannot be verified. The reason occurs only
  on such sessions;
- a link-local next hop is only accepted from a scoped link-local session
  with that exact address (`fe80::/10` is an identity only together with an
  interface scope);
- an RFC 7999 BLACKHOLE community is not an ownership bypass.

One ownership violation rejects **all eligible unicast announcements in
that UPDATE**, even if the classic IPv4 and MP_REACH next hops differ and
one passes the check.
Rejected announcements are dropped treat-as-withdraw style: a rejection that
replaces a previously accepted route withdraws exactly that prior
`(prefix, path_id)` identity; a first-seen rejection emits no withdrawal.
Withdrawals of other routes in the same UPDATE still apply. A rejecting UPDATE
logs at `warn` with the peer, the rejected prefixes, the offending next-hop
tuple, and a stable `reason` token (`foreign_next_hop`,
`unverified_link_local_companion`, or `unscoped_link_local`). Each reason
 logs only its 1st, 2nd, 4th, 8th, ... rejecting UPDATE per connection, and
 the line's `warning_updates` field gives that count; a reconnect starts the
 schedule again. `rbgp rib received <peer> --rejected` lists the retained
 rejected prefixes, including those from unlogged UPDATEs. Every rejected
 announcement also increments `bgp_next_hop_ownership_blocked_total{peer,reason}`
 without WARN gating; see
 [key metrics](operations.md#key-metrics-to-watch).

`next_hop_ownership` requires `route_server_client = true` and inherits from
the peer-group. Ownership is off only if neither level sets it.
The broader `same_as` / `explicit_authorized` relationships RFC 7948
permits are deferred — see
[ADR-0107](../adr/0107-route-server-next-hop-ownership.md). Note that a member
legitimately using a different connection in the same AS as its next hop
will be rejected by the strict pilot; leave the knob unset on both the
member and its group.

#### Per-client best-path (RFC 7947 §2.3.2 path-hiding mitigation)

A route server applies each member's export policy to the single Loc-RIB
best path: when that best is denied toward a member, the member sees
*nothing* for the prefix even though a policy-permitted alternative exists
(RFC 7947 §2.3 "path hiding"). rustbgpd offers both mitigations the RFC
names:

- **Add-Path to clients** (preferred where the client supports Add-Path
  receive): the server sends multiple paths and the client picks after
  its own filters. This is what `examples/route-server/config.toml` uses.
- **`per_client_best = true`** (the BIRD-`secondary` equivalent) for
  clients without Add-Path: the server walks its candidate paths in
  best-path order and advertises the first one the member's export
  policy and OTC egress rule permit, using ordinary single-path encoding.
  For a local `peer`, `customer` or `rs-client` role, a candidate already
  carrying OTC is skipped. A clean alternate sent to a Peer receives the
  local ASN in OTC on export. If the last eligible candidate disappears,
  the server withdraws its prior advertisement. This applies to IPv4 and
  IPv6 unicast only. In every other family, FlowSpec included, a member whose
  policy denies the best route gets none.

```toml
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
route_server_client = true
per_client_best = true       # this member cannot do Add-Path receive
```

Precedence: if the session negotiates Add-Path send for a family, that
family uses Add-Path and `per_client_best` is ignored for it — the
negotiated capability outranks the fallback (this is not an error).

Notes:

- Requires `route_server_client = true` (and therefore eBGP); validation
  rejects it otherwise. It is mutually exclusive with `orr_vantage` by
  construction (ORR requires an iBGP route-reflector client).
- Per-client-best peers with shareable export chains and unicast-only
  sessions can join update groups (ADR-0126): the candidate walk runs once
  per group — the first permitted candidate is the shared winner, and
  the member sourcing it receives the staged runner-up instead — so
  the mitigation costs one extra export evaluation per overlapped
  changed prefix, not O(members). `rbgp neighbor <peer>` reports
  `group:N` for such members; `bgp_update_group_runner_up_entries`
  tracks the staged runner-up lane (grows with announcement overlap,
  never with member count). A peer-context export chain keeps the peer
  on the per-peer path, as does negotiating VPNv4/VPNv6 or RT-Constrain.
  `rbgp neighbor <peer>` shows the first applicable
  [fallback reason](#update-groups-automatic): `policy_peer_context`
  takes precedence over `per_client_best`.

#### RFC 8097 Origin Validation State communities (`accept_origin_validation_state`)

RFC 8097 defines the non-transitive Origin Validation State Extended
Community as type `0x43`, subtype `0x00`, with the state in the last octet:
`0` valid, `1` not found, or `2` invalid. RFC 8097 §2 requires an eBGP speaker
to remove the community from routes it did not validate itself. rustbgpd
therefore strips Origin Validation State Extended Communities by default on
ordinary eBGP sessions, before import policy and Adj-RIB-In. It keeps other
extended communities in the same attribute. Route-server clients are exempt.

Set `accept_origin_validation_state = true` when the external peer is an
adjacent AS under common administration whose validation state policy should
inspect. It is accepted on any neighbor or peer-group and inherits like other
posture knobs. iBGP peers always keep the community (RFC 8097 §2 does not ask
an iBGP speaker to strip it). From iBGP and accepted eBGP peers rustbgpd keeps
only the community with the greatest state, and discards and logs a state above
`2`. Route-server clients keep all of them unmodified regardless of the
setting so members can evaluate them themselves. The same
treatment applies to the Partial-flavored Extended Communities attribute; when
every community in an attribute is removed, the attribute is omitted.

`rbgp neighbor <address>` reports the resolved value in the Effective
Posture block, and `NeighborState.effective_posture` exposes it to API
clients.

#### Keep pre-policy routes (`retain_pre_policy`)

```toml
[[neighbors]]
address = "192.0.2.1"
remote_asn = 64501
retain_pre_policy = true
max_prefixes_received_ipv4_unicast = 200000
max_prefixes_received_ipv6_unicast = 50000
```

With `retain_pre_policy = true` the session keeps every IPv4 and IPv6 unicast
route given to import policy, whether policy accepted it or not. It is off by
default and inherits from the peer group. While a family's kept routes are
complete:

- A change of import policy or of a dataset it matches on runs over the kept
  routes without a ROUTE-REFRESH for that family. You can change import policy
  on a connected peer without Route Refresh if every negotiated family is
  IPv4 or IPv6 unicast and the daemon can replay each one.
- For RPKI or ASPA changes the daemon rechecks each complete unicast family
  locally, even with `local_revalidation` off. If a negotiated unicast family
  lacks input needed for validation, it asks a peer with Route Refresh to
  resend that family and the received families that are never kept, such as
  VPN. The exceptions below explain which partial stores still suffice.
- `rbgp rib received PEER --pre-policy` lists what the peer sends.
- `rbgp policy compare --direction import` compares a candidate import policy
  with the installed one before it is applied.

The work is done in batches between the session's other work, and the new
policy reaches the last route when they are done. `rbgp neighbor PEER
refresh-in` still asks the peer. Other received families need Route Refresh.
rustbgpd never requests the origination-only VPN FlowSpec families.

**When the kept routes are complete.** A family that is not complete is never
used in place of the peer: a policy change asks for a route refresh as it does
without the setting, and a peer that cannot do one refuses the change. There
are three exceptions:

- A family that lacks only routes a received-prefix limit withheld. All its
  accepted routes are kept, so changes of RPKI or ASPA data still run over
  them, and so do policy and dataset changes for a peer without Route Refresh.
  The withheld routes stay missing, whatever the new policy says about them,
  and the family stays incomplete. Raise the limit; each route comes back when
  the peer announces it again, all of them at the latest after a session reset.
- The setting turned on for a connected peer that
  [`[rpki] local_revalidation`](#local-re-evaluation-rfc-9324) already covers.
  Changes of RPKI or ASPA data still run over what that setting kept. Policy
  and dataset changes wait until the family is complete.
- A peer that came back by graceful restart and has yet to send its
  End-of-RIB. The daemon also holds routes from before the restart, which a new
  import policy cannot run over. Changes of a dataset or of RPKI or ASPA data
  run at once over the routes the peer has sent since. If it was already asked
  to send its routes again for a new policy, it is asked for a dataset change
  too, but not for a change of RPKI or ASPA data. The older routes stay as they
  are until End-of-RIB or the restart timer.
  A new import policy for a peer without Route Refresh is refused until that
  End-of-RIB. The message says to wait for it and try again. If the peer never
  sends one, disable the neighbor, apply the change and enable it.

| Situation | Complete again |
|---|---|
| The setting is on when the session starts | From the start |
| The same, and the peer came back by graceful restart | When its End-of-RIB for the family arrives |
| Turned on for a connected peer with enhanced route refresh (RFC 7313) | When the route refresh that the daemon requests by itself has ended |
| Turned on for a connected peer without it | After the session resets |
| The peer's own refresh is running | When it ends |
| A received-prefix limit withheld a route | After a later refresh in which nothing is withheld, or a session reset |
| The peer sent more routes than are kept | The same |

`rbgp rib received PEER --pre-policy` shows the state of each family with the
reason and the command that completes it; see the
[list of reasons](api.md#list-a-peers-pre-policy-routes).

**Prefix limits.** Under `max_prefix_action = "block"`, a route that import
policy accepts but an accepted-prefix limit (`max_prefixes_ipv4_unicast`,
`max_prefixes_ipv6_unicast`) withholds is kept like a rejected one, and its
family stays complete. When a prefix leaves or the limit goes up, the session
evaluates as many withheld prefixes again as there is room for, without asking
the peer. A path beyond `add_path.receive_max` is kept in the same way, and
evaluated again when its prefix has room. The received-prefix limit bounds the
kept routes too, so a new route it withholds is not kept. With that limit,
rejected paths also count toward `receive_max`, and a new path beyond it is not
kept either. Routes kept from before the limit was added or lowered stay, also
if they are more than it allows. They count as received, and new prefixes are
withheld until the count is below the limit. If a prefix has more kept paths
than `receive_max` then, that many of them can be accepted, and it gets no new
path until enough have left. A reload that adds such a limit and is rolled back
therefore loses none of them, only routes the peer sent for the first time in
between. With `"shutdown"`, adding a received-prefix limit below the count
closes the session at the change, with or without Route Refresh. So does a
prefix with more kept paths than `receive_max`. An import policy changed by the
same edit does not help, as refused paths count too.

Under `"shutdown"`, a route the new policy or data will reject can still be
accepted when one it allows arrives. Until every kept route has been evaluated
again, the accepted-prefix limits therefore allow for the routes accepted when
the change came, on top of the limit. In that time a route over the limit can
get in; if the count is still above the limit at the end, the session closes.
Without a received-prefix limit, paths
beyond `add_path.receive_max` wait until then too. More changes in that time
can raise the allowance, but it ends five minutes after it began at the latest,
or up to five seconds later if input is waiting for the RIB at that moment.
Then the limits apply as configured, and an evaluation that is not done by then
gets no more time. Only a path that was already waiting beyond
`add_path.receive_max` is judged when that evaluation is done: it is not
accepted, and its prefix may still get room. Before the session closes over an
accepted-prefix limit, it also makes sure that every kept route has been
evaluated with the current RPKI, ASPA and dataset contents. The received-prefix
limit gets no allowance.

The allowance covers only routes that are evaluated from what the session keeps.
When the daemon asks the peer for its routes instead, for example because a
family is not complete, they arrive in the peer's order and count toward the
limits as always. A change that swaps which of them are accepted can then close
a session that is close to its limit. An RPKI or ASPA change does not, also
before the peer has answered for an earlier change, nor does a dataset that
changes while kept routes are still being evaluated, as long as nothing is
missing from what the session keeps: it then evaluates that as well, if an
accepted-prefix limit or `add_path.receive_max` can close it. If routes are
missing, it does so when the refresh that brings them ends. If a policy change
also lowered a limit, the routes already above it have five minutes to go. If it
came while kept routes were still being evaluated, the routes above a limit have
what is left of the five minutes. If some are still above the limit when the
peer is done, the session closes at the end of that time, not at once.
The allowance does not wait for a peer that was asked, whether or not it
answers.

**Memory.** A kept route costs about 210 bytes besides its attributes, which
the session keeps once per distinct set; 1.2 million routes from one peer added
about 240 MiB in a test. Re-evaluating them makes no further copy. Rejected and
withheld routes count like accepted ones. A family keeps at most as many routes
as its received-prefix limit, or 2,097,152 without one (about 420 MiB). With
Add-Path receive the bound counts paths: it is the received-prefix limit times
`add_path.receive_max`, or without a `receive_max` the larger of the
received-prefix limit and 2,097,152. Routes kept from before that limit was
added or lowered can be more; they stay. Under `max_prefix_action = "block"` the
limits withhold new routes beyond the bound; only a family with 2,097,152 kept
routes or more can still exceed it. Otherwise a new route above the bound drops
all kept routes of the family, a warning is logged and the session goes on
without them.
If a re-evaluation of them had not finished, the daemon requests a route
refresh instead, and resets the session of a peer that cannot do one: its
remaining routes would otherwise stay as the previous policy left them.
`bgp_import_retained_routes{peer}` counts live routes and is absent while the
setting is off. After an enhanced refresh, expired routes can still occupy
memory until the session frees them in batches. Including those routes, a
family can hold up to twice its peak live route count.

Turning the setting on or off by reload does not reset the session, except that
an interface-only neighbor starts a new one. Turning it off frees the kept routes,
after any re-evaluation still under way. This is the
last change the reload makes to the neighbors: if an earlier one fails and the
reload is rolled back, the kept routes stay as they were. With
`[rpki] local_revalidation` the session goes on keeping what
[that setting](#local-re-evaluation-rfc-9324) needs.

In that case, turning `retain_pre_policy` off checks every kept route once in a
single session turn.

#### RFC 1997 `NO_EXPORT` egress enforcement (`interpret_rfc1997`)

Routes received carrying `NO_EXPORT` (0xFFFFFF01) or `NO_EXPORT_SUBCONFED`
(0xFFFFFF03) are suppressed at export staging toward eBGP neighbors whose
`interpret_rfc1997` is on. The default is derived: `true` for plain eBGP
and iBGP neighbors, `false` for route-server clients (transparent
pass-through, matching common IXP route-server practice — arouteserver and
IXP Manager deployments expect members, not the server, to enforce the
community). Set the knob explicitly on a neighbor or peer-group to
override either default.

The check applies to the route as received: export policy that *adds*
`NO_EXPORT` still delivers the route (attaching the community for the
receiver to honor is the standard route-server action idiom), and export
policy that *removes* it cannot bypass the suppression. iBGP neighbors
are never suppressed — RFC 1997 permits intra-AS advertisement. The
export-explain ladder reports the suppression on the `no_export` gate
rung.

`NO_ADVERTISE` (0xFFFFFF02) keeps a route from every neighbor, with one
exception. When `interpret_rfc1997` is off on a route-server client, it also
receives routes that another route-server client sent with `NO_ADVERTISE`, and
the community stays on them. The route is still withheld, on the
`no_advertise` rung, when:

- `interpret_rfc1997` is on for the receiving client, or the receiver is not a
  route-server client, whatever its setting;
- the route came from a neighbor that is not a route-server client, or was
  injected locally;
- import or export policy, or [`honor_blackhole`](#honor_blackhole--rfc-7999-receiver-scoping),
  adds `NO_ADVERTISE`, even if the route already carried it.

This includes blackhole requests. With `honor_blackhole` off (its default), a
route that one client sends with `BLACKHOLE` and `NO_ADVERTISE`, and that import
policy accepts, reaches the other clients. To stop it, set
`interpret_rfc1997 = true` on the receiving clients or deny such routes in
their export policy. `honor_blackhole = true` withholds every blackhole
request.

#### Route-server control communities (RFC 7947 §2.3.2 / RFC 8195, `rs_control_communities`)

A member steers per-target redistribution with communities keyed on the
*target* peer's ASN: `0:PEER` / `RS:0:PEER` (do not announce to `PEER`),
`0:RS` / `RS:0:0` (announce to no one) overridable per target by
`RS:PEER` / `RS:1:PEER`, and `RS:101|102|103:PEER` (prepend the
announcing member's leftmost ASN 1–3× toward `PEER`; `RS:10x:0` = every
target). Here `RS` (the route server's ASN) is always `[global].asn`,
including toward a client that uses `local_asn`. Standard and RFC 8195 large forms compose. Use large communities
when the ASNs do not fit the 16-bit fields of standard communities.

Control prepends copy the leftmost ASN **before export policy** and go
to the left of any explicit policy prepend. The "announcing client" ASN
copied here is the first AS of the stored `AS_PATH` (so a route learned
from a non-RS session with `local_asn_mode = "prepend-both"` carries that
session's `local_asn` as its leftmost AS). For an incoming `65010 64510`,
one policy prepend of `64496` and `RS:102:65001` produce
`65010 65010 64496 65010 64510` toward AS 65001.

Enforcement is gated per session by `rs_control_communities` — default
`true` when `route_server_client = true` (the standard IXP posture),
`false` otherwise, inheritable from the peer-group. It is evaluated
pre-policy on the source route, like the RFC 1997 gates, and covers the
unicast export shapes: single-best, Add-Path, and per-client-best.
Add-Path and per-client-best remove suppressed candidates before ranking.
With single-best ORR, the gate applies to the vantage winner: suppression
withdraws the prefix rather than selecting a runner-up. On export to an
enabled session, rustbgpd removes **all** standard communities administered
by `0` or the route server's ASN (except the `0xFFFF` well-known space)
and all large `RS:0:*`, `RS:1:*` and `RS:101:*` through `RS:103:*`
communities. This includes tags for other targets and tags added by export
policy. Sessions explicitly set off keep RFC 7947 §2.2
byte-level transparency. Enabled sessions can still share an update-group.
On an incremental update, adding or removing one control tag can make the
server copy and encode even the untagged announcements in that batch for
each enabled member. See the
[route-server cookbook](../cookbook/route-server.md#member-set-control-communities).
Suppression shows up on the `rs_control` export-explain rung.

Full community matrix and evaluation ladder:
[the route-server cookbook](../cookbook/route-server.md) and
[rfc-notes.md](rfc-notes.md#rfc-7947-232--rfc-8195--route-server-control-communities).

To audit the result after neighbor, peer-group, and derived defaults are
resolved, use `rbgp neighbor <address>`. Its Effective Posture block reports
`next_hop_ownership`, `interpret_rfc1997`, `accept_origin_validation_state`,
`rs_control_communities`, and
`orr_vantage` from the running peer. `rbgp --json neighbor <address>` exposes
the same values under `effective_posture`; an absent object means the daemon is
too old to expose this view, not that the features are disabled. Static and
accepted dynamic peers use the same projection.

### Receive-side Prefix ORF (RFC 5291/5292)

Set `prefix_orf_receive = true` on a neighbor or peer group to advertise that
rustbgpd can receive Address-Prefix ORF entries for IPv4 and IPv6 unicast.
Changing this setting resets a static session on SIGHUP. When negotiated,
rustbgpd applies the peer-pushed prefix filter before export policy for that
peer. This is route-server oriented: a client can suppress routes it does not
want to receive without the server pre-configuring a dedicated export policy for
that client.

For an ORF-negotiated family, rustbgpd gates the initial table dump until the
peer sends its first ROUTE-REFRESH for that family, then floods the filtered
view. A filter received while the session is waiting for its outbound sender
applies to that first advertisement. ORF entries follow prefix-list semantics.
The first matching entry in sequence order wins. A non-empty list denies a
prefix with no match. An empty or removed list permits all prefixes.
Valid `DEFER` updates install the filter at once and hold back only the full
resend. A decoded entry with invalid length bounds clears the list and
forces a resync even with `DEFER`. An entry that cannot be decoded in an
otherwise well-framed group (for example, action `0xC0`) instead acts as
`REMOVE-ALL`: it clears the list but respects `DEFER`.
Route changes in the meantime use the new filter: for
single-best receivers when the best path changes, and for Add-Path,
per-client-best, and resolved-ORR receivers on any candidate update of the
prefix. As receiver, rustbgpd re-evaluates the remaining prefixes when an
`IMMEDIATE` ORF message or a plain `ROUTE-REFRESH` arrives (RFC 5291 section 6).

Each peer and AFI/SAFI can retain at most **4,096 Address-Prefix ORF entries**,
including entries accumulated across `DEFER` updates. Replacing an existing
sequence does not consume another entry. If any `ADD` would exceed the cap,
the entire Address-Prefix ORF group is rejected and its previously installed
filter stays unchanged, including any removals or replacements earlier in
that group. The session stays up. A message whose every group is rejected
sends nothing, so a family still waiting for its first ROUTE-REFRESH keeps
waiting. A subsequent `REMOVE-ALL` or
`REMOVE` can free capacity. Overflow emits a warning and increments
`bgp_orf_capacity_rejections_total{peer,family}` (`ipv4_unicast` or
`ipv6_unicast`). This capacity rule is separate from malformed-entry handling,
which still resets the list under RFC 5291 §6.

rustbgpd implements the receive side only: it does not send ORF entries to its
own upstreams. Entry Action codes follow RFC 5291 §4 (`0x00` `ADD`, `0x40`
`REMOVE`, `0x80` `REMOVE-ALL`; `0xC0` is unassigned and triggers an RFC 5291 §6
reset). Released FRR versions up to 10.7.1 send only `ADD` (`0x00`/`0x20`) and
a one-byte `0xC0` `REMOVE-ALL` (never single-entry `0x80` `REMOVE`), so they
keep working unchanged: `DEFER` + `0xC0` followed by `IMMEDIATE` + `ADD`
replaces the filter in one resync, and `IMMEDIATE` + `0xC0` clears it to
permit-all. The setting is inherited through peer groups and is off by default.

### BGP Roles and Only-to-Customer (RFC 9234)

An eBGP neighbor can advertise a local BGP Role and apply the RFC 9234
Only-to-Customer (OTC) route-leak procedures for IPv4/IPv6 unicast.
For a dynamic range, set `role` on its peer group. For a static neighbor:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
role = "provider"
strict_role = true
```

Valid role values are `"provider"`, `"route_server"`, `"route_server_client"`,
`"customer"`, and `"peer"`. The short aliases `"rs"` and `"rs-client"` are also
accepted, and the published JSON Schema lists both spellings; the daemon writes
the snake_case names when it saves a config. The gRPC API and `rbgp` output
report the role as `"route_server"` / `"route_server_client"`. When `role` is configured, rustbgpd
advertises the BGP Role capability and applies OTC rules based on the local
role even if the peer does not advertise a Role. `strict_role = true` changes that compatibility behavior:
the peer must advertise a compatible Role or the OPEN is rejected with Role
Mismatch (NOTIFICATION 2/11). With a local `role` configured, an incompatible
role, an unassigned value (5-255) or a wrong length is rejected with 2/11
even when `strict_role` is false. Without a local role, a single such
capability does not cause rejection. Conflicting Role capabilities are
rejected even without a local role.

With `role = "route_server_client"` (or `"rs-client"`), rustbgpd rejects
IPv4 and IPv6 unicast routes whose OTC differs from the route server's
session ASN. The first AS in the path can be a member's ASN. If OTC is
missing, rustbgpd adds the server's ASN. This check follows the
[RS-client draft](https://datatracker.ietf.org/doc/html/draft-ietf-idr-otc-rs-verification-02#section-3).
The separate `route_server_client = true` switch configures the server
side and does not enable this check.

OTC handling is scoped to unicast. FlowSpec and EVPN route attributes are not
modified by the v1 implementation. Accepted OTC attributes are preserved;
rustbgpd only adds OTC when RFC 9234 requires it and the attribute is absent.
Malformed OTC with reachable unicast announcements is handled as
treat-as-withdraw: carried routes are removed, withdrawals in the same UPDATE
still apply, and the BGP session stays up. With no reachable NLRI, RFC 7606
§5.2 requires a session reset rather than a vacuous treat-as-withdraw.
`rbgp neighbor <addr>` and `NeighborService.GetNeighborState` report the
configured local role, any remote role advertised in OPEN, whether the role was
mutually negotiated, and the running `otc_routes_blocked` count.

`role` is eBGP-only and `strict_role` requires `role`. Config reload applies a
role change by reconfiguring the affected peer session; dynamic in-place role
flips without a session restart are deferred in ADR-0071.

### Private AS Removal

Strip private ASNs (64512–65534, 4200000000–4294967294) from AS_PATH
before eBGP advertisement:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
remove_private_as = "all"
```

Three modes are available:

- **`"remove"`** — remove private ASNs only if *every* ASN in the path is private
- **`"all"`** — unconditionally remove all private ASNs from every segment; drop empty segments
- **`"replace"`** — replace each private ASN with the local ASN

`remove_private_as` is only valid for eBGP neighbors. Config validation
rejects it on iBGP peers. Route server client peers skip private AS
removal and the automatic local-AS prepend, but not explicit policy prepends.

See [ADR-0045](../adr/0045-private-as-removal.md).

### FlowSpec (RFC 8955)

An `AddFlowSpec` success confirms local intent, not selection, delivery or
filter installation. The advertised view shows outbound admission. Verify
enforcement on the receiving router. Keep the desired rules in the controller
and reconcile them after a daemon restart: local injections do not survive it.
See the [v1 contract](v1-stable-contract.md) for the controller boundary.

FlowSpec distributes traffic filtering rules via BGP. Enable it by adding
FlowSpec families to the `families` list:

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
families = ["ipv4_unicast", "ipv6_unicast", "ipv4_flowspec", "ipv6_flowspec"]
local_ipv6_nexthop = "2001:db8::1"  # IPv6 unicast export over IPv4
```

FlowSpec rules have no next-hop on export (NH length = 0 in MP_REACH_NLRI).
On receipt, rustbgpd ignores any next-hop field that fits inside the
attribute (RFC 8955 §4, erratum 7654). The older "redirect to next hop"
draft carries its address in this field, so rustbgpd does not retain it.
Traffic actions (rate-limit, redirect, DSCP mark) are
encoded as extended communities per RFC 8955 section 7.

FlowSpec routes are injected and queried via the gRPC API:

- `InjectionService/AddFlowSpec` — inject a FlowSpec rule with match components and actions
- `InjectionService/DeleteFlowSpec` — withdraw a FlowSpec rule
- `RibService/ListFlowSpecRoutes` — query the FlowSpec Loc-RIB

FlowSpec routes pass through the same policy engine as unicast routes:
import/export policy, iBGP split-horizon, and route reflector rules all
apply. See [ADR-0035](../adr/0035-flowspec.md).

#### Limits and memory growth

There is no outbound FlowSpec rule count limit. If your upstream sets a
maximum, enforce it in the controller. The `max_prefixes_out_*` limits cover
unicast only. Check exports with `rbgp flowspec advertised PEER -a ipv4_flowspec`
or use `-a ipv6_flowspec`.

Received FlowSpec rules are unbounded unless the neighbor configures an
enforcing limit with `max_prefixes_ipv4_flowspec`, `max_prefixes_ipv6_flowspec`,
or the aggregate `max_prefixes`; set them for a FlowSpec peer that is not fully
trusted. Whether a limit actually bounds received rules depends on
`max_prefix_action`:

- `"shutdown"` (default) enforces both per-family and aggregate limits by
  tearing down the session when exceeded (with optional timed restart when
  `max_prefix_restart_seconds` is set).
- `"block"` enforces per-family limits only (configuration validation rejects
  combining `"block"` with the aggregate `max_prefixes`) by withholding net-new
  rules above the limit while keeping the session up.
- `"warning"` only logs and counts threshold crossings; it does not bound
  received rules and continues accepting rules indefinitely.

The bounds count rules, not bytes. Each rule refers to at most one UPDATE's
path attributes (under 64 KiB with Extended Messages, plus what import or
export policy adds), and received rules with equal attributes share one
interned copy across peers and families.

Because a FlowSpec rule is a variable-length list of match components (with
numeric and bitmask components each holding a list of operator terms, while
prefix components are stored inline), FlowSpec memory does not scale only with
rule count: rule match payloads are cloned by value into each table key and
route value rather than reference-counted, whereas path attributes are
reference-counted.

- **Per rule (received or injected):**
  - Every stored map entry (`Adj-RIB-In`, `Loc-RIB`, and `Adj-RIB-Out`) holds
    the rule's components and operator terms in both its map key and its route
    value.
  - Received FlowSpec does not negotiate Add-Path, so each advertising peer
    contributes at most one path per distinct rule. For each peer-received rule,
    memory grows with the number of advertising peers times the rule's
    components and operator terms: one accepted-rule key in the sending
    session's prefix-limit tracking set, one `Adj-RIB-In` entry per advertising
    peer, and one `Loc-RIB` entry per distinct selected rule across all peers.
  - Path attributes grow with the number of distinct received attribute sets
    across the daemon (interned and shared across `Adj-RIB-In`, `Loc-RIB`, and
    unmodified exports). If import policy rewrites `AS_PATH`, the route also
    keeps a shared reference to the received `AS_PATH`. Locally API-injected
    rules (global or VPN FlowSpec) occupy local `Adj-RIB-In` and `Loc-RIB` the
    same way, add an ownership-index entry when leased, and keep one attribute
    allocation per injected rule (shared across local `Adj-RIB-In`, `Loc-RIB`,
    and unmodified exports for that rule).
  - When `[flowspec] validation = "rfc9117"` is enabled, each distinct global
    (SAFI 133) rule adds one candidate-index key, one candidate record per
    advertising source referencing the shared attributes, and — if the rule has
    a destination-prefix component — one rule copy in the destination-prefix
    index. VPN FlowSpec (SAFI 134) rules do not enter this index.
  - Transient per-source sets also retain rule keys while active: locally added
    `LLGR_STALE` tags during LLGR retention and stale-key sets during an
    Enhanced Route Refresh.

- **Per receiving peer:**
  - FlowSpec does not use shared update-group outbound tables (update groups
    cover unicast and VPN only); every receiving peer that negotiates a
    FlowSpec family maintains its own `Adj-RIB-Out` map for FlowSpec.
  - Advertised FlowSpec state therefore grows proportionally to **advertised
    rules × receiving peers × rule complexity (components and operator
    terms)**, with each receiving peer holding its own `Adj-RIB-Out` key and
    value copies of every rule advertised to it.
  - Unmodified exports share the `Loc-RIB` path-attribute allocation across all
    receiving peers. When export policy modifies attributes, modified attribute
    sets are memoized only within a single pass — per `(source attribute set,
    export modification)` — and are not shared across passes. A shared live
    distribution pass shares one modified attribute allocation across peers
    that produce the same modification, whereas separate passes (such as
    separate per-peer initial dumps, refreshes, or resyncs) create separate
    modified allocations that remain retained in each receiving peer's
    `Adj-RIB-Out` until replaced or withdrawn.
  - In-flight announcements and withdrawals queued between the RIB and a
    receiving session also hold owned copies of each rule until the session
    writes and drops the envelope. Incremental updates are gated per peer by
    the weighted outbound row-credit admission threshold
    ([ADR-0145](../adr/0145-flowspec-outbound-credit.md)): a rule whose
    component and operator-list vector capacities total up to 128 heap bytes
    (`H <= 128`) costs one credit unit (so additional terms within that
    threshold cost no extra credit), and larger rules cost
    `ceil((80 + H) / 128)` units. Because credit is checked before admitting a
    pass, a peer still under its credit admits the entire next pass, and
    envelopes admitted while fewer peers were registered (under a higher
    per-peer share) remain charged until drained, so queued memory can exceed
    the nominal per-peer share by up to one oversize pass plus that retained
    excess. Whole-table operations (initial dumps, refreshes, and resyncs) are
    bounded to one live operation per peer rather than charged against row
    credit.

### Per-neighbor policy

Each neighbor can carry its own import and export policy. These are
defined as nested arrays of tables within the `[[neighbors]]` entry.

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002

[[neighbors.import_policy]]
prefix = "10.0.0.0/8"
ge = 24
le = 32
action = "deny"

[[neighbors.import_policy]]
prefix = "0.0.0.0/0"
le = 24
action = "permit"
set_local_pref = 200

[[neighbors.export_policy]]
prefix = "192.168.0.0/16"
action = "permit"
set_as_path_prepend = { asn = 65001, count = 2 }
```

See the [Policy entries](#policy-entries) section below for field details.

### Route Reflector (RFC 4456)

Set `cluster_id` in `[global]` and `route_reflector_client = true` on
the iBGP neighbor (same ASN), as below. Run `rustbgpd --check FILE`,
then `rbgp config diff FILE` before installing the file.

- **New or changed cluster ID:** start or restart rustbgpd with the file.
- **Same explicit cluster ID:** `rbgp reload` can add a client or change
  the client flag. Changing the flag resets that session, not the daemon.
- **No explicit cluster ID:** the first static or dynamic iBGP client
  derives it from `router_id` at startup. Adding that first client via
  gRPC is refused (`FAILED_PRECONDITION`). SIGHUP can add the session but
  reports `cluster_id (derived)`; restart before expecting reflection.

Routes from clients go to all eligible iBGP peers. Routes from non-clients
go only to clients.

For ordinary unicast reflection the next hop stays unchanged unless policy
rewrites it. Check that clients can [reach the original next hop](../cookbook/route-reflector.md#failure-modes).
Reflection alone does not [install routes in Linux](#fib_tables).
If the incoming CLUSTER_LIST already contains this reflector's cluster ID,
look for `rr_loop` in `rbgp rib received PEER --rejected`.

<!-- reflector-config:unicast -->

```toml
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
cluster_id = "10.0.0.1"    # enables route reflector mode
ebgp_requires_policy = true

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
route_reflector_client = true    # this peer is a RR client

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65001
# non-client -- receives reflected client routes only
```

See [ADR-0029](../adr/0029-route-reflector.md) for reflection rules and
ORIGINATOR_ID/CLUSTER_LIST handling.

### Update groups (automatic)

There is no configuration knob for update groups — rustbgpd groups
outbound peers automatically whenever their staged output is provably
identical: same export-policy chain **content**, same eBGP/iBGP and
RR-client role, same sendable families (unicast, and since v2 the
VPNv4/VPNv6 and RT-Constrain-negotiation dimensions), same advertised
LLGR families. Grouped peers share one staged outbound table, so the
export tail (reflection rules, policy evaluation, equality diff) runs
once per group instead of once per peer — the difference between ~15 s
and sub-second 100k-route convergence at 256 uniform RR clients
(measured; see [ADR-0098](../adr/0098-update-groups.md)).

VPNv4/VPNv6 routes are grouped too ([ADR-0099](../adr/0099-update-groups-v2.md)),
**including for RT-Constrain-negotiated peers**: RTC no longer implies
the per-peer path for VPN. The RFC 4684 RT filter is applied per
member at emit time, so PE clients with entirely different RT
memberships still share one group and one staging pass, and a
member's RT-membership change emits its minimal wire delta from one
group-table walk with zero policy re-evaluations.

A peer uses the per-peer export path when any of these conditions apply.
`rbgp neighbor <peer>` reports the first applicable reason in this order.
`bgp_update_group_fallback_peers` counts ungrouped peers across all reasons.

| Reason | Meaning |
|--------|---------|
| `slow_peer` | Slow-peer isolation moved the peer onto its own path; it can rejoin a group after the backlog clears |
| `policy_peer_context` | Its export chain matches on neighbor address/ASN/group, so verdicts can differ per peer |
| `add_path_send` | Add-Path send is negotiated (candidate ranks are per-target) |
| `per_client_best` | RFC 7947 §2.3.2 per-client best-path on a session with no sendable unicast family or with VPNv4, VPNv6 or RT-Constrain (ADR-0126) |
| `orr_vantage` | The peer is bound to an ORR vantage (per-vantage bests, ADR-0095) |
| `orf_installed` | The peer negotiated ORF-receive (peer-pushed outbound filters) |
| `conditional_advertisement` | The neighbor has [conditional advertisements](#conditional-advertisements) attached (gate state is per definition) |
| `sole_neighbor` | When rustbgpd set up this session, the neighbor was the only one and no dynamic range was configured, so there was nobody to share a table with. Adding others or changing its export policy doesn't move it into a group, and it can stay so after a reset or reconnect. Restarting rustbgpd, or removing the neighbor and adding it again, decides anew. |

RT-Constrain negotiation alone does not prevent grouping: it is part of
the group key. Add-Path send
remains a fallback for all families (ADR-0099 records why per-member
path-id correction is unsound without per-member state).

`rbgp neighbor <peer>` prints the membership (`group:N`) or the
fallback reason on its `Update Group` line. Metrics:
`bgp_update_groups`, `bgp_update_group_members{group}`,
`bgp_update_group_regroups_total`, `bgp_update_group_fallback_peers`,
`bgp_update_group_interned_chains` (currently retained policy contents),
`bgp_update_group_keys` (number of group IDs allocated since process start),
`bgp_update_group_residue_entries` (withdrawal residue held while a
member is behind; the group's shared list frees once every member has
caught up or its session ended), and
`bgp_update_group_runner_up_entries` (staged per-client-best runner-up
lane entries across groups, ADR-0126 — grows with announcement
overlap, never with member count).

Dirty unicast/VPN members retain a compact proof of the keys actually admitted
before the shared desired view advances. Healthy members release that proof.
Internal recovery capacity limits are 64 MiB per peer and 512 MiB per process;
these limits account for exact reserved key and metadata capacity, owned
headers, and overlapping replacement allocations before growth. They are not
configuration settings or RSS limits. Allocator bookkeeping and the daemon's
other storage need separate memory headroom.

If a limit, allocation failure, or unavailable pre-commit proof prevents a
complete proof, recovery preserves the legacy conservative withdrawal duties.
It may withdraw a candidate the receiver never held, instead of leaving an
owed withdrawal unsent. This fallback does not reset the session and does not
change EVPN recovery. `bgp_update_group_recovery_fallback_total` records the
bounded cause; `bgp_update_group_recovery_entries`,
`bgp_update_group_recovery_bytes`, and `bgp_update_group_recovery_peak_bytes`
expose retained keys, current charge, and peak reservation charge. A healthy
empty ledger still contributes its fixed header to the byte gauges.

The registry releases compiled policy contents and their group keys when
no group or transition needs them. It keeps profiles without an export
policy for reuse. `bgp_update_group_keys` counts allocations, not stored
keys. IDs are never reassigned. A content-equal reload keeps a live group's
ID, but reinstalling a fully retired policy gets a new ID.

To compare two configured peers without depending on process-local `group:N`
identifiers, query their live memberships directly:

```console
rbgp neighbor 192.0.2.10 --compare 192.0.2.11
rbgp --json neighbor 2001:db8::10 --compare 2001:db8::11
```

The comparison reports one of four verdicts:

| Verdict | Meaning |
|---------|---------|
| `shared` | Both peers are grouped in the same live shared-staging group |
| `separate` | Both peers are grouped, but their staging inputs place them in different groups |
| `private` | Both peers have live outbound membership and at least one uses a per-peer fallback path |
| `unknown` | At least one configured peer has no live outbound registration, or the group metadata is unavailable |

The output names each side's ID-free membership as `grouped`, `unknown`, or one
of the fallback reasons in the table above. For `separate`, `differences` uses
stable semantic categories rather than internal IDs: `export_policy`,
`session_kind`, `route_reflector_client`, `local_role`, `rfc1997_mode`,
`negotiated_families`, `llgr_families`, and `per_client_best`. The last
category means the peers differ on the RFC 7947 per-client-best group-key
axis. `shared`, `private`, and `unknown`
carry no difference list; for private peers, the side-specific membership
reasons explain why shared staging is unavailable.

Ordinary IPv6 literals work as shown above. The normal scoped link-local
neighbor spelling is `fe80::1%eth0`, but live update-group comparison currently
rejects any IPv6 link-local peer (scoped or bare) with `INVALID_ARGUMENT` because
the actor-owned membership registry is keyed by address only. Inspect each
scoped peer's `Update Group` line separately instead.

See [ADR-0098](../adr/0098-update-groups.md),
[ADR-0099](../adr/0099-update-groups-v2.md), and
[#1041](https://github.com/lance0/rustbgpd/pull/1041) for the live, ID-free
comparison design.

---

## `[[networks]]`

Outside v1. These are the prefixes the daemon originates for your AS.
Without this section it announces only what it learns and what a controller
injects, and [injected routes](api.md#unicast-injection-contract) are gone
after a restart.

This is what `network` does in FRR, with one difference. FRR by default
announces such a prefix only while its routing table has a matching route; this
daemon always announces it. As in FRR, your own route wins over a neighbor's
route for the same prefix.

```toml
[[networks]]
prefixes = ["192.0.2.0/24", "2001:db8::/32"]
communities = ["65000:100"]

[[networks]]
prefixes = ["198.51.100.0/24"]
next_hop = "192.0.2.1"
med = 10

# An eBGP neighbor needs an export policy (see ebgp_requires_policy). This one
# announces the own prefixes and nothing else. Add an import policy to accept
# the neighbor's routes.
[policy.definitions.own-only]
default_action = "deny"

[[policy.definitions.own-only.statements]]
action = "permit"
match_route_type = "local"

[[neighbors]]
address = "203.0.113.1"
remote_asn = 65010
families = ["ipv4_unicast", "ipv6_unicast"]
local_ipv6_nexthop = "2001:db8::1"
export_policy_chain = ["own-only"]
```

| Field | Required | Meaning |
|---|---|---|
| `prefixes` | yes | IPv4 and IPv6 prefixes, without host bits. At least one entry; list each prefix once. All entries together can hold 4,096. |
| `communities` | no | [Communities](#community-formats) to attach: standard, extended and large, in one list. |
| `local_pref` | no | `LOCAL_PREF` for iBGP neighbors, 100 if you set none. |
| `med` | no | MED for the neighbors. Without it, none is sent. |
| `next_hop` | no | Next hop to announce. Without it, each neighbor gets this daemon's own address on its session, [chosen per family](api.md#next-hop-self). An IPv6 prefix needs an IPv6 address. |

- **No route check.** The kernel needs no route to the prefixes. Keep a
  covering route, for example a discard route, so that traffic to an unused
  part does not loop back to an upstream.
- **Policy applies.** Export policy, RFC 8212 and well-known communities such
  as `NO_EXPORT` treat them like every other local route
  (`match_route_type = "local"`). ORIGIN is IGP and the AS path is empty until
  an eBGP session adds this AS. At a route server, which adds none, clients
  would get an empty AS path, and GoBGP drops such a route.
- **IPv6 next hop.** An IPv6 prefix over an IPv4 session needs
  `local_ipv6_nexthop` on the neighbor, or `next_hop` here.
- **Your route wins.** If a neighbor announces the same prefix, its route stays
  in `rbgp rib received` but is never the best one, whatever its LOCAL_PREF, AS
  path, MED or validation state. So no neighbor can make the daemon withdraw the
  prefix. Two of your routers can announce one prefix to each other, and each
  keeps announcing its own route. `local_pref` and `med` do not turn this
  router into a backup that stays silent: it always announces. Neighbors with
  Add-Path can get the received route as a further path. When a received route
  for the prefix competes, `rbgp rib --prefix PREFIX --explain` shows
  `configured_network` as the
  [reason](../how-to/explain.md#best-path-explain); with no competing route it
  reports the configured route as the only path.
- **Kernel routes.** A `[[fib_tables]]` table holds the best route, so a
  prefix in this list no longer uses a neighbor's route there. With `next_hop`,
  the table gets that next hop. Without it there is nothing to install: a
  received route that was installed is removed, as in FRR, and
  [`rbgp rib fib`](operations.md#view-general-fib-route-status) shows
  `next_hop_unspecified`. If this host reaches the prefix only through a
  neighbor's BGP route, set `next_hop` or add a static or IGP route first.
- **Hidden prefixes.** A reload or a transaction applies policy before this
  list. If it removes a prefix together with the rule that denied it to a
  neighbor, that neighbor sees the prefix for a moment. Remove the prefix
  first, and the rule with a second reload. Undoing a transaction that added
  both has the same effect, so add the rule first and the prefix with a second
  change.
- **Changes are live.** A reload and a
  [config transaction](operations.md#the-transactional-quartet-check-compare-commit-confirmed-rollback)
  send only what was added, changed or removed, without touching a session.
  Undo puts the earlier list back. See the [reload matrix](reload-matrix.md#networks).
  Routes that arrive during the change wait for all of it: with 4,096 new
  prefixes, about 0.1 s with 50 neighbors on one export policy, 0.3 s with 50
  different policies (7 ms for 100 prefixes), and 2.4 to 10 s with 1,000
  neighbors, depending on the number of policies.
- **Restart.** The prefixes are in the table before the first session, so each
  neighbor gets them ahead of End-of-RIB and keeps them through a
  [graceful restart](#graceful-restart-rfc-4724). While the daemon waits for
  returning neighbors, they wait too, like every other route.
  [A lab with FRR](../../tests/interop/scripts/lab-networks-frr.sh) checks
  this, reload, undo and injected routes.
- **Next to injected routes.** A controller can inject the same prefix, for
  example to send it with a BLACKHOLE community for a while. Both routes exist
  and the usual [best-path steps](../explanation/design.md#milestone-2-decide-complete)
  choose between them, so inject it with at least the `local_pref` set here. On a
  tie, the injected one wins. Either wins over a received route.
  Each side removes only its own: withdrawing the injected route brings the
  configured one back. After you remove the prefix here, the injected route
  stays but no longer has precedence over received ones.
- **Global table only.** Neighbors [in a VRF](#bgp-neighbors-in-a-vrf) do not get
  these prefixes.
- **Where to see them.** `rbgp rib` and `rbgp rib received 0.0.0.0` show
  `config` as the path ID, and JSON has `"configured": true`.

---

## `[flowspec]`

Receive-side FlowSpec feasibility validation is an explicit, startup-only opt-in:

```toml
[flowspec]
validation = "rfc9117"
```

| Field | Values | Default | Meaning |
|-------|--------|---------|---------|
| `validation` | `"off"`, `"rfc9117"` | `"off"` | Cross-RIB feasibility checks for received IPv4 and IPv6 FlowSpec (SAFI 133), using the same address family's unicast RIB. |

Omitting this table, omitting `validation`, or explicitly configuring `"off"`
preserves existing import-policy admission and FlowSpec selection. This is a
compatibility default, not default-enabled RFC feasibility enforcement. Unknown
values and unknown table keys are rejected.

`"rfc9117"` enables the RFC 8955 validation procedure with RFC 9117 revisions
and RFC 8956 IPv6 destination constraints. Infeasible received candidates remain
available for diagnostics but cannot be newly selected or advertised. Local API
injection remains trusted origination; it does not claim received-route validation.
There are no per-peer exemptions or destinationless-rule bypass settings.
Without an `ORIGINATOR_ID`, the originator is the advertising neighbor's
address, and a link-local originator is compared together with its interface,
so neighbors that share a link-local address on different interfaces are
different originators. After a planned restart, FlowSpec End-of-RIB
[waits for the unicast routes](#planned-restart-wait-for-returning-neighbors)
that the rules are checked against, and for pending validation at most 10
seconds after the restart window ends. See
[ADR-0135](../adr/0135-flowspec-feasibility.md) for the exact validation and
revalidation semantics.

Changing either direction requires a daemon restart. SIGHUP preserves the
running mode and retains the edited desired configuration; diffs continue to
report `[flowspec]` as restart-required. Config transactions reject mode changes.
Enabling a FlowSpec address family on a neighbor remains a separate setting.
This option does not add a kernel FlowSpec dataplane.

## `[inbound_admission]`

Per-source inbound accept-rate limiting
([ADR-0120](../adr/0120-inbound-connection-admission.md)). A token bucket
per aggregated source address bounds how fast a
`[[dynamic_neighbors]]`-matched source can cycle the passive accept
path — a churny or abusive member inside a permitted range is bounded
to `burst` immediate accepts and `rate_per_minute` sustained accepts,
dropped immediately after TCP accept once over rate. The exemption follows the admission path
([ADR-0120](../adr/0120-inbound-connection-admission.md)): connections routed
through the configured-peer path — static neighbors and already-live dynamic
peers — bypass the token bucket, so a flapping established peer cannot lock
itself out of re-establishment (live dynamic peers remain bounded by one active
session plus RFC 4271 collision handling). A retained dynamic-peer identity
whose session has dropped re-enters through the dynamic-admission path and
does spend tokens, and so does each connection that may replace an Established
session after a graceful restart. (Separately from this limiter, rustbgpd closes
inbound connections from a configured neighbor that is waiting out an escalated
NOTIFICATION reconnect wait; the peer can connect again after it ends. See
[operations.md](operations.md#debugging-a-session-that-wont-establish).)
Sources matching no
configuration at all are dropped by the existing unconfigured-source
check before the limiter is consulted.

**Opt-in — default off.** An existing deployment's accept behavior is
unchanged on upgrade. All fields are restart-required; see
[reload-matrix.md](reload-matrix.md#inbound_admission-adr-0120) for the
per-field classification.

```toml
[inbound_admission]
enabled = false          # default; set true to enforce the accept-rate limit
rate_per_minute = 12     # sustained accepts per source aggregate per minute (> 0)
burst = 5                # immediate accepts before the sustained rate applies (> 0)
v4_aggregation_len = 32  # IPv4 bucket-key prefix length (8-32); 32 = per host
v6_aggregation_len = 64  # IPv6 bucket-key prefix length (16-128); per-/128 is trivially evadable
table_capacity = 4096    # tracked source aggregates (64-65536), LRU-evicted at capacity
```

Both aggregation lengths must be in range even when `enabled = false`.
The positive rate and burst requirements and the `table_capacity` bounds
apply only when you enable the limiter.

Accounting is per aggregated source: all hosts inside one aggregate
(one v6 /64 by default) share a bucket. The tracking table is a
fixed-capacity LRU, so limiter memory stays bounded (roughly
`table_capacity` × ~100 bytes) regardless of how many sources probe the
listener; an evicted aggregate re-enters with a fresh burst allowance.

Drops are counted in
`bgp_inbound_connections_dropped_total{reason="rate_limited"}`; the
`unconfigured` and `dynamic_limit` reasons account the pre-existing
drop sites and are recorded even while the limiter is disabled, and
`notification_backoff` counts the NOTIFICATION reconnect-backoff hold, and
`rib_cleanup_pending` counts connections refused while a deleted neighbor's
or peer group's RIB cleanup waits for RIB mailbox room, `bfd_unavailable` counts
dynamic-range connections refused because their BFD session could not be
registered without waiting, and `session_state_unknown` counts connections
dropped because the neighbor's existing session did not answer a state query
in time. See
`docs/reference/operations.md` for the metric reference.

---

## `[rpki]`

Optional. Configures RPKI origin validation via a persistent RTR client (RFC 8210).
rustbgpd connects to one or more RPKI cache validators and uses their VRP
(Validated ROA Payload) data to classify routes as Valid, Invalid, or NotFound.
The RTR session stays connected after End of Data. A Serial Notify triggers
an immediate query only while the session is idle. rustbgpd ignores notices
during version negotiation and does not queue them during a transfer. The
next poll picks up any changes the transfer missed.

rustbgpd starts with `refresh_interval`, `retry_interval` and
`expire_interval`. Each nonzero End of Data timer replaces its interval,
up to the protocol maximum. At every End of Data, even without new timers,
rustbgpd lowers refresh or retry intervals at or above the effective expiry
to one second below it (minimum one second). Without a fresh End of Data,
records expire at the effective expiry, at most two days. Set
`max_expire_interval` to shorten that limit.

A cache that accepts TCP but never answers the initial query can take five
minutes to time out on RTR v2. With no retained data or only v1 data,
rustbgpd then tries v1 with its own five-minute deadline before starting
the retry interval. While it holds v2 data, only an explicit Unsupported
Protocol Version error (code 4) permits fallback to v1. Neither timer
delays BGP startup. Until a cache supplies data,
[import policy](#policy-integration) sees RPKI `not_found` and ASPA `unknown`.

### Prerequisites

Point rustbgpd at an RTR listener. If your validator writes a file, as
[rpki-client](https://www.rpki-client.org/) and
[OctoRPKI](https://github.com/cloudflare/cfrpki) do, run an RTR server
that reads the file. Use the address and port configured on that server.
A host name with a port, such as `rtr.example.net:3323`, is accepted; see
[Cache host names](#cache-host-names).

RTR runs over TCP. Per cache server, `md5_password` (RFC 2385) or `tcp_ao`
(RFC 5925) authenticates the session at the TCP layer on Linux; the cache must
hold the same key and the address must be numeric. Without either the session
is plain TCP: keep such caches on loopback or a trusted segment, or tunnel the
session; see the
[security checklist](../how-to/deployment.md#security-checklist) in the deployment guide.
RTR over TLS or SSH is not implemented.

### Tested caches

These tests used plain TCP on port 3323 with 1,008,000 IPv4 VRPs and
5,000 routes. The table lists the data exercised, not every feature of
each release. rustbgpd tries RTR v2 first and can fall back to v1. For
servers that support both, the test closed the v2 probe to exercise v1.

| Cache | RTR | Test input and settings |
|-------|-----|-------------------------|
| [StayRTR](https://github.com/bgp/stayrtr) 0.6.4 | v1 | Local JSON VRPs, `-protocol 1`, notifications enabled |
| [Routinator](https://nlnetlabs.nl/projects/routinator/) 0.16.2 | v1, v2 | Local exceptions, `--history 10`, ASPAs on v2 |
| [RTRTR](https://github.com/NLnetLabs/rtrtr) 0.3.3 | v1, v2 | Local JSON input, ASPAs on v2; see withdrawal case below |
| [FORT](https://fortproject.net/) 1.6.8 | v1 | Offline repository, local trust anchor, 60-second validation interval |
| [rpki-prover](https://github.com/lolepezy/rpki-prover) 0.11.1 | v1, v2 | `--with-rtr`, local SLURM prefix assertions; separate v2 wire check with a signed ASPA |

The expiry test used `max_expire_interval = 20` to shorten outages.
This requires both `refresh_interval` and `retry_interval` below 20 seconds.
That limit also applies while a large update is in flight. Allow enough
time for your cache to finish a full transfer and send End of Data.

In the RTRTR v2 test, a withdrawn ASPA still carried a provider. rustbgpd
rejected the update with error 9. The tested build asked for the same update
again, so the tables matched the input only after expiry and a full transfer.
rustbgpd now refuses the update once, keeps the held data and asks for a full
table after the retry interval. See [ASPA conformance](aspa-conformance.md)
for the wire rules.

When one transfer changes both VRPs and ASPAs, each policy evaluation uses
both new tables or both old ones. Import and export policy move to the new
tables at different moments, though. If import policy rejects on one verdict
and export policy on the other, a neighbor can briefly receive a route that
is denied both before and after the change. To rule that out, test both
verdicts in the same policy.

### Basic setup

```toml
[rpki]
[[rpki.cache_servers]]
address = "127.0.0.1:3323"
```

### Multiple cache servers (redundancy)

For production, connect to 2+ caches. Addresses are numeric `IP:port` endpoints
or host names with a port: IPv4 `192.0.2.10:3323`, bracketed IPv6
`[2001:db8::10]:3323`, or `rtr.example.net:3323`. A bare address or name without
a port is rejected when the configuration is loaded or checked. rustbgpd uses
the union of the caches' accepted VRPs. Configuration order does not give one
cache priority over another. After an ordinary disconnect, that cache's data
still counts until rustbgpd replaces or flushes it, or it expires.

Each entry needs its own configured address. Two numeric entries are compared
after canonicalization, so two forms of the same `IP:port` are rejected as
duplicates. Named entries are compared by their exact configured text. Two
names that resolve to the same server are therefore accepted as distinct
caches: each dials and runs its own RTR session, has its own metrics and
`ListCaches` row under its configured text, and keeps its own contribution;
the merged validation table collapses duplicate VRPs and ASPAs. Each counts as
its own cache toward the record limits. Configuration validation and
`rustbgpd --check` never resolve names.

```toml
[rpki]
[[rpki.cache_servers]]
address = "192.0.2.10:3323"

[[rpki.cache_servers]]
address = "[2001:db8::10]:3323"

[[rpki.cache_servers]]
address = "rtr.example.net:3323"
```

### Cache host names

For a host-name cache, rustbgpd looks up the name with the system resolver
before each connection attempt. It does not look up the name during config validation or
`rustbgpd --check`, or while an RTR session is up.
A changed address is used at the next reconnect, where rustbgpd asks the new
server for its full table. Startup never waits for DNS,
and stopping does not wait for a lookup in progress.

The addresses returned by the lookup are tried in order. One attempt is limited
to 30 seconds in total including the lookup. Each address gets at most 10
seconds, and less if the remaining time has to cover more than three. A lookup failure, an empty answer, or a connect
failure on every address counts as a failed connection attempt: it uses the same retry
schedule, and retained data expires as for any other failed attempt (see
[RPKI cache unreachable](operations.md#rpki-cache-unreachable)). The failure is
logged and its reason stays in the cache's `last_error` field in
[`ListCaches`](api.md#rpkiservice) and `rbgp rpki caches`; a later successful
connection clears it.

Host-name caches cannot use `md5_password` or `tcp_ao`: TCP authentication
keys are installed for a numeric address, and a resolved address can change
between connections. Configuration validation rejects a name with either key.
Use the numeric address when you need TCP MD5 or TCP-AO. RTR over TLS or SSH is
not implemented, so there is no server-name check.

### Cache server options

| Field | Type | Required | Default | Description |
|-------|------|:--------:|:-------:|-------------|
| `address` | string | yes | -- | Cache server endpoint: numeric `IP:port` (port 1–65535; bracket IPv6) or `hostname:port`. A bare address or name without a port is rejected. Numeric duplicates are rejected after canonicalization; host names are compared by exact configured text and cannot use `md5_password` or `tcp_ao` |
| `refresh_interval` | u64 | no | 3600 | Seconds between polls until the cache supplies a refresh interval. Must be positive |
| `retry_interval` | u64 | no | 600 | Seconds before reconnecting after a failure until the cache supplies a retry interval. Must be positive. The runtime caps it at 7200, but validation compares `max_expire_interval` with the configured value before that cap |
| `expire_interval` | u64 | no | 7200 | Seconds before discarding stale VRPs, until the cache's End of Data supplies its own expire. Must be positive and at least `refresh_interval` |
| `max_expire_interval` | u64 | no | unset | Ceiling on the effective expire, in seconds: the cache-advertised expire (and `expire_interval`) is clamped down to it, so this cache's VRPs are discarded once older than this no matter what the cache advertises. Must be <= 172800 and > both `refresh_interval` and `retry_interval`. Unset: only the two-day maximum applies |
| `md5_password` | string | no | unset | TCP MD5 key (RFC 2385, 1..=80 bytes) installed on the RTR socket before connect. Requires a numeric `address`. Mutually exclusive with `tcp_ao` |
| `tcp_ao` | table or array of tables | no | unset | TCP-AO keyring (RFC 5925) installed on the RTR socket before connect, in the same shape and with the same validation as a neighbor `tcp_ao`. Requires a numeric `address`. Mutually exclusive with `md5_password` |

### Record limits

Two `[rpki]` keys bound the memory RTR data can take. Both count RPKI
records: each VRP is one record, and each ASPA record counts one per provider
ASN.

| Field | Type | Required | Default | Description |
|-------|------|:--------:|:-------:|-------------|
| `max_records_per_cache` | u64 | no | 4000000 | Most records one cache may hold. Must be >= 1 and <= `max_records_total` |
| `max_records_total` | u64 | no | 10000000 | Most records held across all caches. Must be >= 1 |

The global RPKI publishes about 1.03 million VRPs in 2026, so the per-cache
default is about four complete sets, and three complete caches use about a
third of the total. Records are counted as each transfer is received:

- A transfer that would exceed either limit is refused before its records are
  stored or published. The RTR session ends without an Error Report.
- The cache's last accepted data stays in the validation table, and the next
  connection asks for a full table with a Reset Query.
- For the per-cache limit, a full table counts from zero. A serial update
  needs room for its announcements on top of the cache's current records
  and any queued announcements. Withdrawals do not free space in advance.
- Once the manager applies an update, both limits count only the records
  that cache retains, plus any transfers still in progress or queued.
  Duplicate VRPs count once per cache. Withdrawing an absent record frees
  nothing. Replacing an ASPA releases its old provider list.
- Each withdrawal in an update counts as one record toward `max_records_total`
  until the update has been applied.
- While a full table is received, it counts toward `max_records_total`
  together with the data it replaces. Accepted data still waiting to be
  applied to the validation table also counts, until it replaces the old data
  or is removed. Leave room for one extra full copy to let one cache
  resynchronize at a time, or more for simultaneous resynchronizations.
- If no full table fits, the retained data is discarded when it expires, as
  for an unreachable cache.
- The merged VRP and ASPA tables used for validation are copies of the data
  across all caches, and are not counted. Each holds at most
  `max_records_total` records. The path that delivers them to route selection
  holds at most five of each kind at once:
  - the table route selection uses;
  - one queued for it;
  - one waiting behind that, which combines every newer table and its
    changes;
  - two in the handoff from the RPKI manager, when the queue to route
    selection or to session revalidation is full.

  Received routes still waiting to be applied, for example in a session's
  backlog behind busy route selection, keep only the identity of the tables
  they were validated against. They do not extend a replaced table's life;
  if the current table differs, they are revalidated against it.

  Each table travels with a list of the entries that changed. No such list is larger than `max_records_total`. From the
  handoff on, each is also no larger than its own table, and a larger one
  becomes a full revalidation.

Each refusal is logged as `RTR session ended` with an `RPKI record limit`
error and counted in
[`bgp_rpki_rtr_record_limit_refusals_total{cache,limit}`](#monitoring)
(`limit="per_cache"` for `max_records_per_cache`, `limit="total"` for
`max_records_total`). `rbgp doctor` flags the cache and names the limit. The
cache shows as disconnected in `bgp_rpki_cache_connected` and in
`rbgp rpki caches` between attempts.

```toml
[rpki]
max_records_per_cache = 4000000
max_records_total = 10000000
```

### Transport authentication

```toml
[[rpki.cache_servers]]
address = "192.0.2.10:3323"
md5_password = "shared-with-the-cache"

[[rpki.cache_servers]]
address = "[2001:db8::10]:3323"
tcp_ao = { key = "shared-with-the-cache", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
```

The key is installed on the socket for a numeric `address` before the SYN
leaves; a host-name cache cannot set either key. Key material the
kernel refuses (an oversized password, TCP-AO on a kernel without
`CONFIG_TCP_AO`) is a startup error. With a key configured on rustbgpd,
a mismatch prevents the TCP handshake. The client waits up to 10 seconds,
logs `RTR connection failed` and follows the
[effective retry schedule](operations.md#rpki-cache-unreachable). There is
no plaintext fallback. If you omit the key on rustbgpd but the cache
requires one, the initial plain TCP connect can wait for the OS timeout
instead. Check `rbgp rpki caches` even if no error has appeared.

`rbgp config effective` redacts both fields. Neither appears in logs.
Like the rest of `[rpki]`, changing them requires a restart.

### Validation states

For `ipv4_unicast` and `ipv6_unicast`, import and export policy see the
route's RPKI origin validation state. Global FlowSpec import policy uses
the rule's destination prefix and the UPDATE's origin AS to compute that
state. Without a destination prefix it sees `not_found`. FlowSpec export,
labeled-unicast, VPN, EVPN, BGP-LS and RTC see `not_found`. Outside IPv4
and IPv6 unicast, ASPA validation returns `unknown`. Extending validation
to these cases would require explicit opt-in.

| State | Meaning |
|-------|---------|
| **Valid** | At least one covering VRP has the route's origin AS and a `maxLength` that allows its length |
| **NotFound** | No VRP covers the prefix, or no cache has delivered data (default) |
| **Invalid** | VRPs cover the prefix, but none matches both origin AS and length |

By default, an Invalid route can win and reach other peers.
`rank_by_validation` changes preference, not eligibility: even with it on,
an Invalid route can win if there is no better path. To exclude it, reject
it in [policy](#policy-integration).
The same holds for the ASPA states. If a cache is configured, no neighbor's policy
matches either state and an export policy may permit routes, the daemon says so
at startup and in `--check`. That message is a note, not a warning that
`--check --strict` counts: a looking glass may show the states on purpose.

With one VRP table, coverage depends on the prefix, not the path. Either all
paths for that prefix are NotFound, or each is Valid or Invalid. For ASPA,
Valid and Unknown tie. Each step below therefore puts only Invalid last.

| Field | Type | Required | Default | Description |
|-------|------|:--------:|:-------:|-------------|
| `rank_by_validation` | bool | no | `false` | Compare validation state in best-path selection before `LOCAL_PREF`: RPKI first (Valid, NotFound, Invalid), then ASPA (Valid and Unknown, Invalid). In practice only Invalid moves below the other states |

```toml
[rpki]
# Keep the pre-upgrade ranking on every router in the AS. Restart to apply.
rank_by_validation = true
```

These steps follow the long-lived stale check and precede `LOCAL_PREF`.
They cover every ordering of IPv4 and IPv6
unicast paths: the Loc-RIB, per-client best paths, Add-Path, ORR and multipath.
Other families have no validation step. `rbgp rib --prefix P --explain` names
the deciding step, and says when paths differ in state but the ranking is off.

Reject Invalid origins and paths at eBGP import; where caches can differ, add
the origin rule on iBGP sessions too (the doctor's RPKI warning covers them).
Locally added routes bypass import policy. Use this key only if you depend on
the order from earlier releases. Set it on every router in the AS and use the
same caches. Each router checks the origin against its own data, even on iBGP,
where ASPA is Unknown. Disagreement can cause a forwarding loop. Like the rest
of `[rpki]`, changing the key requires a restart. See
[ADR-0149](../adr/0149-opt-in-validation-ranking.md).

### Policy integration

Use `match_rpki_validation` in import or export policy statements to filter
routes by RPKI state. Import validation evaluates against the current VRP
snapshot at ingress time. By default, a changed VRP or ASPA snapshot triggers
inbound Route Refresh for each Established peer whose import policy matches
that state. The peer replays every negotiated receive family, not just the
affected prefixes. Enhanced Route Refresh brackets the replay with BoRR/EoRR
but does not reduce it to a delta. One cache update that changes both VRPs and
ASPAs can request it twice. Without Route Refresh or retained input,
a denied route can return only when the peer advertises it again, for example
on reconnect.

For unicast, [local re-evaluation](#local-re-evaluation-rfc-9324) uses
retained validation-dependent input. A peer with complete
[`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy) input
can replay locally even when `local_revalidation` is off.

### Local re-evaluation (RFC 9324)

A fragment, not a complete configuration: add the key to the `[rpki]` section
that configures the cache sources.

```toml
[rpki]
local_revalidation = true
```

| Field | Type | Required | Default | Description |
|-------|------|:--------:|:-------:|-------------|
| `local_revalidation` | bool | no | `false` | Re-evaluate VRP and ASPA changes from locally retained input instead of asking peers for inbound Route Refresh |

With `local_revalidation = true`, every session whose import policy matches RPKI
or ASPA state keeps the pre-policy IPv4/IPv6 unicast input it received: each
accepted route, and each rejected route that a different validation outcome
would have admitted. A reject that holds for every validation outcome (a bogon,
an IRR mismatch) is not kept. The kept rejected routes count as received as soon
as a received-prefix limit is added, as described for
[`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy). A changed VRP
snapshot re-runs import policy for the retained routes covered by the changed
VRPs; a changed ASPA snapshot does the same for routes whose `AS_PATH` contains
a changed customer ASN. Newly admitted routes enter the RIB and newly rejected
ones are withdrawn through the ordinary inbound path, and no ROUTE-REFRESH is
sent.

Under `max_prefix_action = "shutdown"`, the prefix limits allow for this work
as they do under
[`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy): a change that
swaps which routes are accepted does not close the session, but a result above
a limit does. For a new import policy the daemon asks the peer for its routes,
unless `retain_pre_policy` is on. If such a policy comes during this work, routes
above a limit at that point have what is left of the five minutes to go. A
session that is still above the limit when the peer is done closes at the end of
that time, not at once. Under `"block"`, a route that a limit withholds is not
kept. It comes back with the route refresh that is requested when the limit has
room, or when the peer announces it again.

After a Cache Reset, rustbgpd requests a full table. If the merged data
stays the same, rustbgpd skips re-evaluation. With a previous table for
that cache, it checks only the affected routes described above. It checks
all retained routes if there is no previous table or the list of changes
is larger than the new table. In either case it works in batches.

When an enhanced refresh ends, routes the peer did not send again immediately
stop counting toward the reject limit. The session frees their retained input
in batches, including during incoming UPDATEs. Prefix-limit accounting still
walks the session's routes at the start and end of a refresh.

Each session keeps at most 65,536 live retained rejects. A session that exceeds the
bound discards its retained input, logs a warning, and falls back to inbound
Route Refresh for later changes until the session resets;
`bgp_validation_import_refreshes_total{outcome="fallback_refresh"}` counts each
fallback. If the overflow interrupts queued work, or drops a path that waited
for room under the peer's limit on received paths, the session requests the
unicast replay immediately. Such a path counts again only when the peer sends it
again. If it is still over the limit then, `max_prefix_action = "shutdown"`
closes the session. A peer without Route Refresh cannot be asked; the session
logs a warning and goes on without the path. FlowSpec import still sees the
destination prefix's RPKI state and is not retained, so negotiated FlowSpec
families keep Route Refresh. An import policy that starts depending on validation state
during an established session falls back the same way until an enhanced Route
Refresh (RFC 7313) has replayed every negotiated unicast family, or until the
session resets. If the session negotiated no IPv4 or IPv6 unicast, there is
nothing to rebuild. A VRP change still requests negotiated FlowSpec routes,
but not unrelated families. A peer whose import-policy Route Refresh failed
and awaits retry also falls back, because its retained input predates the
policy change.

While a peer is down, rustbgpd does not rerun import policy on its GR or
LLGR routes, with or without this setting. Each keeps its last import
decision until the peer sends it again or End-of-RIB or a stale timer
removes it. Cache changes still change its validation states, which export
policy and, with `rank_by_validation`, best-path selection read. If the process
runs out of ASPA source contexts, affected paths keep their stored ASPA verdict on cache changes (see
[known issues](known-issues.md)).

The retained input costs memory in proportion to the routes received from
validation-dependent peers. In the October 2026 A/B at 700 dual-stack members
and 400,400 routes, the store held 52.5–69.8 MiB more at steady state
(137–183 bytes per route) and peaked 44.6–68.7 MiB higher during a delta
([receipt](../perf/rpki-local-revalidation-2026-10-13.md)). RFC 9324 Section 4
requires this control to be global, so it is not available per neighbor. Like
the rest of `[rpki]`, changing it requires a restart. IRR and other policy
dataset swaps still use Route Refresh, unless the neighbor keeps all its routes
under [`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy).

Drop RPKI-invalid routes (recommended):

```toml
[[policy.definitions.rpki-filter.statements]]
match_rpki_validation = "invalid"
action = "deny"
```

Prefer valid routes with higher LOCAL_PREF:

```toml
[[policy.definitions.rpki-prefer.statements]]
match_rpki_validation = "valid"
action = "permit"
set_local_pref = 200

[[policy.definitions.rpki-prefer.statements]]
match_rpki_validation = "not_found"
action = "permit"
set_local_pref = 100
```

### Monitoring

Prometheus metrics exposed at the configured metrics endpoint:

| Metric | Description |
|--------|-------------|
| `bgp_rpki_vrps{afi="ipv4\|ipv6"}` | Current VRP entries by address family identifier |
| `bgp_rpki_cache_records{cache,kind}` | Per-cache distinct IPv4 VRPs (`ipv4`), IPv6 VRPs (`ipv6`) and ASPA customers (`aspa`) before merging; removed on flush or expiry |
| `bgp_rpki_cache_record_drop{cache}` | `1` while the cache remains more than 2% below its [pre-drop record count](operations.md#rpki-cache-loses-records); removed on flush or expiry |
| `bgp_rpki_cache_effective_expire_seconds{cache}` | Effective expire interval per cache after the two-day maximum and `max_expire_interval` are applied |
| `bgp_rpki_cache_end_of_data_ready{cache}` | Retained validated End-of-Data readiness per cache; includes empty tables and remains ready through reconnect until flush or expiry |
| `bgp_rpki_cache_connected{cache}` | Whether an RTR session to the cache is established; `0` whenever it is down, including while an ordinary disconnect's retained contribution is still in use |
| `bgp_rpki_rtr_client_restarts_total{cache}` | Times the cache's RTR client panicked and restarted its session; the restart is handled as an ordinary session loss |
| `bgp_rpki_rtr_record_limit_refusals_total{cache,limit}` | Times the cache's RTR session was refused for exceeding `max_records_per_cache` (`limit="per_cache"`) or `max_records_total` (`limit="total"`); the last accepted data is retained and the next connection asks for a full table. `0` from startup for each configured cache and limit |
| `bgp_rpki_task_restarts_total{task}` | Panics the VRP manager (`vrp_manager`) or the validation-table forwarder (`vrp_forwarder`) recovered from in place |
| `bgp_rpki_cache_resync_pending{cache}` | `1` while waiting for a full table after a recovered panic or an update that expired before application, `0` otherwise. After a panic, the last applied data remains usable until expiry. An expired update removes that cache's data before resync |
| `bgp_rpki_cache_end_of_data_age_seconds{cache}` | Seconds since the cache's last accepted End of Data; present only while a contribution is retained, removed on flush or expiry |

`NotFound` includes startup before validated data and the state after all
applicable retained cache contributions flush or expire. The readiness gauge
is operational state and cannot be matched in policy.

See [ADR-0034](../adr/0034-rpki-origin-validation.md) for design details.

---

## `[policy]`

Optional. Defining a policy or loading a `.rpol` file does not attach it.
A global chain applies in its direction only when neither the neighbor nor
its peer group supplies a policy for that direction.

### Named policy definitions

Named policies are reusable policy blocks defined under `[policy.definitions]`.
Each has a name, optional `default_action` (default: `"permit"`), and a list of
statements. The same named definitions and chain attachments can also be
managed at runtime through the gRPC `PolicyService`; successful mutations are
persisted back to TOML. Names must contain a non-whitespace character
and must not contain `(` or `)`, which mark
calls of parameterized `.rpol` policies.

#### Choosing TOML or `.rpol`

Choose TOML named definitions for an ordered, first-match
list where each statement is a flat conjunction of its populated match fields
(with field-local behavior such as OR within `match_community`), followed by a
`permit` or `deny` decision and optional route modifications. See
[Policy entries](#policy-entries) for the complete statement surface.

Choose [`.rpol`](rpol-language.md) for arbitrary Boolean expressions (`&&`,
`||`, `!`), language-declared typed prefix, community, and ASN sets, pure
functions, external dataset probes, or tests embedded beside the policy. TOML
and `.rpol` compile to the same typed policy IR, use the same evaluator, share
one named-policy namespace, and may coexist in a chain. See
[`.rpol` policy files](#rpol-policy-files-rpol_files-adr-0096) for loading and
mixed-chain rules.

```toml
[policy.definitions.reject-bogons]
default_action = "deny"
[[policy.definitions.reject-bogons.statements]]
action = "permit"
prefix = "0.0.0.0/0"
ge = 8
le = 24

[policy.definitions.set-lp-customer]
[[policy.definitions.set-lp-customer.statements]]
action = "permit"
prefix = "0.0.0.0/0"
le = 32
set_local_pref = 150

[policy.definitions.tag-ixp]
[[policy.definitions.tag-ixp.statements]]
action = "permit"
match_route_type = "external"
set_community_add = ["LC:65001:1:100"]
```

| Field            | Type   | Required | Default    | Description                             |
|------------------|--------|----------|------------|-----------------------------------------|
| `default_action` | string | no       | `"permit"` | Action when no statement matches (`"permit"` or `"deny"`) |
| `statements`     | array  | no       | `[]`       | Policy statements (same schema as inline entries) |

### Neighbor sets

Neighbor sets are reusable peer identity groups for policy matching. They live
under `[policy.neighbor_sets.<name>]` and can match by exact neighbor address,
remote ASN, and/or peer-group name. A policy statement references one with
`match_neighbor_set = "..."`. Neighbor sets are also manageable at runtime via
the gRPC `PolicyService`.
The set name must contain a non-whitespace character. A set needs at least one
address, ASN, or peer group, and every listed peer group must exist.

`addresses` cannot contain IPv6 link-local addresses. Two peers can both use
`fe80::1` on different interfaces, and an address match cannot tell them apart.
This restriction applies even with one configured peer: unnumbered neighbors can
appear later. Use `peer_groups` to select the intended peers, or `remote_asns`
if the policy applies to every peer in those ASes.

```toml
[policy.neighbor_sets.ixp-clients]
addresses = ["10.0.0.2", "10.0.0.3"]
remote_asns = [65002, 65003]
peer_groups = ["rs-clients"]
```

### Policy chains

Policy chains reference named definitions by name, evaluated in order with
GoBGP-style semantics:

- **Permit** — accumulate route modifications, continue to next policy
- **Deny** — reject immediately, stop the chain
- **After all policies** — implicit permit with all accumulated modifications

Global chains:

```toml
[policy]
import_chain = ["reject-bogons", "set-lp-customer"]
export_chain = ["tag-ixp"]
```

Per-neighbor chains (override global):

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
import_policy_chain = ["reject-bogons", "set-lp-customer"]
export_policy_chain = ["tag-ixp"]
```

When multiple policies in a chain both set a scalar value (e.g. `set_local_pref`),
the later policy wins. Community edits accumulate, but for the same community
a later removal cancels an earlier addition and vice versa.
Prepends accumulate too: each later `set_as_path_prepend` places its
copies to the left of the earlier ones, so two members that prepend 1 and 2
copies place 3, and a chain whose prepends could exceed 255 ASNs is rejected
when it is attached.

**Mutual exclusion:** A neighbor or peer group cannot have both a nonempty
inline policy and a nonempty policy chain in the same direction. Empty
lists count as omitted.

Automatic import-policy re-evaluation after policy-data changes is peer-scoped,
not prefix-delta-scoped. Each affected Established peer is asked to replay every
negotiated family. When negotiated, Enhanced Route Refresh can bracket that
replay with BoRR/EoRR, but does not reduce it to only affected routes. Active
recovery of routes previously rejected at import depends on negotiated Route
Refresh; otherwise, those routes wait for natural re-advertisement or a new
session's replay. Two settings re-evaluate unicast routes from memory instead of
asking the peer: [`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy)
for all of these changes, and
[`local_revalidation`](#local-re-evaluation-rfc-9324) for RPKI and ASPA changes
only.

### Conditional advertisements

Conditional advertisement (ADR-0137) advertises a set of routes to a
neighbor only while a condition route is present, or only while it is
absent. The usual case is a backup edge: announce a backup aggregate to one
upstream only while the primary upstream's default route is gone. It covers
IPv4 and IPv6 unicast and is an alpha feature outside the v1 inventory.

Definitions live under `[policy.conditional_advertisements.<name>]` and are
attached by name to static neighbors, directly or through their peer group:

```toml
[policy.conditional_advertisements.backup-via-transit-b]
advertise_policy = "backup-aggregates"
advertise_if = "absent"
condition_prefixes = ["0.0.0.0/0"]
condition_policy = "default-from-transit-a"
settle_time = 5

[[neighbors]]
address = "203.0.113.2"
remote_asn = 64502
conditional_advertisements = ["backup-via-transit-b"]
```

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `advertise_policy` | string | yes | -- | Named policy (TOML or `.rpol`, including call form) used as a predicate: the routes it permits are controlled. Its modifications are not applied |
| `advertise_if` | string | yes | -- | `"present"` or `"absent"`: the condition state in which controlled routes may be advertised |
| `condition_prefixes` | [string \| table] | yes | -- | Nonempty list of distinct IPv4 or IPv6 condition entries with no host bits set: an exact prefix string, or a prefix range table `{ prefix, ge, le }` (see below) |
| `condition_policy` | string | no | -- | Named policy used as a predicate over each condition candidate |
| `settle_time` | u32 | no | `5` | Seconds a changed condition must stay stable before it applies (0–600) |

Each referenced policy must exist, and a neighbor or peer group may attach
each definition once; either mistake is a load error. `DeletePolicy` refuses
to delete a policy that a definition references.

**Prefix ranges.** A `condition_prefixes` entry may be a table that matches
every prefix inside a base prefix within a length range, with prefix-list
semantics (the same rule as a policy statement's `prefix`/`ge`/`le`, and as
an FRR `ip prefix-list` entry used in an `exist-map`):

```toml
condition_prefixes = [
  "0.0.0.0/0",                                  # exact
  { prefix = "10.0.0.0/8", le = 24 },           # /8 through /24 inside 10/8
  { prefix = "2001:db8::/32", ge = 48, le = 64 },
]
```

With `le` only, lengths run from the base length to `le`; with `ge` only,
from `ge` to 32 or 128; with both, from `ge` to `le`; a table with neither
is the exact prefix. The bounds must satisfy
`base length <= ge <= le <= 32/128`, or the load fails. Ranges may overlap,
within one definition or across definitions. An exact entry is stored back
as a plain string.

**Peer groups.** `[peer_groups.<name>] conditional_advertisements` attaches
definitions to every static member that sets no list of its own; a member's
non-empty list replaces the group's, as for `export_policy_chain`. Dynamic
neighbors do not accept attachments and do not inherit a group's. The group
field is not part of the `SetPeerGroup` definition, so an API edit of the
group keeps it.

**The condition.** It is present when any current candidate for any prefix
matched by a `condition_prefixes` entry satisfies `condition_policy` (or
exists, when no `condition_policy` is set). Candidates are import-accepted routes in any
peer's Adj-RIB-In, including stale and losing Add-Path paths, plus locally
injected routes; the candidate need not be the best path.
`condition_policy` sees the candidate's source peer address, ASN, and peer
group; an injected route has none of them, so match route type `local` to
select it. A clean match makes the condition `present` even if evaluating
another candidate fails. Without a clean match, an evaluation error makes
the condition `unknown`, cancels the settle timer and holds the applied
state. An action can fail if it needs a value it cannot compute. A condition
on a missing value is simply false (see
[Conditions never fail](rpol-language.md#conditions-never-fail)).

**Timing.** A changed condition applies once it has stayed unchanged for
`settle_time`; a shorter blip changes nothing. At startup every definition
is pending, which suppresses its routes, until its first observation has
settled (and RFC 4724 selection deferral, when active, has released). With
`advertise_if = "absent"`, backup routes are therefore announced
`settle_time` after startup if the primary condition has not arrived.
After a planned restart, End-of-RIB toward an attached Graceful Restart helper
[waits for this](#planned-restart-wait-for-returning-neighbors).

**The gate.** For an attached neighbor, each candidate route that reaches
the export chain is first checked against every attached definition that is
not advertising. A definition's `advertise_policy` permit suppresses the
route; an evaluation error also suppresses it (fail closed: an action that
needs a value it cannot compute; a condition on a missing value is simply
false, see [Conditions never fail](rpol-language.md#conditions-never-fail));
only a clean reject lets the route continue to the neighbor's export chain,
which still applies its modifications. For each export decision, the
`advertise_policy` checks and the export chain read the same set of dataset
contents, even during a reload. This does not change when a `condition_policy`
observation takes effect. Earlier export checks (split horizon, route
reflection, family, LLGR, ORF, RFC 1997, route-server control) keep their
order and their first denial. Suppression is a silent withdraw: it is not an
export-policy denial and does not appear in policy counters. Under Add-Path
each path is checked separately; with `per_client_best` the next ranked
candidate is advertised. A change of applied state re-evaluates the attached
neighbors' Adj-RIB-Out through the ordinary resync. Attached neighbors leave
update-group sharing. `rbgp neighbor` shows `conditional_advertisement`
unless another [fallback reason](#update-groups-automatic), such as
`add_path_send`, takes precedence.

**Status.** `rbgp policy conditional-advertisements` (alias `conditional`;
`PolicyService.ListConditionalAdvertisements`) lists each installed
definition, meaning each one attached to at least one static neighbor. For
each, it shows every condition entry's own observation (for a range, also
the number of present prefixes in it and up to eight of them, for example
`10.0.0.0/8 le 24 present (3 matching: 10.1.0.0/16, 10.2.0.0/16,
10.3.0.0/24)`), the whole
condition (`present`, `absent`, or `unknown`) and how long it has held, the
applied state (`pending`, `advertise`, or `suppress`), the settle timer
(pending with the time left, held by selection deferral, or settled), and
the attached neighbors. `--json` prints the same fields.
The applied state is the gate's: a neighbor is sent the routes it allows
shortly after it changes, and later while the first table after a planned
restart is still being sent. `rbgp rib advertised PEER` lists what the
neighbor has been sent.

**Explain.** `rbgp rib --prefix P advertised PEER --explain` reports a
`conditional_advertisement` step just before the export policy, with code
`conditional_advertisement_suppressed` (naming the definition, the present
condition prefix or every configured entry when absent, and the state) or `conditional_advertisement_eval_error` (naming the
failing policy and term).

**Reload.** Definition and attachment edits apply through the SIGHUP
generation route and policy edits (`SetPolicy`, `.rpol` reload); see the
[reload matrix](reload-matrix.md). A definition whose content is unchanged
keeps its state; a new or changed definition is evaluated immediately
against the current RIB. A failed generation restores the previous
definitions with their applied state and settle deadlines, also after a
dataset swap, and then observes them again. A definition that it neither
edited nor published a condition dataset for keeps its current state. A
dataset swap read by an `advertise_policy` re-evaluates the attached neighbors' exports;
one read by a `condition_policy` re-observes the condition under
`settle_time`. The exception is a reload that also does one of these:

- changes the policy, conditional advertisements, or export settings of a
  neighbor that reads a changed dataset;
- changes the inbound prefix limits of a neighbor whose import policy reads a
  changed dataset;
- removes or replaces a neighbor whose conditional advertisement reads a
  changed dataset.

Every condition whose `condition_policy` or `advertise_policy` reads any dataset
changed in that reload is then evaluated at once, on every neighbor, and a
`settle_time` already running for it ends.
To keep the delay, change the datasets and the policy in two separate reloads.

Differences from FRR's `advertise-map`: conditions are event-driven rather
than scanned every 60 seconds; the advertise policy only filters, so the
neighbor's export chain always applies and the advertise policy's set
actions never do; and startup waits for `settle_time` instead of advertising
immediately.

### Route flap dampening preparation (alpha)

The optional `[policy.route_flap_dampening]` schema and pure penalty engine
are preparation for received-route dampening. **No route is dampened in this
slice.** Effective enablement is rejected at startup, reload and runtime
neighbor admission, in both `suppress` and `observe` mode. The fields remain
outside the v1 contract. Omitting them preserves existing behavior and the
persisted configuration shape.

```toml
[policy.route_flap_dampening]
apply_to_ebgp = false
half_life = 900          # seconds
reuse = 750
suppress = 6000
max_suppress_time = 3600 # seconds
mode = "suppress"       # "observe" is also accepted while disabled
```

`half_life` accepts 60–2700 seconds; `reuse` accepts 1–49999; `suppress` must
exceed `reuse` and be at most 50000. `max_suppress_time` must be at least
`half_life` and at most 14400 seconds. The computed ceiling is
`reuse * 2^(max_suppress_time / half_life)`: it must be at least `suppress`
and at most 1000000. The default ceiling is 12000. Invalid parameters are
refused even when enablement is off.

The optional `route_flap_dampening` boolean resolves from the neighbor,
then its peer group, then `apply_to_ebgp`. An explicit false overrides
inherited true. An explicit true on an iBGP neighbor or route-server client
is refused; inherited settings do not apply to those roles. An effective
true on an eligible static or dynamic eBGP peer is refused until runtime
integration exists. A dynamic range accepting any ASN is potentially eBGP
and is checked before admission. `SetPeerGroup` and unrelated neighbor
mutations preserve the file-only settings. Disabled parameter edits adopt
through the SIGHUP generation snapshot; incompatible sequential edits are
rejected, as the [reload matrix](reload-matrix.md) describes.

The standalone engine accounts for withdrawals (+1000), attribute changes
(+500) and re-announcements (+0), with exponential decay, suppress/reuse
hysteresis and one removable deadline per history key. Due processing and
history retirement have explicit entry budgets; read-only inspection returns a
decayed penalty without changing eligibility. Accepted dynamic-range provenance
and the negotiated ASN now accompany RIB session registration and queued input.
Committed owner publication now follows settled configuration authority, and
original wire input retains its admission identity and publication eligibility.
Replacement sessions remain ineligible until their owned configuration operation
settles, even when a role-only change preserves the configured owner. The internal bounded-history
consumer is exercised with explicit test budgets; production does not install
histories or choose retention limits. Owner capacity is currently checked at
final publication, so test-installed history can fence a configuration change
after runtime or persistence effects. Reserving candidate owner credits before
those effects remains required before live enablement. There is still no
held-route integration or actor timer, and these preparations do not authorize
effective enablement.
Future release decisions must resolve keys against current route/session state
rather than saved routes.
These requirements address the identity and release-order questions in the
historical [ADR-0138](../adr/0138-route-flap-dampening.md); its parked design
and modeled memory figures remain historical, not runtime evidence.

### `.rpol` policy files (`rpol_files`, ADR-0096)

Policies written in the rustbgpd policy language
([`rpol-language.md`](rpol-language.md)) load from files referenced in
`[policy]`:

```toml
[policy]
rpol_files = ["policies/core.rpol", "policies/customers.rpol"]
```

- **Paths** are relative to the config file's directory (absolute paths
  work too). After a successful load the daemon carries them as
  absolute paths, so runtime config snapshots and transaction
  candidates stay loadable regardless of working directory.
- **Compile-at-load:** every file is parsed and typechecked at config
  load; any diagnostic (rendered with source excerpts, like
  `rbgp policy check`) is a config load error — a broken `.rpol` file
  never half-loads.
- **Import roots (`rpol_roots`):** an optional array of extra
  directories for `.rpol` `import` resolution. An import resolves
  against the importing file's directory first, then against these
  roots in order; the resolved file must stay inside the main file's
  directory or one of the roots. Relative entries resolve against the
  config file's directory and are rewritten absolute at load, like
  `rpol_files`. See [`rpol-language.md`](rpol-language.md) for module
  resolution details.
- **Graph budget (`rpol_max_graph_bytes`):** total source-byte budget
  for each compilation unit's resolved module graph (the `rpol_files`
  entry plus everything its `import` graph pulls in), range
  1 MiB–4 GiB. Default 256 MiB: large enough that IRR-scale
  route-server policies (a 320-member exchange with 1k–40k-entry IRR
  prefix lists renders to ~65 MB) load with headroom, while still
  stopping unbounded or recursively generated graphs at load time. A
  unit over the budget is a config load error naming the file. For API
  candidates below `operator_only`, the source-read budget is clamped to the
  running config's value, even if the candidate specifies a larger value.
  A candidate value inside the accepted 1 MiB–4 GiB range is clamped
  rather than rejected; a value outside that range is still rejected.
  Runtime transactions separately refuse changes to this setting.
- **Test gate (`require_passing_tests`, default `false`):** when `true`,
  every load runs the in-language `test` blocks of each loaded unit
  (each unit that defines a policy) after compiling it. A failing test,
  including an unexpected evaluation error, is a config load error naming
  the file, each failed test, and its expected and actual outcome: the
  daemon refuses to start, and a SIGHUP reload is rejected without runtime
  effect, keeping the running policy. Tests read only their own fixtures and
  `dataset` overrides, never live data. Read from the incoming config on
  every load, like `rpol_max_graph_bytes`. `rustbgpd --check` runs the tests
  whether or not this is set.
- **One namespace:** `.rpol` policies and `[policy.definitions]` TOML
  policies share the named-policy namespace. A name defined by both —
  or by two `.rpol` files — is a load error naming both sources.
- **Chain references:** chains mix TOML and `.rpol` policies freely.
  Parameterized `.rpol` policies are referenced in call-form, monomorphized
  at load. An argument is an integer, a standard community (`65000:100`),
  an IP address, or the name of a set or dataset for a set-typed
  parameter
  ([parameter types](rpol-language.md#parameters)):

```toml
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
import_policy_chain = ["customer-in(200, cust-65001)", "bogon-filter", "toml-defined"]
```

  Unknown names, wrong arity, an argument of the wrong type, a set
  argument that names no set or dataset of the parameter's kind, and an
  out-of-range `prepend` count or unusable `set next-hop` address are load
  errors.
- **Reload:** editing a referenced `.rpol` file and sending SIGHUP
  recompiles it and hot-applies the changed chains to exactly the
  peers whose resolved policy actually changed (import edits require the
  same replay as `[policy.definitions]` edits). `rbgp config diff` reports the change
  under the policy section.
- **Scope notes:** with external `.rpol` graphs or policy datasets declared,
  native config transactions (plan/apply/rollback, commit-confirm included)
  are admitted only when the planner's fresh capture of every declared
  external file is byte-identical to the accepted snapshot's recorded
  identity (ADR-0130). The files live outside the candidate TOML,
  transaction token, and rollback payload, so any drift — including a
  comment-only rewrite — fails closed without mutation; deploy changed TOML,
  `.rpol` graphs, and datasets together, then use SIGHUP. gNMI Set never
  verifies external inputs and stays fully fenced while they are present.
  True no-ops and pure `[[fib_tables]]` transactions with unchanged external
  inputs remain available because the FIB executor substitutes only its
  targeted table set.
  `rbgp policy explain --direction import|export` statement
  traces cover `.rpol` chain members at term granularity, and
  `rbgp policy stats --direction import|export|both` reads the installed chains' live per-term hit
  counters (see [`rpol-language.md`](rpol-language.md)).

Test `.rpol` policies without touching the daemon
(`rbgp policy check file.rpol` — runs the file's in-language `test`
blocks locally) or against the daemon's live RIB read-only
(`rbgp policy test` — see [`rpol-language.md`](rpol-language.md)).

### External policy datasets (`[policy.datasets]`)

A `[policy.datasets.<name>]` entry binds a dataset to a snapshot file
here:

```toml
[policy.datasets.customers]
path = "/var/lib/rustbgpd/datasets/customers.list"
```

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `path` | string | (required) | Snapshot file for the declared dataset: one entry per line, `#` comments, entries in the declared kind's set-literal syntax. Relative paths resolve against the config file's directory and are rewritten absolute at load. |

- The dataset's **kind** lives in the `.rpol` declaration
  (`dataset asn-set customers`), not here — the config only maps
  names to files. Each `rpol_files` entry and its imports compile as one
  unit. If the unit defines a policy, all its `dataset` declarations
  count, even those in an imported file that defines no policy itself.
  A unit with no policies contributes no declarations and needs no
  bindings. For the collected declarations, every declared dataset
  needs an entry and every entry needs a declaration; a declaration
  without an entry, an entry without a declaration, and one name
  declared with two kinds across those units are load errors.
- Files are read at config load and re-read on every SIGHUP reload
  (the refresh trigger — there is no file watcher or dedicated RPC).
  Changed content swaps atomically (generation bump) and refreshes
  only the peers whose chains or conditional advertisements read the dataset;
  unchanged content is a no-op. For an import-chain reference, each affected
  Established session replays retained input where sufficient or requests
  Route Refresh for negotiated receive families, not only routes matching
  changed dataset entries. If any affected Established import session has
  neither enough retained input nor Route Refresh, the daemon refuses the
  dataset change. Enhanced Route Refresh, when negotiated, can bracket
  the replay with BoRR/EoRR but does not narrow it to changed routes.
  Recovery of previously rejected routes depends on
  negotiated Route Refresh and the peer's replay, unless the neighbor keeps its
  unicast routes under
  [`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy).
  Export-chain references instead re-evaluate export policy and refresh the
  resulting advertisements. Shared update groups recompute once per affected
  group, including per-client-best selection; changed verdicts withdraw denied
  routes and announce newly permitted routes without reinstalling chains
  or resetting their counters. A reload that also changes a neighbor that reads
  the dataset can install the chains again; see the
  [reload matrix](reload-matrix.md#policy).

  Every declared file must load at startup. On SIGHUP, one malformed or
  unreadable file **rejects the whole reload**. The prior snapshot keeps
  serving and the candidate stays on disk. A failed refresh of an existing
  dataset of the same name and kind increments
  `bgp_policy_dataset_refresh_errors_total{dataset}` and records the reason
  in `rbgp policy stats --direction both` (up to 512 bytes). A new dataset that fails to load
  has no counter or status. An accepted reload clears the error even with
  unchanged content; a refusal for another reason keeps it.
- Adding, removing, or re-mapping a `[policy.datasets]` entry is
  reloadable: together with the matching `.rpol` and `[[neighbors]]`
  changes (a route-server member joining or leaving with its own
  datasets, say), it applies on SIGHUP as one runtime generation, and a
  later failure restores the prior binding set. This also holds when the
  joining or leaving neighbor carries `md5_password` or `ttl_security`.
  Dataset changes combined with TCP-AO rotation, an MD5/GTSM edit to a
  neighbor that stays configured, `[[dynamic_neighbors]]`, EVPN runtime
  tables, `[[fib_tables]]`, or the honor knobs are rejected before any
  effect; see the
  [reload matrix](reload-matrix.md#sighup-reload-routes).
- Bounds: 64 MiB and 1,000,000 records per file; at most 16 datasets
  per `.rpol` compilation unit, and at most 16 distinct datasets across
  the members of one composed policy chain. A chain over that bound is
  refused at load and reload.
- Producers should write-temp-then-rename so a refresh never reads a
  torn file. Full format, semantics, and the operator how-to:
  [`rpol-language.md`](rpol-language.md) § Datasets.

### Import-decision explain (`[policy.explain]`)

**Opt-in.** Controls the per-session import-decision cache that backs
`PolicyService.ExplainImportPolicy` and `rbgp policy explain --direction import`
(ADR-0073). Every import evaluation — permit **and** deny — is recorded
at the transport eval site keyed by `(AFI, SAFI, prefix, path_id)`, so a
prefix that was denied and never reached the RIB stays explainable.

Omitting the section leaves import explain **disabled**: the inbound
path stores nothing, no cache is allocated, and explain queries answer
`cache_disabled`.

```toml
[policy.explain]
enabled = true
cache_size = 4096
```

| Field        | Type    | Required | Default | Description |
|--------------|---------|----------|---------|-------------|
| `enabled`    | bool    | no       | `false` | Gates the cache write-path. When `false` (the default), the inbound UPDATE path skips the compact decision/context snapshot entirely (one boolean check, nothing stored), the session allocates no cache, and explain queries answer `cache_disabled` (distinct from `not_seen`; the CLI renders it as an error naming the config lines to add). |
| `cache_size` | integer | no       | `4096`  | LRU capacity **per session**, one entry per `(AFI, SAFI, prefix, path_id)`; maximum 2,097,152. Zero is treated as one. The 4096 default suits fabric / partial-table peers; raise it toward the expected decision count for more coverage. The index grows as entries arrive. |

**Both settings are global.** There is no per-peer or per-group
override: `enabled` is on or off for the whole daemon, and `cache_size`
is one number applied to every session. "Enable it, but not on the hot
full-table peers" is not a posture this knob offers — it is the whole
daemon, or nothing.

**Sizing the choice.** `cache_size` limits decisions, not bytes. At the
default 4,096 entries, the [allocation probe](../../crates/transport/tools/rejected_route_store_allocation.rs)
measured 1,515,792 bytes per session (about 370 B per entry, including
the LRU index) on 64-bit Linux. It used one IPv4 prefix per UPDATE, four
ASNs, four standard communities and no policy edits. These are live heap
bytes requested, not process RSS or an upper bound.

Decisions from one UPDATE share its communities and AS path. Consecutive
decisions with identical policy edits also share those edits. For example,
64 /24s and 1,000 standard communities in one **Extended Message** retain
4,000 bytes of community values once. If policy removes all 1,000 values,
the shared removal list adds another 4,000 bytes. Alternating policy
results can retain separate lists for every prefix.

With **one prefix per UPDATE**, even identical attributes occupy separate
snapshots. At 4,096 live entries, near-full messages can cost the following
**per session** for standard community values alone:

| UPDATE size | Communities per UPDATE | Retained values |
|---|---:|---:|
| 4,096 bytes | 1,010 | 16.5 MB |
| 65,535 bytes | 16,370 | 268 MB |

rustbgpd advertises Extended Message support and accepts the larger size
from any established peer, even if that peer did not advertise it. Budget
separately for the index, decisions, AS paths and policy edits. A removal
list for every community can roughly double the figures in the table.

Each session also remembers keys the cap evicts, so an evicted prefix
answers `evicted` rather than `not_seen`. That memory grows only after
eviction starts: allocator-counted requested bytes are about 19 B per evicted
key and 27–34 B per key with a nonzero Add-Path identifier. It is capped at
`min(4 × cache_size, 2,097,152)` keys per session — about 310 KB (or up to
about 550 KB with nonzero Add-Path identifiers) at the default
`cache_size = 4096`, and at most about 38 MB (72 MB Add-Path) at the
2,097,152 ceiling. After overflow the cache still records new decisions,
but every unknown key answers `evicted` until session reset. This does not
prove that the peer advertised the path.

The index grows as entries arrive. A withdrawal keeps a lightweight
decision but releases its reference to the UPDATE. The last such release
frees the snapshot. The [October 2026 quiet-host receipt](../perf/explain-cache-quiet-host-2026-10.md)
measures the lazy index before snapshot sharing.

This is **diagnostic state only** — it never affects which routes are
accepted. Scope is IPv4 / IPv6 unicast. The cache resets on peer session
reset and is **not durable across restart**. A reload applies both fields at
each peer's next session; a session already established keeps its current
behavior until it re-establishes. See
[`reload-matrix.md`](reload-matrix.md) and the "Explain an import
decision" runbook in [`OPERATIONS.md`](operations.md).

### Rejected-route retention (`[policy.reject_retention]`)

Optional. Controls the per-session rejected-route retention store that
backs `rbgp rib received <peer> --rejected` and
`PolicyService.ListRejectedRoutes` — the looking-glass filtered-route
surface. Every rejected inbound unicast announcement — policy deny
(including RPKI/ASPA-driven denies), RFC 9234 OTC route-leak drop,
strict-peer next-hop ownership, AS_PATH/reflection loop, and RFC 7606
treat-as-withdraw — is retained with its canonical reason token, so a
member's "why isn't my route accepted?" is answerable without knowing
the prefix in advance. An identity that is later accepted or explicitly
withdrawn drops out of the store.

```toml
[policy.reject_retention]
enabled = true
capacity = 1024
```

| Field      | Type    | Required | Default | Description |
|------------|---------|----------|---------|-------------|
| `enabled`  | bool    | no       | `true`  | Gates retention entirely. When `false`, the reject paths skip entry construction (one boolean check per gate) and the query surface reports the disabled state as a configuration fact rather than an empty answer. |
| `capacity` | integer | no       | `1024`  | Per-peer retention cap, LRU on rejection recency; maximum 2,097,152. Zero is treated as one. A reject storm converges on the most recent `capacity` rejections. Each entry is one rejected `(AFI, SAFI, prefix, path_id)` with its reason and a compact attribute summary, ≤ ~512 bytes realistic worst case ⇒ ~0.5 MiB bound per peer at the default. Raise it toward the expected member announcement count for full coverage on route-server fleets. |

With retention enabled, a clean permitted UPDATE does not construct a
rejection summary. The first policy, OTC, or next-hop-ownership rejection in
an UPDATE builds one bounded prototype shared by that UPDATE's identities.

Like `[policy.explain]`, this is **diagnostic state only** — it never
affects which routes are accepted. Scope is IPv4 / IPv6 unicast.
Max-prefix enforcement is not an import rejection: `shutdown` tears the
session down, and `block` withholds routes without retaining them. An entry
leaves the store when the peer withdraws the route, when import policy later
accepts it (even if max-prefix `block` then withholds it), or when an RFC 7313
enhanced route refresh ends (End-of-RIB-Refresh or the window timeout) without the peer
re-announcing it. The store resets on peer session reset. Both
fields apply at each neighbor's next session; see
[`reload-matrix.md`](reload-matrix.md) and the "Answer a member's 'why
is my route filtered?'" runbook in [`OPERATIONS.md`](operations.md).

When a received-prefix limit is full, `max_prefix_action = "block"` keeps
new prefixes out of this store even if import policy or an inbound check
rejects them. They cannot evict earlier rejections. Peers can still update
a rejection for a prefix that already occupies a slot.

The same bounded store is the authority for RFC 9972 BMP policy-rejection
statistics (type 22). With retention enabled and zero evictions since the
session reset, each negotiated IPv4/IPv6-unicast family is reported with its
count of retained policy denials, including an explicit zero and including
when Add-Path receive is negotiated (the retained identity includes `path_id`).
Type 22 excludes denials withheld by a received-prefix limit. Disabled retention or
the first capacity eviction makes the count unavailable, so type 22 is omitted
until the next session reset rather than exported as a false lower bound.

The pre-policy Adj-RIB-In route count (BMP RFC 7854 type 7 and RFC 9972
types 18/19) is accepted routes plus retained rejections other than RFC 7606
treat-as-withdraw, so it needs the same authority, plus no max-prefix `Block`
withholding since the session reset and no unicast Add-Path receive. An
enhanced route refresh sweeps unreplayed rejections and accepted routes on the
same boundary, so the count stays exact across it. Type 19
covers each negotiated IPv4/IPv6-unicast family. Types 7 and 18 are totals,
so they are sent only when no other family is negotiated: other families do
not retain denied routes. Raise `capacity` toward the expected rejected-route
count to keep these statistics available.

---

## Policy entries

Named-definition statements (`[[policy.definitions.<name>.statements]]`)
and per-neighbor inline entries (`[[neighbors.import_policy]]` /
`[[neighbors.export_policy]]`) share the same schema.

### Match conditions

Each entry must have at least one match condition. Multiple conditions on the
same entry are ANDed.

| Field                    | Type     | Required | Description                                           |
|--------------------------|----------|----------|-------------------------------------------------------|
| `prefix`                 | string   | no*      | Network prefix in CIDR notation (IPv4 or IPv6)        |
| `ge`                     | u8       | no       | Minimum prefix length to match (inclusive)            |
| `le`                     | u8       | no       | Maximum prefix length to match (inclusive)            |
| `match_community`        | [string] | no*      | Community match criteria (see below). OR within list. |
| `match_as_path`          | string   | no*      | AS_PATH regex (Cisco/Quagga style, `_` = boundary)    |
| `match_neighbor_set`     | string   | no*      | Named neighbor set matched against the evaluation peer |
| `match_route_type`       | string   | no*      | Route source type: `"local"`, `"internal"`, `"external"`. `"local"` never matches a route imported from a peer |
| `match_evpn_route_type`  | u8       | no*      | Outside the v1 configuration inventory. EVPN route type (RFC 7432 §7 / RFC 9136 / RFC 9251): 1 EAD, 2 MAC/IP, 3 IMET, 4 Ethernet Segment, 5 IP Prefix, 6 SMET (values outside 1-6, including 0, are rejected). Non-EVPN routes never match a set value |
| `match_as_path_length_ge`| u32      | no*      | Minimum AS_PATH length to match (inclusive)           |
| `match_as_path_length_le`| u32      | no*      | Maximum AS_PATH length to match (inclusive)           |
| `match_local_pref_ge`    | u32      | no*      | Minimum `LOCAL_PREF` to match (inclusive)             |
| `match_local_pref_le`    | u32      | no*      | Maximum `LOCAL_PREF` to match (inclusive)             |
| `match_med_ge`           | u32      | no*      | Minimum MED to match (inclusive)                      |
| `match_med_le`           | u32      | no*      | Maximum MED to match (inclusive)                      |
| `match_next_hop`         | string   | no*      | Exact next-hop IP address to match, in any family except FlowSpec |
| `match_rpki_validation`  | string   | no*      | RPKI state: `"valid"`, `"invalid"`, or `"not_found"`. Every route is `"not_found"` until the first RPKI table loads, and [contexts without origin validation](#validation-states) stay `"not_found"`. Rejecting it can [cost helpers their routes after a planned restart](#planned-restart-wait-for-returning-neighbors) |
| `match_aspa_validation`  | string   | no*      | ASPA state: `"valid"`, `"invalid"`, or `"unknown"`. Every route is `"unknown"` before the first accepted RTR transfer. Even a [v1-only cache](aspa-conformance.md#cache-state-and-verdicts) initializes an empty table |
| `action`                 | string   | yes      | `"permit"` or `"deny"`                                |

*At least one of `prefix`, `match_community`, `match_as_path`,
`match_neighbor_set`, `match_route_type`, `match_evpn_route_type`,
`match_as_path_length_ge`, `match_as_path_length_le`,
`match_local_pref_ge`, `match_local_pref_le`, `match_med_ge`,
`match_med_le`, `match_next_hop`, or
`match_rpki_validation` / `match_aspa_validation` is required.

ASPA verification is an IPv4/IPv6-unicast edge-ingress signal. eBGP routes
are verified even when no BGP Role is configured; a Role selects verification
direction. The first-AS check still applies when `route_server_client = true`:
that flag identifies the remote peer as a route-server member. Only a local
`route_server_client` Role is exempt, because a remote route server transparently relays
the member's AS_PATH without adding its own ASN. RFC 6793 OLD peers are checked
after AS_PATH reconstruction. The exception is a peer with a 4-byte ASN that
does not advertise the 4-octet AS capability: its OPEN carries only AS_TRANS
(23456), so its received AS_PATH must start with 23456, and ASPA treats the
neighbor ASN as unknown. Such a peer can claim any first ASN in AS4_PATH, and
ASPA can still return `"valid"` for that path. Routes learned over iBGP
always present `aspa = "unknown"` to import policy and keep that state across
ASPA cache revalidation, following
`draft-ietf-sidrops-aspa-verification-34` §6.2, which makes the procedures
not applicable to internal sessions.

### Route modifications (set actions)

These fields modify matching routes. Only valid with `action = "permit"`.

| Field                  | Type        | Description                                        |
|------------------------|-------------|----------------------------------------------------|
| `set_local_pref`       | u32         | Set LOCAL_PREF on matching routes. eBGP export strips it even when set by policy |
| `set_med`              | u32         | Set MED on matching routes                         |
| `set_next_hop`         | string      | `"self"` or an IP address                          |
| `set_community_add`    | [string]    | Communities to add (standard, EC, or LC format)    |
| `set_community_remove` | [string]    | Communities to remove                              |
| `set_as_path_prepend`  | table       | `{ asn = 65001, count = 3 }` (ASN 1–4294967295, count 1–10) |

Ordinary eBGP export omits a learned route's MED by default. Export policy
can still match the received MED and use `set_med` to advertise a metric
to that neighbor, including zero. iBGP and transparent route-server clients
retain the route's MED by default. The advertised-routes view shows the
post-policy RIB attributes before the session applies this wire filter.
See [RFC 4271 §5.1.4](https://www.rfc-editor.org/rfc/rfc4271#section-5.1.4)
and [RFC 7947 §2.2.3](https://www.rfc-editor.org/rfc/rfc7947#section-2.2.3).

`set_next_hop` refuses an unspecified (`0.0.0.0`, `::`) or multicast address
at config load, reload and API policy edits; IPv4 and IPv6 link-local
addresses are accepted. `.rpol` `set next-hop` applies the same rule.

`set_next_hop` follows the route's address family. An IPv6 address on an IPv4
unicast route is an RFC 8950 next hop, sent in `MP_REACH_NLRI` only toward a
peer that negotiated Extended Next Hop. Toward any other peer the route takes
its default next hop, as if the policy set none: self for an ordinary eBGP
peer (withheld as `missing_ipv4_next_hop` on IPv6 transport, which has no
local IPv4 address), the stored next hop for iBGP and route-server clients; a
warning reports the export pass. An IPv4 address does not apply to an IPv6
unicast route, whose `MP_REACH_NLRI` next hop must be IPv6 (RFC 2545
§3). The last applicable next-hop action still wins, even within one
`.rpol` term: an IPv4 action after an IPv6 rewrite leaves that rewrite
in effect on IPv6 routes. Within a single `.rpol` term on RTC or BGP-LS,
however, a later `set next-hop self` replaces an earlier explicit address
(leaving no rewrite, because `self` does not apply to those families);
put them in separate terms to keep the explicit address.
rustbgpd does not originate 6PE or 6VPE routes and never converts an IPv4
`set_next_hop` into an IPv4-mapped IPv6 address. To set one deliberately, give
the IPv6 form, such as `"::ffff:192.0.2.9"`. A received IPv4-mapped next hop
is reflected unchanged. On import, `"self"` for an IPv6 route resolves to the
session's local IPv6 address, else `local_ipv6_nexthop`; with neither (IPv4
transport and no `local_ipv6_nexthop`) the route keeps its received next hop.
For an IPv4 route it resolves to the session's local address, but over IPv6
transport only when the session negotiated Extended Next Hop; otherwise the
route keeps its received IPv4 next hop.
On export, `"self"` for an IPv6 route with neither address withholds the route
(`missing_ipv6_next_hop`).

Export unicast next-hop decisions are part of the peer's advertised state. If
an unchanged policy switches between `"self"` and the received next hop because
a route's matching attributes change, the route is re-announced when its
prepared next hop changes, even if the policy removes those matching attributes.
An action change that produces the same UPDATE bytes for that peer needs no
extra announcement. This also applies to a per-client-best runner-up becoming
the winning route; no withdrawal is inserted between the two next-hop forms.
For a grouped peer whose advertised projection is resynchronizing without an
admitted baseline, unicast export explain and `ListAdvertisedRoutes` both
return `FAILED_PRECONDITION` until recovery finishes. Neither reports the
desired action as already advertised.

`set_next_hop` never applies to a labeled-unicast, L3VPN or EVPN route
(`ipv4_labeled_unicast`, `ipv6_labeled_unicast`, `l3vpn_ipv4_unicast`,
`l3vpn_ipv6_unicast`, `l2vpn_evpn`). Such a route keeps its received labels or
VNIs, which are valid only at the received next hop (RFC 8277 §3.2.2,
RFC 7432 §7, RFC 8365 §5.1.3), and rustbgpd allocates no labels
([ADR-0077](../adr/0077-mpls-vpn-bgpls-address-family-boundary.md)
Decision 6). Config validation therefore rejects an export policy whose
`set_next_hop`, `"self"` or an address, can reach one of those families on the
neighbor, peer group or dynamic range it is bound to. The check runs at
startup and before a SIGHUP or API change commits, and the error names the
family, the policy and the binding. A TOML statement has no family match, so
bind a policy that sets the next hop only to unicast peers. In `.rpol`, a term
whose guard excludes those families, such as `route.family == ipv4-unicast`,
stays legal on a peer that also carries them; a guard the check cannot prove
exclusive, such as a prefix match alone (or an EVPN route-type guard on an EVPN
peer), is rejected. On import the action leaves a labeled, L3VPN or EVPN
route's next hop unchanged, and policy evaluation and explain omit it.

On import, `set_next_hop` is accepted but has no effect on FlowSpec, RTC
or BGP-LS routes.

For RTC and BGP-LS (`rtc`, `linkstate`, `linkstate_vpn`),
`set_next_hop = "self"` is not resolved on export: config validation rejects an
export policy whose `set_next_hop = "self"` can reach one of those families at
startup, SIGHUP or API commit, and policy evaluation and explain omit `"self"`
on those routes. An explicit IP address (`set_next_hop = "<ip>"`) remains
accepted and applied on RTC and BGP-LS export because those families carry no
label binding, except that non-default local-AS RTC memberships advertised to
an iBGP route-reflector client ignore it on the wire and use the session
address ([fallback on link-local sessions](rfc-notes.md)); in
`.rpol`, a `set next-hop self` term guarded with
`route.family == ipv4-unicast` or `route.family == ipv6-unicast` stays legal on
a peer that also carries RTC or BGP-LS.

`set_next_hop` cannot change the wire next hop for FlowSpec (`ipv4_flowspec`,
`ipv6_flowspec`, `l3vpn_ipv4_flowspec`, `l3vpn_ipv6_flowspec`), whose
`MP_REACH_NLRI` carries next-hop length 0 ([ADR-0035](../adr/0035-flowspec.md)).

A VPNv6 `MP_REACH_NLRI` carrying a 12-octet RD + IPv4 next hop is rejected as
malformed at decode (RFC 4659 §3.2.1 requires 24 or 48 octets; an IPv4 core
uses the 24-octet IPv4-mapped IPv6 form). Export also never encodes an IPv4
next hop for a route with IPv6 NLRI: any such route is withheld from that peer
and counted in
`bgp_exact_export_rejections_total{reason="missing_ipv6_next_hop"}`.

### Community formats

The `match_community`, `set_community_add`, and `set_community_remove` fields
accept these formats:

| Format | Example | Type |
|--------|---------|------|
| `ASN:VALUE` | `"65001:100"` | Standard community |
| Well-known name | `"NO_EXPORT"`, `"NO_ADVERTISE"`, `"NO_EXPORT_SUBCONFED"`, `"BLACKHOLE"`, `"GRACEFUL_SHUTDOWN"` | Standard community |
| `RT:ADMIN:VALUE` | `"RT:65001:100"`, `"RT:192.0.2.1:100"` | Extended community (route target) |
| `RO:ADMIN:VALUE` | `"RO:65001:200"`, `"RO:192.0.2.1:200"` | Extended community (route origin) |
| Well-known name | `"OV_VALID"`, `"OV_NOT_FOUND"`, `"OV_INVALID"` | Extended community (RFC 8097 origin-validation state; matched/added/removed by exact wire value) |
| `LC:G:L1:L2` | `"LC:65001:100:200"` | Large community (RFC 8092) |

RT/RO actions select the administrator-specific wire format from the literal:
numeric ASNs through 65535 use the RFC 4360 two-octet-AS form (type `0x00`)
with a 32-bit local administrator, larger ASNs use the RFC 5668 four-octet-AS
form (type `0x02`) with a 16-bit local administrator, and dotted IPv4
administrators use the RFC 4360 IPv4-specific form (type `0x01`) with a 16-bit
local administrator. Thus `RT:65535:70000` is valid, while
`RT:65536:70000` and `RT:192.0.2.1:70000` are rejected. Match expressions
remain encoding-agnostic across the three forms.

[`.rpol` literals](rpol-language.md#lexical-structure) also accept
`LB:65000:125000000` (non-transitive link bandwidth), `COLOR:100` (zero
flags) and `0x` followed by 16 hex digits in wire order. These are not
TOML policy strings. The integer bytes/s value rounds to single precision,
so nearby rates can name the same community. Weighted ECMP can use both
forms, but `LB:` matches only the non-transitive form; match the transitive
form by its raw value, e.g. `0x0004fde84cee6b28` for the rate above.

### AS_PATH regex

The `match_as_path` field accepts regular expressions with the Cisco/Quagga `_`
boundary convention. `_` expands to `(?:^| |$|[{}])` before compilation, matching
the start of the string, a space between ASNs, the end of the string, or
`AS_SET` delimiters (`{`/`}`).

| Pattern | Matches |
|---------|---------|
| `^65100_` | AS_PATH starting with 65100 |
| `_65200$` | AS_PATH ending with 65200 |
| `_65300_` | AS_PATH containing 65300 |
| `^65100$` | AS_PATH that is exactly 65100 |

Entries are evaluated in order. The first matching entry wins. If no entry
matches, an inline policy permits the route, and a named policy applies its
`default_action` (**permit** unless set).

### AS_PATH length matching

Use `match_as_path_length_ge` / `match_as_path_length_le` to match routes by
inclusive AS_PATH length. Either field may be used independently or together
as a range. `AS_SET` counts as 1 per RFC 4271.

```toml
[[policy.definitions.path-length-guard.statements]]
match_as_path_length_ge = 3
match_as_path_length_le = 8
action = "deny"
```

### Neighbor-set, route-type, next-hop, and MED / `LOCAL_PREF` matching

`match_neighbor_set` evaluates against the peer currently being evaluated by
policy:

- import policy: the source peer that sent the route
- export policy: the destination peer receiving the route

`match_route_type` distinguishes:

- `"external"` — learned from an eBGP peer
- `"internal"` — learned from an iBGP peer
- `"local"` — locally injected or originated

`match_local_pref_*` and `match_med_*` are inclusive comparisons. A lower
bound above the upper bound is rejected. Policy compares missing `LOCAL_PREF`
as 100 and missing `MED` as 0. eBGP import discards received `LOCAL_PREF`
before matching. Neither the numeric comparison nor
`match_route_type = "internal"` tests whether the attribute was present on the wire.

`match_next_hop` is exact IP equality against the route's resolved next hop.
It applies to every family whose routes carry a next hop, such as EVPN, not only
to unicast. FlowSpec routes do not expose a policy-matchable next hop because
FlowSpec `MP_REACH_NLRI` carries NH length 0 on export and a received next-hop
field is ignored.

```toml
[[policy.definitions.ixp-export.statements]]
match_neighbor_set = "ixp-clients"
match_route_type = "external"
match_next_hop = "2001:db8::1"
match_local_pref_ge = 200
match_med_le = 50
action = "permit"
set_community_add = ["65001:100"]
```

### Prefix length matching

To reject just the default route, put `action = "deny"` with
`prefix = "0.0.0.0/0"` before broader permits in the member's import policy.
Use a separate `::/0` entry for IPv6. Omit `ge` and `le` on both.

`ge` and `le` require `prefix`. A TOML statement masks host bits:
`192.0.2.7/24` matches the network `192.0.2.0/24`. A `.rpol` prefix literal
with host bits is rejected. With only `ge`, the upper bound is the family
maximum; with only `le`, the lower bound is the network's prefix length.
Without `ge`/`le`, only exact prefix-length matches count. With them, a route
matches if its prefix falls within the given network *and* its mask length is
within `[ge, le]`. The bounds must satisfy prefix length `<= ge <= le <=`
address-family maximum (32 for IPv4, 128 for IPv6); an entry whose range could
never match, such as `prefix = "10.0.0.0/24"` with `le = 16`, is rejected at
load. `.rpol` prefix sets and dataset snapshot files apply the same rule.

Example -- deny all specifics of 10.0.0.0/8 longer than /24:

```toml
[[policy.definitions.deny-specifics.statements]]
prefix = "10.0.0.0/8"
ge = 25
le = 32
action = "deny"
```

---

## Policy resolution order

For each neighbor, import and export policies are resolved independently.
An empty inline list or chain (`[]`) counts as omitted: it does not block
inheritance. To replace an inherited policy, supply a nonempty one.

1. If the neighbor has a per-neighbor **policy chain** (`import_policy_chain` /
   `export_policy_chain`), that chain is used.
2. If the neighbor has per-neighbor **inline policy** (`[[neighbors.import_policy]]`
   or `[[neighbors.export_policy]]`), those are wrapped in a single-element chain.
3. If the neighbor belongs to a peer group, the group's `import_policy_chain` /
   `export_policy_chain` is used, or the group's inline `import_policy` /
   `export_policy` when the group has no chain for that direction.
4. Otherwise, the global **chain** (`import_chain` / `export_chain`) is used.
5. If none of the above exist, the direction has no operator policy. iBGP
   sessions, and eBGP sessions with RFC 8212 enforcement off, permit all
   routes. eBGP sessions with enforcement effective
   (`[global].ebgp_requires_policy = true`, or `config_epoch = 2` with the key
   omitted) run the reserved deny-all chain for that direction instead; see
   [`ebgp_requires_policy`](#ebgp_requires_policy--rfc-8212-explicit-policy-on-ebgp).

The first level with a policy for a direction replaces every level below it --
levels are never merged. Neighbor policy replaces the peer group's, and a peer
group's policy replaces the global chain for its members, so a group member
does not run the global chain once its group sets a policy for that direction.
Nonempty inline and chain lists on the same neighbor or peer group and
direction are a config error.

---

## Complete example

A realistic configuration with three peers, policy actions, and community tagging:

```toml
# RFC 8212 posture: epoch 2 with explicit enforcement. An eBGP direction with
# no explicit policy carries no routes.
config_epoch = 2

[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
ebgp_requires_policy = true

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

# gRPC defaults to a UDS at <runtime_state_dir>/grpc.sock when no listener
# is configured. Uncomment below to add a TCP listener (UDS stays active
# unless explicitly disabled with [global.telemetry.grpc_uds] enabled = false).
# [global.telemetry.grpc_tcp]
# address = "127.0.0.1:50051"
# token_file = "/etc/rustbgpd/grpc.token"   # create the token file first
# principal = "observer-readonly"
#
# [security.grpc.roles]
# "observer-readonly" = "observer"

# Global import policy: deny default route and RFC 1918, permit other IPv4
# prefixes up to /24, deny everything else
[policy]
import_chain = ["edge-import"]

[policy.definitions.edge-import]
default_action = "deny"

[[policy.definitions.edge-import.statements]]
prefix = "0.0.0.0/0"
action = "deny"

[[policy.definitions.edge-import.statements]]
prefix = "10.0.0.0/8"
le = 32
action = "deny"

[[policy.definitions.edge-import.statements]]
prefix = "172.16.0.0/12"
le = 32
action = "deny"

[[policy.definitions.edge-import.statements]]
prefix = "192.168.0.0/16"
le = 32
action = "deny"

# Prefer routes from AS 65100
[[policy.definitions.edge-import.statements]]
match_as_path = "^65100_"
prefix = "0.0.0.0/0"
le = 24
action = "permit"
set_local_pref = 200

[[policy.definitions.edge-import.statements]]
prefix = "0.0.0.0/0"
le = 24
action = "permit"

# Upstream provider -- uses global import policy, custom export with prepend
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
description = "upstream-provider"
hold_time = 90
max_prefixes = 50000

[[neighbors.export_policy]]
prefix = "192.168.1.0/24"
action = "permit"
set_as_path_prepend = { asn = 65001, count = 2 }

[[neighbors.export_policy]]
prefix = "192.168.2.0/24"
action = "permit"

[[neighbors.export_policy]]
prefix = "0.0.0.0/0"
le = 32
action = "deny"

# IXP route server -- tag routes with large community, next-hop self
[[neighbors]]
address = "10.0.1.2"
remote_asn = 65100
description = "ixp-rs1"
hold_time = 90

[[neighbors.export_policy]]
action = "permit"
prefix = "0.0.0.0/0"
le = 24
set_next_hop = "self"
set_community_add = ["LC:65001:1:100"]

# MD5 peer: replaces global import; denies /25 and longer inside 10/8 only.
[[neighbors]]
address = "10.0.2.2"
remote_asn = 65200
description = "peer-secure"
hold_time = 180
md5_password = "s3cret"
ttl_security = true
max_prefixes = 10000

[[neighbors.import_policy]]
prefix = "10.0.0.0/8"
ge = 25
le = 32
action = "deny"

[[neighbors.import_policy]]
prefix = "0.0.0.0/0"
le = 24
action = "permit"
set_med = 50

[[neighbors.export_policy]]
prefix = "192.168.1.0/24"
action = "permit"

[[neighbors.export_policy]]
prefix = "0.0.0.0/0"
le = 32
action = "deny"
```

---

## `[bmp]`

Set `[[bmp.collectors]]` and `address` as below, then send SIGHUP or
apply a config transaction. No `[bmp]` setting requires a daemon restart.
This includes adding the first collector and removing the last one.

The daemon matches collectors by the configured `address` text. Reordering
entries leaves connections alone. Editing an entry closes only that BMP
session with Termination and starts a fresh one. Removing an entry closes
it without reconnecting. Changing the system name or description affects
every collector. BGP sessions stay up. A rollback, including an expired
confirmation timer, restores the previous settings with the same rules.

A new connection gets the same tables as at startup: Loc-RIB, post-policy
input and retained pre-policy input according to `monitor` and the
per-neighbor settings below. Outbound and unretained input are live only.
Applying the configuration does not wait for a collector to read or connect.
If the reply says the BMP switch had not finished, the configuration is
accepted. The daemon completes pending monitoring changes without stopping
BGP. A later change or rollback replaces the pending target. The stored
reply does not change afterward. Check `bmp_switch_pending` for the
current state (1 while switching, 0 once installed). This reports
local setup, not whether the remote collector is reachable.
A stalled connection may close before it can receive Termination.
`rbgp bmp` lists each configured collector with its daemon-side connection
state and last error. `bmp_collector_connected{collector}` is `1` while
connected and `0` while not. Run `journalctl -u rustbgpd -f`
and look for `connected to BMP collector` with the right address. That confirms
a TCP connection, not delivery. On the collector, check for Initiation, Peer Up
for established peers and Route Monitoring when a matching update arrives.
`rbgp doctor` tests TCP from the CLI host only, not the daemon's connection.

Optional. Configures BMP (BGP Monitoring Protocol, RFC 7854 + RFC 8671 +
RFC 9069) export to external collectors. rustbgpd acts as a BMP client, initiating TCP
connections to each configured collector and streaming BGP state changes (peer
up/down, route monitoring) as BMP messages. The connection is plain TCP,
without authentication or encryption. Use a trusted network or a protected
tunnel to the collector.

```toml
[bmp]
sys_name = "rustbgpd"          # optional, default "rustbgpd"
sys_descr = "my bgp speaker"   # optional; empty sends "rustbgpd <version>"

[[bmp.collectors]]
address = "10.0.0.100:11019"
reconnect_interval = 30        # maximum retry delay in seconds, default 30
# monitor defaults to ["rib_in_pre"] (RFC 7854 behavior)

[[bmp.collectors]]
address = "10.0.0.101:11019"
monitor = ["rib_in_pre", "rib_in_post", "rib_out_post"]   # + RFC 7854 post-policy Adj-RIB-In and RFC 8671 Adj-RIB-Out
```

### BMP section fields

| Field       | Type   | Required | Default      | Description                          |
|-------------|--------|----------|--------------|--------------------------------------|
| `sys_name`  | string | no       | `"rustbgpd"` | System name in BMP Initiation message; an empty string uses the default |
| `sys_descr` | string | no       | `""` | Empty sends `rustbgpd <version>` in BMP Initiation and follows upgrades. Any nonempty value is sent verbatim, even if it matches today's default |
| `collectors`| array  | no       | `[]`         | List of BMP collector endpoints       |

### Collector fields

| Field                | Type   | Required | Default | Description                          |
|----------------------|--------|----------|---------|--------------------------------------|
| `address`            | string | yes      | --      | Numeric `IP:port` (port 1–65535; bracket IPv6); DNS names are refused. Each collector needs a distinct address and port pair |
| `reconnect_interval` | u64   | no       | 30      | Maximum retry delay in seconds (at least 1). After a failed connection attempt, rustbgpd waits 1 second, then doubles the delay on each failure up to this limit |
| `monitor`            | array  | no       | `["rib_in_pre"]` | Route-monitoring streams, at least one: `rib_in_pre` (RFC 7854 pre-policy Adj-RIB-In), `rib_in_post` (RFC 7854 post-policy Adj-RIB-In of accepted IPv4/IPv6 unicast and VPNv4/VPNv6 routes), `rib_out_post` (RFC 8671 post-policy Adj-RIB-Out), and/or `loc_rib` (RFC 9069 Loc-RIB instance with collector-connect table sync) |
| `version`            | u8     | no       | 3       | BMP wire version framed for this collector: `3` (RFC 7854) or `4` (BMPv4 TLV framing, see below) |
| `on_identity_conflict` | string | no     | `"refuse"` | What a neighbor does whose link-local address another monitored neighbor already holds (see below): `"refuse"` or `"exclude"` |

### Identity conflicts (`on_identity_conflict`)

A BMP per-peer header names a neighbor by address, so a collector cannot
tell apart two neighbors that share a link-local address on different
interfaces. Identities are never merged. Collectors decide together, and
count whether or not they are connected:

- If any collector is `"refuse"` (the default), a neighbor at an address
  another monitored neighbor already holds is refused before its session starts,
  with reason `bmp_identity_conflict`, and a static same-address pair in
  the configuration is rejected. The neighbor admitted first keeps its
  session.
- If every collector is `"exclude"`, the neighbor establishes and forwards
  normally, but its session reports nothing to BMP: no Peer Up, route
  monitoring, statistics or Peer Down. The neighbor admitted first stays
  monitored. The exclusion lasts for the excluded neighbor's peer, and is
  reported in neighbor state (`bmp_identity_excluded`), in `rbgp doctor`
  (`peer.<neighbor>.bmp`, or `interface_only.<if>.bmp` for an
  interface-only neighbor) and in `bgp_bmp_identity_excluded_neighbors`.

`bgp_bmp_identity_conflicts_total{outcome="refused"|"excluded"}` counts the
admissions. After a restart, which neighbor is admitted first depends on
timing. When starting BMP on a running daemon with a same-address pair,
`refuse` rejects the change. With `exclude` on every collector, only the
older current session reports to BMP. Neither BGP session resets.

### BMPv4 framing (`version = 4`)

With `version = 4` on a collector, every BMP message carries common-header
version 4 per draft-ietf-grow-bmp-tlv-21: Route Monitoring messages enclose
the BGP UPDATE PDU in the mandatory BGP Message TLV (type 4, index 0) and
Stats Reports enclose the Stats Count + stats data in the mandatory Stats
TLV (code point 1). Peer Up/Down, Initiation, and Termination already
provision TLV data in v3 and differ only in the version byte. Framing is
per collector — v3 and v4 collectors can be mixed freely, and v3 output is
byte-identical to previous releases.

**Path marking is temporarily unavailable.** The current Path Marking draft
self-assigns Route Monitoring TLV type 5, while draft-21 assigns type 5 to
Sequence Number. rustbgpd emits neither ambiguous type-5 form and will restore
Path Marking only after the drafts provide a non-colliding assignment. v3
collectors remain byte-identical to previous releases.

**Pre-IANA caveat:** BMPv4 is an IETF draft. The TLV code points are not
yet IANA-assigned and may be renumbered when the draft is published as an
RFC; pick `4` only for collectors that track the same draft revision
(e.g. bleeding-edge pmacct/gobmp builds). The default `3` is the stable
RFC 7854 encoding. Draft-21's Route Monitoring registry is Group=1,
VRF/Table Name=2, Stateless Parsing=3, BGP Message=4, Sequence Number=5,
Extended Flags=6, and Timestamp=7.

### What is streamed

BMP messages sent to collectors:

| Message | When |
|---------|------|
| **Initiation** (Type 4) | On TCP connect to collector |
| **Peer Up** (Type 3) | BGP session reaches Established (includes raw OPEN PDUs) |
| **Peer Down** (Type 2) | BGP session leaves Established |
| **Route Monitoring** (Type 0) | Inbound UPDATE received (pre-policy, raw PDU); with `rib_in_post`, synthesized accepted routes after import policy (L=1, O=0) on live changes and connect/Peer Up tables; with `rib_out_post`, also UPDATEs admitted to the outbound writer (post-policy Adj-RIB-Out, RFC 8671); with `loc_rib`, every Loc-RIB best-path change plus the connect-time table dump (RFC 9069) |
| **Stats Report** (Type 1) | Periodic per-peer export every 60s (exact pre-policy Adj-RIB-In counts: RFC 9972 type 19 per negotiated IPv4/IPv6-unicast family, plus the RFC 7854 type 7 and RFC 9972 type 18 total when no other family is negotiated, all omitted unless rejected-route retention is enabled with no eviction or max-prefix `Block` withholding since the session reset and unicast Add-Path receive is off; RFC 9972 post-policy Adj-RIB-In gauges: negotiated IPv4/IPv6-unicast types 21/23, omitted under effective unicast Add-Path receive, plus type 20 only when every negotiated family is IPv4/IPv6 unicast and effective unicast Add-Path receive is inactive (otherwise type 20 is omitted); exact retained policy-rejection type 22 per negotiated IPv4/IPv6-unicast family, omitted when retention is disabled or has evicted an entry; exact per-path RPKI Invalid/Valid/NotFound types 35/36/37 per negotiated IPv4/IPv6-unicast family, omitted until a VRP table is authoritative and emitted as zero rows for authoritative empty families; post-policy Adj-RIB-Out gauges type 15 + per-AFI/SAFI type 17; with `loc_rib`, Loc-RIB gauges type 8 + per-AFI/SAFI type 10) |
| **Termination** (Type 5) | On coordinated daemon shutdown, not on an ordinary channel close and reconnect |

Live pre-policy and Adj-RIB-Out messages carry the original BGP UPDATE
bytes, including the 19-byte header. For `rib_in_post` and Loc-RIB, the
daemon builds an UPDATE per changed route. One incoming UPDATE with many
prefixes can therefore produce many more messages when you enable these
views. All neighbors and views share the [live event queue](operations.md#bmp-collector-unreachable).

### RFC 8671 Adj-RIB-Out monitoring

With `monitor = ["rib_out_post"]` (combinable with `rib_in_pre`), the daemon
copies each ordinary outbound UPDATE when the BGP writer accepts it into its queue.
This includes announcements, withdrawals and End-of-RIB across all families.
The copy has the exact queued bytes, not proof of a completed write: if the
session closes with data pending, the collector can see an UPDATE or End-of-RIB
that the peer never received. The terminal End-of-RIB of an explicit
`replay-out` waits for the local write to finish. Neither signal confirms
receipt by the peer.

The per-peer header has O set (Adj-RIB-Out) and L set (post-policy). The
address, AS and BGP ID identify the intended peer. The timestamp records
queue admission. Pre-policy Adj-RIB-Out (O=1, L=0) is not implemented.

Note: the `rib_out_post` stream is live-only. A collector that connects (or
reconnects) mid-session receives Peer Up state replay but no synthesized
table dump of already-advertised routes. See
[known issues](known-issues.md).

### RFC 7854 pre-policy Adj-RIB-In monitoring

The default `monitor = ["rib_in_pre"]` mirrors incoming UPDATEs before
import policy. To receive a table on each collector connection, set
`retain_pre_policy = true` on the neighbor. After Peer Up, the collector
gets the retained IPv4 and IPv6 unicast routes, including routes that
import policy rejected. Each complete negotiated unicast family ends with
End-of-RIB, even if empty. The marker says that the collector has what the
neighbor has announced so far, not that the neighbor has finished.

While the [kept routes](#keep-pre-policy-routes-retain_pre_policy) of a family
are not complete, its table has no End-of-RIB: the collector gets the routes that
are there and cannot assume that they are all. This includes the time of a route
refresh with an end marker (RFC 7313). The daemon does not send the End-of-RIB
later on the same connection; reconnect the collector for a complete table. After
a graceful restart of the neighbor, its own End-of-RIB for the family completes
the table.

A family also has no End-of-RIB if the daemon cannot rebuild one of its routes
within 65,535 bytes. That route is left out of the table, the daemon logs a
warning, and `bmp_source_drops_total{reason="encode_error"}` increments. It can
happen with a neighbor without 4-octet AS numbers that sends UPDATEs close to
that size. The live UPDATE is mirrored as received.

The table has every route given to import policy. Routes that the daemon drops
before that are missing, even though their live UPDATEs are mirrored: an AS path
loop, a failed first-AS, next-hop or role (OTC) check, or a malformed UPDATE that
is treated as a withdrawal. A route that the neighbor leaves out of a refresh
without a withdrawal leaves the kept routes, but BMP has no message for that, so a
connected collector keeps it until it reconnects.

Changing `retain_pre_policy` does not disturb connected collectors. A collector
that connects after the setting is turned on gets the table.

The daemon rebuilds table UPDATEs from decoded attributes with the
session's AS width and Add-Path receive framing. The L and O flags are
clear. Live UPDATEs keep their original bytes. A live change that arrives
while the daemon reads a page follows the rows of that page and precedes
its synthesized End-of-RIB markers. Changes arriving during that drain
wait for the next drain. A route can appear twice, and changes behind
the cursor can arrive after End-of-RIB. Apply messages in stream order.

Without retention, or for other families, a late collector gets Peer Up
and subsequent live UPDATEs only. There is no synthesized End-of-RIB or
BMP indication that the table is missing. A live End-of-RIB from the
neighbor does not fill the gap. Connecting a collector never requests
a route refresh from the neighbor.

### RFC 7854 post-policy Adj-RIB-In monitoring

With `monitor = ["rib_in_post"]`, the daemon streams each accepted route
after import policy as Route Monitoring with the per-peer L flag set
(post-policy) and O clear (Adj-RIB-In). Peer Up, Peer Down and Stats Report
remain one message per neighbor with L=0 and O=0. Only IPv4/IPv6 unicast and
VPNv4/VPNv6 routes are streamed; routes of other stored families are not
emitted.

The stream reads the stored post-policy Adj-RIB-In. While the session is up,
announcements, replaces, withdrawals, policy/replay denials, max-prefix Block
withdrawals, enhanced Route Refresh sweeps, GR/LLGR promotion and expiry, and
End-of-RIB stale resolution all produce the matching announcement or
withdrawal. Peer Down ends that neighbor's view even while its routes remain
stored for graceful restart; removals after Peer Down are not sent. A later
Peer Up sends the neighbor's table through the same mechanism used on
collector connect. That table has the routes still retained. Routes that the
restart ended are absent from it and get no withdrawal.

Each UPDATE is synthesized with the neighbor's negotiated 4-octet-ASN and
Add-Path receive framing, stored next hop (including IPv6 link-local halves),
and post-policy attributes. A route cannot be represented when its attributes
exceed the BGP UPDATE limit: the collector gets a withdrawal instead. Without
Add-Path, a prefix has one row. If a neighbor restarts and stops sending
Add-Path, the daemon can hold several retained paths for a prefix: the row then
shows the newly received route, or else the retained path with the lowest ID.

The per-peer timestamp of a route is the time when the daemon received it, also
in a later table. For unicast routes it is exact to about one second. A
withdrawal or End-of-RIB has the time when the daemon made the message.

**Collector-connect and Peer Up table sync.** On collector bootstrap
completion, cached Peer Up messages are followed by a chunked table covering
every live cached neighbor and the IPv4/IPv6 unicast and VPNv4/VPNv6 families
that neighbor negotiated, closed per negotiated family with L=1 End-of-RIB
markers; then live deltas continue. A family the session did not negotiate is
skipped without an End-of-RIB. A Peer Up while connected requests the same table for that
neighbor only. Without a collector monitoring `rib_in_pre`, the daemon does not
mirror raw pre-policy UPDATEs. Live messages wait only while a part
of a table (about 256 rows) is read and sent, then go out before the next part.
Held changes go out before the End-of-RIB markers in that part of the table.
The table is not a snapshot: a route inserted behind the cursor can arrive
as a live change after its End-of-RIB marker.
The two Adj-RIB-In views share a limit of 8,192 held changes across all
neighbors on that connection. Overflow or a dump failure closes the
connection. A Peer Down during a table ends only that neighbor's rows; the
tables of the other neighbors go on. After the RIB first reports an unregistered
session, retries share a 30-second budget, excluding time spent sending held
changes. A reply already available when the wait expires is accepted.
Check `bmp_collector_drops_total` for losses on one connection and
`bmp_source_drops_total` for losses before fan-out. A lost post-policy
change at the source forces all collectors of this view to reconnect.

### RFC 9069 Loc-RIB monitoring

With `monitor = ["loc_rib"]` (combinable with the other views), the daemon
streams its post-best-path Loc-RIB attributed to an emulated *Loc-RIB
instance peer* (peer type 3): zero-filled peer address, Peer Distinguisher 0
(global instance), Peer AS = the local ASN, Peer BGP ID = the local
router-id, and a per-message timestamp equal to the route's Loc-RIB install
time. Route Monitoring PDUs are synthesized from the RIB with 4-octet-ASN
encoding and no Add-Path. The Peer Up for the emulated peer carries a
fabricated OPEN with four-octet AS numbers, one MP capability per streamed
family, Extended Message and IPv6 next hops for IPv4 unicast and VPNv4.
The received OPEN repeats the same bytes. The VRF/Table Name Information
TLV has the value `global`; on daemon shutdown the peer goes
down with reason 6 and the TLV echoed. Periodic stats include type 8
(total across the streamed families) and type 10 (per-AFI/SAFI counts).

Streamed families (v1): IPv4/IPv6 unicast and VPNv4/VPNv6. Other Loc-RIB
families (EVPN, BGP-LS, labeled-unicast, FlowSpec, RT-Constrain) are not yet
synthesized and are deliberately absent from the fabricated OPEN; they land
additively in a later slice.

**Collector-connect table sync.** Every collector (re)connect on a `loc_rib`
collector triggers a full Loc-RIB dump:
Peer Up for the emulated peer, then the current table as Route Monitoring
messages (each stamped with its install time), closed by one End-of-RIB per
streamed family, after which live updates continue seamlessly. The rows come
in no particular order. The daemon reads and sends the table in parts of at
most 256 rows. Changes that arrive meanwhile wait only for the part in
progress and go out before the next one, so they can come before the
End-of-RIB markers, as RFC 7854 section 9 allows. A route that changed since
the connection began comes as a live change instead of a table row, and a
withdrawal can come for a route whose row was never sent. Apply every
message in the order of arrival: the last one about a prefix is its current
state. A change during the last part goes out after the markers. The dump is paced to
the collector's TCP drain rate. Every TCP attempt gets a fresh queue; the client
writes cached ordinary and Loc-RIB Peer Ups before confirming the generation,
and only then does the manager start the dump. Request admission, RIB replies,
and collector delivery are independently bounded. A failure before the
RIB-owned terminal End-of-RIB closure increments
`bmp_collector_drops_total{phase="loc_rib_dump"}`, discards buffered live
Loc-RIB rows, and suppresses that view until the next reconnect rather than
releasing an incomplete snapshot. More than 8,192 live rows buffered behind
bootstrap or one part of a dump closes only that collector's TCP generation;
the reconnect starts a fresh cursor-less dump, so an End-of-RIB cannot certify
a view with a dropped live delta. This happens if best paths change faster than
the daemon and the collector can pass the changes on.

If a best route cannot fit in a BGP UPDATE after import policy changes its
attributes, the collector gets a withdrawal instead of keeping the old route.
The daemon logs the encoding failure and increments
`bmp_loc_rib_source_drops_total{event="route_monitoring",reason="encode_error"}`.
The dump still ends with End-of-RIB. The route remains selected in the RIB,
so its counts can exceed what the collector can decode.

All Loc-RIB messages — including the emulated peer's Peer Up/Down and stats
— go only to collectors that monitor `loc_rib`.

The daemon builds Loc-RIB and post-policy UPDATEs only when at least one
configured collector monitors that view, connected or not. When no collector
selects `rib_in_post`, a route change costs one check for that view.

---

## `[gnmi_dialout]`

Optional. Configures gNMI dial-out streaming telemetry: the daemon opens a
persistent gRPC connection OUT to each configured collector and pushes the
same OpenConfig telemetry a dial-in `gnmi.gNMI/Subscribe` STREAM
subscription would produce — an initial snapshot, a `sync_response`
marker, then updates (periodic samples or ON_CHANGE events). This is the
device-behind-NAT / central-sink ingestion model large fleets use instead
of per-device dial-in. The wire contract is
`rustbgpd.gnmi_dialout.v1.GnmiDialout/Publish` (a device-initiated
`stream gnmi.SubscribeResponse`; see `proto/rustbgpd_dialout.proto`).

```toml
[gnmi_dialout]

[[gnmi_dialout.targets]]
name = "collector-a"                    # unique; metric label + log key
address = "telemetry.example.net:57400" # host:port, DNS allowed
paths = [
  "network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=*]/state/session-state",
]
mode = "on_change"                      # or "sample" (default)
# sample_interval = 10                  # seconds, SAMPLE mode only
# backoff_initial = 1                   # seconds, first retry delay
# backoff_max = 30                      # seconds, retry delay cap
tls_ca_file = "/etc/rustbgpd/collector-ca.pem"
tls_cert_file = "/etc/rustbgpd/client.pem"   # optional (mutual TLS)
tls_key_file = "/etc/rustbgpd/client.key"    # required with tls_cert_file
# tls_server_name = "collector.example"      # when dialing by IP
```

### Target fields

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `name` | string | yes | -- | Unique target name; the `gnmi_dialout_connected{target}` metric label and log key |
| `address` | string | yes | -- | Collector `host:port` (DNS names allowed; bracket IPv6 literals) |
| `paths` | array | yes | -- | 1–16 OpenConfig gNMI paths in xpath form — the same path surface the dial-in Subscribe server supports (see `docs/reference/gnmi.md`) |
| `mode` | string | no | `"sample"` | `"sample"` (periodic resample) or `"on_change"` (event-driven from the live session-event stream; covers the `session-state` leaf) |
| `sample_interval` | u64 | no | 10 | Seconds between samples in SAMPLE mode, 1–3600. ON_CHANGE ignores it, but 0 is rejected in both modes |
| `backoff_initial` | u64 | no | 1 | First reconnect delay in seconds. Must be positive. Doubles after each consecutive failure |
| `backoff_max` | u64 | no | 30 | Reconnect delay cap in seconds. Must be at least `backoff_initial` |
| `tls_ca_file` | string | no | -- | CA bundle (PEM path) verifying the collector's server certificate; setting it enables TLS |
| `tls_cert_file` | string | no | -- | Client certificate (PEM path) for mutual TLS; requires `tls_key_file` + `tls_ca_file` |
| `tls_key_file` | string | no | -- | Client private key (PEM path); required together with `tls_cert_file` |
| `tls_server_name` | string | no | dialed host | Expected TLS server name when dialing by IP; requires `tls_ca_file` |

For a link-local collector, set `address = "[fe80::1%eth0]:57400"` with
the daemon's outgoing interface. By default the certificate must cover
`fe80::1`, without the zone. Set `tls_server_name` to verify a DNS name
instead.

**TLS rules.** `tls_cert_file` and `tls_key_file` must be set together, and
either requires `tls_ca_file`. Without `tls_ca_file` the target dials
plaintext `http://`. Key material is never logged or held on long-lived
structs; the key file is re-read on each connection attempt, so rotating
the file takes effect on the next (re)connect without a reload.

Replacing the files and sending SIGHUP with an unchanged target does not
force a new handshake. To switch immediately, install the complete set,
then close the session at the collector. Check `gnmi_dialout_connected`
and verify the new client identity at the collector. A failed reconnect
retries from disk, not from a cached copy of the previous credentials.

**Validation.** Every path is validated at config load with the exact
checks a dial-in `Subscribe` request would get — an unsupported path,
a mixed SAMPLE/ON_CHANGE list, or an ON_CHANGE-unsupported leaf is
rejected before the daemon starts (or before a SIGHUP reload is applied).
The same load, SIGHUP preflight, both `--check` modes, and API config
candidates also read `tls_ca_file`, `tls_cert_file`, and `tls_key_file`: a
file that is missing, empty, not UTF-8, without a PEM block of the expected
kind, larger than 4 MiB, not a regular file, or world-writable is refused
(see [credential file permissions](#grpc-credential-file-permissions)).
If a file disappears, the target retries with backoff on its next connection
attempt. You can remove the target or point it at a replacement file on
SIGHUP without restoring the old file. A candidate that still names the
missing file fails validation.
For dial-out, even `--check --strict` checks PEM framing, not whether the
certificate matches the key or is currently valid. The native listener's
expiry gauges do not cover these files.

**Robustness.** A collector that is down (at startup or any time later)
never affects BGP operation: each target retries independently with capped
exponential backoff, logs one `warn` per outage (`debug` for repeated
retries), and surfaces its state as the `gnmi_dialout_connected{target}`
gauge (raised on Publish response headers or on the first observation tick
after the outbound stream receives a response). TCP/TLS connection
establishment is bounded to ten seconds; collectors
need not send response headers. A 600-second local queue-progress watchdog
reconnects a stalled target, and session exit aborts the old transport tasks.
Every (re)connection starts a fresh subscription — collectors resync from the
initial snapshot exactly as a dial-in reconnect would. See
[gNMI dial-out collector unreachable](operations.md#gnmi-dial-out-collector-unreachable)
for the timers and limits.

**Reload.** Reload-applied: SIGHUP reconciles targets in place (removed
targets stop and their gauge series is reaped, added targets start,
changed targets redial; unchanged targets keep their live connection).

---

## `[mrt]`

Optional. Configures periodic MRT TABLE_DUMP_V2 (RFC 6396) RIB snapshots for
offline analysis and archival. Dumps can also be triggered on demand via the
gRPC `TriggerMrtDump` RPC or the `rbgp mrt-dump` CLI command. Dump health is
exported as the `mrt_*` Prometheus metrics (see the MRT table in
[OPERATIONS.md](operations.md)); the shipped alert pack's `MrtDumpStale` fires
when the wall-clock age of the newest dump has been more than twice
`dump_interval` for five minutes. Until the first successful dump, the age
counts from process start. Keep Prometheus and daemon clocks synchronized.

```toml
[mrt]
output_dir = "/var/lib/rustbgpd/mrt"
dump_interval = 7200        # seconds between periodic dumps (default 7200)
compress = true             # gzip output files (default false)
file_prefix = "rib"         # filename prefix (default "rib")
max_files = 48              # keep the newest 48 dumps (default: keep all)
```

### MRT section fields

| Field           | Type    | Required | Default  | Description                              |
|-----------------|---------|----------|----------|------------------------------------------|
| `output_dir`    | string  | yes      | --       | Directory for MRT dump files; cannot be empty or whitespace-only (created lazily with mode 0700; see [Output files](#output-files)) |
| `dump_interval` | u64     | no       | 7200     | Seconds between periodic dumps (must be > 0) |
| `compress`      | bool    | no       | false    | Compress output files with gzip           |
| `file_prefix`   | string  | no       | `"rib"`  | Nonempty filename component; no `/`, `\`, NUL, `.` or `..` |
| `max_files`     | u32     | no       | unset    | Keep at most this many dumps; unset keeps every dump (must be > 0) |

Every `[mrt]` field is restart-required; see the
[reload matrix](reload-matrix.md#rpki-bmp-mrt).

### Output files

Dump files are written atomically (temp file + rename) with collision-resistant
names:

```
{file_prefix}.{YYYYMMDD.HHMMSS}.{nanoseconds}.mrt[.gz]
```

For example: `rib.20260305.143022.123456789.mrt.gz`

If the name already exists, the dump fails and leaves the existing file
intact. Use one writer per output directory: on filesystems without atomic
no-replace support, the daemon checks the name just before renaming the file.
Before querying the RIB, the daemon checks that the temporary names
fit in `output_dir`. On a filesystem with a 255-byte filename limit,
`file_prefix` can use up to 220 bytes for plain dumps or 217 bytes for gzip,
including when the table contains EVPN routes.

Dump files are created with mode 0600. A missing `output_dir`, and any
missing parent, is created 0700. An existing `output_dir` is held to the same
rules as [`runtime_state_dir`](#global): it must be a real directory (not a
symlink, however the path is spelled; a path ending in `..` is refused) owned
by the daemon user and not group- or world-writable, and every
directory above it, along the configured path and its resolved form, must be
owned by root or the daemon user and not writable by other users unless it is
sticky, as `/tmp` is. Retention deletes the oldest dump names in this
directory, so a user who could add files to it, or rename it and put another
directory in its place, could make it delete other data. Each dump checks the
directory before walking the table, then opens and checks it again for writing.
Writes, renames and pruning use that second handle, so renaming the path
afterwards cannot redirect them.
If a check fails, the
dump fails with a permission error and the `mrt_*` failure metrics record it;
the checks run before every dump, so fixing ownership or mode takes effect
without a restart. Like the runtime-state checks, they read only the owner and
mode bits; POSIX ACL grants are not inspected. A directory that group or other
can read is logged as a warning, once per directory, and left as it is, so a
directory you share on purpose keeps its mode. The dump files themselves stay
0600.

### Retention and disk growth

Without `max_files`, every dump is kept: the directory grows by one full RIB
snapshot per `dump_interval`, plus one per on-demand trigger. Put
`output_dir` on its own filesystem, or set `max_files`, so dumps cannot fill
the filesystem that holds runtime state and config history. `rbgp doctor`
emits an advisory `mrt.retention` warning whenever `[mrt]` is configured
without `max_files`.

With `max_files = N`, each successful publish is followed by deletion of the
oldest dumps until at most N remain, the new one included. Age is the
timestamp in the filename. Only regular files whose whole name matches
`{file_prefix}.{YYYYMMDD.HHMMSS}.{nanoseconds}.mrt` or `.mrt.gz` are
counted or deleted, so other files in the directory, temporary files and
dumps written under another prefix are never touched. Both extensions count
together, so toggling `compress` does not double the retained set. A failed
dump deletes nothing, and the dump just published is never deleted. A
deletion failure stops pruning and is logged. It does not restore files
already deleted or fail the dump. To keep a day of dumps at the default
two-hour interval, set
`max_files = 12`. Archive dumps elsewhere first if you need a longer history.

### What is dumped

Each dump contains a complete `TABLE_DUMP_V2` snapshot:

| Record | Contents |
|--------|----------|
| `PEER_INDEX_TABLE` (subtype 1) | Peers captured at the start of the walk, with ASN and BGP ID |
| `RIB_IPV4_UNICAST` (subtype 2) | IPv4 routes from Adj-RIB-In per peer |
| `RIB_IPV6_UNICAST` (subtype 4) | IPv6 routes from Adj-RIB-In per peer |
| `RIB_GENERIC` (subtype 6) | L2VPN/EVPN routes (AFI 25 / SAFI 70) per RFC 6396 section 4.3.3 |
| `RIB_IPV4_UNICAST_ADDPATH` (subtype 8) | IPv4 routes with path IDs (RFC 8050) |
| `RIB_IPV6_UNICAST_ADDPATH` (subtype 10) | IPv6 routes with path IDs (RFC 8050) |

Routes are sourced from Adj-RIB-In (not Loc-RIB) to avoid duplicate entries
for the best-path winner. Next-hop attributes are synthesized per the MP-BGP
architecture (IPv4 `NEXT_HOP`, IPv6 `MP_REACH_NLRI`, RFC 8950
IPv4-with-IPv6-NH `MP_REACH_NLRI`).

Peer metadata is retained during Graceful Restart and LLGR transitions, so
dumps taken during a peer restart window still include correct peer entries.

The output directory is created lazily and prepared before the RIB walk,
so an impossible path does not start a dump. Later failures
remain non-fatal. Delayed dumps skip missed intervals rather than replaying a
catch-up burst.

When MRT is not configured, no timer or manager task is spawned — zero
overhead.

### What one dump shows

A dump covers the post-policy Adj-RIB-In for IPv4 and IPv6 unicast and
L2VPN/EVPN. VPNv4/VPNv6, labeled unicast, FlowSpec, BGP-LS and RT-Constrain
routes are not dumped.

For each unicast prefix the dump uses an RFC 8050 Add-Path record if any
path has a nonzero ID, as every [own prefix](#networks) has (4294967295).
In that record, a path with no ID is written with ID 0. Otherwise the record omits IDs, even for a peer that sent ID 0.
The dump alone cannot distinguish those two cases or tell you whether a
particular peer negotiated Add-Path.

A dump is read from the live table in steps, with ordinary route processing
between the steps, so it is not one instant of the whole table.

Unicast is read about 4,096 routes per step, whatever the table size:

- **Each unicast prefix is one instant.** All neighbors' paths for a prefix
  are read in the same step, so every `RIB_IPV4_UNICAST` / `RIB_IPV6_UNICAST`
  record is the set of paths that existed together at one moment.
- **Different prefixes are different instants.** Two records can be read
  seconds apart on a large table. Do not conclude from one file that two
  prefixes were, or were not, announced at the same time.

EVPN (`RIB_GENERIC`) visits at most 4,096 storage slots per step, including
vacancies left by withdrawn routes. This bound stays the same as a neighbor's
table grows or its hash index splits. The same EVPN route learned from two
neighbors is read at two different instants; the one-instant rule above is
unicast only.

For every family:

- **A route that does not change during the dump appears exactly once.** A
  route announced, replaced or withdrawn while the dump runs appears at most
  once, in a form it really had (the old one or the new one), or not at all.
- **The record timestamp is when the walk began.** Every route in the file
  was read at or after it. The final filename records when finalization
  began, before compression finishes, the file is flushed and synced, and
  the rename makes it visible.
- **The peer table is frozen at the start.** The `PEER_INDEX_TABLE` is
  captured and written first, including retained GR/LLGR sources. Neighbors
  that join afterward contribute neither a peer entry nor routes. A captured
  neighbor keeps its original address, ASN and BGP identifier even if its
  metadata changes during the walk.
- **An EVPN table reset ends that neighbor's EVPN walk.** Ordinary
  withdrawals leave vacancies and the walk continues. If a captured
  neighbor's EVPN table is removed, cleared or replaced before the walk
  finishes it (the session goes down without Graceful Restart, a replacement
  session comes up, or the neighbor is rebound), the rows already read stay
  in the file, the rest of that table is skipped as withdrawn, and the dump
  continues with the next neighbor. Routes the new table relearns are not
  read. Only slots present at the start are visited.

A dump that takes longer than `dump_interval` is followed at once by the next
one, so dumps run back to back; compare `mrt_last_dump_duration_milliseconds`
with the interval to see it.

Chunks are encoded and written before requesting the next chunk. Owned route
buffers and individual encoded records each have an 8 MiB cap; a single
unicast prefix that exceeds either cap fails the dump. Shared route
attributes and the frozen peer inventory are additional memory. EVPN records
are sorted through temporary disk runs with at most eight bounded records
in a merge. Compression buffers and the filesystem cache are also outside
the chunk cap; it is not a limit on total process memory or dump file size.

The temporary file uses the pattern `.<dump file name>.tmp` in the output
directory. Its timestamp is sampled when staging starts, after the first RIB
chunk arrives, independently of the final name. Allow space for the full file,
compressed when `compress = true`. EVPN rows also pass through unlinked sort runs on
the same filesystem: up to about the size of the uncompressed EVPN section,
and about twice that while runs merge. Both are released when the dump
publishes or fails.

A dump abandoned before atomic publication removes its staging file and
publishes nothing. If the daemon dies mid-dump, the next start removes stage
files that match this writer's own `file_prefix` dump names, and nothing
else in the directory. Once the final file has been renamed, cancellation does
not remove it. Encoding or storage failures keep existing dumps intact.

See [ADR-0044](../adr/0044-mrt-dump-export.md) for design details.

---

## `[[fib_tables]]`

Optional, repeatable. Declares ordinary Linux route tables that the
ADR-0061 general unicast FIB runtime may program. Empty by default —
route-server, route-reflector, and looking-glass deployments leave it
empty and remain control-plane-only.

```toml
[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
families = ["ipv4_unicast", "ipv6_unicast"]
allowed_peer_groups = ["transit"]
allowed_neighbors = ["198.51.100.2"]
max_routes = 1000
# protocol = 201          # Choose an unused protocol if another writer uses 186.
# policy = "small-table"  # Load install.rpol first (see FIB route limits).
```

On Linux, rustbgpd installs eligible Loc-RIB best routes only in the
configured tables. It preserves foreign routes. Check `rbgp rib fib` or
`RibService.ListFibRoutes` for [per-route status](operations.md#view-general-fib-route-status).
Before a stop, check whether to [keep routes for replay](#prepared-restart)
or [withdraw them](#shutdown-and-table-retirement).

Do not use the table of a Linux VRF here if the VRF and the global table
have overlapping subnets. rustbgpd gives the kernel only the next-hop address
of a route from a global neighbor. The kernel looks that address up in the
configured table first, then in the global tables. With overlapping subnets
the route can use an interface on the wrong side, and that can change when an
interface loses its address.

After a complete kernel read, rustbgpd can update just the prefixes whose
install candidates changed. It uses a separate route and interface
subscription to check that no kernel change intervened. A lost event, a busy
or ambiguous key, an unconfirmed write or a configuration change requires a
full pass. Peer-group filters and unresolved next hops also use full passes, and
so do all tables of a daemon that installs into
[the `main` table](#install-into-the-main-table).
A table with `max_routes` uses them while it is over the limit, for a change
that would exceed it, and during a restart hold. So does a configured table
that holds any route of another program with the same metric, and a table whose
`policy` reads `peer.group`.

Otherwise, routes that `policy` rejects need no full pass, however many there
are.
`allowed_neighbors` is different. If it rejects at most 128 routes of each
table, only a change to a rejected prefix needs a full pass. Above that, every
best-route change does, including changes to permitted prefixes. A `policy`
that reads `peer.address` or `peer.asn` avoids this.

Each full pass reads all best routes. With a full Internet table, a
permitted change then reaches Linux after a second or so instead of a few
hundredths of a second, and constant route changes can keep up to half of
one CPU core busy.
An interface change also requires a full pass. With recursive lookup enabled,
a route change outside all reserved table and metric pairs need not trigger a
full pass. Without it, even a route change in an unrelated table does.
The 30-second periodic check remains independent of these updates.

### Kernel route records

Keep `fib-owned.json` and `fib-owned.json.delta` together in `runtime_state_dir`.
For a VRF table use `fib-owned-vrf-NAME.json` and `fib-owned-vrf-NAME.json.delta`.
The same `.stale` suffixes apply to both sets of files.
The first file records which routes rustbgpd owns. Small updates record
only the affected routes in the delta, before and after the kernel write.
That includes attempted replacements and confirmed removals. A full receipt
supersedes the delta. Without the delta, the next start can miss a change
and leave routes forwarding without an owner.

The delta holds up to 16,384 distinct route keys. Before exceeding
that limit, the daemon tries to write a full receipt and runs a full pass.
It compacts the delta
when the next write would exceed twice its initial record size, with a
minimum threshold of 16 MiB and a maximum of 64 MiB.

At startup rustbgpd ignores an incomplete final append, not a damaged
first line. It sets aside a delta from another receipt generation as
`fib-owned.json.delta.stale`. If it
cannot read or parse the matching delta, it tries to set **both** files aside
and starts with no owned routes. See [recovery](#recovering-kernel-routes).

### Changing the route protocol

Choose a [locally unused number](../how-to/deployment.md#running-unicast-bgp-beside-frr-zebra).
Upgrade the daemon first: older servers ignore the new RPC field. Include
`--protocol` on every `rbgp fib-table set` for a custom table. Omission
resets the protocol to 186.

A protocol-only change keeps the table signature. For each matching owned
route with a current best path, rustbgpd requests a replacement at the same
key, without deleting the route first. This also applies after an offline
protocol edit or a return to 186. During a replacement the receipt records
both the old and attempted values. On restart rustbgpd checks which value
matches the live route. A withdrawal names the recorded protocol, even
while a different one is configured.

A default-only receipt uses v5 (implicit 186). A custom table or an
outstanding route with another protocol requires v6 (explicit protocols).
Before downgrading, follow [Rollback with kernel route tables](../how-to/deployment.md#rollback-with-kernel-route-tables).

### Resolving a next hop through another table

A BGP next hop is often not directly connected: an iBGP loopback or a far border
address reached by an IGP or a static route. Linux refuses to install a route
whose gateway has no path, so such a route stays missing. Set
`resolve_via_table` to a Linux routing table that holds that path:

```toml
[[fib_tables]]
name = "edge"
table_id = 1000
metric = 200
resolve_via_table = 254
```

The daemon asks the kernel for the gateway, output interface, and ECMP members
that reach each distinct BGP next hop in that table, then installs our route
with the resolved gateway. It is disabled when omitted, which keeps the old
behavior. Values are `1` through `254` or `256` through `4294967295`; `255`
(`local`) is refused. The lookup table may equal the destination `table_id`.
The lookup never uses a default route. When the covering path changes, routes
over that next hop are updated in the kernel; when it disappears, they are
withdrawn until it returns. `rbgp rib fib` shows the resolved gateway in
`next_hops` and reports `unresolved` when no path exists.

Use `254` for `main` or the VRF's table number. The lookup uses the most
specific destination route in that table only. It does not follow policy
rules or try a less specific route if the match is a discard or a default.
It passes over a path whose interfaces have no carrier.
It ignores the routes that `[[fib_tables]]` installed itself (same table,
metric and protocol), so a BGP route can never resolve its own next hop. A
connected path keeps the original gateway, and the overlapping-subnet
restriction above still applies to it. A gateway found through another route is
installed with that route's interface, which `ip route` shows as
`via GATEWAY dev INTERFACE onlink`: the destination table need not reach the
gateway by itself. Kernel nexthop objects are followed unless
`net.ipv4.nexthop_compat_mode` is `0`, which hides their gateways. An IPv4 route
with a global IPv6 next hop is still not installed.

With several equal-cost paths, those that resolve are installed. One whose
first answer is outstanding joins them later. Two that share
a gateway and interface are installed once, keeping the larger weight. The log
has one warning for each kernel read in which next hops lose their path, with
the number of next hops and routes. A failed kernel read
keeps the last answer until a complete read succeeds. Until then
`bgp_fib_next_hop_lookup_failing` is 1 and `rbgp doctor` shows
`fib.next_hop_lookup` in yellow.

Each lookup reads the whole table, every half second or, when a read takes
longer than about 0.2 seconds, after a pause of three times its duration (at
most four seconds). Prefer a lookup table without the BGP routes when there are
hundreds of thousands. Every route over a changed next hop is written again. Up
to 16,384 routes are written in steps with other updates between them. Beyond
that one full pass writes the rest, and other route updates for the kernel wait
until it ends.

Changing `resolve_via_table` alone keeps ownership records valid. On
upgrade from 0.90.4, keep `fib-owned.json`: the recorded gateways identify
the old routes even if the new lookup returns different ones.

### Next-hop retries

Unscoped, same-family, non-link-local next hops whose complete Add/Replace
target Linux rejects with the family-specific unreachable errno, and targets
containing a scoped IPv6 link-local next hop rejected with `ENETDOWN` while
the output interface is down, are held in memory rather than reported as
permanent apply failures. A deleted interface (`ENODEV`) still reports
`failed`. A route notification whose prefix contains a held unscoped next hop,
an `RTM_NEWROUTE` (`fe80::/64`) or `RTNLGRP_LINK` link-up event matching a
held scoped link-local next hop's output interface, and the periodic reconcile
all wake retries. These holds are derived runtime state and are not persisted.

Linux removes every IPv4 route of an interface that goes down without a route
notification, so status shows such a route as installed until the next pass.
When a route without a gateway appears whose prefix contains the next hop of an
installed route, normally the interface's own subnet as the interface returns,
a pass runs about 200 ms later and installs the missing routes. This also
covers VLANs, a deleted and recreated interface and a static route to the
interface. Other interfaces start no pass. If the notification is lost, the
periodic reconcile repairs the routes within about 30 seconds.

### FIB route limits

If either `allowed_peer_groups` or `allowed_neighbors` is nonempty, the
source peer must match at least one list. `allowed_neighbors` accepts
addresses not in `[[neighbors]]`, including dynamic peers. A link-local
address matches on every interface. Use `allowed_peer_groups` to distinguish
peers that share an address.

To keep a full Loc-RIB but install a subset in Linux, set `policy` to a
parameterless policy from `[policy].rpol_files`. For example, put this in
`install.rpol` and set `policy = "small-table"` on the table:

```rpol
prefix-set selected { 0.0.0.0/0, ::/0, 203.0.113.0/24 }
policy small-table {
    default-action reject
    term selected { if route.prefix in selected { accept } }
}
```

**The policy filters only the kernel table.** rustbgpd still advertises a
rejected best route to neighbors whose export policy permits it. They then
send traffic for a prefix that this table has no route for: Linux uses a less
specific route, such as the default, or drops the packets. Reject the same
prefixes in the export policy of every neighbor that forwards through this
router, unless a less specific route covers them.

On a running daemon, add a policy with two reloads: first load the `.rpol`
file, then name its policy on the table. To remove a policy, take it off the
table first. One reload that does both is refused and changes nothing.

The entries match exact prefixes. Your import policy must also admit them.
After family, source and next-hop checks, rustbgpd evaluates the selected
best route once for the whole ECMP row. A rejection excludes the prefix
without trying a runner-up. A permit keeps the eligible next hops, subject
to the table's path caps. Only permitted prefixes count toward `max_routes`.
`rbgp config check CONFIG` runs `rustbgpd --check` from the same directory as
`rbgp`. It rejects unknown names and policies that modify attributes.
Use `rbgp config check --strict CONFIG` to make warnings exit 1 as well.

Reload changes to the policy, its sets or its datasets with SIGHUP. After
config acceptance, rustbgpd scans the best routes in pages and writes only
changed rows. Check `rbgp rib fib --reason policy_denied` for examples and
the total when the sample fills. A policy edit alone preserves ownership
records across a crash or prepared stop. A route the new policy denies can
remain during replay. When the hold ends, rustbgpd removes it only if it
still matches the owned route.

`max_routes` covers both address families together. If current eligible
best paths alone exceed it, the table freezes for that pass. The daemon
keeps still-eligible owned routes and removes ineligible ones. It neither
grows the table nor replaces existing routes. New candidates show
`rejected/route_limit_exceeded`. The [restart hold](#start-after-a-crash)
can also use slots, but current best paths take priority.

A row that Linux removes from a frozen table, for example with its link, comes
back with the next hops it had. This needs room for all recorded rows, and the
running daemon must have installed the row or seen it in the kernel with the
configured `protocol`. A recorded row that is already missing when the daemon
starts stays missing while the table is frozen: `rbgp rib fib` shows it as
`rejected/route_limit_exceeded`, and
`bgp_fib_routes_rejected_total{reason="route_limit_exceeded"}` keeps rising.
Raise `max_routes` or reduce the number of eligible routes. The daemon then
installs the current best paths, which can take two passes. The
rejected status list is sampled for very large over-cap tables so the cap
does not produce an unbounded API payload.

### Recovering kernel routes

A protocol number alone cannot prove ownership. The daemon checks live
routes against the [receipt and delta](#kernel-route-records). The table
ID, metric, prefix, protocol and next hops must match. If the daemon never
owned the route, it reports `foreign_route_exists` and leaves it alone.
An unreadable, malformed or unsupported receipt means no ownership. The
daemon tries to rename the file to `fib-owned.json.stale`.

After an offline edit, the table signature must also match unless the
previous daemon [recorded a prepared stop](#prepared-restart). Changing
only `protocol` preserves the signature, and so does writing out
`maximum_paths = 1` or leaving it out. For other changes rustbgpd copies
the receipt to `fib-owned.json.stale` and gives up ownership only in the
changed tables. An interrupted live edit can leave two sets of signatures.

Before an install or replacement, rustbgpd saves the intended routes.
It syncs each delta append and syncs the directory when publishing a new
file. If the write fails, the pass holds installs and replacements (status
`owned_state_persist_failed`, metric
`bgp_fib_owned_state_persist_failures_total`) while removals continue, and
a runtime table change that cannot be recorded is reverted rather than
reported as applied.

A runtime table change records both the previous and the new table set, because
the config file is saved only after the change is applied: a restart under
either set keeps that set's rows, and rows in a table unique to one recorded
generation that the restarted config no longer declares are withdrawn when
their recorded value still matches the kernel (whereas an offline edit without
a runtime transition receipt drops ownership for a changed signature).
That guarantee starts once the
daemon has written the transition receipt: if the daemon stops after the
configuration file was edited but before the reload reached that write, the
next start treats the edit as an offline change and leaves the removed table's
routes in the kernel. This conservative rule avoids
replacing or deleting FRR/BIRD routes in the same table and metric.
If another writer changes a row while rustbgpd owns it, the next reconcile
reports `owned_route_drifted`, releases ownership, and preserves the live
kernel row. Linux can leave a live route out of a dump while other routes are
deleted. Before giving up a route or withdrawing one that the dump did not
show, the daemon reads up to two more times, half a second apart. It sends
no delete without a matching row. A failed read leaves the receipt in place
for the next pass. A live route missed by all three reads can remain in
Linux without a receipt. During an IPv6 reread, an add or replacement
in that table, or a gap in route notifications, makes the result uncertain.
The status shows `dump_failed` and the reason. The daemon waits 30 seconds
before trying that verification again. If another writer
deletes a wanted row, the next reconcile installs it again. Fast route
changes can put that off in a table with `max_routes`, and so can changing
peer-group membership in a table with `allowed_peer_groups`. Status then shows
`rejected/route_churn_deferred`. The unicast FIB never claims a
route that uses a nexthop object (`nhid`), even when Linux also lists the
gateway rustbgpd recorded.

Linux can keep multiple IPv4 routes with the same table, metric and prefix.
The daemon checks each route against its recorded protocol and next hops.
When the best path changes, rustbgpd reports `foreign_route_exists` instead
of replacing a foreign first route or taking over another route that has
the desired protocol and next hops. If multiple routes match the recorded
value, rustbgpd keeps the receipt and defers replacement, withdrawal and
shutdown cleanup. It also defers a delete if an earlier route could match
the same request. These checks use the last kernel dump and do not serialize
changes another writer makes to the same prefix between the dump and the write.

### Hosts that run systemd-networkd

By default, networkd tracks routes it did not configure and can delete
them on restart, interface reconfiguration or reload of a changed file.
This includes `install_blackhole_discard` routes. Traffic can be lost
before rustbgpd reinstalls them. Check whether other services need this
behavior. To stop it, use the first file in
[Forward traffic through a table](#forward-traffic-through-a-table). See
[host sizing with full feeds](../how-to/size-a-host.md#small-routers-with-full-internet-feeds).

`ip link set DEV down` makes Linux remove the routes through that interface,
also with `ManageForeignRoutes=no`. rustbgpd installs them again when the
interface returns.

### Forward traffic through a table

Writing routes needs `CAP_NET_ADMIN`, which the packaged service does not have
by default. [Install its drop-in](../how-to/deployment.md#kernel-dataplane-opt-in-privilege-drop-in)
first. Without it BGP works and `/readyz` is ready, but no route reaches Linux;
the daemon logs an error at startup and `rbgp doctor` fails.

Use a table of your own unless you need the routes in
[the `main` table](#install-into-the-main-table). Linux
forwards with an own table only after you add a routing policy rule for each address
family:

```sh
sudo ip -4 rule add priority 1000 lookup 1000
sudo ip -6 rule add priority 1000 lookup 1000
```

Until then `rbgp rib fib` shows the routes as `installed`, but no traffic uses
them. `rbgp rib fib`, `rbgp fib-table list` and `rbgp doctor` warn about a table
that no rule looks up, for each address family. They don't check which traffic
a rule selects, or whether an earlier rule takes it. `ip route get ADDRESS`
shows the route Linux really uses.

These rules are gone after a reboot, and `systemd-networkd` can remove them
when it restarts. On hosts that run it, use these two files instead. The first
stops networkd from managing the routes and rules of other programs. The second
adds the rules; put its section in the `.network` file of an interface that is
always up. Without `Family=both` networkd adds only the IPv4 rule:

```ini
# /etc/systemd/networkd.conf.d/rustbgpd.conf
[Network]
ManageForeignRoutes=no
ManageForeignRoutingPolicyRules=no

# /etc/systemd/network/NAME.network, in addition to what it has
[RoutingPolicyRule]
Family=both
Priority=1000
Table=1000
```

The first file needs a restart of networkd, while rustbgpd has no routes
installed. For a later change to the `.network` file, a reload is enough:

```sh
sudo systemctl restart systemd-networkd
sudo networkctl reload
```

**With `install_blackhole_discard`, let Linux check `main` first.** The discard
routes are in `main`. The rules above look in table 1000 before that, so any
matching route there, even a shorter prefix, forwards the traffic you want to
drop. Add two more rules with a lower priority number:

```sh
sudo ip -4 rule add priority 999 lookup main suppress_prefixlength 0
sudo ip -6 rule add priority 999 lookup main suppress_prefixlength 0
```

Linux then uses table 1000 only if `main` has no match other than its default
route. Connected and static routes in `main` also come before BGP routes. In a
`.network` file, add a second section with `Family=both`, `Priority=999`,
`Table=main` and `SuppressPrefixLength=0`. Check with `ip route get ADDRESS`:
for a discarded address it fails with `Invalid argument`.

### Install into the main table

**Alpha.** Linux uses the routes in `main` (`table_id = 254`) without an
`ip rule`, and so do tools that only look there. Choose it for a small router
or host with a limited number of BGP routes. Prefer an own table for many
routes, next to another routing daemon, or if you want to remove all BGP routes
with one command.

```toml
[[fib_tables]]
name = "kernel"
table_id = 254
metric = 200                      # used by no other program in main
protocol = 201                    # easy to find; use 186 next to FRR
max_routes = 1000
allowed_neighbors = ["192.0.2.2"] # or allowed_peer_groups
```

`max_routes`, and `allowed_neighbors` or `allowed_peer_groups`, are required.
`install_blackhole_discard` must be off. Give `main` a policy that
[denies what the neighbor must not decide](#fib-route-limits), such as your own
subnets.

What rustbgpd does in `main` and not in other tables:

- **Another program's route for the same prefix wins**, at any metric. This
  covers DHCP, static and connected routes. The BGP route stays out or is withdrawn,
  and returns when the other one goes. `rbgp rib fib` shows
  `foreign_route_exists` with that route. rustbgpd never changes or removes it.
- **A default route stays out** (`default_route_not_allowed`) unless you set
  `allow_default_route = true`. That includes `0.0.0.0/1`, `128.0.0.0/1` and
  the IPv6 halves. With the setting, best-path selection picks the neighbor and
  a default route from DHCP still wins. Prefixes
  from `/2` on are ordinary routes, also if a neighbor covers all addresses with
  them.
- **A route that would take over the path to a neighbor or next hop stays out**
  (`covers_neighbor_or_next_hop`): one that covers its address and is more
  specific than the host's own route to it. With `resolve_via_table` this holds
  for the next hop from BGP and for the gateway that leads to it. To use the
  prefix anyway, add a static route to that address. A dynamic neighbor counts
  while it is connected. After it disconnects, such a route from another
  neighbor can come in and keep it away: deny the subnets of your `[[dynamic_neighbors]]` in the table policy.
- **Only one rustbgpd in a network namespace** can use `main`. A second one
  logs an error and installs nothing there. `sudo ss -xlp | grep rustbgpd-main-table`
  shows the first. Any local program, even without root, can take that name
  first: the log then also says `another rustbgpd writes to the main table`, and
  no route in `main` is installed or removed until you stop the program that
  `ss` shows.

What you have to take care of:

- **A route more specific than a connected subnet takes its traffic.** If a
  neighbor announces half of your management subnet, replies to an SSH session
  from that half go to the neighbor and the session breaks. Deny your own
  subnets in the table policy. When you use `main` for the first time, apply
  the change with [`rbgp config apply --confirm-timeout`](operations.md#config-diff-dry-run-reload): without
  your confirmation the daemon takes the routes out again. This needs a daemon
  that started with at least one `[[fib_tables]]` entry. Otherwise add the
  table with an own id first, restart, and then change `table_id` to 254.
- Keep the metric for rustbgpd alone. Linux doesn't record which program wrote
  a route. If another one writes the same prefix, metric, protocol and next
  hop at the same moment, rustbgpd can't tell them apart.
  An IPv6 route that another program appends at this metric joins ours.
  rustbgpd then gives the route up, and its next hop stays, also after BGP
  withdraws the prefix, until you delete the route.
- After another program adds a route for the same prefix, both exist for up to
  a second. Linux uses the one with the lower metric.
- Next to FRR, keep `protocol = 186`. With another number zebra takes a BGP
  route for a kernel route with distance 0. If its OSPF or static route for the
  same prefix goes for a moment, the BGP route comes in and zebra then keeps its
  own route out until BGP withdraws the prefix. With 186 zebra's route returns.
  Use a metric other than 20: when zebra starts, it can remove `proto bgp`
  routes with metric 20, which it uses itself. This was tested with FRR 10.7.1.
- On hosts with systemd-networkd, `ManageForeignRoutes=no` from
  [the section above](#forward-traffic-through-a-table) is also needed here.

To stop using `main`, remove the table while the daemon runs, for example with
`rbgp fib-table delete kernel`, or stop the daemon. Both withdraw the routes.
Don't change or remove the table in the file after a crash: start the daemon
with the old table first. With another `table_id` or `metric`, or without its
[records](#recovering-kernel-routes), it leaves the old routes in `main`, and they keep
forwarding. Remove such routes, and those of a crash without a new start, by
metric and protocol together:

```sh
for f in -4 -6; do
  ip $f route show table main metric 200 proto 201
  sudo ip $f route flush table main metric 200 proto 201
done
```

### Preferred source address

Linux picks the source address of a connection that this host opens from the
interface that the route uses. That is often a transfer network that the other
side doesn't know. `preferred_sources` sets another address of this host on all
routes of the table, like `src` in `ip route`. It works in `main` and in own
tables, and doesn't change forwarded traffic:

```toml
preferred_sources = ["203.0.113.7", "2001:db8:7::7"]
```

The address must be on the host, for example on `lo`, or for the table of a VRF
on an interface in that VRF. There Linux also takes an IPv4 address that is only
outside the VRF, and rustbgpd does the same. If the address is missing, no
route of its address family is in the table: `rbgp rib fib` shows
`preferred_source_missing` with the address, and the log has one warning. Linux
itself would refuse the routes. When the address goes later, Linux removes only
the IPv4 routes in `main` and takes the source out of IPv6 routes. rustbgpd
withdraws the rest within 30 seconds. After the address returns, the routes
follow within 30 seconds. You can change or remove the setting by reload.

Without the setting, rustbgpd leaves a `src` alone that another program set on
its routes. When you remove the setting, a route kept over a crash or a prepared
restart can keep its source until the route changes.

### Start after a crash

On the same boot, rustbgpd keeps matching kernel
routes while neighbors send their tables again. It applies new best routes
and changed next hops immediately. Until the table first accepts a best path
for a prefix, it waits to withdraw the old route, which `rbgp rib fib` shows
as `installed/restart_hold`. An unchanged best path ends this wait:
a later withdrawal takes effect even if other neighbors are still replaying.
In a table with `max_routes`, a changed best path ends it only once the route
is in the kernel.
A best path that the table does not accept is no answer yet. This covers the
allow-lists, a next hop that the table cannot use, and the route limit.
Another neighbor may still send a route that the table accepts. After the
wait, the usual rules apply. IPv4 and IPv6 finish independently.

For each family, the daemon waits for End-of-RIB from the static and
interface-only neighbors enabled for that family at startup, or until the
restart deadline. Both families share one deadline. Without a valid restart
marker, it runs from startup for the longest applicable `gr_restart_time`
among GR-enabled sources (120 seconds if none supplies a nonzero value).
A valid marker supplies the remaining time instead. Even at the deadline,
rustbgpd waits for any deferred selection in that family to finish.

A neighbor without Graceful Restart may send no End-of-RIB. Opening its
session does not release the old routes. A neighbor
that loses its session before the family finishes must send End-of-RIB again.
Deleting a neighbor during the wait removes it from the set, even if
you add it again. One that you disable during the wait can make it last until the
deadline. One that you enable or add does not extend it.
If a configured dynamic neighbor range can supply a table, the affected
families wait until the deadline. The set of clients that will reconnect
is unknown. An answer for a prefix still ends its wait immediately.

`max_routes` counts waiting routes across both families. Current eligible
best paths take priority. If one needs a slot, rustbgpd withdraws a waiting
route before installing it. Remaining slots go to waiting routes in prefix
order (IPv4 first, then IPv6, by address and prefix length). A recorded route
that is missing from the kernel also takes a slot during the wait, so a
waiting route that is present can be withdrawn. If a withdrawal
fails or an alias makes it unsafe, that route still counts toward the limit.
This also applies after a crash: an install recorded before the kernel
request does not entitle a missing route to bypass the limit.
The usual freeze rule applies if current best paths alone exceed the cap.

A second crash does not extend the saved deadline. A route that could not
be withdrawn after the wait does not wait again at the next crash; the
others do. If one address family has finished and the other still waits, the
finished one does not wait again at all: the next start withdraws its routes
that have no best path yet. A host reboot invalidates
receipts that record a boot ID. Older receipts lack this check.
The deadline is kept in boot time. On a kernel without time namespaces
(before Linux 5.6, or without `CONFIG_TIME_NS`), `/proc/self/ns` has no
`time` entry and no offset applies. If the entry exists but the offsets in
`/proc/self/timens_offsets` cannot be read, or the boot ID cannot, rustbgpd
logs a warning and does not wait. If Linux
removes a route when a link goes down, rustbgpd does not reinstall it from
the receipt alone. Until replay finishes, a retained route can still point
to an unreachable next hop. Check forwarding independently of BGP session
state.

### Prepared restart

After [`rbgp prepare-restart`](operations.md#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors),
a signal stop keeps unicast FIB routes only if the daemon renews the restart
marker. Otherwise it attempts an [ordinary drain](#shutdown-and-table-retirement).
This feature needs the new daemon on both sides. See the [upgrade](../how-to/deployment.md#upgrade)
and [rollback](../how-to/deployment.md#rollback-with-kernel-route-tables) exceptions.

The daemon records that it kept the routes on purpose, so you can edit
`[[fib_tables]]` before the next start on the
same boot. That start finds the rows by `table_id` and `metric`. It withdraws
those of a table or address family that is gone and treats the others as
in [Start after a crash](#start-after-a-crash). If the stop cannot write that
record, it logs a warning. The next start uses the usual signature checks. Only
matching kernel rows are changed or removed. Without a later
start, the routes stay in the kernel until a reboot or until you delete
them. Keeping local routes does not set the
Graceful Restart or Long-Lived Graceful Restart forwarding bit. A helper
that kept stale routes during the outage can discard them on seeing the
clear bit in the new OPEN. Setting it would require proof before OPEN that
forwarding survived for the entire family, including other forwarding
owners, the interfaces and next hops, through the outage and until selection
finishes. The receipt alone cannot establish that.

### Shutdown and table retirement

An ordinary stop records the drain before deleting routes. If cleanup stops
partway through, the next start resumes without another replay delay. If the
record write fails, the daemon warns and tries to withdraw the routes anyway.

Cleanup gets **at most 90 seconds**. It ends sooner if the daemon has
already spent most of the service's 32-minute stop allowance: the last
30 seconds are reserved for teardown. The log reports progress every five
seconds and any rows still owned at the end.

The daemon deletes the recorded rows that a kernel dump shows,
and reads up to two more times if a recorded row is missing. A row that no
dump shows stays in the owned state for the next start, and the warning below
counts it. The daemon sends no delete for it, because the same request could
remove another program's route. A large table or a delayed
kernel reply can leave routes forwarding after a clean stop. Once the drain starts, the warning
reports `remaining_owned_rows`: rows still owned at the cutoff, including
any unconfirmed delete. This is not a fresh kernel count. If the worker
has not entered the drain, the count is unavailable. With a readable
`fib-owned.json` and the same table signature, the next start checks the
kernel and removes matching rows that are no longer wanted.

Before removing a table or changing its signature offline without a prepared
restart, let the running
daemon withdraw its routes and verify the table is clear. For example,
remove the table by live reload and check `ip -N -4 route show table 1000`
and `ip -N -6 route show table 1000`. If shutdown was incomplete,
restart with the original configuration and receipt first. Editing the
file while stopped does not create a two-generation transition receipt.
Without a prepared stop, removing all tables offline leaves routes in place unless
one of the recorded table sets was empty. If you added table B alongside
table A at runtime and restart with only A, rustbgpd may withdraw B's
matching routes. The saved record cannot distinguish removing B offline
from a crash before the configuration containing B was saved.

If restart is not possible, stop rustbgpd and
[remove the leftover routes](../how-to/deployment.md#remove-leftover-kernel-routes)
of both address families. Never flush by protocol alone: that deletes other
programs' routes at any metric.

### Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | yes | -- | Operator-facing table name used in status output. Must be unique and match rustbgpd's identifier rules |
| `vrf` | string | no | -- | Alpha: install the routes of this [VRF's neighbors](#bgp-neighbors-in-a-vrf) in the table of the VRF, instead of `table_id` |
| `table_id` | u32 | yes, unless `vrf` is set | -- | Linux route table id. Must be unique and cannot be `0`, `252`, `253`, or `255`. `254` is [the `main` table](#install-into-the-main-table) and has more requirements |
| `metric` | u32 | yes | -- | Kernel route metric, `1` through `4294967295`. Part of the daemon-owned route identity. Linux treats `0` as unset: IPv6 uses `1024`, and an IPv4 delete can match any metric |
| `protocol` | u8 | no | `186` | Linux route protocol (`bgp` by default). Use `5` through `255` except `197`, reserved for SRv6. Check for conflicts on the host. In `main` next to FRR, [keep `186`](#install-into-the-main-table): with another number FRR can prefer the BGP route to its own |
| `resolve_via_table` | u32 | no | unset | Optional Linux routing table for recursive next-hop lookup. Use `1` through `254` or `256` through `4294967295`; `255` (`local`) is refused. May equal `table_id`. Omitted disables recursive resolution; the lookup never uses a default route |
| `families` | string[] | no | `["ipv4_unicast", "ipv6_unicast"]` | Address families eligible for install. Only IPv4 and IPv6 unicast are accepted |
| `allowed_peer_groups` | string[] | no | `[]` | Optional source peer-group allow-list. Entries must reference existing `[peer_groups.NAME]` blocks |
| `allowed_neighbors` | string[] | no | `[]` | Optional source neighbor-address allow-list. Entries must parse as bare IPv4 or IPv6 addresses (a shared link-local address matches on every interface; use `allowed_peer_groups` for a per-neighbor limit) |
| `policy` | string | no | unset | Alpha. Bare name of a parameterless, decision-only `.rpol` policy on the selected best route. TOML policies and calls are rejected. Omit to admit all otherwise eligible routes |
| `allow_default_route` | bool | no | `false` | Permit a BGP default route in `main`. Other tables accept default routes without this setting and reject `true` |
| `preferred_sources` | string[] | no | `[]` | [Source address](#preferred-source-address) for connections that this host opens over the routes: at most one IPv4 and one IPv6 usable unicast address |
| `max_routes` | u32 | no | unset | Positive [route limit](#fib-route-limits) shared by both families. Counts routes waiting for replay |
| `maximum_paths` | u32 | no | `1` | Unicast multipath/ECMP: install up to N equal-cost next-hops per prefix as a kernel `RTA_MULTIPATH` route (ADR-0066). `1` (or unset) = single next-hop, today's behavior. Validated `>= 1`, capped at 256 |
| `maximum_paths_ebgp` | u32 | no | unset | Per-class ECMP cap for **eBGP** groups (FRR's `maximum-paths`). Overrides `maximum_paths` for eBGP best routes; falls back to `maximum_paths` then `1`. Validated `>= 1`, capped at 256 |
| `maximum_paths_ibgp` | u32 | no | unset | Per-class ECMP cap for **iBGP** groups (FRR's `maximum-paths ibgp`). Overrides `maximum_paths` for iBGP best routes; falls back to `maximum_paths` then `1`. Validated `>= 1`, capped at 256 |

**SIGHUP hot-reload** (when the FIB runtime is running): edits to
`[[fib_tables]]` — adding or removing a table, or changing a table's
`table_id`, `metric`, `protocol`, `resolve_via_table`, `allowed_neighbors`, `allowed_peer_groups`, `policy`, `allow_default_route`, `preferred_sources`, `max_routes`, ECMP caps, or
`families` — are applied to the running reconciler on SIGHUP **without a
restart**, provided at least one table was present at startup (so the
reconciler actor is alive). The reconciler swaps to the new desired set and
reconciles: added tables back-fill from the current best routes, removed
tables have their owned kernel rows withdrawn, and unaffected rows don't flap.
The in-memory config snapshot advances only **after** the reconciler
acknowledges the new set, so a missed apply never leaves the snapshot ahead of
the kernel. A SIGHUP that combines a `[[fib_tables]]` edit with static-neighbor,
peer-group, policy, or dataset changes is rejected before any effect; reload
the table edit on its own
([SIGHUP reload routes](reload-matrix.md#sighup-reload-routes)).

If the kernel refuses to withdraw a route from a removed table or a removed
address family, the daemon restores the previous tables and exits 70, which
ends every BGP session. Fix rows that `rbgp rib fib` shows as `failed` before
you remove a table or a family; see the
[reload matrix](reload-matrix.md#fib_tables-and-fib-runtime).

**If rustbgpd starts without `[[fib_tables]]`, restart to add the first table.**
A recovery worker may finish an interrupted change to or from an empty table
list, then exit. It accepts no live changes. SIGHUP logs the restart requirement
and leaves the runtime unchanged. If you delete all tables at runtime instead,
the reconciler stays idle and accepts new tables without a restart.

**Settle a pending commit-confirm before you upgrade from a release that
accepted `metric = 0`.** If the retained prior config still holds `metric = 0`,
the upgraded daemon stops at startup with "v3 commit-confirm boot authority is
invalid or unavailable" and changes nothing on disk: start the previous release
to recover the prior and end the transaction, set a nonzero metric, then upgrade
again.

**gRPC / CLI runtime CRUD** (same lifecycle rules as SIGHUP): `RibService`
exposes `SetFibTable` (create-or-replace by name — the request carries the full
table definition, not a patch), `DeleteFibTable`, and `ListFibTables`, surfaced
as `rbgp fib-table {list,set,delete}`. See [Changing the route protocol](#changing-the-route-protocol)
before replacing a custom table. For recursive next-hop resolution, pass
`--resolve-via-table` on every `set`; omission disables it. Upgrade the daemon
first: older servers ignore the new field. A `set` that changes `table_id` or
`metric` for an existing name is a table-key move: the old kernel rows withdraw
and the new table back-fills. The candidate is validated against the live config
(reserved/duplicate ids, families, ECMP caps, peer-group references) before it
reaches the reconciler, applied through the same hot-reload path, and persisted
to the TOML config (atomic write) **only after** the reconciler acknowledges the
exact accepted set — and runtime CRUD is serialized with SIGHUP reloads through
one coordinator lock, so runtime and on-disk config cannot drift. The mutating
RPCs require the reconciler to be running (return `FAILED_PRECONDITION`
otherwise) and are tier `mutating`; `ListFibTables` is `sensitive_read`, returns
the committed table set, and reports whether the reconciler was started with an
open command channel (it does not query the reconciler, so this is not a
responsiveness check).

If the accepted config file holds `[[fib_tables]]` changes that are not
running in the reconciler — for example when a SIGHUP adopted the file but its
FIB step was rejected — `SetFibTable` and `DeleteFibTable` refuse with
`FAILED_PRECONDITION`, naming the differing tables, instead of overwriting the
pending edit; nothing is applied or written. Retry SIGHUP to apply the
accepted tables, or restart rustbgpd if the reconciler cannot apply them.

**Config transactions** (ADR-0076): `ConfigService.PlanConfigTransaction` can
validate a complete candidate TOML and return an optimistic runtime snapshot
token. `ApplyConfigTransaction` supports
[changes of neighbors, peer groups, named policies, neighbor sets and global chains](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction)
in one transaction. Full-set `[[fib_tables]]` and full-set
`[[dynamic_neighbors]]` changes each need their own. Peer-group/session
reshape impact is also committable — for example a peer-group `hold_time` edit
or a static neighbor peer-group reassignment that requires the affected
sessions to be rebuilt. Static members are reconfigured in place with captured
prior configs; live dynamic sessions covered by an affected
`[[dynamic_neighbors]]` range are gracefully reset after persist and re-accept
under the committed config on reconnect (ADR-0086). The apply path re-checks
the token under the shared runtime-config coordinator, rejects unsupported
combinations without mutation, applies live runtime state when the
family has one, persists the exact accepted candidate with an acknowledgement,
and rolls runtime state back if apply or persistence fails. Live policy-chain
impact uses Route Refresh to re-evaluate already-received routes, so every
impacted Established peer must have negotiated Route Refresh, or keep all its
routes under [`retain_pre_policy`](#keep-pre-policy-routes-retain_pre_policy),
or the transaction is rejected and rolled back. Dynamic-range peer-group
reassignments remain rejected until a dedicated executor exists.
When either the running or candidate config references external `.rpol` graphs
or `[policy.datasets]` snapshots, full-candidate native transactions remain
available only while those sources are byte-identical to the accepted snapshot
(ADR-0130). Any drift rejects those transactions without mutation; deploy
changed TOML and external inputs together with SIGHUP. A no-op remains a no-op,
and a pure `[[fib_tables]]` transaction remains available because it does not
adopt the rest of the candidate snapshot. gNMI full-candidate changes remain
rejected whenever external inputs are present, even unchanged.
Like SIGHUP and FIB CRUD, FIB transaction apply requires the FIB reconciler to
already be running: a daemon that started with no `[[fib_tables]]` still needs a
restart to enable the subsystem.
Operators can drive the workflow through `rbgp config plan <config.toml>`
and `rbgp config apply <config.toml> --expected-runtime-snapshot-token`;
`--json` returns the same status, section, and token fields for automation.
Without `--json`, the output is a summary: the changed sections, the neighbors
whose outgoing routes are computed again, and the token.
When the candidate is the daemon's own config file, `config plan` says that
`config apply` refuses it and names `rbgp reload` instead.
Plan and apply responses also carry `update_group_impact` schema version 1.
It projects each established global peer and negotiated AFI/SAFI through the same
groupability classifier used by live update-group registration, assigns
deterministic plan-local group IDs, and distinguishes regroup, shared migration,
private resync, and no-op transitions. Deleted peers have an explicit `absent`
candidate state and do not count toward the projected topology or local resyncs.
The snapshot covers only the global RIB. A VRF neighbor has a `vrf=NAME/`
prefix on its `peer` value. Like new, down or session-reshaped peers, it is reported as
`indeterminate_session_negotiation`; the planner never guesses future
capabilities. Each row's `peer` is the neighbor address, scoped to its
interface for a link-local neighbor (`fe80::1%eth0`). `local_resync` describes local outbound
re-evaluation, while `remote_route_refresh` is separate and remains false for
this outbound-only projection. Capacity is a receipt-envelope class
(`fully_shared`, `within_uniform`, `within_mixed`, `outside_measured`, or
`unknown`), not a byte, memory, or completion-time estimate.
Only the exact published 1,000-peer uniform and 900-shared/100-private
topologies receive measured capacity labels. `fully_shared` is a structural,
explicitly unmeasured label for other one-group topologies; remaining shapes are
`outside_measured`, not extrapolated. The optimistic transaction
token is also bound to the global RIB’s live update-group snapshot, so a global session
flap, capability change, or membership change observed by Apply's mandatory
re-plan makes Apply fail with `FAILED_PRECONDITION` and requires a fresh plan.
The token is optimistic concurrency, not a session freeze after that re-plan.
For safe deploys, `ApplyConfigTransaction` also supports a confirmed-commit
mode: add `--confirm-id <id>` (and optionally `--confirm-timeout <seconds>`) to
the normal apply invocation — `rbgp config apply <config.toml>
--expected-runtime-snapshot-token <token> --confirm-id <id> --confirm-timeout
<seconds>` — or set the matching gRPC fields directly. The confirm flags are
additions; the candidate file and `--expected-runtime-snapshot-token` are still
required. The timeout defaults to 600 seconds
and is capped at 86400. The change applies immediately, then remains pending
until `rbgp config confirm <id>` (or `ConfirmConfigTransaction`) makes it
permanent. `rbgp config abort <id>` rolls it back immediately, and an
expired timer automatically re-applies the pre-commit runtime snapshot through
the same transaction executor. That rollback does not check a runtime snapshot
token, so session flaps inside the window cannot block it. It restores import
policy rather than applying it as a new edit, so a peer that lost Route Refresh
inside the window cannot block it either: that session is reset once the prior
policy is installed, the peer resends its routes under it, and the abort result
and `rbgp config status` name the peer. A policy restore that fails partway
fences the daemon (exit 70, boot revert from the retained journal). The
machine status may still show `abort_failed` / `auto_revert_failed` while the
fence is active; its human advice says recovery is required and retrying or
confirming will not help. While a confirmed transaction is applying or pending,
persisted runtime config mutators such as static/dynamic neighbor CRUD,
policy/peer-group CRUD, FIB-table CRUD, and another config transaction are
rejected with `FAILED_PRECONDITION`; SIGHUP reload is skipped and logged until
the transaction is confirmed, aborted, or auto-reverted. Use
`rbgp config status` to inspect the redacted pending or last
confirmed-transaction state. If abort or timer rollback fails, the transaction
stays pending with the failed lifecycle result (`abort_failed` /
`auto_revert_failed`). The retained journal blocks further edits because a
boot revert would overwrite them. **A failed abort leaves the original timer
armed.** The daemon can still revert the candidate at that deadline without
a manual retry. Check `rbgp config status` before retrying the abort or
confirming. If it says recovery is required, let the supervisor restart the
daemon and check the boot result.

Confirm handles are operator-chosen correlation IDs. They must be non-empty, at
most 128 characters, and free of control characters; the CLI validates those
constraints before reading the candidate file or calling the daemon.

The v3 commit-confirm journal caps the current accepted normalized config it
must retain as rollback authority at 384 MiB. If that prior exceeds the cap,
confirmed apply returns `FAILED_PRECONDITION` with the actual and limit byte
counts before publishing authority or mutating peer, persisted, or runtime
state. Apply without `--confirm-id`, or reduce the canonical config size.

The confirm window is durable: before the candidate commits, the v3 writer
publishes `<runtime_state_dir>/commit-confirm-v3-prior.toml`, then
`<runtime_state_dir>/commit-confirm-v3-metadata.json`, then
`<absolute lexical config path>.commit-confirm-locator.json`. The raw prior is
the exact accepted normalized TOML. Metadata binds its provenance, digests,
length, device, and inode; the config-adjacent locator is the sole pending boot
authority. A restart checks that locator before candidate contents, verifies
the complete chain, restores the recorded target, and normally saves the
unconfirmed candidate as `<recorded-target>.unconfirmed-<id>` (16 hex digits
per transaction; the boot banner names the suffix). An interrupted undo whose
recorded replacement is already at the target leaves the config file in place
and saves no candidate; the boot banner says so.

Confirm and successful rollback become terminal after locator removal and its
parent-directory `fsync`; later metadata/raw removal and pending-directory
`fsync` are warning-only. All pending and staging files are daemon-owned regular
files with mode `0600`. The state directory and the directory of the config file
(and of its target, if the path is a symbolic link) must belong to the daemon's
user and not be group- or world-writable. Locator
absence carries no authority and does not impose this storage policy on an
ordinary launch path.

Production reads and writes v3 authority only. Finish every v1/v2 transaction
before upgrading past v0.64.0: from v0.65.0 on, retired authority makes boot
refuse untouched; recover with rustbgpd v0.64.0 or delete only after proving it
terminal/intended. Retired TOML history is
ignored/retained; v2 JSON remains listable and restorable.
See `docs/reference/operations.md` (config transactions) for the boot-revert and storage
semantics.

Repeat `--policy` on each set to keep the filter. Upgrade the daemon first:
an older daemon can ignore this field and install unfiltered routes.

```console
$ rbgp fib-table set edge --table-id 1000 --metric 200 --protocol 201 \
    --families ipv4_unicast,ipv6_unicast --max-routes 50000
$ rbgp fib-table list
$ rbgp fib-table delete edge
```

`rbgp fib-table list` and `ListFibTables` also say whether an `ip rule` looks up
each table, for IPv4 and IPv6 (`lookup_rule` in the JSON output: `present`, `none`
or `unknown`). A table of a VRF device counts as `present`.

---

## `[srv6]`, `[[srv6_locators]]` and `[[vrfs]]` (Linux, alpha)

These optional sections enable [SRv6 VPN import and export](../how-to/srv6-vpn-edge.md).
See the [reload matrix](reload-matrix.md#srv6-vpn-edge) for live edits.
With no VRFs, kernel observation stops after owned leftovers are cleaned up.
An SRv6 VRF needs a locator, an RD and at least one export Route Target. A VRF
only for [BGP neighbors](#bgp-neighbors-in-a-vrf) has just `name`, `device` and
`table_id`. Locators require `[srv6]`, and a `[srv6]` block requires both
`source_address` and `underlay_device`. Start VRF and locator names with an ASCII letter
and use only ASCII letters, digits, `_` and `-`. Use Linux interface names
for both devices (1–15 bytes, no `/` or NUL, not `.` or `..`).

| Section | Key | Meaning |
|---|---|---|
| `[srv6]` | `source_address` | Global or unique-local IPv6 next hop for local VPN routes and outer source for imported routes. No unspecified, loopback, link-local, multicast or IPv4-mapped addresses. The same restrictions apply to derived SIDs. |
| | `underlay_device` | Existing Linux interface for local SIDs and outgoing tunnels. |
| | `encapsulation` | `"reduced"` (default) omits the SRH for a single SID. `"full"` always includes it. |
| `[[srv6_locators]]` | `name`, `prefix` | Unique name and distinct IPv6 prefix, at most `/112`. |
| | `block_len` | Block length in bits, from 1 through the prefix length (default 32 for classic locators). Remaining prefix bits form the node. |
| | `usid` | Default `false`. With `true`, use a `/48` with a 32-bit block or a `/64` with a 48-bit block. Omit `block_len` to infer it. The 16-bit node must be nonzero. The [terminal service](../how-to/srv6-vpn-edge.md#use-a-usid-domain) remains a plain DT endpoint. |
| `[[vrfs]]` | `name`, `device` | Unique name and unique Linux VRF device name. The daemon does not create it; `rustbgpd --check` and `rbgp config plan` do not inspect Linux devices, so provision it before apply and verify with `rbgp vrf`. |
| | `table_id` | 1–65535 except 252–255. Unique across VRFs, FIB tables and EVPN IP-VRFs. |
| | `rd`, `export_route_targets` | Unique Route Distinguisher and nonempty array of export Route Targets. |
| | `import_route_targets` | Import selected remote VPN routes matching any listed target. Omit or leave empty to export only. |
| | `locator` | Name of a configured locator. |
| | `sid_behavior` | `"dt46"` (default) uses the table ID as the 16-bit function. `"per_family"` needs a table ID at most 65534 and uses the next function for DT6. Functions must be unique even across different locators. |

### BGP neighbors in a VRF

Alpha, Linux only. A neighbor with `vrf` runs inside that Linux VRF: its
session uses the VRF device, and its routes stay in a RIB of their own.
Several VRFs and the global table can each have a neighbor at the same
address.

```toml
[[vrfs]]
name = "blue"
device = "vrf-blue"
table_id = 1001

[[neighbors]]
address = "192.0.2.2"
remote_asn = 65010
vrf = "blue"

# Optional: install the routes of the VRF in its kernel table.
[[fib_tables]]
name = "blue"
vrf = "blue"
metric = 200
families = ["ipv4_unicast", "ipv6_unicast"]
```

For a link-local session without negotiated Link-Local Next Hop, name a
local IPv6 address the peer can reach on the same link. The interface
selects the link, not which global address to advertise. For example:

```toml
[[neighbors]]
address = "fe80::2"
interface = "p31"
remote_asn = 65031
vrf = "blue"
families = ["ipv6_unicast"]
local_ipv6_nexthop = "2001:db8:31::1"
```

Create the VRF device first. rustbgpd never creates or changes it. If the
device is missing, or has another table, the VRF waits and the log says why;
the daemon looks again until it fits.

Also give the table an unreachable default route:

```sh
ip route add unreachable default metric 4278198272 table 1001
ip -6 route add unreachable default metric 4278198272 table 1001
```

Linux looks in the main table when the VRF has no route to an address. Without
these routes, a session whose interface left the VRF can go out through the
global table, and reach another router that has the address of the neighbor
there.

A `[[fib_tables]]` entry with `vrf` takes the table from the VRF, so it has no
`table_id`. Without such an entry rustbgpd exchanges routes in the VRF but
installs none. Each route it installs names its outgoing interface: the one that
connects the gateway in the table of the VRF. That is a member of the VRF, unless
you added a link route to another interface to that table. The entry cannot have
a `policy`, a `resolve_via_table` or `allow_default_route`: a default route from
a neighbor is installed.
[`preferred_sources`](#preferred-source-address) should be addresses in the VRF,
on its device or on a member interface.

`rbgp rib fib` shows global tables. Use `rbgp rib --vrf blue fib`
for the VRF's installation decisions and `rbgp vrf` for `fib-installed-routes`.
The separate `installed-routes` count is for imported SRv6 routes. Compare
with `ip route show table 1001` and `ip -6 route show table 1001`.
`rbgp health` and `rbgp doctor` show best routes separately for the global
table and each plain VRF. These counts do not confirm installation.

Routes never move between VRFs, or between a VRF and the global table. Policies,
peer groups and validation tables are shared. The routes of a VRF come from its
neighbors only: [`[[networks]]`](#networks) and
[injected routes](api.md#unicast-injection-contract) are in the global table.

**Names.** Logs, events and the `peer` label of the metrics name such a neighbor
`vrf=blue/192.0.2.2`. In the API its address stays bare and a `vrf` field names
the VRF. Without it, a single-neighbor operation or a route lookup uses the
global table, but [neighbor lists](api.md#neighbors-in-a-vrf) include all
tables. Use `--vrf blue` with `rbgp neighbor` and `rbgp rib`.

**Listener.** Each VRF has its own listener on the BGP port, bound to the VRF
device, on every address of the VRF. `[global].listen_addresses` does not apply
to it. Leave `net.ipv4.tcp_l3mdev_accept` at 0. With 1, Linux gives the
connections of every VRF to the global listener, which refuses them; the daemon
warns at start.

**Reload.** One reload can add a VRF with its neighbors and its
`[[fib_tables]]` entry, or remove them. Another device or table for a running
VRF, and another `[[fib_tables]]` entry for it, wait for a restart. This also
holds for a VRF that was removed and comes back differently, also under another
name: the reload is refused. A reload or transaction is also refused if it adds a
VRF whose device exists with another table. A removed VRF keeps some memory until
the restart. A configuration transaction takes the VRF and its neighbors in two
steps: add the VRF and its FIB entry first, remove them last. An SRv6 VRF
that loses its SRv6 settings stops at once, and the next reload can add it as
a VRF with neighbors.

**Limits.** A neighbor in a VRF has the `ipv4_unicast` and `ipv6_unicast`
families only. The daemon refuses these settings for it, also from its peer
group: TCP-AO, outbound prefix maximums, conditional advertisement, an ORR
vantage, and an interface without an address.
The daemon also refuses BFD on VRF neighbors, including inherited BFD.
Dynamic neighbors are always in
the global table. A VRF cannot have both neighbors and SRv6 settings. BMP, MRT
dumps and gNMI leave these neighbors out, also for a BMP collector that you add
with a reload. `AddNeighbor` cannot add one. The metrics of a VRF's route
installation are not shown. Route events, per-term counters in
`rbgp policy stats` and export dispositions cover only the global table.
The Prometheus counter `bgp_policy_routes_total` does include VRF neighbors,
identified by the `peer` label above. `install_blackhole_discard` installs
no discard route in a VRF.

## `[[evpn_instances]]`

Optional, repeatable. Declares the local L2VNI / EVPN-instance tenants
this VTEP serves (Gate 7a foundation, ADR-0052 + ADR-0055). Empty by
default — RR-only deployments leave it empty.

> By default, rustbgpd is observe-only for kernel netdevs: you provision
> the bridge and VXLAN port yourself, and the daemon probes them
> (ADR-0054 §4). See
> [docs/how-to/evpn-vtep-setup.md](../how-to/evpn-vtep-setup.md) for the `ip link` recipe;
> the `bridge` / `local_vtep_ip` fields below must match. ADR-0091 is the
> explicit opt-in exception for bridge creation/adoption/reap through
> `[managed_netdevs]`; fixed-VNI VXLAN rows can also create/adopt/reap
> traditional one-VNI VXLAN devices, SVD / collect-metadata VXLAN rows can
> create/adopt/reap shared `external` / `vnifilter` VXLAN devices for
> VLAN-aware bridges, and managed VRF / L3VXLAN rows can create the VRF plus
> per-VRF L3 VXLAN topology used by `[[evpn_ip_vrfs]]`.
> ADR-0089 enables the first VLAN-aware bridge programming target through
> a local bridge-VLAN / VNI binding while keeping EVPN Ethernet Tag ID at
> `0`.

```toml
[[evpn_instances]]
vni = 100
rd = "10.0.0.1:100"
route_targets = ["65000:100"]
auto_derive_route_target = false        # derive RFC 8365 VXLAN RT from [global].asn + VNI when true
local_vtep_ip = "10.0.0.1"
bridge = "br100"                       # Linux bridge name (optional — RR-only deployments omit)
bridge_vlan = 100                      # local Linux VLAN selector for ADR-0089 VLAN-aware bridge attribution
advertise_svi_mac = false              # originate Type 2 for the bridge's own MAC (RFC 9135 §6.1)
sticky_macs = ["aa:bb:cc:dd:ee:01"]    # advertise locally learned static MACs with sequence zero (RFC 7432 §15.2)
ip_vrf = "vrf1"                        # link this L2VNI to a declared [[evpn_ip_vrfs]] entry (Gate 9 / ADR-0058)
apply_aliasing_ecmp = true             # program FDB nexthop groups for multi-homed Type 2 (ADR-0059)
duplicate_mac_detection = { action = "detect", window_seconds = 180, threshold = 5, recovery_seconds = 540 }
```

### Fields

| Field                 | Type     | Required | Default | Description |
|-----------------------|----------|----------|---------|-------------|
| `vni`                 | u32      | yes      | --      | 24-bit VNI (RFC 8365 §5) |
| `rd`                  | string   | yes      | --      | Route Distinguisher in RFC 4364 form (`asn:value`, `ipv4:value`, or 4-octet AS variants) |
| `route_targets`       | string[] | yes*     | `[]`    | One or more EVPN Route Targets in the same encodings. Required unless `auto_derive_route_target = true` |
| `auto_derive_route_target` | bool | no | `false` | Append the RFC 8365 §5.1.2.1 VXLAN auto-derived Route Target using `[global].asn` and `vni` (`2-octet AS only`) |
| `local_vtep_ip`       | string   | yes      | --      | Source IP for VXLAN encap on this VTEP |
| `bridge`              | string   | no       | --      | Linux bridge name for kernel reconciliation. Omit for RR-only deployments. Without `bridge_vlan`, a `Ready` L2VNI requires a non-VLAN-aware bridge with exactly one VXLAN port carrying `nolearning`; with `bridge_vlan`, it requires a traditional `vlan_filtering=1` bridge whose matching VXLAN member carries the configured VLAN |
| `bridge_vlan`         | u32      | no       | --      | Local Linux bridge VLAN selector (`1..=4094`) for ADR-0089 VLAN-aware bridge attribution. Valid only with `bridge`; this is **not** an EVPN Ethernet Tag (routes use `ethernet_tag`, `0` for `vlan_based` rows), and FDB writes plus AF_BRIDGE local-MAC observations for this instance are scoped with `NDA_VLAN` |
| `advertise_svi_mac`   | bool     | no       | `false` | Originate a Type 2 route for the bridge's own MAC (RFC 9135 §6.1) while the bridge binding is ready |
| `sticky_macs`         | string[] | no       | `[]`    | Local Type 2 MAC and MAC/IP routes for these addresses carry the sticky bit and sequence zero, even after a port move or peer synchronization (RFC 7432 §15.2). Applies to MACs the kernel learns and the SVI MAC under `advertise_svi_mac`. The list does not create FDB entries or originate routes by itself (ADR-0056) |
| `ip_vrf`              | string   | no       | --      | Name of an `[[evpn_ip_vrfs]]` entry to link this L2VNI to (Gate 9 IRB binding) |
| `apply_aliasing_ecmp` | bool     | no       | `true`  | Program ADR-0059 FDB nexthop groups for multi-homed Type 2 routes (aliasing-ECMP via `NDA_NH_ID` + `NHA_FDB`). Flip to `false` to roll this L2VNI back to single-dst FDB rows at the primary VTEP. Single-homed Type 2 entries are unaffected |
| `duplicate_mac_detection` | table | no | `{ action = "detect", window_seconds = 180, threshold = 5, recovery_seconds = 540 }` | RFC 7432 §15.1 duplicate-MAC M/N detector. `action = "detect"` records threshold crossings only; `action = "suppress_local"` additionally withdraws/suppresses locally-originated Type 2 MAC-only and MAC+IP routes for the offending `(VNI, MAC)` until `recovery_seconds` elapses |
| `duplicate_ip_detection` | table | no | `{ enabled = false, window_seconds = 180, threshold = 5 }` | Optional per-IP M/N diagnostics for conflicting MAC ownership within a VNI. Detect-only: increments counters and logs threshold crossings, without suppressing or withdrawing routes |
| `service_interface`   | string   | no       | `"vlan_based"` | EVPN service interface. `vlan_based` uses Ethernet Tag ID `0`. `vlan_aware_bundle` makes the row an RFC 8365 VLAN-aware bundle member (ADR-0092): it originates and imports Type 2 and Type 3 routes under its `ethernet_tag`. See [VLAN-aware bundle members](#vlan-aware-bundle-members) |
| `ethernet_tag`        | u32      | no       | --      | Ethernet Tag of a `vlan_aware_bundle` member, `1..=16777215`, set explicitly (never derived from `vni`). Required with, and only valid with, `service_interface = "vlan_aware_bundle"` |

Duplicate-IP diagnostics can be enabled independently of duplicate-MAC policy:

```toml
duplicate_ip_detection = { enabled = true, window_seconds = 180, threshold = 5 }
```

A new local IPv4 or IPv6 binding counts once if another local or remote MAC
claims the same IP. A new remote binding counts against a different local
MAC; remote-only conflicts are not counted. Repeated neighbor notifications,
FDB replay, and unchanged remote membership do not count again. A removed
local owner remains eligible for comparison for `window_seconds`, including
the removed-then-added pair from a kernel neighbor rebind. The window resets
after each threshold crossing. Sticky MACs and MACs under duplicate-MAC
quarantine are excluded from both sides of a conflict. Same-segment peer-sync
routes remain excluded by the existing remote-view filter.

This is diagnostic accounting for RFC 9721 §8.2, not the full RFC 9161
ARP/ND duplicate-address procedure: it does not probe, freeze an IP, change
MAC Mobility sequence selection, or add route withdrawals. Existing kernel
rebind withdrawals and duplicate-MAC suppression retain their behavior.
Configuration reload follows the existing full L2VNI redefine path, even
when only this diagnostic setting changes. That path withdraws and replays
local routes and clears duplicate-MAC quarantine as well as IP move history.
Preserved bindings are seeded without counting the replay as an IP move.
The routing-neutral guarantee applies to IP observations and threshold
crossings, not to applying a configuration change.

### Validation

- The combined table enforces uniqueness on both `vni` and `rd` —
  duplicates on either column reject config load.
- `bridge` (when set) must be a valid Linux interface name. The bridge need not
  exist yet: the instance stays `NotReady` until the bridge is there and passes
  the probe. Create it yourself or declare it under `[managed_netdevs]`.
- `bridge_vlan` (when set) must be in `1..=4094` and requires
  `bridge`. At runtime it selects the ADR-0089 VLAN-aware path: the
  observed bridge must have `vlan_filtering=1`, the configured VLAN
  present on the bridge, and exactly one matching VXLAN target. A
  target can be either a fixed-VNI VXLAN member carrying the VLAN, or
  a collect-metadata / SVD VXLAN member whose VLAN tunnel mapping ties
  that VLAN to the instance VNI. Without `bridge_vlan`, a
  `vlan_filtering=1` bridge remains `NotReady`.
- `advertise_svi_mac = true` is inert until the dataplane reports a working
  bridge binding with a bridge MAC; configs without `bridge` are accepted
  but originate nothing. When `local_vtep_ip` changes, the daemon's own
  gateway and host MACs do not count as remote sites, even while the old
  routes are being withdrawn. A route injected through the API with a
  different next hop still counts as a remote site.
- `route_targets` may be omitted or empty only when
  `auto_derive_route_target = true`; otherwise at least one explicit RT is
  required.
- `auto_derive_route_target = true` requires `[global].asn <= 65535`. RFC
  8365 §5.1.2.1 does not define an auto-derived VXLAN RT for 4-octet ASNs,
  so those deployments must configure `route_targets` manually.
- `ip_vrf` (when set) must name an `[[evpn_ip_vrfs]]` entry declared
  in the same config.
- `duplicate_ip_detection.window_seconds` and `threshold` must be greater
  than zero, even when detection is disabled. `action` and `recovery_seconds`
  are not supported in this detect-only table.
- `duplicate_mac_detection.window_seconds`, `threshold`, and
  `recovery_seconds` must all be greater than zero.
- `duplicate_mac_detection.recovery_seconds` must be no greater than
  31,536,000 seconds (365 days).
- `service_interface = "vlan_aware_bundle"` rows follow the bundle rules:
  `ethernet_tag` is required, explicit, and in
  `1..=16777215`, and it is rejected on `vlan_based` rows. A bundle row
  can set `ip_vrf` only when the named IP-VRF uses
  `overlay_index_mode = "interface_less"`. It cannot set
  `auto_derive_route_target` or be listed in
  `[[ethernet_segments]].member_vnis`. Two bundle rows that
  share a route target need different Ethernet Tags. A route target
  cannot be shared between a `vlan_based` row and a bundle row. A bundle
  row's `(bridge, bridge_vlan)` cannot be claimed by any other row;
  `vlan_based` rows alone keep their existing behavior. The same rules
  apply to SIGHUP reload and `ApplyEvpnRuntime` candidates.
- Same VNI must not appear in multiple `[[ethernet_segments]]`
  `member_vnis` lists until per-port learned disambiguation is plumbed.
- On a daemon that started without any `[[evpn_instances]]`, adding the first
  one needs a restart. So does the first `advertise_svi_mac = true` on a daemon
  that started with it off on every instance. `rbgp config diff` asks the
  daemon. `rustbgpd --diff` takes the old file for the one the daemon started
  with.
- `local_vtep_ip` must be a unicast address: not unspecified, multicast,
  loopback or `255.255.255.255`.

### VLAN-aware bundle members

A VLAN-aware bundle (RFC 7432 §6.3, RFC 8365 §5.1.2) carries several
broadcast domains in one EVI. Each broadcast domain is an ordinary
`[[evpn_instances]]` row with `service_interface = "vlan_aware_bundle"` and
its own `ethernet_tag`; the bundle is the set of rows that share route
targets. Each member keeps its own VNI, RD, and local `(bridge, bridge_vlan)`
([ADR-0092](../adr/0092-evpn-vlan-aware-bundle-service.md)):

```toml
[[evpn_instances]]
vni = 10010
rd = "10.0.0.1:10"
route_targets = ["65000:100"]
service_interface = "vlan_aware_bundle"
ethernet_tag = 10
local_vtep_ip = "10.0.0.1"
bridge = "br0"
bridge_vlan = 10

[[evpn_instances]]
vni = 10020
rd = "10.0.0.1:20"
route_targets = ["65000:100"]
service_interface = "vlan_aware_bundle"
ethernet_tag = 20
local_vtep_ip = "10.0.0.1"
bridge = "br0"
bridge_vlan = 20
```

- **Origination.** A member originates its IMET and its local MAC-only,
  MAC+IP, and SVI-MAC Type 2 routes under its own Ethernet Tag, RD, and VNI.
- **Import.** A remote Type 2 or Type 3 route is programmed for a member only
  when it carries a member route target, the member's Ethernet Tag, and the
  member's VNI (the IMET PMSI label). Remote-MAC FDB rows use the member's
  `bridge_vlan`, so the same MAC under two tags lands in two VLANs, and
  IMET flood rows join the member VNI's flood list.
- **Counted drops.** A route that selects a member by VNI and route target
  under another Ethernet Tag counts as `ethernet_tag_mismatch`. A route
  whose route target and Ethernet Tag select a member but whose VNI differs
  counts as `vni_mismatch`, since only global VNIs are supported. A
  multi-homed Type 2 (non-zero ESI) or any EAD-per-EVI route for a member
  counts as `multihoming_unsupported`; it is never handled as single-homed.
  These counts appear in `evpn_l2_remote_route_drops{vni,reason}` and in
  `rbgp evpn instances`. The routes stay in Adj-RIB-In and are still
  reflected.
- **IP-VRF binding.** A single-homed member can set `ip_vrf` to a declared
  IP-VRF whose `overlay_index_mode` is `"interface_less"`. This uses the
  existing symmetric Interface-less model (RFC 9136 §4.4.1): Type 5 routes
  carry Ethernet Tag `0` and the IP-VRF's separate L3VNI, RD, route targets,
  and Router MAC. Member Type 2/3 routes keep their non-zero tag and L2VNI;
  this does not add Type 2 symmetric host routing. The binding is
  control-plane metadata: provision the VLAN SVI and its Linux VRF
  attachment separately. See [L2VNI binding](#l2vni-binding).
- **Not supported.** Multi-homing, locally assigned VNIs, non-zero-tag Type 5,
  and GW-IP or ESI overlay-index recursion through bundle members. Incoming
  overlay-index routes cannot resolve through bundle Type 2 or EAD state;
  existing unresolved-drop reasons remain in use. Non-zero-tag Type 5 routes
  are counted as `non_zero_ethernet_tag` in `evpn_ip_vrf_remote_prefix_drops`.
  The [M120 local receipt](../artifacts/interop/m120-evpn-bundle-irb-20261011T045852Z/README.md)
  qualifies this interface-less member IRB shape against SR Linux 25.10.1;
  EVPN VTEP/IRB and Linux dataplane behavior remain alpha.
- **Migration.** Changing `service_interface` or `ethernet_tag` on a live row
  goes through the L2VNI redefine path: routes under the old tag are
  withdrawn and local routes are replayed under the new one. Every PE in the
  EVI must move to the same tag set; until it does, routes from the other
  side count as `ethernet_tag_mismatch`. The cutover is not hitless.

The auto-derived RT form depends on the VNI's scope:

- **L2VNI / MAC-VRF** (`[[evpn_instances]]`): the RFC 8365 §5.1.2.1 *opaque*
  2-octet-AS RT with local-admin value `0x10000000 | vni`. For example
  `[global].asn = 65000`, `vni = 100` → `65000:268435556`.
- **L3VNI / IP-VRF** (`[[evpn_ip_vrfs]]`): a plain `AS:VNI` 2-octet-AS RT.
  For example `[global].asn = 65000`, `vni = 100` → `65000:100`.

Explicit `route_targets` are preserved; when auto-derive is also enabled the
derived RT is appended and duplicates are deduped during config resolution.

**Cross-vendor interop.** The two forms exist because that is what FRR (and
Cumulus/NVIDIA) actually put on the wire:

- For the **L3VNI / IP-VRF** RT, FRR's tenant-VRF auto-RT is `AS:VNI`
  regardless of any knob, so rustbgpd's `AS:VNI` form imports against a
  default FRR L3VNI peer with no extra configuration. (Validated by the
  M39b interop smoke.)
- For the **L2VNI / MAC-VRF** RT, rustbgpd uses the RFC 8365 opaque form,
  which matches FRR **only** when FRR is configured with `autort
  rfc8365-compatible` (under `address-family l2vpn evpn`). FRR's *default*
  L2VNI autort is `AS:VNI`, which would not match. rustbgpd-to-rustbgpd
  fabrics always agree. When peering an L2VNI with a vendor whose auto-RT
  form you are unsure of, configure `route_targets` explicitly on both ends.

### Duplicate-MAC Detection And Local Suppression

RFC 7432 §15.1 describes duplicate-MAC detection as `N` mobility
events within `M` seconds, with defaults `N = 5` and `M = 180s`.
rustbgpd applies that window per `(VNI, MAC)` inside the local
originator.

Default behavior is detection-only:

```toml
duplicate_mac_detection = { action = "detect" }
```

With `action = "suppress_local"`, crossing the threshold withdraws any
locally-originated Type 2 routes for that MAC on this VNI (MAC-only and
MAC+IP), suppresses future local originations while the quarantine is
active, and automatically retries after `recovery_seconds`:

```toml
duplicate_mac_detection = { action = "suppress_local", window_seconds = 180, threshold = 5, recovery_seconds = 540 }
```

This first action slice is intentionally local-origin scoped. The EVPN
Loc-RIB, route-reflector behavior, `ListBestEvpnRoutes`, and receive-side
dataplane projection remain visible/unchanged; full remote-route
processing suppression and dataplane loop-protection are tracked as
follow-up work.

### Aliasing-ECMP off-switch behavior

`apply_aliasing_ecmp = false` routes multi-homed Type 2 entries on the
target L2VNI through the single-dst FDB path (primary VTEP only, no
kernel-side ECMP); other L2VNIs in the same daemon are unaffected.

**Runtime mutation and reload behavior**: ADR-0063's coordinator
live-commits supported `[[evpn_instances]]` changes through both
`EvpnService.ApplyEvpnRuntime` and SIGHUP reload. A redefine, including
field flips such as `bridge_vlan` or `apply_aliasing_ecmp`, re-derives per-VNI dataplane
state via the `FdbNhg → SingleDst` transition. Supported shapes include
single L2VNI/IP-VRF/Ethernet-Segment add/delete/redefine, additive
build-up, atomic tenant teardown, `ip_vrf` relink, and decomposable mixed edits
ordered as deletes -> redefines -> `ip_vrf` relinks -> adds. L3VNI/device/table
IP-VRF identity changes remain restart-required by design. Unsupported
dependency cycles fail closed before commit; residual mid-sequence convergence
failures fail-stop after any earlier primitive generations that already
committed.

**Restart edge case**: if you flip `apply_aliasing_ecmp = false` and
restart the daemon while tagged FDB nexthop groups from the prior run
are still in the kernel, the orphaned tagged FDB rows remain bound to
the stale `nh_id` until a periodic drift pass cleans them up (about once a
minute; netlink errors can delay it, ADR-0059 slice 3.5 PR 2).

---

## `[[ethernet_segments]]`

Optional, repeatable. Declares local Ethernet Segments for active-active
multi-homing (Gate 8 + 8b, RFC 7432 §8 + RFC 8584 + ADR-0057). Empty by
default — single-homed VTEPs leave it empty.

```toml
[[ethernet_segments]]
esi = "00:00:00:00:00:00:00:00:00:01"          # 10-byte ESI (Type 0 here; Types 1–5 also accepted)
member_vnis = [100, 200]                       # L2VNIs this ES is reachable on
df_preference = 32767                          # RFC 9785 preference; default/HRW accept only 32767 (or the former 32768)
df_algorithm = "default-modulo"                # default-modulo, highest-random-weight, highest-preference, or lowest-preference
redundancy_mode = "all-active"                 # "all-active" or "single-active"
originator_ip = "10.0.0.1"                     # Type 4 originating router IP (next hops use local_vtep_ip)
```

### Fields

| Field           | Type     | Required | Default       | Description |
|-----------------|----------|----------|---------------|-------------|
| `esi`           | string   | yes      | --            | 10-byte non-zero ESI in colon-separated hex (RFC 7432 §5), or `"auto-lacp"` to derive a Type 1 ESI from the LACP partner of the bond named by `interface` (see [Auto-derived ESI](#auto-derived-esi-lacp-type-1)). The all-zero Type 0 single-homed sentinel is rejected; non-zero Type 0 and Types 1–5 are accepted. |
| `member_vnis`   | u32[]    | yes      | --            | Nonempty list of L2VNIs (1–16777215) this segment is reachable on. Each must match a configured `[[evpn_instances]].vni` |
| `df_preference` | u32      | no       | `32767`       | RFC 9785 preference value for `"highest-preference"` / `"lowest-preference"` (`0..=65535`). Default-modulo and HRW ignore preference, so only the default is accepted for those algorithms (the former default `32768` is also accepted for them) |
| `df_algorithm`  | string   | no       | `"default-modulo"` | `"default-modulo"` (RFC 7432 §8.5 service carving), `"highest-random-weight"` (RFC 8584 §3.2), `"highest-preference"` or `"lowest-preference"` (RFC 9785) |
| `df_dont_preempt` | bool   | no       | `false`       | RFC 9785 Don't-Preempt recovery. `true` is only valid with `"highest-preference"` / `"lowest-preference"`. Startup and drain recovery wait three seconds for remote Type 4 routes, keeping the local role non-DF. Any recovery started within 30 seconds of daemon start (startup, drain, link, or a newly added segment) also waits until an L2VPN/EVPN session is established, every established one has sent End-of-RIB, and graceful-restart selection deferral no longer holds L2VPN/EVPN, at most until those 30 seconds pass. If the preferred remote PE advertises DP=1 and the local administrative preference would preempt it, advertise that remote preference with DP=0. Restore configured preference/DP on becoming the reference PE. Explicit DF configuration changes override inheritance. Mixed DP is allowed but cannot guarantee non-preemption; reference routes arriving after the wait can also allow preemption. |
| `redundancy_mode` | string | no       | `"all-active"` | `"all-active"` sets the ESI Label extcomm Single-Active flag to 0 and allows receiver-side aliasing ECMP. `"single-active"` sets the flag to 1, suppresses all-active aliasing ECMP for remote single-active ES reachability, and enables the receive-side backup-path pre-install path from ADR-0083 |
| `originator_ip` | string   | yes      | --            | Originating Router IP of the Type 4 ES route, which identifies this VTEP in the DF election. Usually equals a member VNI's `local_vtep_ip`, which is the next hop of the Type 1/4 routes. `0.0.0.0` and `::` are refused |
| `interface`     | string   | no       | --            | ADR-0085 attachment-circuit link binding: name of the local link whose carrier drives this ES's link drain (a valid Linux interface name: 1–15 bytes, not `.` or `..`, without `/`, `:` or whitespace). Carrier loss drains the segment automatically. If the link is a port of the member VNI's bridge, a non-DF or drained segment targets only that port for BUM suppression. Otherwise it targets all CE-facing ports carrying the service. [Shared trunks have limits](#bum-flooding-on-vlan-aware-bridges). Before changing `interface`, disconnect the CE from the old port: it floods again as soon as the change applies, and the CE could receive BUM frames twice ([ADR-0084](../adr/0084-evpn-ethernet-segment-drain.md#amendment-2026-12-21-a-drained-segment-suppresses-bum-frames)) |
| `recovery_delay_seconds` | u64 | no     | `30`          | ADR-0085 hold-off (seconds, `0..=3600`) to wait after carrier returns before releasing the link drain. Only valid with `interface` — rejected without it. |

The three-second startup wait and the boot check for EVPN sync described
under `df_dont_preempt` apply to **all** DF algorithms, even when
`df_dont_preempt` is off. Once that check succeeds, later recoveries do not
start another 30-second wait.

### BUM flooding on VLAN-aware bridges

With `apply_bum_enforcement = true`, rustbgpd resolves each `bridge_vlan`
to its fixed-VNI VXLAN port or its tunnel mapping on a shared VXLAN device.
The Ethernet Segment's `interface` limits suppression to that bridge port.
Without a matching binding, the segment covers every CE port carrying the
VLAN, including single-homed ports.

Linux sets broadcast, unknown-unicast and multicast flood flags for the
**whole port**. If VLAN 10 needs suppression but VLAN 20 on the same port
needs flooding, rustbgpd enables flooding for both. A configured instance
without a segment on that port also needs flooding. The segment row for
VLAN 10 reports `NotReady` and the CE can receive duplicates there. VLAN 20
works as elected and is not affected.
Use separate ports or elect the same forwarder for all VLANs on the trunk.

On a bound port, a VLAN without an EVPN instance (often VLAN 1) does not
vote. It loses flooded frames too when the port is suppressed. The daemon
warns when it first sees this combination. On an unbound port such a VLAN
prevents suppression.

A refused or unconfirmed action makes the affected instance `NotReady` for as
long as the conflict lasts. `rbgp evpn instances` shows it as `not-ready` with
a reason that starts with `BUM:`. If Linux refuses the flags for good, the
daemon tries again about once a minute, or later if its reads of the link list
are incomplete. You can also set them by hand: the instance becomes `Ready` on
the next complete read of the link list. An instance without a segment has no action and stays `Ready`: if it loses flooded frames on a shared
trunk, check `evpn_current_apply_failures{kind="bum_port"}` for a failed write
that should have enabled flooding. The bridge itself still works, so the
instance keeps its SVI MAC route, its known-unicast FDB rows and its routing.
An instance whose VLAN is on no CE port has nothing to suppress and stays
`Ready`. So does one whose port is confirmed blocked by a single-active
segment, and observe-only mode never changes instance readiness.
If a read of the kernel's lists is incomplete, a port whose action it does
not settle keeps its flags. Such a read never ends an earlier failure of the
instance. If it does not show a port's flags, the last known ones count: a wrong
flag, or one that the daemon has not managed to set, is still reported.

### VNIs in the default election

`default-modulo` uses the VNI as the Ethernet Tag of the
[RFC 7432 §8.5](https://www.rfc-editor.org/rfc/rfc7432#section-8.5) election.
RFC 8365 §8.1.5 permits that if the VNIs are configured consistently on all PEs
of the segment. A PE that uses the VLAN ID instead can elect another forwarder
for the same traffic.

### FRR all-active ES peers

When rustbgpd shares an all-active ES with stock FRR 10.7.1 on Linux:

- Set `df_algorithm = "highest-preference"` and bind `interface` to the
  CE-facing bond. FRR runs only preference election, and it becomes non-DF
  on every VNI when an ES peer advertises another algorithm. rustbgpd then
  falls back to modulo (RFC 8584 §2.2), so the two PEs disagree on the DF.
  See the [pinned FRR election logic](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mh.c#L1948-L1976).
- Give FRR the higher DF preference: set FRR's `evpn mh es-df-pref` above
  rustbgpd's `df_preference`. FRR on Linux does not filter BUM when it is
  non-DF. It reports `non-df`, but its netlink provider
  [returns success without applying](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/kernel_netlink.c#L1473-L1478)
  the non-DF bridge-port update, so its ES port keeps flooding. rustbgpd as
  non-DF does filter, so with FRR as DF the CE receives each BUM frame once.

Highest-preference elects the same winner across an ES's member VNIs;
changing the VNI does not distribute the DF role between its PEs.

**Known limitation:** with rustbgpd as DF beside stock-Linux FRR, the CE
receives each BUM frame twice, once through each PE. This is not a
supported mode. The same applies to any VNI on which rustbgpd is DF under
`default-modulo`. On a VNI that modulo assigns to FRR, rustbgpd filters and
the CE receives one copy, from FRR's still-flooding port; BUM is not lost.
The [mixed-peer receipt](../artifacts/interop/evpn-all-active-frr-20261012T131652Z/README.md) records all
three cases.

### Auto-derived ESI (LACP, Type 1)

`esi = "auto-lacp"` derives the RFC 7432 §5 Type 1 ESI from the 802.3ad
bond named by `interface`, so PEs bundled with the same CE agree on the ESI
without anyone writing it by hand:

```toml
[[ethernet_segments]]
esi = "auto-lacp"            # derive from the bond's LACP partner
interface = "bond1"          # required: the 802.3ad bond facing the CE
member_vnis = [100]
originator_ip = "10.0.0.1"
```

The ESI is `01`, then the CE's LACP system MAC (6 octets), then the CE's
LACP port key (2 octets, big-endian), then `00`. Both values belong to the
CE, the LACP partner as seen from this PE, which the kernel reports for the
bond's active aggregator. An explicit hex `esi` never triggers derivation.
`interface` also binds the segment's link drain to the bond's carrier, as
for any segment.

Derivation is a runtime readiness condition, not a config check. Config
validation, including `rustbgpd --check` on a host without the bond, checks
only the shape: `interface` is required, the member VNIs follow the usual
one-segment-per-VNI rule, and two `auto-lacp` segments may not name the same
bond. The daemon starts whatever the bond's state.

At runtime the daemon reads each bond's LACP partner at startup and then every
two seconds. A segment is NotReady while its bond is missing, is not a bond,
is not in 802.3ad mode, is admin down or without carrier, has no active
aggregator, or has no LACP partner yet. A NotReady segment has no ESI and
originates no Type 1 or Type 4 routes, does not appear in `rbgp evpn es list`,
and local MACs on its member VNIs are advertised without an ESI. It is also
NotReady when its derived ESI matches another segment's (explicit ESIs win),
or while the re-apply that would publish its change is failing and being
retried. A failed re-apply is reported as `reconverge_failed` for every
segment in that round, whatever its bond read: the runtime has not moved, so
the previous ESI binding and its routes may still be originated until a retry
succeeds. Every other reason is reported once the runtime has applied it.
Each transition is logged once. NotReady is logged at `warn` with a reason
code: `not_found`, `not_bond`, `not_lacp_mode`, `down`,
`no_active_aggregator`, `no_partner`, `netlink_error`, `esi_collision`, or
`reconverge_failed`. Ready is logged at `info` with the derived ESI, and only
after the segment has been published and re-applied successfully.

The same state is exported as the `evpn_es_auto_esi_state{interface, state}`
gauge, a state set with one series per state: `ready` or one of the reason
codes above. The current state's series
is 1 and the others are 0, and the series are removed when the segment leaves
the config. `rbgp doctor` reports each `auto-lacp` segment as
`evpn.es.<interface>.auto_esi`, naming the reason while it is not ready, and
the shipped `EvpnAutoLacpSegmentNotReady` alert fires after a segment has been
not ready for 10 minutes.

When the derived ESI changes, the daemon re-applies the committed config
through the same live EVPN runtime path SIGHUP uses, with no restart. The ESI
changes when the bond becomes Ready, goes NotReady, or learns a new partner.
On Ready, the segment is added and its routes originated. On NotReady, the
segment is removed and its routes withdrawn. A segment that returns under the
ESI it left with is a recovering attachment circuit: it originates only after
`recovery_delay_seconds`, as after a carrier return. When the CE is replaced,
the old segment's routes are withdrawn and the new ESI's routes are
originated without that wait. The
config text keeps `esi = "auto-lacp"`, so persistence, SIGHUP, and config
transactions always carry the spec, never derived bytes. `rustbgpd --diff` and
`DiffRuntimeConfig` cannot see the bond, so they classify an `auto-lacp` edit as
if the segment were Ready. A NotReady segment has no runtime row, so SIGHUP can
hot-apply an edit that the diff reports as restart-required.

The probe starts the first time the committed config names an `auto-lacp`
segment, at startup or when SIGHUP or `ApplyEvpnRuntime` adds it. The
Ethernet Segment orchestrator starts with the first Ready segment, whether
explicit or derived, so a daemon started with no `[[ethernet_segments]]`
takes its first segment live, with no restart. A bond read that
gets no kernel reply within one second counts as `netlink_error`, and startup
waits at most two seconds for the initial round.

Type 2 (STP) derivation is not implemented. RFC 7432 §5 takes it from the
MSTP IST root learned from BPDUs on the segment, which the Linux bridge does
not expose. Its kernel STP is 802.1D and reports a root only when the PE
itself participates. Type 3 (MAC-based) ESIs can be written explicitly.

### What gets originated

When `[[ethernet_segments]]` is non-empty and the EVPN reconcile actor
is running, each segment originates:

- **Type 4 (ES route)** — one per `[[ethernet_segments]]` block, with
  ES-Import Route Target derived from the ESI per RFC 7432 §7.6.
- **Type 1 EAD-per-ES** — the routes for an ES cover the union of all
  member VNIs' route targets. Each carries `ethernet_tag = MAX_ET`, a
  zero NLRI label and the same ESI Label extended community. The first
  route uses the lowest member VNI's RD. Above 480 distinct targets,
  rustbgpd uses additional member RDs in VNI order to leave room in a
  4,096-byte UPDATE. If the average exceeds 480 targets per member,
  the set is spread across all available RDs. Large individual EVIs
  and export policy additions can still require Extended Messages.
- **Type 1 EAD-per-EVI** — one per `(ES, member_vni)` pair, with
  `ethernet_tag = 0` (RFC 7432 §6.1 VLAN-based service) and the member
  VNI in the route's label field (RFC 8365 §5.1.3). The per-VNI RD
  keeps the routes distinct.

The DF election runs on the union of locally configured ES and the remote
Type 4 routes for the same ESI that carry the matching ES-Import route target.
The elected DF role drives DF-dependent forwarding, including the optional
BUM-suppression filter (see the top-level `apply_bum_enforcement` key). Local
Type 2 routes carry the ESI of the segment that lists their VNI, whatever the
DF role.

All-active CE forwarding requires `interface`. On a healthy bound all-active segment,
an imported peer Type 2 with matching EAD-per-ES/EVI reachability installs
an owned non-aging master FDB row on that interface, scoped by `bridge_vlan`
when configured. Existing local learns and foreign rows observed before
apply take priority. Withdrawal,
quarantine, AC failure, drain, and segment removal withdraw the peer-sync
row; it never creates a local Type 2 advertisement. An unbound segment
cannot provide peer-synchronized local forwarding. Single-active segments do not
install these rows, preserving local MAC relearning after DF recovery.

SIGHUP reload and `EvpnService.ApplyEvpnRuntime` can live-commit a single
Ethernet Segment add, delete, or redefine when the segment actor exists,
additive build-up, and dropping an Ethernet Segment (delete or member-shrink)
as part of an atomic tenant teardown alongside its member L2VNI. Mixed edits
that can be decomposed into the supported primitive order also commit live;
unsupported dependency cycles fail closed before commit.

---

## `[evpn_core_isolation]`

Optional, opt-in (ADR-0140, alpha with EVPN multihoming). Holds the CE-facing
links of bound Ethernet Segments administratively down while this PE is
core-isolated, and at startup until EVPN has synced, so the CE moves its
traffic to the other ES member instead of hashing flows into a PE that cannot
deliver them. Only segments with an `interface` binding are affected.

```toml
[evpn_core_isolation]
enabled = true                 # default false
uplinks = ["eth1", "eth2"]     # optional underlay uplinks
hold_after_sync_seconds = 10   # default 10, 0..=3600
backstop_seconds = 180         # default 180, 1..=3600
```

| Field | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Let rustbgpd own the admin state of every bound segment's CE-facing members |
| `uplinks` | string[] | `[]` | Underlay links, each a Linux interface name of 1..=15 bytes. When set and every one lacks carrier (`IFF_LOWER_UP`; a missing link counts as down), the PE is core-isolated even with EVPN sessions up |
| `hold_after_sync_seconds` | u64 | `10` | How long EVPN must stay synced before a hold releases (`0..=3600`) |
| `backstop_seconds` | u64 | `180` | When a hold releases even without EVPN sync, with a warning (`1..=3600`, at least `hold_after_sync_seconds`) |

The table is accepted only on Linux and only with at least one
`[[ethernet_segments]]` entry that has an `interface`. While `enabled = true`,
each `interface` may be bound by only one segment; validation names both
segments. An `uplinks` entry that names a bound interface is rejected, because
the hold would take its own uplink down and never release. The table reloads
live with the EVPN runtime config on SIGHUP or `ApplyEvpnRuntime`; disabling it
or removing a binding releases the affected links at once.

**Signal.** The PE is core-isolated when it has no Established L2VPN/EVPN
session and no EVPN peer whose routes it retains as GR or LLGR stale, or when
every configured uplink lacks carrier. Isolation is entered immediately. An
uplink that is a bound link, is enslaved under a bound bond, or is an owned
member is excluded from the signal, logged as an error and reported as
`uplink_overlap`; if every uplink is excluded the uplink signal is false. The
same applies to an uplink stacked on such a link, such as a VLAN on the bound
bond: the daemon follows each uplink's kernel lower device (`IFLA_LINK`) for up
to eight hops, because the stacked link loses carrier when the hold takes the
members down. A lower device that is missing, or that lives in another network
namespace, ends the check, and the uplink keeps its own carrier in the signal.

**Action.** For a bound bond, every member is set administratively down
(`RTM_SETLINK` clearing `IFF_UP`); the bond stays up and the members stay
enslaved. A bound link that is not a bond is itself set down. Protodown is not
used: bonds, veths and physical NIC drivers do not accept it. While a hold is in
place, member discovery is level-triggered: a member enslaved admin-up during
the hold is recorded and taken down, a member already down when the hold
begins is left alone and is not raised later, and a held member that another
writer raises is reported as `overridden` and not taken down again until the
hold ends. A held member that leaves the bond and is enslaved again comes back
admin-up from the kernel, so it is taken down again rather than treated as
overridden. Taking the members down drops the bond's carrier, so the ADR-0085
link drain withdraws the segment's routes; on release, origination returns
after `recovery_delay_seconds`.

**Peer rule.** Isolation holds a segment only if a remote PE's Type 4 route for
its ESI, with the matching ES-Import route target, was present while the core
was up and EVPN was synced; a session that has not yet sent End-of-RIB never
updates that record. Otherwise the CE has no other member and the hold is
suppressed (`suppressed_no_peer`). Until EVPN has synced after startup and
every bound segment has a peer record (an `auto-lacp` bond that the startup
hold leaves unresolved has none), a core loss keeps the startup hold rather
than becoming a suppressed isolation. A RIB that does not answer a poll gives
no reading: nothing is decided on the previous one, and an isolation hold is
released after `backstop_seconds` without an answer. A reload that gives a bound interface
another ESI or originator drops that peer record and the hold: the members are
released, and the segment is held again only after a Type 4 is seen for the
new identity.

**Holds.** A hold arms at daemon start (every bound segment, without the peer
rule) or at the isolation edge. It releases once EVPN has been continuously
synced (an Established session, End-of-RIB from every one, and no GR selection
deferral) for `hold_after_sync_seconds`, or, without sync, when
`backstop_seconds` have passed since daemon start or since the core came back.
A backstop release logs a warning with reason `backstop_unsynced`. The state
`backstop_released` can be brief: if the core is still isolated and no peer
was seen while it was up, the next check reports `suppressed_no_peer` and
leaves the link up. The settle hold gives the dataplane time to program
remote MACs; it does not confirm that it did.

**Device requirements.** The CE removes the member immediately when its end of
the link loses carrier on admin-down, as with a veth or a NIC that drops PHY
link on close. Otherwise removal waits for the CE's LACP timeout, about 3 s at
the fast rate and 90 s at the slow rate. Use a NIC that drops link on close
(for example the `link-down-on-close` private flag on i40e and ice) or have the
CE request fast LACPDUs (Linux `lacp_rate fast`, the LACP short timeout
elsewhere).

**Ownership contract.** Enabling the table gives rustbgpd exclusive ownership
of the admin state of each bound bond's members (or the bound link). Do not
manage that state with `ip link`, systemd-networkd, NetworkManager or ifupdown.
systemd-networkd's `ActivationPolicy=always-up` re-raises a downed link and
`BindCarrier=` also drives admin state: give the members
`ActivationPolicy=manual`. Leave the members unmanaged by NetworkManager. To
work on a member, disable the table or remove the binding first.

**Ownership receipt and release.** Before each admin-down, rustbgpd durably
publishes `<runtime_state_dir>/evpn-core-isolation-owned.json`, recording the
boot ID, network namespace, binding, ifindex, name, permanent and assigned
MACs, and master bond of the member; the lock file
`evpn-core-isolation-owned.json.lock` beside it is never removed. A link is
raised only when every recorded field still matches exactly one link and the
link is still down. A different boot ID discards the entry. Any other mismatch
(another network namespace, renamed, recreated, a member removed from the bond,
more than one candidate) leaves the link down, keeps the entry, and reports
`ownership_ambiguous`. Raise (or delete) the link by hand: in the entry's own
network namespace, the release helper and the next start drop an ambiguous entry
once no link with its ifindex or name is left down, and keep it otherwise. An
entry recorded in another network namespace is kept until released or checked in
that namespace (or discarded after a reboot). Dropping an entry never raises a
link. Held links are released:

- on clean shutdown, after the EVPN sessions close;
- after any exit by `rustbgpd --release-core-isolation --runtime-state-dir DIR`,
  which the two shipped host systemd units (`rustbgpd.service` and
  `rustbgpd@.service`) run as `ExecStopPost=-` (recording any helper failure in
  the journal without restarting a cleanly stopped daemon). It does not read the
  config, refuses while a daemon holds the lock, exits 0 only when no owned link
  is left down, and exits 1 for a missing directory, an unreadable receipt or an
  ambiguous entry. The shipped container unit (`rustbgpd-container.service`)
  does not run it, and grants the daemon only `CAP_NET_BIND_SERVICE`, not the
  `CAP_NET_ADMIN` that changing link state needs. If you use core isolation in a
  container, or under a supervisor without a stop hook (runit, OpenRC without
  `stop_post`), run the command yourself after the daemon exits. The shipped
  OpenRC service runs it on `stop`, but OpenRC calls no hook when the
  supervisor gives up after repeated crashes: run `rc-service rustbgpd release`
  then;
- at the next start, which adopts matching entries into the startup hold and
  raises entries whose binding is gone or whose table is disabled.

The daemon accepts the same `--runtime-state-dir` flag and refuses to start
when it differs from `runtime_state_dir`, so the stop hook always reads the
directory the daemon wrote.

**Planned restarts.** A restart moves the CE's traffic to the other ES member
for the startup hold. Between the old daemon's shutdown and the new daemon's
startup hold, and during the supervisor's restart delay, the CE may hash into
this PE.

**Observability.** `evpn_es_core_isolation_state{interface, state}` is a state
set per bound interface: `released`, `startup_hold`, `isolated`, `recovering`,
`backstop_released`, `suppressed_no_peer`, `overridden`, `ownership_ambiguous`,
`uplink_overlap`, `action_failed` or `disabled`.
`evpn_core_isolated{signal}` is 1 while the `sessions` or `uplinks` signal
holds. Each transition is logged once with its state as the reason code.
`action_failed` and `ownership_ambiguous` outrank `disabled`, and an interface
whose binding was removed keeps its series while one of its releases is
failing, so a disable or unbind that could not raise a link stays visible.
`rbgp doctor` reports `evpn.es.<interface>.core_isolation` for each bound
segment while the table is enabled, reports those two failure states for any
interface whatever the table's state, and reports
`evpn.core_isolation.uplinks` when every uplink lacks carrier while EVPN
sessions are up.

Stock-Linux FRR peers do not provide the reverse protection: FRR's protodown
write fails on bond members, so an isolated FRR PE keeps attracting CE traffic.

---

## `[[evpn_ip_vrfs]]`

Optional, repeatable. Declares the local IP-VRF / L3VNI tenants this VTEP
serves under the RFC 9136 §4.4.1 symmetric Interface-less IRB model
(Gate 9, ADR-0058). Empty by default — L2-only VTEPs and RR-only
deployments leave it empty.

> By default rustbgpd is observe-only for kernel netdevs: you provision the VRF
> and L3 VXLAN devices yourself, and the daemon probes them against the seven
> ADR-0058 §3 predicates. See
> [docs/how-to/evpn-vtep-setup.md](../how-to/evpn-vtep-setup.md) for the
> `ip link` recipe the fields below must match. To let rustbgpd create and
> remove the devices, declare them in `[[managed_netdevs.vrfs]]` and
> `[[managed_netdevs.l3vxlans]]`.

The daemon parses and validates this block, builds an `IpVrfTable`,
runs the per-pass `IpVrfStatus` readiness probe (the seven ADR-0058
§3 predicates), originates Type 5 routes from observed local
forwarding routes of the `local_vtep_ip` address family when the IP-VRF is
`Ready`, imports remote Type 5 routes through the transactional `L3OwnedState`
model, and programs kernel routes + L3 neighbor + L3VXLAN FDB rows in dependency
order (route-remove → resolution-add → route-add → resolution-remove) with
Router MAC conflict detection. Operators
read readiness, originated-route count, and installed-route count
via `rbgp evpn vrfs [NAME]` and the `EvpnService.ListIpVrfs` /
`EvpnService.GetIpVrf` gRPC RPCs. Sub-second tenant withdraw is
driven by `RTNLGRP_IPV4_ROUTE` / `RTNLGRP_IPV6_ROUTE` multicast.

```toml
[[evpn_ip_vrfs]]
name = "tenant-blue"               # operator-facing handle
vni = 5000                         # L3VNI (1..=16_777_215)
rd = "65000:5000"                  # Route Distinguisher
route_targets = ["65000:5000"]     # bidirectional RTs (non-empty)
auto_derive_route_target = false   # derive AS:VNI RT from [global].asn + L3VNI when true (FRR-compatible)
local_vtep_ip = "10.0.0.1"         # VXLAN source IP for outbound Type 5
router_mac = "02:00:00:00:00:01"   # Router MAC ext-community value
vrf_device = "vrf-blue"            # Linux VRF device (operator-provisioned or managed)
l3vxlan_device = "vni5000"         # Linux L3 VXLAN device (operator-provisioned or managed)
table_id = 5000                    # VRF route table id
overlay_index_mode = "interface_less" # "interface_less", "gateway_ip", or "esi" (ADR-0087)
# overlay_index_esi = "00:00:00:00:00:00:00:00:00:01" # required when mode = "esi"
# overlay_index_mac = "02:aa:bb:cc:dd:ee"             # required when mode = "esi"
# overlay_index_l2vni = 100                            # required for ESI mode only when multiple L2VNIs link here

# An `[[evpn_instances]]` entry binds to this IP-VRF by name.
[[evpn_instances]]
vni = 100
rd = "65000:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
ip_vrf = "tenant-blue"             # optional; omit for L2-only
```

### IP-VRF fields

| Field            | Type      | Required | Default | Description |
|------------------|-----------|----------|---------|-------------|
| `name`           | string    | yes      | --      | Operator handle; `^[a-zA-Z][a-zA-Z0-9_-]*$`, unique across `[[evpn_ip_vrfs]]` |
| `vni`            | u32       | yes      | --      | L3VNI in `1..=16_777_215`, unique across `[[evpn_ip_vrfs]]`; must not collide with any `[[evpn_instances]]` VNI |
| `rd`             | string    | yes      | --      | Route Distinguisher (`asn:value` or `ipv4:value`), unique across `[[evpn_ip_vrfs]]` |
| `route_targets`  | [string]  | yes*     | `[]`    | Bidirectional RTs applied to import and export. Required unless `auto_derive_route_target = true` |
| `auto_derive_route_target` | bool | no | `false` | Append the auto-derived L3VNI RT as plain `AS:VNI` from `[global].asn` and the L3VNI — matches FRR's default tenant-VRF auto-RT (`2-octet AS only`) |
| `local_vtep_ip`  | string    | yes      | --      | Unicast VTEP source IP for outbound Type 5 `NEXT_HOP`. Only prefixes of the same address family are originated |
| `router_mac`     | string    | yes      | --      | Unicast non-zero MAC (`aa:bb:cc:dd:ee:ff`) advertised via the RFC 9135 §4.2 / RFC 9136 Router MAC extended community |
| `vrf_device`     | string    | yes      | --      | Linux VRF device name (provisioned by you, or declared in `[managed_netdevs]`) |
| `l3vxlan_device` | string    | yes      | --      | Linux L3 VXLAN device name (provisioned by you, or declared in `[managed_netdevs]`) |
| `table_id`       | u32       | yes      | --      | VRF route table id (> 0), unique across `[[evpn_ip_vrfs]]`; cross-checked against `vrf_device`'s `IFLA_VRF_TABLE` |
| `overlay_index_mode` | string | no      | `"interface_less"` | Outbound Type 5 overlay-index shape (ADR-0087). `"interface_less"` (RFC 9136 §4.4.1) keeps the Gateway Address zero + Router's MAC extcomm. IP-VRFs linked from a VLAN-aware bundle member must use this mode. `"gateway_ip"` (RFC 9136 §4.1/§4.2) originates a route whose kernel via lands on a connected subnet of this VRF with that via in the Gateway Address and no Router's MAC extcomm; routes without an eligible via fall back to interface-less. `"esi"` (RFC 9136 §4.3) originates with a configured non-zero ESI, zero Gateway Address, and `overlay_index_mac` as the Router MAC extcomm; no known receiver forwards such a route ([details](#esi-overlay-index-origination-overlay_index_mode--esi)). `"gateway_ip"` and `"esi"` require at least one `ip_vrf`-linked L2VNI |
| `overlay_index_esi` | string | `esi` only | -- | Non-zero ESI (`xx:xx:xx:xx:xx:xx:xx:xx:xx:xx`) used as the Type 5 overlay index when `overlay_index_mode = "esi"`; must match a configured explicit `[[ethernet_segments]].esi` (an `auto-lacp` segment does not qualify) |
| `overlay_index_mac` | string | `esi` only | -- | Unicast non-zero virtual/transit MAC advertised as the Router MAC extcomm when `overlay_index_mode = "esi"` |
| `overlay_index_l2vni` | u32 | conditional | -- | L2VNI disambiguator for `overlay_index_mode = "esi"` when multiple `[[evpn_instances]]` entries link to this IP-VRF; the selected L2VNI must be linked to this IP-VRF and be a member of `overlay_index_esi` |

### L2VNI binding

`[[evpn_instances]].ip_vrf` is an optional string that names an
`[[evpn_ip_vrfs]]` entry. Without it, that L2VNI is bridging-only. Validation
rejects a name that does not resolve to a declared IP-VRF, and also an empty
one. A VLAN-aware bundle member can bind
only to an IP-VRF with
`overlay_index_mode = "interface_less"`; this restriction also applies when
an IP-VRF's mode changes during reload or runtime configuration.

The binding associates control-plane state. It does not create or attach a
Linux SVI: provision each routed member's VLAN interface, tenant addresses,
and VRF attachment, plus the IP-VRF's L3VXLAN device. The member's Ethernet
Tag selects its L2 bridge table; routed Type 5 prefixes use Ethernet Tag `0`
and the separate IP-VRF RD, route targets, L3VNI, and Router MAC. Incoming
GW-IP or ESI overlay-index routes cannot use bundle member state for
resolution and retain the existing unresolved-drop behavior.

### Readiness predicates

The reconcile actor maps each IP-VRF against its kernel snapshot every
pass. ADR-0058 §3 defines seven predicates that must all hold for the
IP-VRF to be `Ready`:

1. `vrf_device` exists and is administratively UP.
2. `vrf_device`'s `IFLA_VRF_TABLE` equals `table_id`.
3. `l3vxlan_device` exists and is administratively UP.
4. `l3vxlan_device`'s `IFLA_VXLAN_ID` equals the configured L3VNI.
5. `l3vxlan_device`'s `IFLA_VXLAN_LOCAL` (or `IFLA_VXLAN_LOCAL6`) equals
   `local_vtep_ip`.
6. `l3vxlan_device`'s `IFLA_MASTER` points to `vrf_device`.
7. `l3vxlan_device`'s link-layer address equals the configured
   `router_mac`.

`NotReady` results enumerate every failing predicate; the actor logs
the transition once per state change rather than every pass.

### Validation rules (Gate 9 foundation)

- `name` matches `^[a-zA-Z][a-zA-Z0-9_-]*$` and is unique across `[[evpn_ip_vrfs]]`.
- `vni` is in `1..=16_777_215`, unique across `[[evpn_ip_vrfs]]`, and does not
  collide with any `[[evpn_instances]]` VNI.
- `rd` parses as `asn:value` or `ipv4:value` and is unique across
  `[[evpn_ip_vrfs]]`.
- Every `route_targets` entry parses. The list is non-empty unless
  `auto_derive_route_target = true`.
- `auto_derive_route_target = true` requires `[global].asn <= 65535`; 4-octet
  ASNs must configure `route_targets` manually.
- `local_vtep_ip` is a valid unicast IP (rejects unspecified / multicast /
  loopback / `255.255.255.255`).
- `router_mac` is a unicast non-zero MAC.
- `vrf_device` and `l3vxlan_device` are valid Linux interface names: 1–15 bytes,
  not `.` or `..`, without `/`, `:` or whitespace.
- `table_id` is `> 0`, unique across `[[evpn_ip_vrfs]]`, and does not collide
  with any `[[fib_tables]]` `table_id`: both would install routes into the same
  kernel table
  under conflicting ownership. To give a running FIB table to an IP-VRF
  without a restart, move or remove the `[[fib_tables]]` entry in one reload
  and add the IP-VRF in the next one. The first IP-VRF of a daemon that started
  without one needs a restart.
- `overlay_index_mode` is `"interface_less"` (default), `"gateway_ip"`, or
  `"esi"`. `"gateway_ip"` is rejected at load unless at least one
  `[[evpn_instances]]` links to this IP-VRF via `ip_vrf` — the GW-IP
  receive side scopes its recursive Type 2 lookup to the linked
  L2VNIs, so a `gateway_ip` VRF with no L2VNI link could never
  originate a resolvable route (ADR-0087). `"esi"` also requires at least one
  linked L2VNI plus `overlay_index_esi` and `overlay_index_mac`.
- `overlay_index_esi`, `overlay_index_mac`, and `overlay_index_l2vni` are valid
  only when `overlay_index_mode = "esi"`. The ESI must be non-zero and match a
  configured `[[ethernet_segments]].esi`; the MAC must be unicast and non-zero.
  If exactly one L2VNI links to the IP-VRF, that L2VNI is selected
  automatically. If multiple L2VNIs link to the IP-VRF, `overlay_index_l2vni`
  is required and must both link to the IP-VRF and appear in the selected
  Ethernet Segment's `member_vnis`.
- Every `[[evpn_instances]].ip_vrf` resolves to a declared IP-VRF.
- `[[evpn_ip_vrfs]]` follows the ADR-0063 coordinator lifecycle.
  A daemon that starts with no `[[evpn_ip_vrfs]]` entries requires a restart
  to add its first IP-VRF; once an IP-VRF has been present at startup, later
  IP-VRF adds commit live. SIGHUP and `EvpnService.ApplyEvpnRuntime` can
  live-commit a single IP-VRF add, standalone delete, or redefine with
  unchanged L3VNI/device/table identity, and an atomic tenant teardown that
  drops a linked IP-VRF together with its L2VNI (and any Ethernet Segment) in
  one pass. `ip_vrf` relink and decomposable mixed edits ordered as deletes ->
  redefines -> `ip_vrf` relinks -> adds commit live. L3VNI/device/table IP-VRF
  identity changes remain restart-required shapes.

### GW-IP overlay-index origination (`overlay_index_mode = "gateway_ip"`)

By default (`"interface_less"`) every originated Type 5 carries
Gateway Address zero and the Router's MAC extended community —
receivers reach the prefix's VTEP and resolve the inner MAC from that
extcomm (RFC 9136 §4.4.1). With `"gateway_ip"` (RFC 9136 §4.1/§4.2,
ADR-0087), a kernel route whose via (`ip route add <prefix> via <gw>`)
lands inside a connected subnet of the VRF is originated with that via
in the Gateway Address and **no** Router's MAC extcomm; receivers
resolve the gateway recursively through its Type 2 MAC/IP route and
forward straight to wherever the gateway host lives. When the gateway
host moves, its Type 2 alone re-converges every prefix that points at
it.

- The via must be of the prefix's address family and land on a `Connected`
  (kernel) prefix of the same VRF with prefix length > 0, and be a usable
  gateway host. Ordinary IPv4 subnet network and directed-broadcast addresses
  fall back to the interface-less shape; `/31` point-to-point endpoints and
  `/32` host routes are eligible. An off-subnet via (no Type 2 will ever name
  it) falls back too, as does a route with no via.
- The companion Type 2 is a dependency, not a precondition: rustbgpd
  originates the Type 5 immediately, and receivers hold it unresolved
  (counted in the gauge
  `evpn_ip_vrf_remote_prefix_drops{reason="unresolved_overlay_index_gateway"}`)
  until the Type 2 arrives. The L3VNI stays in the label slot in both
  modes (deviating from the RFC 9136 §3.1 SHOULD-zero — our own
  receive side and FRR both keep it).
- A via change re-originates in place (same route key, new Gateway
  Address) — one UPDATE, no withdraw/announce pulse.
- When a prefix has several kernel routes, the Type 5 carries the via of
  the route the kernel uses: the lowest metric and, among equal metrics,
  the first one in `ip route show`. A multipath route counts as a route
  with no via.

### ESI overlay-index origination (`overlay_index_mode = "esi"`)

With `"esi"` (RFC 9136 §4.3), every locally originated Type 5 for that
IP-VRF carries:

- the configured non-zero `overlay_index_esi` as the Type 5 ESI;
- Gateway Address zero, so the route carries exactly one overlay index;
- the IP-VRF's L3VNI in the label slot, matching the shipped
  interface-less and GW-IP shapes;
- Router MAC extcomm set to `overlay_index_mac`, which names the virtual
  appliance / transit-switch MAC rather than the PE/NVE `router_mac`.

> **Do not use this mode for traffic.** No receiver that we tested or found
> documented forwards traffic to these prefixes. Use `"interface_less"`, or
> `"gateway_ip"` with a receiver that runs v0.90.1 or later. rustbgpd accepts the
> configuration and warns about it when it loads it; a reload repeats the
> warning only if the list of affected IP-VRFs changed. `--check --strict`
> fails on the warning.

As a receiver, rustbgpd keeps a Type 5 route with a non-zero ESI in the BGP
table and reflects it, but does not install it. The route counts in
`evpn_ip_vrf_remote_prefix_drops` with the reason
`unsupported_esi_overlay_index`. Another route for the same prefix, without an
ESI, is installed.

See [ADR-0058](../adr/0058-evpn-gate-9-irb-l3vni.md) and
[ADR-0087](../adr/0087-evpn-type5-gateway-ip-overlay-index-origination.md)
for the design rationale.

---

## `[managed_netdevs]`

ADR-0091 managed EVPN netdevs are opt-in and class-scoped. The current
surface accepts bridge rows, fixed-VNI VXLAN rows, SVD / collect-metadata
VXLAN rows, VRF rows, L3VXLAN rows, and VLAN upper rows, derives durable Linux
altname ownership stamps, and reports status through
`EvpnService.ListManagedNetdevs` / `rbgp evpn managed-netdevs`. Bridge,
fixed-VNI VXLAN, SVD VXLAN, VRF, L3VXLAN, and VLAN
upper rows are active lifecycle intent: the dataplane actor creates missing
links, stamps them with the derived altname, treats exact stamped links as
crash-restart adoption, and reaps exact same-owner orphans when the config
keeps the owner token but removes the row. Created links are brought
administratively up, and any desired link that is administratively down reports
`owned-unsafe`. A down managed link of any class that carries exactly its stamp
and matching protected attributes is raised on the next reconcile pass; admin
state is not a protected attribute. A down link whose protected attributes
drifted stays reported and is not touched.
Reap order is dependency-aware:
VLAN upper rows are removed before their bridge, L3VXLAN rows are removed
before their VRF, and a stamped VRF is never removed while slave links remain
attached.

Any `[managed_netdevs]` add/remove/change is restart-required in this
tranche for SIGHUP, config transactions, and gNMI Set.
`EvpnService.ApplyEvpnRuntime` ignores such an edit and keeps the startup
devices.

SVD VXLAN and VLAN upper rows depend on `[[evpn_instances]]`: an SVD row needs
at least one instance with the same `bridge` and a `bridge_vlan`, and a VLAN
upper row needs an instance whose `bridge` and `bridge_vlan` equal its
`bridge` and `vlan`. The example therefore includes that instance. Its VNI
(`100`) is the L2VNI the SVD row maps VLAN `10` to, so the fixed-VNI VXLAN and
the L3VXLAN rows use different VNIs.
For a fixed-VNI VXLAN on a VLAN-aware bridge, the operator configures bridge VLAN membership, including on the VXLAN port.

```toml
[[evpn_instances]]
vni = 100
rd = "10.0.0.1:100"
route_targets = ["65000:100"]
local_vtep_ip = "10.0.0.1"
bridge = "br100"                   # SVD and VLAN upper rows below need this bridge
bridge_vlan = 10                   # ... and this bridge VLAN

[managed_netdevs]
owner_token = "leaf-1"             # ASCII letters/digits/_/./-, <= 63 bytes

[[managed_netdevs.bridges]]
name = "br100"                     # Linux ifname, <= 15 bytes
vlan_filtering = true              # protected bridge attribute

[[managed_netdevs.vxlans]]
name = "vxlan200"                  # Linux ifname, <= 15 bytes
vni = 200                          # fixed VNI, 1..=16_777_215; not an SVD-derived VNI
local = "10.0.0.1"                 # VXLAN local source IP
dstport = 4789                     # optional; defaults to IANA VXLAN port
bridge = "br100"                   # desired bridge master
learning = false                   # optional default; true is rejected

[[managed_netdevs.svd_vxlans]]
name = "vxlan-svd"                 # Linux ifname, <= 15 bytes
local = "10.0.0.1"                 # optional VXLAN local source IP
dstport = 4789                     # optional; defaults to IANA VXLAN port
bridge = "br100"                   # desired VLAN-aware bridge master
learning = false                   # optional default; true is rejected

[[managed_netdevs.vlan_uppers]]
name = "br100.10"                  # Linux ifname, <= 15 bytes
bridge = "br100"                   # parent bridge
vlan = 10                          # VLAN id, 1..=4094

[[managed_netdevs.vrfs]]
name = "vrf5000"                   # Linux ifname, <= 15 bytes
table_id = 5000                    # Linux VRF table id, non-zero

[[managed_netdevs.l3vxlans]]
name = "l3vxlan5000"               # Linux ifname, <= 15 bytes
vni = 5000                         # L3VNI, 1..=16_777_215; distinct from every L2VNI
local = "10.0.0.1"                 # VXLAN local source IP
dstport = 4789                     # optional; defaults to IANA VXLAN port
vrf = "vrf5000"                    # desired VRF master
router_mac = "02:00:00:00:00:01"   # non-zero unicast Router MAC
learning = false                   # optional default; true is rejected
```

The VXLAN `bridge` field names the desired bridge master. It may reference a
managed `[[managed_netdevs.bridges]]` row or an operator-provisioned bridge;
either way it is bound by name. The VXLAN lifecycle only creates the VXLAN
after that name resolves to a Linux bridge; an absent bridge or same-name
non-bridge link makes the create operation fail closed rather than attach to an
unexpected master. If the named bridge also has a managed bridge row and is
foreign or owned-unsafe, that state is reported on the bridge row while the
EVPN L2 readiness check remains fail-closed until the topology matches config.
SVD VXLAN rows derive their bridge VLAN / VNI bindings from configured
`[[evpn_instances]]` rows that name the same `bridge` and set `bridge_vlan`.
The lifecycle creates an `external` / `vnifilter` / `nolearning` VXLAN, enables
bridge `vlan_tunnel` on the VXLAN port, and programs each bridge VLAN tunnel
mapping (`bridge VLAN -> VNI`) from those EVPN instance rows.
Changing that mapping requires a restart. SIGHUP keeps the **whole EVPN
runtime model** at its committed values, even if the new file also removes
the managed device. Independent changes such as neighbor additions can
still apply. Check `rbgp config last-reload` for the SVD name and each
VLAN-to-VNI addition or removal. `ApplyEvpnRuntime` rejects the change
even with `validate_only`. Instance edits that leave the mappings intact
still follow the [EVPN reload rules](reload-matrix.md#evpn_instances-evpn_ip_vrfs-ethernet_segments).

The derived ownership stamps are:

```text
rustbgpd:bridge:<owner_token>:<bridge_name>
rustbgpd:vxlan:<owner_token>:<vxlan_name>
rustbgpd:svd-vxlan:<owner_token>:<svd_vxlan_name>
rustbgpd:vlan-upper:<owner_token>:<vlan_upper_name>
rustbgpd:vrf:<owner_token>:<vrf_name>
rustbgpd:l3vxlan:<owner_token>:<l3vxlan_name>
```

Validation rejects managed rows without `owner_token`, duplicate managed
netdev names across bridge, VXLAN, SVD VXLAN, VLAN upper, VRF, and L3VXLAN
rows, invalid owner tokens, and derived stamps longer than Linux's 127-byte
altname limit. A row's name, and the `bridge` or `vrf` it refers to, must be
1–15 ASCII letters, digits, `_`, `-` or `.`, and not `.` or `..`.
VXLAN validation also rejects invalid VNIs (outside `1..=16_777_215`), a
duplicate `vni` shared by two VXLAN rows, `dstport = 0`, and
`learning = true`. SVD VXLAN validation rejects `dstport = 0`,
`learning = true`, duplicate SVD bridges, any row whose `bridge` does not
match at least one configured `[[evpn_instances]]` row with `bridge_vlan`, and
conflicting VNIs for one bridge VLAN.
VLAN upper validation rejects invalid VLAN ids (outside
`1..=4094`), duplicate `(bridge, vlan)` helper rows, and any row whose
`(bridge, vlan)` pair does not match a configured `[[evpn_instances]]` row
with the same `bridge` and `bridge_vlan`. VRF validation rejects
`table_id = 0`, the Linux reserved tables `252`, `253`, `254`, and `255`
(compat/default/main/local), duplicate managed VRF table ids, and a managed
VRF `table_id` that collides with a `[[fib_tables]]` `table_id`. L3VXLAN
validation rejects invalid VNIs, duplicate managed L3VXLAN VNIs, `dstport = 0`,
`learning = true`, a `vrf` value that does not reference a configured
`[[managed_netdevs.vrfs]]` row, a missing, multicast, or all-zero
`router_mac`, and an L3VXLAN `vni` (L3VNI) that equals any
`[[managed_netdevs.vxlans]]` `vni` or SVD-derived VNI (L2VNI) — the L3VNI and
L2VNI must be distinct. An SVD-derived VNI that equals a
`[[managed_netdevs.vxlans]]` `vni` is also rejected, because one L2VNI cannot
be managed by both lifecycle paths. If a managed VRF name matches an
`[[evpn_ip_vrfs]].vrf_device`, the managed `table_id` must equal that IP-VRF's
table id. If a managed L3VXLAN name
matches an `[[evpn_ip_vrfs]].l3vxlan_device`, the managed `vni`, `local`, and
`router_mac` must equal the IP-VRF's L3VNI, local VTEP IP, and Router MAC, and
its `vrf` must equal the IP-VRF's `vrf_device`.

rustbgpd preserves foreign links. A same-name bridge, VXLAN, VLAN upper, VRF,
SVD VXLAN, or L3VXLAN without any rustbgpd ownership stamp is reported
`foreign-present` and is not modified. If a create request times out or loses
its reply after the kernel creates the link without a stamp, later passes
report it `foreign-present` without adopting, stamping, or deleting it, and the
operator must remove that unstamped link out of band. A link with the expected stamp plus any
other rustbgpd stamp, a wrong owner stamp, a stamp/name mismatch, or
protected-attribute drift is reported `owned-unsafe` and is not repaired or
deleted by v1. A
rustbgpd-stamped link whose stamp class does not match its kind — for example a
bridge-kind link carrying only a `rustbgpd:vxlan:...` stamp, or a VXLAN-kind
link carrying only a `rustbgpd:bridge:...` stamp — is also reported
`owned-unsafe` (ADR-0091 Decision 6); it is never silently hidden from status.
Protected attributes are: bridge `vlan_filtering`; fixed-VNI VXLAN `vni`,
`local`, `dstport`, `learning`, `collect-metadata`, `vnifilter`, and `bridge`
attachment; SVD VXLAN fixed-VNI absence, optional `local`, `dstport`,
`learning`, `collect-metadata`, `vnifilter`, and `bridge` attachment;
VLAN upper `bridge` and `vlan`;
VRF `table_id`; and L3VXLAN `vni`, `local`, `dstport`, `learning`,
`collect-metadata`, `vnifilter`, `vrf` master, and `router_mac`. The bounded Prometheus gauge
`evpn_managed_netdev_state{class,name,desired,state}` mirrors the latest
reported state for alerting; detailed reason text is available through
`ListManagedNetdevs` / `rbgp evpn managed-netdevs`.

On an exactly owned SVD, VLAN membership and tunnel bindings are reconciled
to the configured set, including during startup adoption. Re-keying removes
the old tunnel mapping before adding the new VNI. Removed bindings also remove
their bridge-self VLAN when no other bridge port uses it. Unrelated bridge-self
VLANs and all foreign-port VLANs are preserved. Binding drift makes the SVD
incomplete and triggers repair rather than protected-attribute rejection.
While that repair is converging, including the one-time removal of the kernel's
default VLAN 1 from an existing managed SVD after upgrade, status reports
`owned-unsafe` and the `managed-netdev fail-closed state observed` warning is
logged until the bindings match.

Reaping is equally conservative. When the owner token stays but a bridge,
fixed-VNI VXLAN, SVD VXLAN, VLAN upper, VRF, or L3VXLAN row is removed, only
an exact same-owner stamped orphan for that class is reaped. A de-configured
rustbgpd-stamped fixed-VNI VXLAN or L3VXLAN that has drifted into a
collect-metadata or vnifilter mode — modes the fixed-VNI lifecycles never
create — is preserved (`owned-unsafe`), not reaped.
A bridge stays `orphaned` while a configured VXLAN or VLAN upper needs it,
or while any port or local upper (such as a VLAN or macvlan) remains attached.
`rbgp evpn managed-netdevs` names a blocking device. The daemon cannot see
an upper moved to another network namespace. A VRF stays `orphaned` while
any slave remains attached. A later pass can remove the bridge or VRF once
the last dependent is gone.
If a non-bridge or non-VRF link blocks a child device's creation, removing
or replacing that link allows another attempt without restarting the daemon.

Status states:

| State | Meaning |
|-------|---------|
| `desired-absent` | Configured bridge, VXLAN, SVD VXLAN, VLAN upper, VRF, or L3VXLAN is not present in the kernel snapshot |
| `foreign-present` | Same-name link exists without a rustbgpd ownership stamp, or is a different kind of link |
| `owned-unsafe` | Link carries a rustbgpd stamp that is not the expected one (including a stamp whose class does not match the link kind), or a protected attribute does not match config |
| `owned-safe` | Expected stamp and protected attributes match |
| `orphaned` | A link with this daemon's own stamp exists with no desired config row |
| `unknown` | No dataplane status snapshot has been published yet, or the link dump failed |

---

## Config Persistence

Static and dynamic neighbor add/delete RPCs serialize with SIGHUP. The daemon
stages the new TOML first; a refusal there leaves the peer or range untouched.
After the peer manager accepts the change, the RPC waits for the atomic
rename and durability checks. If publication fails, **the runtime change
is not rolled back**. The daemon fences further changes and exits 70 without
a gRPC status. Depending on whether the rename succeeded, the old or new
config is on disk. Check the file before restarting or retrying the RPC.

There is no non-persisting mode. The daemon always takes a config path — the
positional argument, or `/etc/rustbgpd/config.toml` by default — so every
runtime mutation that persists writes to that file.

### The config file is rewritten in canonical form

Persistence serializes the whole config the daemon last accepted, including
edits that wait for a restart, and replaces the file with it (temp file +
rename). It is not a patch against your text, so
on the **first** runtime mutation the file you wrote is replaced by an
equivalent canonical rendering:

- **Comments are not preserved.** Every comment in the file is gone after the
  first persisted change.
- **Formatting and key order are not preserved.** Blank lines, spacing, table
  order, and inline-vs-expanded table style are all re-derived.
- **Defaults are canonicalized.** Most fields you left out appear with their
  default values (`dynamic_neighbors = []`, `evpn_instances = []`, and most of
  `[global]`); some, such as `cluster_id` and `dynamic_neighbor_limit`, stay
  out. Sections still at their defaults (`[security]`, `[policy]`,
  `[flowspec]`, `[managed_netdevs]`, `[inbound_admission]`, and an empty
  `[global.next_hop_tracking]`) are omitted, even if you wrote them out, so a
  routine runtime change does not add unused feature tables. Selected default-empty
  collections are also omitted, including inline-policy `match_community`,
  `set_community_add`, and `set_community_remove`; omission and `[]` decode
  identically. `rbgp config effective` still shows those sections with their
  resolved defaults, but not a service you did not configure (`[rpki]`,
  `[bmp]`, `[mrt]`, `[gnmi_dialout]`, `[evpn_core_isolation]`).
- **Ownership and mode change.** The rename installs a fresh file owned by the
  daemon user at mode `0600`, whatever the previous file's owner and mode were.

The rewritten file starts with a header saying the same thing, so a later
reader of the file is not surprised by it. On the daemon host, the `rbgp`
command that causes the first rewrite says so too, if it can read the file,
connects over a Unix socket and runs without `--json`.

A list that you do not use stays in the rewritten file as an empty one, such
as `fib_tables = []`, `dynamic_neighbors = []`, or `statements = []` in a named
policy. Delete that line before you add the table form (`[[fib_tables]]`);
TOML reads both together as a duplicate key.

This is deliberate: a full canonical write is what makes the update atomic and
crash-safe, and what lets the daemon guarantee that a concurrent SIGHUP sees
either the pre-mutation file or the committed post-mutation file, never a torn
one. It is not going to change.

If you want an annotated config, keep the annotated copy under version control
and treat the daemon's file as generated output. Operators who never mutate at
runtime — file edits plus SIGHUP only — keep their comments, because SIGHUP
alone never writes the file.

### Undo an edit of the config file

After an edit that the daemon has not read, every config change by command is
refused until the edit is loaded (`rbgp reload`) or undone. Commands that do
not change the config, such as a route refresh, still work. `rbgp config
rollback` is refused in the same way, and `rbgp config effective` prints `<redacted>` in
place of the secrets, so neither restores the file. Put your own copy of the
file back, or check whether the newest history entry contains the last
accepted config. A stored copy uses the daemon's canonical form, without
your comments but with its secrets. Only root and the daemon's user can
read it. These commands need `jq`:

```bash
sudo sh -c 'umask 077
  file=/etc/rustbgpd/config.toml
  cd /var/lib/rustbgpd/config-history &&
    rm -f "$file.undo" &&
    newest=$(ls v*.json | sort -t - -k 2 | tail -n 1) &&
    jq -er .normalized_toml "$newest" > "$file.undo" &&
    rustbgpd --check "$file.undo" &&
    rbgp config diff "$file.undo" &&
    cp --attributes-only --preserve=mode,ownership "$file" "$file.undo" &&
    mv -fT "$file.undo" "$(readlink -f "$file")"' &&
  sudo rbgp reload
```

When a step before `mv` fails, the edited file stays as it is and nothing is
reloaded. The restored copy then stays next to it as `config.toml.undo`; it
holds the secrets, so delete it when you no longer need it. `mv` replaces your
edit even if the reload after it fails, so copy the edit first if you may need
it again. The file keeps its owner and mode. If the file is a symlink, the link
stays; if it points to another file system, use your own copy instead, because
`mv` cannot rename across file systems.
`rbgp config diff` compares the entry with the running config before the entry
replaces your edit. It must find no change: the daemon writes the history as a
best effort, so the newest entry can be older than the running config. When it
prints a change, the commands stop there. If the change is only a setting that
waits for a restart, take the `rbgp config diff` line out and run them again;
otherwise use your own copy.

The reload changes nothing in the running config; it tells the daemon that the
file is the accepted one again. Use your own paths if `runtime_state_dir` or
the config file is somewhere else. When normalized TOML exceeds 10 MiB,
history keeps only metadata. To restore that config you need your own copy.
Above 4 MiB, `rbgp config diff` refuses the restored file and the commands stop
there; use your own copy then too.

### SIGHUP Reload

Sending `SIGHUP` to the rustbgpd process re-reads the config file and its
`.rpol` and dataset files, pins restart-required fields to their live values,
and classifies the whole candidate into one of three routes before any
credential, listener, session, or catalog effect.
`rustbgpd --diff` and `rbgp config diff` print that route as `SIGHUP reload
route`, unless the reload would be accepted and apply nothing; `--json` always
has it in `sighup_reload`. For a `rejected` route they list no applied changes.
Writing out a default value of a key in an existing non-neighbor table is no
change. Adding or removing an empty `[rpki]`, `[bmp]`, or `[gnmi_dialout]`
table also leaves the reload plan and history unchanged. This includes tables
that spell out only defaults. Nondefault settings still count, even with no
caches or collectors. `[evpn_core_isolation]` has separate startup rules. The
[reload matrix](reload-matrix.md#sighup-reload-routes) has the full table and
the [operations guide](operations.md#configuration-reload-sighup) the
settlement detail. `rbgp reload` sends the signal and waits for that reload's
outcome, exiting non-zero unless it is `complete`. One follow-up reload
serves all SIGHUP notifications the daemon receives during a reload. After a signal,
`rbgp config last-reload` shows the latest
recorded outcome, route, bounded applied/unapplied effect receipt, and fields
observed to require a daemon restart. For a complete reload, it also reports
how many peers still have a RIB outbound resync
pending (`converging`), that none does (`converged`), or `applied` when the
RIB did not answer the convergence query within 2 seconds. `converged` does
not confirm that peers received the new export view, because transport
processing and socket writes may still be pending. `rbgp doctor` warns while
the reload is `converging` and the oldest pending resync is at least 60
seconds old. `--json` exposes the same record for automation.

1. **Generation** — changes to static or interface-only `[[neighbors]]`,
   `[peer_groups]`, BFD profiles or attachments (including an existing
   range's `bfd`), named policy definitions, neighbor sets, global chains,
   `[policy.conditional_advertisements]` definitions and neighbor or
   peer-group `conditional_advertisements` attachments,
   `[policy.route_flap_dampening]` parameters, `.rpol` load settings or content,
   `[policy.datasets]` contents or bindings, or outbound prefix maxima settle
   as one owned runtime generation. The daemon resolves the candidate once,
   derives one action per static neighbor (unchanged, hot update in place,
   replace, add, or remove), and applies every changed live peer's final
   chains. The prior config, policies, datasets, and session configs are
   retained: a later failure restores them, the reload reports a clean
   rejection, and the candidate file stays on disk for correction. A restore
   that cannot be proven recovery-fences the daemon instead. One step runs after
   the commit: removing the listener's MD5/GTSM entry of a neighbor that left.
   If it fails, the new config stays applied and the reload reports
   `known_partial`.
2. **Sequential** — a candidate with no generation-class change
   (`[[dynamic_neighbors]]` apart from an existing range's `bfd`, EVPN
   runtime tables, `[[fib_tables]]`, `honor_graceful_shutdown` /
   `honor_blackhole`, TCP-AO rotation, listener
   MD5/GTSM inventory, explain-only, `[gnmi_dialout]`), or a generation-class
   change combined with TCP-AO rotation or a listener MD5/GTSM edit (a
   changed password or GTSM setting on a neighbor that stays configured, or
   on a dynamic range) while dataset contents, dataset bindings, and BFD
   profiles and attachments are unchanged and no change listed in item 3
   is present, runs
   per-subsystem steps in dependency
   order: listener authentication, EVPN runtime, and outbound prefix maxima;
   definitions and global chains; the `[[neighbors]]` reconcile; the
   honor knobs and `[[fib_tables]]`; then deletes of obsolete definitions in
   reverse-dependency order. This route halts at the first step failure. A peer
   that an honor-knob change could not reach does not halt it: the receipt names
   the peer and the remaining steps run. If
   no step had taken effect, the halt is a clean no-effect rejection; once a
   step has landed, it returns an authoritative known-partial receipt that
   records the failing bucket, target, and error, and the daemon's in-memory
   config tracks what actually applied. Fix the failing TOML and reload again
   to converge.
3. **Rejected** — dataset content or binding changes, or BFD profile or
   attachment changes, combined with TCP-AO rotation or a listener MD5/GTSM
   edit, and any generation-class or dataset change combined with
   `[[dynamic_neighbors]]` edits beyond an existing range's `bfd`, EVPN runtime tables,
   `[[fib_tables]]`, or `honor_graceful_shutdown` / `honor_blackhole`, are
   rejected before any effect. So is a sequential candidate (TCP-AO rotation
   or a listener MD5/GTSM edit) that also does any of the following:
   - adds or changes a config-file-only peer-group field such as `role`,
     `strict_role`, `prefix_orf_receive`, `disable_ipv4_unicast` or
     `link_local_next_hop`;
   - changes a conditional-advertisement definition or attachment;
   - adds, removes or edits an interface-only neighbor, directly or through
     its peer group;
   - edits `[policy.route_flap_dampening]`;
   - changes inbound prefix limits or their action alongside an import-policy
     change;
   - changes `discard_path_attributes`, `accept_origin_validation_state`,
     `next_hop_ownership`, or `allow_own_as` for a neighbor whose import policy also changes
     through its peer group, a named policy or set, or the global chain;
   - changes both policy (definitions, inline rules or chain attachments) and
     export settings (such as `route_server_client`, `remove_private_as`,
     `families` or `add_path`) on any group or neighbor, even on different
     ones.

   The [reload matrix](reload-matrix.md#sighup-reload-routes) lists every such
   field and setting. Apply independently reloadable families in separate
   reloads: the authentication change first, then policy and export settings
   together.

A candidate that fails to parse or validate, or whose `.rpol` or dataset files
fail to load, is rejected before any effect on every route. A lost
acknowledgement or non-authoritative result fences the runtime config for
recovery rather than leaving the authority ambiguous.

Changing an Established peer's effective import chain in place requires
Route Refresh or enough input retained by `retain_pre_policy` to replay
the session. Without either, the edit is refused. Accepted routes alone
cannot recover earlier rejections. Replay is automatic but asynchronous;
operators do not need to issue `refresh-in` after a chain swap.

`[global]` identity and daemon-wide flags (ASN, router-id, listen
port, cluster-id, the RFC 8212 posture tuple, blackhole-discard admission
limits and multipath knobs; the reload-applied exceptions are
`dynamic_neighbor_limit`, `honor_graceful_shutdown`, and `honor_blackhole` while
`install_blackhole_discard` is off in both the running and the new config),
`[global.telemetry]` `prometheus_addr`, `dataplane_readiness` and `log_format`,
`[global.telemetry.grpc_*]` listener config, `[rpki]`, `[bmp]`,
`[mrt]`, `[flowspec]`, `[inbound_admission]`,
`[security.grpc]`, `[managed_netdevs]`, and
`apply_bum_enforcement` are
**restart-required** — they're surfaced under "Restart-required" in
`rustbgpd --diff`. The [reload matrix](reload-matrix.md) is the full per-field
list. EVPN tables (`[[evpn_instances]]`, `[[ethernet_segments]]`,
and `[[evpn_ip_vrfs]]`) are coordinator-gated instead: SIGHUP and the
whole-model `EvpnService.ApplyEvpnRuntime` RPC validate a full candidate,
converge the daemon actors in order, and advance the committed runtime
snapshot only after the actors accept the change. Supported live shapes
include single L2VNI/Ethernet-Segment/IP-VRF add/delete/redefine (except the
first L2VNI, the first `advertise_svi_mac = true` and the
[first IP-VRF](#evpn_ip_vrfs) on a daemon started without one), additive build-up,
atomic tenant teardown, `ip_vrf` relink, and decomposable mixed
edits ordered as deletes -> redefines -> `ip_vrf` relinks -> adds.
When an edit needs an actor absent from the startup configuration, SIGHUP
keeps the running EVPN tables and reports a pending restart. Independent
edits can still apply. Unsupported dependency cycles, actor convergence
failures, or restart-only IP-VRF identity changes leave the last committed
runtime model in place and keep the drift visible. The ADR-0061 `[[fib_tables]]` table is another
reload-applied surface: when the FIB reconciler is running it
**hot-applies** table edits on SIGHUP (see the `[[fib_tables]]` section),
advancing the snapshot only after the actor acks the new set; only *starting*
the FIB subsystem from an empty config still requires a restart. Runtime EVPN
mutation does not expose direct `AddEvpnInstance` / `DeleteEvpnInstance`
RPCs; unsupported shapes are tracked in
<https://github.com/lance0/rustbgpd/issues/268>.

Reload failures are reported with structured logging (bucket / target /
error). A rejected or restored reload leaves the previous in-memory config
snapshot in place; a sequential known-partial halt advances it only as far as
the steps that applied.

---

## Validation rules

The following checks run at startup. Any failure prevents the daemon from
starting. The table is not exhaustive: the field tables above give each
field's accepted values, and `rustbgpd --check` validates a whole file.
Each quoted error is a literal fragment of the message that
`rustbgpd --check` prints: `...` stands for the offending value or other
variable text, `<value>` for the configured number, and `/` separates the
messages of different cases. Unquoted text describes the error instead of
quoting it:

| Rule | Error |
|------|-------|
| Local `asn` must not be AS 0 | `invalid local ASN` |
| `router_id` must be a valid IPv4 dotted quad and must not be `0.0.0.0` | `invalid router_id` |
| `listen_addresses`, when present, must be non-empty, carry at most one address per family, and list only usable unicast endpoints (unspecified, multicast, IPv4 broadcast, IPv4-mapped IPv6, and IPv6 link-local are rejected) | `invalid global.listen_addresses` |
| With explicit `listen_addresses`, every `[[neighbors]]` address and `[[dynamic_neighbors]]` prefix must use a listed family, and scoped IPv6 link-local peers and ranges are not supported | `invalid global.listen_addresses` |
| Each `address` in `[[neighbors]]` must be an IPv4 or IPv6 address other than `0.0.0.0` or `::` | `invalid neighbor address` / `use the peer's actual address` |
| IPv4-mapped IPv6 `[[neighbors]]` addresses and `[[dynamic_neighbors]]` effective prefixes (prefix length >= 96 in `::ffff:0:0/96`) are rejected; write the IPv4 form instead | `IPv4-mapped IPv6 address ... is not usable as a neighbor; use the IPv4 form` / `IPv4-mapped IPv6 prefix ... is not usable; use the IPv4 form` |
| A host-length (`/32` or `/128`) `[[dynamic_neighbors]]` range must not equal a static `[[neighbors]]` address (its kernel key would shadow the neighbor) | `is a host address already owned by static neighbor` |
| A `[[dynamic_neighbors]]` range carrying TCP-AO or peer-group MD5 must not intersect `fe80::/10` while any interface-only neighbor is configured | `carries TCP-AO and intersects fe80::/10` / `requires MD5 via peer_group ... intersects fe80::/10` |
| IPv6 link-local `[[neighbors]]` must set `interface`; numbered neighbors must not | `invalid neighbor config` |
| `[[neighbors]]` identity must be unique by address for numbered peers and by `(address, interface)` for IPv6 link-local peers | `duplicate neighbor address/interface` |
| Static neighbors sharing an IPv6 link-local address on different interfaces require `on_identity_conflict = "exclude"` on every BMP collector, or no collectors. Only the first admitted neighbor at that address reports to BMP. The neighbors cannot enable BFD or use `md5_password` or `tcp_ao`. Their `log_level` and effective GTSM policy must match unless all are interface-only neighbors bound to that learned address | `invalid neighbor config` |
| `prometheus_addr` must be a valid `ip:port` | `invalid global.telemetry.prometheus_addr` |
| `grpc_tcp.address` must be a valid `ip:port` when `grpc_tcp` is enabled | `invalid gRPC config` |
| On an enabled UDS listener, `grpc_uds.path` must be absolute and must not contain `..` components. Linux `--check` and startup also require a final filename | `invalid gRPC config` / `socket path must be absolute and end with a filename` |
| `grpc_uds.mode` must be <= `0o777` when `grpc_uds` is enabled | `invalid gRPC config` |
| `grpc_*.max_tier` must be `read`, `sensitive_read`, `mutating`, or `operator_only` | TOML parse error |
| On an enabled listener, a configured `grpc_*.token_file` must exist, be readable, and contain a non-empty token of printable ASCII or horizontal tabs after trimming trailing whitespace | `invalid gRPC config` |
| On an enabled listener, a configured `grpc_*.principal` must not be empty | `invalid gRPC config` |
| On an enabled TCP listener, `grpc_tcp.principal` requires `grpc_tcp.token_file` and is rejected with mTLS because client certificates supply the principal | `invalid gRPC config` |
| `security.grpc.enforcement = "tier"` requires every enabled listener to have mTLS, an explicit role-mapped principal, or an owner-only UDS mode (implicit `local-operator`); all problems are reported in one error with a paste-ready fix | `invalid gRPC config` |
| `[security.grpc.roles]` principal keys must not be empty and must not use the reserved `mtls-unresolved` / `local-operator` names; role values must be `observer`, `automation`, or `operator` | `invalid gRPC config` / TOML parse error |
| If `grpc_tcp`/`grpc_uds` tables are present, at least one listener must be enabled | `invalid gRPC config` |
| `hold_time` must be 0 (disabled) or >= 3 seconds | `invalid hold_time` |
| `min_hold_time` must be 3..=65535 and no greater than a non-zero effective `hold_time` | `invalid min_hold_time` |
| `send_hold_time` must be 0 (disabled) or greater than the effective `hold_time` (RFC 9687 §4.4) | `invalid send_hold_time` |
| `families` entries must be `"ipv4_unicast"`, `"ipv6_unicast"`, `"ipv4_flowspec"`, `"ipv6_flowspec"`, `"l2vpn_evpn"`, `"linkstate"`, `"linkstate_vpn"`, `"l3vpn_ipv4_unicast"`, `"l3vpn_ipv6_unicast"`, `"ipv4_labeled_unicast"`, `"ipv6_labeled_unicast"`, `"rtc"`, `"l3vpn_ipv4_flowspec"`, or `"l3vpn_ipv6_flowspec"` | `unknown address family` |
| `gr_restart_time` must be <= 4095 | `gr_restart_time <value> exceeds 4095 (12-bit max)` |
| `gr_restart_time` must be > 0 when `graceful_restart` is enabled | `gr_restart_time must be > 0` |
| `gr_peer_restart_time_max` must be > 0 | `gr_peer_restart_time_max must be > 0` |
| `gr_peer_restart_time_max` must be <= 4095 | `gr_peer_restart_time_max <value> exceeds 4095 (12-bit max)` |
| `gr_stale_routes_time` must be > 0 and <= 3600 | `gr_stale_routes_time must be > 0` / `gr_stale_routes_time <value> exceeds 3600 (1 hour max)` |
| `gr_eor_grace_time` is 0–4095 seconds; above 240 seconds `--check` warns. A nonzero value requires `graceful_restart` and must not exceed the effective `gr_restart_time` | `gr_eor_grace_time requires graceful_restart` / `gr_eor_grace_time <value> exceeds the Restart Time <value> this daemon advertises` |
| Policy prefix length must not exceed AFI max (32 for IPv4, 128 for IPv6) | `prefix length ... exceeds` |
| Policy entry must have at least one match condition (see [Match conditions](#match-conditions)) | `must have at least one match condition` |
| Import `match_rpki_validation`/`match_aspa_validation` uses the current snapshot. Before the first VRP/ASPA table loads, routes see `not_found`/`unknown`. After cache changes, validation-dependent import policies need retained input (`local_revalidation` or `retain_pre_policy`) or negotiated Route Refresh to recover rejected routes without a new announcement | *(informational — no error)* |
| `match_as_path_length_ge` must not exceed `match_as_path_length_le` | `match_as_path_length_ge (...) exceeds match_as_path_length_le (...)` |
| `set_*` fields cannot be used with `action = "deny"` | `set_* fields cannot be used with action = "deny"` |
| `set_as_path_prepend.count` must be 1--10 | `count must be 1-10` |
| `set_as_path_prepend.asn` must not be 0, and a chain whose `.rpol` prepend resolves to AS 0 is rejected when attached (RFC 7607) | `ASN cannot be 0 (RFC 7607)` / `AS 0 cannot be prepended (RFC 7607)` |
| `match_as_path` must be a valid regex | `invalid AS_PATH regex` |
| RT/RO local administrator must be <= 65535 for a 4-octet ASN or dotted IPv4 administrator; numeric ASNs <= 65535 carry a u32 local value | `local admin ... exceeds 65535 for ...` |
| RPKI `refresh_interval`, `retry_interval`, `expire_interval` must be > 0 | `must be > 0` |
| RPKI `expire_interval` must be >= `refresh_interval` | `expire_interval (...) must be >= refresh_interval` |
| RPKI `max_expire_interval`, when set, must be <= 172800 and > both `refresh_interval` and `retry_interval` | `max_expire_interval ... must be <= 172800` / `must be > refresh_interval` / `must be > retry_interval` |
| RPKI cache `address` must be numeric `IP:port` (bracketed IPv6, port 1–65535) or a valid `hostname:port`. A bare name or address without a port is rejected. Numeric entries are compared after canonicalization; host names are compared by exact configured text, so exact duplicates are rejected even if they could resolve alike | `missing port` / `invalid DNS hostname` / `invalid IPv4 address` / `invalid port` / `invalid address` / `port must be > 0` / `duplicate address` |
| RPKI `md5_password` and `tcp_ao` require a numeric `address` | `md5_password is not supported for a DNS hostname address` / `tcp_ao is not supported for a DNS hostname address` |
| RPKI `max_records_per_cache` and `max_records_total` must be >= 1, and the per-cache limit must not exceed the total | `must be >= 1` / `max_records_per_cache (...) must be <= max_records_total (...)` |
| Named policy referenced in chain must exist in `[policy.definitions]` or a loaded `.rpol` file | `undefined policy` |
| A `match_neighbor_set` must name a defined neighbor set | `undefined neighbor set` |
| Inline policy and policy chain cannot both be nonempty for the same neighbor or group and direction | `mutually exclusive` |
| `route_server_client` is only valid on eBGP neighbors | `route_server_client requires eBGP` |
| `per_client_best` requires `route_server_client = true` | `per_client_best on neighbor ... requires route_server_client = true` |
| `disable_ipv4_unicast = true` requires a non-`ipv4_unicast` family on neighbors, dynamic ranges and groups with explicit families | `invalid neighbor config` / `invalid dynamic neighbor` |
| `link_local_next_hop = true` requires an interface-bound IPv6 link-local neighbor; a `[[dynamic_neighbors]]` peer group must not enable it | `invalid neighbor config` / `invalid dynamic neighbor` |
| `role` is only valid on eBGP neighbors; `strict_role = true` requires `role` | `invalid neighbor config` |
| `remove_private_as` must be `"remove"`, `"all"`, or `"replace"` (eBGP only) | `invalid remove_private_as` |
| `as_override` is only valid on eBGP neighbors without `route_server_client` | `invalid neighbor config` |
| A non-empty effective `discard_path_attributes` on a neighbor or range requires `route_server_client = true`. Type 0 and protected types 1/2/3/6/7/14/15/17/18/33/35 are rejected even on unused groups | `invalid neighbor config ... discard_path_attributes` / `invalid route server config` |
| With `honor_blackhole = true`, the effective `discard_path_attributes` on a neighbor or range cannot include Communities (8) | `honor_blackhole conflicts with discard_path_attributes containing Communities (8)` |
| MRT `output_dir` must not be empty or whitespace-only | `mrt.output_dir must not be empty` |
| MRT `dump_interval` must be > 0 | `mrt.dump_interval <value> must be > 0` |
| MRT `max_files`, when set, must be > 0 | `mrt.max_files <value> must be > 0` |
| BMP collector `address` must be a numeric `IP:port` with port 1–65535 | `invalid BMP collector config: collectors[...]: invalid address` / `port must be > 0` |
| BMP collector `reconnect_interval` must be > 0 | `reconnect_interval must be > 0` |
| `cluster_id` must be a valid IPv4 address | `invalid route reflector config: invalid cluster_id` |
| `runtime_state_dir` must not be empty, must be absolute, and must not contain `..` components | `invalid global.runtime_state_dir ...: must not be empty` / `must be absolute` / `must not contain '..' components` |
| `[[fib_tables]].name` must be unique and match the identifier rule | `invalid FIB table config: duplicate name` / `invalid FIB table config: name ...: must match` |
| `[[fib_tables]].table_id` must be unique and must not be `0`, `252`, `253`, or `255`; `254` is the main table and has extra requirements | `invalid FIB table config: duplicate table_id` / `table_id ... is reserved` |
| `[[fib_tables]].metric` must be 1 through 4294967295 | `Linux treats metric 0 as unset` |
| `[[fib_tables]].protocol` must be 5 through 255 except 197 | `Linux reserves 0 to 4` / `protocol 197 is reserved for SRv6 edge` |
| `[[fib_tables]].resolve_via_table` must be 1 through 254 or 256 through 4294967295, not 255 | `resolve_via_table ... must be in 1..=254 or 256..=4294967295; 255 (local) is reserved` |
| `[[fib_tables]].families` must be non-empty, contain no duplicates, and contain only `ipv4_unicast` / `ipv6_unicast` | `families must not be empty` / `duplicate family` / `unsupported family` |
| `[[fib_tables]].allowed_peer_groups` entries must reference existing peer groups and contain no duplicates | `allowed_peer_groups references undefined peer_group` / `duplicate allowed_peer_groups entry` |
| `[[fib_tables]].allowed_neighbors` entries must parse as IP addresses and contain no duplicates | `invalid allowed_neighbors entry` / `duplicate allowed_neighbors entry` |
| `[[fib_tables]].max_routes` must be omitted or greater than zero | `max_routes must be greater than zero` |
| `[global.next_hop_tracking]` requires nonzero CIDRs of the listed family | `invalid global.next_hop_tracking` |
| `[global.next_hop_tracking]` requires Linux without route-server clients, FIB tables or BLACKHOLE discard installation | `invalid global.next_hop_tracking` |
| `llgr_stale_time` must be <= 16777215 (24-bit) | `llgr_stale_time <value> exceeds 16777215 (24-bit max)` |
| `route_reflector_client` requires iBGP (local ASN == remote ASN) | `route_reflector_client requires iBGP` |
| `local_address` must be a usable unicast IP matching the neighbor or dynamic range address family (not unspecified, multicast, IPv4 broadcast, IPv4-mapped IPv6, or IPv6 link-local), is refused on IPv6 link-local and unnumbered (interface-only) neighbors, and on dynamic ranges an explicit `[global].listen_addresses` must include it | `invalid local_address` / `invalid neighbor config` / `invalid dynamic neighbor` |
| `local_ipv6_nexthop` must be a valid IPv6 address, not link-local, loopback, multicast or unspecified | `invalid local_ipv6_nexthop` |
| `ttl_security_hops` must be 1--255 and requires effective `ttl_security = true`; a peer-group value requires `ttl_security = true` on that same group | TOML parse error (outside 1--255) / `requires ... ttl_security = true` |
| `ge` must be >= prefix length and <= AFI max (32 for IPv4, 128 for IPv6) | `ge value ... is less than prefix length` / `ge value ... exceeds` |
| `le` must be >= prefix length and <= AFI max | `le value ... is less than prefix length` / `le value ... exceeds` |
| `ge` must be <= `le` when both are set | `ge value ... exceeds le value` |
| Config file must be valid TOML | `failed to parse config`; without a source position, `error: <config path>: failed to parse TOML` |

### Settings that cannot take effect

`rustbgpd --check` also warns about a setting that is valid but does nothing
because another setting is missing or off:

| Setting | Has no effect |
|---------|---------------|
| `orr_vantage` | when no neighbor or dynamic range has `linkstate` or `linkstate_vpn` in its effective families |
| `gr_restart_time`, `gr_peer_restart_time_max`, `gr_stale_routes_time`, `llgr_stale_time` | while `graceful_restart = false` |
| `max_prefix_action`, `max_prefix_restart_seconds` | without an inbound limit: `max_prefixes`, a `max_prefixes_<family>` key, or an enabled `add_path.receive_max` |
| `max_prefix_warning_percent` | without `max_prefixes` or a `max_prefixes_<family>` key |
| `add_path.send_max`, `add_path.receive_max` | without `send = true` or `receive = true` in the same table |
| `send_non_transitive_extended_communities`, `accept_origin_validation_state` | on iBGP sessions and route-server clients |
| `interpret_rfc1997`, `fast_external_failover` | on iBGP sessions |
| `install_blackhole_discard` | without `honor_blackhole` |
| `allow_blackhole_broad_prefixes`, `blackhole_discard_*` | without both `honor_blackhole` and `install_blackhole_discard` |
| `multipath_relax`, `link_bandwidth_weighted` | unless a `[[fib_tables]]` entry allows more than one path |
| `[inbound_admission]` limits | while `enabled = false` |
| `[rpki]` `max_records_*` | without `cache_servers` |
| `[global.telemetry.grpc_tcp]` `tls_expiry_warning_seconds` | without `tls_cert_file`, or while `enabled = false` |

Values inherited from a peer group count. A key in a peer group is reported
only when every neighbor and dynamic range that inherits it ignores it, so a
group shared by different kinds of peers is not reported. An unused peer group
is not reported either, nor is a value that equals the default or repeats the
value of the peer group. The output of `rbgp config effective` therefore raises
only the warnings of the file it came from.

`--check` still exits 0 with these warnings; `--check --strict` exits 1.

### Defaults applied at runtime

| Field | Default value |
|-------|---------------|
| `hold_time` | 90 seconds |
| `min_hold_time` | unset (RFC 4271 compatibility: accept 0 or >= 3) |
| `send_hold_time` | `max(480, 2 × hold_time)` seconds (RFC 9687 §6) |
| gRPC listener | UDS at `<runtime_state_dir>/grpc.sock` with mode `0o600` |
| `ttl_security` | `false` |
| `ttl_security_hops` | `1` when `ttl_security = true`; otherwise unset |
| `families` | `["ipv4_unicast"]` for IPv4 peers and ranges; `["ipv4_unicast", "ipv6_unicast"]` for IPv6 peers and ranges, including interface-only peers |
| `graceful_restart` | `true` |
| `gr_peer_restart_time_max` | 4095 seconds (full peer-advertised RFC 4724 range) |
| `gr_restart_time` | 120 seconds |
| `gr_stale_routes_time` | 360 seconds |
| `llgr_stale_time` | 0 (disabled) |
| `description` | peer address; `dynamic:<peer_group>` for a dynamic peer |
| `route_server_client` | `false` |
| `per_client_best` | `false` |
| `prefix_orf_receive` | `false` |
| `disable_ipv4_unicast` | `false` |
| `link_local_next_hop` | `false` |
| `role` / `strict_role` | disabled / `false` |
| `remove_private_as` | disabled (absent) |
| `allow_own_as` | 0 |
| `as_override` | `false` |
| `remote_port` | 179 |
| `passive` | `false` |
| `connect_retry_time` | 5 seconds |
| `discard_path_attributes` | empty (disabled) |
| Policy default action | permit (when no entry matches); a named policy can change it with `default_action` |
