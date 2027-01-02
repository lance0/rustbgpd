# Operations Guide

> **Document class: REFERENCE.**

Operate, monitor, and troubleshoot a running daemon.

Practical reference for running rustbgpd in production. For config syntax,
see [CONFIGURATION.md](configuration.md). For security posture, see
[SECURITY.md](security.md). For the end-to-end install + lifecycle
walkthrough (systemd setup, Docker, containerlab quick-start, sample
profiles), see [deployment.md](../how-to/deployment.md).

Man pages for both binaries ship in the release tarball under
`share/man/` and can be regenerated any time with `rbgp man` and
`rustbgpd --man` (roff on stdout; view with `rbgp man | man -l -`).

---

## Starting the daemon

```bash
rustbgpd /etc/rustbgpd/config.toml
```

Or via systemd (see `examples/systemd/rustbgpd.service`):

```bash
sudo systemctl start rustbgpd
```

The daemon validates the config file at startup. Validation diagnostics name
the file to fix; when the error maps to a TOML source span, they display
rustc-style diagnostics with column markers, and show the offending line unless
it [could hold a secret](configuration.md#editor-integration-json-schema):

```
error: invalid hold_time 2: must be 0 or >= 3
  --> /etc/rustbgpd/config.toml:12:13
   |
12 | hold_time = 2
   |             ^ must be 0 or >= 3 (set in neighbor 10.0.0.2)
```

The label names the neighbor or peer group when only one of them holds the
refused value. If several do, the marker is on the first of them.

The daemon exits 1 on invalid configuration, other fatal startup errors
or a fatal component failure such as losing the RIB manager. It exits 0
after an orderly shutdown, 2 for command-line usage errors and 70 for a
[runtime-config settlement fail-stop](#runtime-config-settlement-fail-stop).
Not every component failure stops BGP. For example, if the
[SRv6 VPN owner exits](#srv6-vpn-owner-exits-unexpectedly), restart the
daemon to manage VRFs again.

On success, logs go to stdout: structured JSON under `log_format = "json"`,
human-readable lines under `log_format = "text"`. If `prometheus_addr` is
configured, use `GET /readyz` on that listener as the orchestrator readiness
signal; it returns ready once the PeerManager answers an O(1) actor ping and
the RIB actor answers its O(1) Loc-RIB count query within one shared 200 ms
deadline. The readiness ping does not collect peer inventory or query session
state; `GetHealth` adds the Established-peer count, read from the state each
session publishes, again without querying sessions. The `starting
rustbgpd` log line means process startup reached runtime wiring, not that every
actor has answered a readiness probe yet. Under the shipped `Type=notify`
systemd unit the daemon also sends `READY=1` only after every configured gRPC
listener is bound and that boundary is reached. A gRPC bind failure prevents
configured-peer registration, BGP ingress, telemetry, dial-out, and readiness
publication, then enters shortened coordinated teardown. The daemon sends
`STOPPING=1` when coordinated shutdown begins and `WATCHDOG=1` after each
liveness sample of the same two actors, taken every 10 seconds with a
5-second deadline. A RIB that answers "stalled" fails `/readyz` but is still
pinged; an actor that gives no answer, or a notify socket that refuses the
ping, withholds it, and each such sample increments
`bgp_systemd_watchdog_pings_skipped_total`. PID 1
independently enforces the unit's five-minute watchdog deadline, which aborts
the daemon about five minutes (285 to 305 seconds) after an actor stops
answering; see [deployment.md](../how-to/deployment.md#systemd).

Session-retirement notifications and interface-only reconciliation keep serving
readiness while their session waits run, and wait on all affected peers at once
instead of one after another:

- **Retirement rounds.** The sessions retired by one batch of notifications
  share one 500 ms window, which starts when their waits start. Within a peer
  the primary's Stop and each session's shutdown run together, so a pending
  collision candidate still gets its Cease when the primary cannot take a
  command. A session that has not stopped when the window ends is aborted: its
  TCP connection closes without a Cease, and its final `PeerDown` reaches the
  RIB when the mailbox has room. The window belongs to the round, not to each
  session: a second retirement of the same peer queued behind one that used
  the whole window is aborted the same way, without a Shutdown. A healthy peer
  finishes without waiting for a stalled one.
- **Dynamic dampening sources.** A dynamic neighbor whose routes feed
  dampening history is removed only after the RIB acknowledges a barrier
  queued behind that neighbor's session ends. The barrier never waits for
  mailbox room: behind a full mailbox it queues with the other deferred RIB
  updates and is sent in order. The acknowledgement is awaited for up to 5 s
  with readiness served. Only a barrier still unacknowledged after 5 s, or a
  RIB that has exited, keeps the neighbor as a disabled recovery target and
  stops the peer manager.
- **Interface-only reconciliation.** Each port's session checks (state,
  conditional retirement, retention, stop) share one 500 ms window that
  opens when that port's first command is sent. Time the daemon spends
  preparing or settling another port's retirement is not charged to it: a
  command already sent keeps waiting for its answer, and the port's next
  check still gets what was left of its window. A session holding messages for a full RIB
  mailbox refuses a conditional retirement at once; an unanswered one is
  withdrawn. Either way the binding is kept and the check retried about a
  second later. A full RIB mailbox makes the retention query retry instead of
  waiting.

Operator reads (`ListPeers`, peer lookups) stay queued while a round is in
flight, including the interface-only retention reply, which earlier served
them; the wait is bounded by the round's window, or by the 5 s barrier bound
for a dynamic dampening source. Collision selection, listener updates and BFD
work have their own bounds; a window bounds one round's session waits, not a
whole reconciliation pass.

### Runtime-config settlement fail-stop

The dedicated operator page — ownership phases, the two bounds, the
fence reasons, the exit-70 recovery runbook, and the supervisor
contract — is [settlement-watchdog.md](../how-to/settlement-watchdog.md). This
section is the condensed production reference.

Persisted runtime mutations use a cancellation-shielded owner. If creation of
the initial persistence stage fails because the config directory is not
writable, the request is rejected cleanly before runtime state changes and the
daemon remains available. That is different from failure after durable staging
and runtime mutation have begun. A failed rename is `NotPublished`, with the
old file still authoritative. It returns cleanly only after complete
acknowledged compensation; an unrestorable session identity instead fences as
`KnownDivergence`. A config-file directory fsync failing after rename is
`PublicationAmbiguous`: the complete candidate is visible and adopted, no
rollback is attempted, and restart decides durability. The same fence reason
also covers a commit-confirm journal publication or locator-removal sync
failure, where the old config file may remain untouched; check the
commit-confirm locator and the boot result before deciding which config is live
(see the [fence reasons](../how-to/settlement-watchdog.md#the-fence-reasons)).
A read-only bind-mounted config *file* in an otherwise writable directory can
stage successfully but fails replacement as `NotPublished`.

A recovery-fenced owner immediately makes `/readyz` fail, closes admission for
new persisted mutations, and retains ownership until process death. Detected
divergence, publication ambiguity, acknowledgement loss, or executor loss exits
with status 70 after a five-second fencing grace. A silent owner is fenced after
the fixed 30-minute owned-settlement budget and exits five seconds later. The
fatal clock is a prestarted OS thread independent of the mutation executor,
readiness propagation, metric collection, logging, and retained-resource locks;
none of those paths can postpone the 30-minute-plus-five-second deadline. Do not
classify 70 as success or suppress its restart: the new process re-establishes
authority from durable state.

While one owner exists, `/metrics` exposes exactly one series for each family
below; they emit no idle tuple.

| Metric | Type | Meaning |
| --- | --- | --- |
| `bgp_runtime_config_settlement_active` | gauge | 1 while one owner is live or recovery-fenced. |
| `bgp_runtime_config_settlement_elapsed_seconds` | gauge | Seconds since ownership, derived at scrape time from the stored start instant — it keeps growing while a wedged owner's phase stays frozen. |
| `bgp_runtime_config_settlement_budget_seconds` | gauge | The fixed 1800-second fail-stop budget. |
| `bgp_runtime_config_settlement_fail_stops_total` | counter | Becomes 1 when recovery fencing wins; exit 70 follows after the grace. |

All four use the bounded labels `kind`, `phase`
(`owned_preflight`, `mutating`, or `settling_rollback`), `response_attached`
(`attached` or `detached`), and `fence_reason` (`none`, `budget_expired`,
`executor_lost`, `known_divergence`, `publication_ambiguous`,
`acknowledgement_lost`, or `operator_forced`). Detached means the daemon owns
the work without a live RPC response; it does not weaken the deadline. The
daemon-generated operation ID appears in logs at ownership registration, each
phase transition, settlement, and fencing — never as a metric label.

The daemon warns once at 15, 25, and 29 minutes without extending or resetting
the deadline. `BgpRuntimeConfigSettlementSlow` fires after ten minutes of owned
settlement and `BgpRuntimeConfigSettlementHalfBudget` at 50% of the budget; at
either point identify the labeled owner and inspect the owning actor rather
than retrying the mutation. Fencing produces one redacted diagnostic containing
only operation identity/classification, phase, elapsed/budget seconds,
attachment, terminal, optional fence reason, SIGHUP `reload_step` and
`accepted_effect`, and exit status. It never includes
config contents, tokens, confirm IDs, comments, credentials, paths, digests,
candidates, or raw error text.

The shipped systemd unit uses `Restart=on-failure`, but caps recovery at five
starts per ten minutes so a deterministic persistence fault cannot flap every
five seconds forever. `TimeoutStopSec=32min` lets an explicit stop wait through
the watchdog. A further SIGTERM or SIGINT forces the settling owner to
fail-stop instead (`fence_reason="operator_forced"`, exit 70). What the
supervisor does next depends on how the stop was requested: raw signals to a
running unit end in exit 70, an unclean exit code that `Restart=on-failure`
restarts, while systemd never automatically restarts a unit stopped
explicitly with `systemctl stop`, whatever its exit status. Recovery from the
persisted transaction runs on the next actual start either way. A wedge that
consumes the full 30-minute budget intentionally does not reach five starts
in ten minutes; the limit bounds fast deterministic
failures, while the independent fatal clock still bounds each slow wedge. After
inspecting and fixing the config directory, bind mount,
and on-disk authority, recover a rate-limited unit with:

```bash
sudo systemctl reset-failed rustbgpd
sudo systemctl start rustbgpd
```

### Per-peer log filtering

Set `log_level` on a neighbor or peer group to see more detail for its
sessions. The daemon logs events that either `RUST_LOG` or the peer level
enables. A peer level of `error` cannot silence global `info` events. For
debugging one peer, start with a quiet base such as `RUST_LOG=warn` and
set that peer to `debug`:

```toml
[[neighbors]]
address = "10.0.0.1"
remote_asn = 65001
log_level = "debug"
```

A peer group's level applies to each member without a level of its own,
including the clients of a [dynamic range](configuration.md#dynamic_neighbors).
A reload updates peer levels on existing sessions. To change the `RUST_LOG`
filter, restart the daemon.

Or filter via `RUST_LOG` using the per-peer tracing span:

```bash
RUST_LOG='info,[peer{peer_addr=10.0.0.1}]=debug' rustbgpd /etc/rustbgpd/config.toml
```

An interface-only neighbor's session span also carries its stable label,
`peer=interface:<name>`, which stays the same when the learned address
changes. Its `log_level` uses that field, and so can `RUST_LOG`. In a
`RUST_LOG` span directive the value is a regular expression, so escape a `.`
in the interface name:

```bash
RUST_LOG='info,[peer{peer=interface:swp1\.100}]=debug' rustbgpd /etc/rustbgpd/config.toml
```

The span directive needs the square brackets. `RUST_LOG` is parsed one
comma-separated directive at a time: a directive that does not parse, such as
the unbracketed `peer{peer_addr=10.0.0.1}=debug`, is dropped and the valid
directives are kept. The dropped directives are reported with their parse
errors in one `warning: ignoring unparseable RUST_LOG directive(s), ...` line
on stderr at startup and whenever a successful SIGHUP reload re-applies the
per-peer levels; the reload also logs that line as a `warn` event. Only a `RUST_LOG`
with no valid directive falls back to `info`. An empty, comma-only or
whitespace-only `RUST_LOG` is treated as unset.

The span directive and `log_level` select events emitted inside that peer's
session span: the BGP session task, its connect path, and its socket writer.
They do not select events about the peer that other components emit outside
the span: the TCP listener, the peer manager (lifecycle, inbound
connections, policy apply, snapshots), reload, the RIB, BFD, and the
blackhole route installer.
`tracing` filter directives cannot match an event field's value, so select
those events in the JSON log instead (this needs `log_format = "json"`).
Daemon events about a BGP peer name its address in the `peer` event field, and
session-span events also carry the span's `peer_addr`:

```bash
jq -c 'select(.fields.peer == "10.0.0.1"
  or any(.spans[]?; .peer_addr == "10.0.0.1"))' rustbgpd.log
```

Events about a link-local peer configured with an interface show either the
bare address or the scoped label, such as `fe80::1%eth0`, so match both.
Raise the global level, or the level of the emitting target (for
example `rustbgpd::peer_manager=debug`), when the out-of-span events you
need are below `info`.

---

## Config validation

Validate a config file without starting the daemon:

```bash
rustbgpd --check /etc/rustbgpd/config.toml
```

On error, the check prints a diagnostic and exits 1. A clean check prints
`config OK: <path>`.

Validation diagnostics name the file to fix: normally the checked config
file, or the `.rpol` policy file when the failure surfaced there. When the
error maps to a TOML span, the diagnostic adds the line and column and quotes
a line that cannot hold a secret; an address-family typo in `families` or
`required_families` names the neighbor or peer group and the field:

```
error: invalid neighbor config for 10.0.0.2: families: unknown address family "ipv4-unicast", expected one of: ...
   --> /etc/rustbgpd/config.toml:12:13
   |
12 | families = ["ipv4-unicast"]
   |             ^^^^^^^^^^^^^^ unknown address family "ipv4-unicast", expected one of: ...
```

A typo in a peer group names `peer_group.<name>` in the same position. When a
TOML validation error cannot be attributed to a span, the diagnostic still
starts with the checked path, for example
`error: /etc/rustbgpd/config.toml: invalid BFD config: ...`.

A valid config can still be worth flagging. When it is, the summary reads
`config VALID, <n> WARNING[S] — NOT a clean check: <path>` instead of
`config OK: <path>`. The warnings appear on stderr above it, and the exit code stays 0 —
these are things to look at, not failures. These conditions are counted today:

1. a configured eBGP neighbor or dynamic range with no explicit policy in a
   direction — unfiltered with `[global] ebgp_requires_policy` off, carrying no
   routes in that direction with it on;
2. `rfc8212_secure_default_ready` — the RFC 8212 posture is still inherited
   from legacy omission. It clears by writing an explicit pair: root
   `config_epoch = 1` with `[global] ebgp_requires_policy = false`, or
   `config_epoch = 2` with `ebgp_requires_policy = true`;
3. `orr_vantage` configured while no neighbor negotiates the `linkstate` or
   `linkstate_vpn` family, so the optimal-route-reflection topology feed stays
   empty;
4. a native gRPC TLS expiry value (`server_leaf`, `server_bundle_min` or
   `client_ca_bundle_min`) whose `notAfter`, including a past date, falls
   within a positive `tls_expiry_warning_seconds` window. The window is `0`
   (off) by default; see [Native gRPC certificate expiry](#native-grpc-certificate-expiry);
5. a gRPC token or TLS private key file readable beyond the daemon; see
   [credential file permissions](configuration.md#grpc-credential-file-permissions);
6. `ipv6_unicast` configured toward eBGP neighbors on IPv4 transport with no
   `local_ipv6_nexthop`, so IPv6 unicast export to them is withheld. Two
   kinds of neighbor are exempt: route-server clients, which keep the
   received IPv6 next hop, and neighbors whose export chain denies every
   route (a TOML policy member whose default and every entry are `deny`, as
   for a route collector);
7. `ipv4_unicast` configured toward eBGP neighbors on IPv6 transport (other
   than interface neighbors). A session that does not negotiate Extended Next
   Hop has no local IPv4 address, so IPv4 routes that need one are withheld
   (`missing_ipv4_next_hop`). Only the peer's OPEN shows whether it
   negotiates Extended Next Hop, so the warning is conditional. The same two
   kinds of neighbor as in condition 6 are exempt;
8. a static neighbor whose effective `gr_eor_grace_time` exceeds the
   conservative ceiling of 240 seconds: the lower of two common helper
   stale-route defaults (300 s on Junos, 360 s on FRR) less 60 seconds of
   margin. It is a heuristic, because the upstream's actual limit is local
   configuration that the GR capability does not carry;
9. on Linux, a host IPv6 prerequisite on the `interface` of a neighbor that
   sets one: `ipv6_disabled`, `link_local_missing`, `link_local_tentative`,
   `link_local_dad_failed`, `ra_default_route` (Router Advertisements can
   install a default route outside BGP), or `ipv6_state_unavailable`;
10. a peer group or `[[neighbors]]` entry with a non-default setting that its
    sessions ignore:
    - `remote_port` when `passive = true` or in a dynamic range, where no
      session dials out;
    - `gr_restart_time`, `gr_peer_restart_time_max`, `gr_stale_routes_time`
      or `llgr_stale_time` while `graceful_restart` is `false`;
    - `max_prefix_action` or `max_prefix_restart_seconds` with no inbound
      prefix limit and no enabled Add-Path receive limit, or
      `max_prefix_warning_percent` with no inbound prefix limit;
    - `add_path.send_max` or `receive_max` without the matching `send` or
      `receive` mode;
    - `send_non_transitive_extended_communities`,
      `accept_origin_validation_state`, `interpret_rfc1997` or
      `fast_external_failover` where they have no effect: on an iBGP session
      (the first two also on a route-server client).

    A peer-group key is reported only when every inheriting neighbor and
    dynamic range ignores it; default-equal values are not reported;
11. a certificate in `tls_client_ca_file` whose issuer and subject differ,
    when `tls_client_crl_file` is set. The daemon treats it as a trust anchor,
    which a CRL cannot revoke;
12. an EVPN IP-VRF with `overlay_index_mode = "esi"`: its Type 5 routes use an
    Ethernet Segment index that no tested or documented receiver forwards;
13. settings that have no effect in the current configuration:
    `install_blackhole_discard` and the blackhole discard tuning keys unless
    `honor_blackhole` and `install_blackhole_discard` are both `true`;
    `multipath_relax` or `link_bandwidth_weighted` with no `[[fib_tables]]`
    entry installing more than one path; non-default `[inbound_admission]`
    tuning with `enabled = false`; non-default `[rpki] max_records_*` with no
    cache server; positive `tls_expiry_warning_seconds` without an enabled
    gRPC TCP listener that has a `tls_cert_file`;
14. a TOML export policy that sets next-hop self on IPv6 unicast routes toward
    a neighbor on IPv4 transport with no `local_ipv6_nexthop`, when the
    session otherwise keeps the received next hop;
15. a static neighbor outside a VRF whose `local_address` is not among explicit
    `global.listen_addresses`. Outgoing dials still work, but incoming
    connections to that address cannot reach the listener. With
    `passive = true`, this is a validation error instead of a warning.

`<n>` counts one warning per eBGP boundary in condition 1, per expiry kind in
condition 4, per file in condition 5, per interface finding in condition 9,
per peer group or neighbor and category in condition 10, per certificate in
condition 11 and per category in condition 13. Conditions 2, 3, 6, 7, 8, 12,
14 and 15 count once each, however many neighbors or VRFs they name.
A single server certificate can trigger both `server_leaf` and `server_bundle_min`.

All are legitimate configurations and none is rejected; none should reach
production unnoticed.

`--check` also runs the in-language `test` blocks of every configured `.rpol`
unit, whether or not `[policy] require_passing_tests` is set, so the check
matches what a daemon with that setting enforces. A failing test is a
rejection, not a warning: the check exits 1 and names the file, each failed
test, and its expected and actual outcome. Condition (2) applies even when
every peer has policy: omitting `ebgp_requires_policy` with epoch 1
(explicit or implicit) is enough for `--check --strict` to exit 1.

Add `--strict` to make any warning exit 1 instead of 0
(`rustbgpd --check --strict /etc/rustbgpd/config.toml`) — for CI and
deployment gates that must not accept a valid-but-risky config.
`--strict` without `--check` is rejected (exit 2). See the validation
workflow table in [deployment.md](../how-to/deployment.md) for the full exit-code
contract.

## Offline import check

`rustbgpd --check-mrt FILE [--json] [CONFIG_PATH]` runs recorded BGP messages
through the import path of the configured neighbors and reports, per neighbor,
the accepted and rejected routes. It starts no session, opens no socket and
does not touch `runtime_state_dir`. It takes no other option.

- **Input:** MRT `BGP4MP` and `BGP4MP_ET` records (RFC 6396, and RFC 8050 for
  Add-Path), plain or gzip. Received UPDATEs are evaluated. The markers of an
  enhanced route refresh (RFC 7313) are applied: its end removes the routes it
  did not repeat. As in a session, a refresh before End-of-RIB is ignored when
  the recorded OPEN has graceful restart. A received OPEN or NOTIFICATION, or a
  state change out of Established, ends that neighbor's session and removes its
  routes. A change in AS number or AS number width on an UPDATE or enhanced
  refresh marker for the same address also ends the session. So does a switch
  between NLRI with and without path IDs in one family. Other records are
  skipped and counted.
- **Matching:** by peer address against `[[neighbors]]` entries with an
  evaluable address. The recording cannot identify the interface of a scoped
  neighbor. An unmatched address need not be an unconfigured neighbor.
- **Not evaluated:** RPKI and ASPA state, prefix limits, families other than
  IPv4 and IPv6 unicast, neighbors in dynamic ranges, best-path selection and
  export. An accepted route is not necessarily announced to anyone.
- **Time:** not modeled. The times in the records are ignored, and no timeout
  applies. A running daemon can end a session on its hold timer, or remove the
  routes a refresh did not repeat after five minutes without its end marker;
  the check does neither.
- **Complete or `partial`:** after each UPDATE the check looks up every route it
  named. An announced route must be accepted or rejected, and a withdrawn one
  gone. A route that is not, for example a path withheld by the Add-Path limit
  per prefix, or one of a family the entry does not configure, makes the result
  `partial`.
- **Limits:** one record in memory at a time. Retained accepted and rejected
  routes across evaluated neighbors, together with distinct unmatched peers,
  must not exceed 2,000,000 at any point in a run.

JSON fields (`schema` is `rustbgpd-check-mrt/1`):

| Field | Meaning |
|---|---|
| `input` | `messages`. |
| `records`, `other_records` | MRT records read, and those that were not relevant. |
| `assumptions`, `not_checked` | What the result rests on and leaves out, as text. |
| `neighbors[].status` | `evaluated`, `partial` (see `notes`), `not_evaluated` or `no_updates`. |
| `neighbors[].updates` | Recorded UPDATEs of this neighbor. |
| `neighbors[].accepted`, `rejected` | Routes at the end of the file, by prefix and path ID. |
| `neighbors[].session_ends` | Session ends in the file; the counts start after the last one. |
| `neighbors[].reasons[]` | `reason` as in `rbgp rib received PEER --rejected`, `detail` when there is one, `count`, and up to five `examples`. |
| `neighbors[].notes` | What could change the result. |
| `neighbors[].refused`, `would_reset` | Refused UPDATEs or messages that would reset the session. `updates` counts all such messages for the entry, even across different ASNs. `first_record`, `peer_asn` and `reason` describe only the first incident in that category. |
| `unmatched_peers[]` | One entry per `address` and `asn` with at least one recorded UPDATE and no evaluable address match, with `updates` and `in_dynamic_range`. |

Exit codes: 0 = the file was read to the end and at least one configured
neighbor was evaluated (`evaluated` or `partial`), whatever the verdicts;
1 = the config was rejected; 2 = invalid arguments, a damaged or unreadable
file, too many routes, or no configured neighbor was evaluated (all
`no_updates` or `not_evaluated`).

See [Check a config against recorded routes](../how-to/offline-import-check.md)
for making a recording and reading the result.

## Config diff (dry-run reload)

Preview what a SIGHUP reload would change before sending it:

```bash
# Compare proposed config against current config
rustbgpd --diff /tmp/new-config.toml /etc/rustbgpd/config.toml

# JSON output for scripting
rustbgpd --diff /tmp/new-config.toml /etc/rustbgpd/config.toml --json
```

When the daemon is already running, compare a candidate file against the live
runtime snapshot instead of the on-disk file, then plan/apply a supported
transaction with an optimistic runtime snapshot token:

`rbgp` is the supported CLI spelling. `config diff` and `config plan` need an
operator credential, like `config apply`: they compare the candidate with the
live config, including its MD5 and TCP-AO secrets, so a lower-tier caller is
refused with `PERMISSION_DENIED`. `config effective` and `config diff
--history N` remain available to observers.

> **Before the first runtime change.** Any mutation that persists rewrites the
> config file in canonical form: comments and formatting are not preserved,
> defaults are canonicalized (default-valued optional sections and selected
> default-empty collections are omitted), and the file ends up owned by the
> daemon user at mode `0600`. See
> [Runtime changes rewrite the config file](#runtime-changes-rewrite-the-config-file).

```bash
# What is the daemon actually running? Dump the effective config with
# defaults resolved (hold_time, send_hold_time, GR timers, families; selected
# default-empty policy lists omitted) and secrets redacted:
rbgp config effective
rbgp -j config effective

rbgp config diff /tmp/new-config.toml
rbgp --json config diff /tmp/new-config.toml

rbgp config plan /tmp/new-config.toml
rbgp --json config plan /tmp/new-config.toml
```

A committable plan ends with a `next:` command. It passes both tokens so
the file can only be applied as planned. In a script, apply only on exit 2
(committable changes). Stop on no change (0), command error (1) or
rejection (3).

```bash
rc=0
PLAN="$(rbgp --json config plan /tmp/new-config.toml)" || rc=$?
if [ "$rc" -ne 2 ]; then
  printf '%s\n' "$PLAN"
  exit "$rc"
fi
rbgp config apply /tmp/new-config.toml \
  --expected-runtime-snapshot-token "$(jq -r .runtime_snapshot_token <<<"$PLAN")" \
  --plan-token "$(jq -r .plan_token <<<"$PLAN")"
```

`rbgp config effective` downloads this byte-exact full document with a finite
384 MiB TOML ceiling (plus the protobuf envelope). The same method-specific
allowance covers the effective-config copy collected by `rbgp doctor`. The CLI
accepts up to 64 MiB per diff, rollback preview, plan, apply, abort, rollback,
or status reply; `ConfirmConfigTransaction`, `GetLastSighupReload` and
`ListConfigHistory` retain the ordinary 4 MiB client decode limit.

`rbgp config diff` sends a unary request. The whole encoded request, including
the protobuf fields, must fit in 4 MiB. For a larger candidate use
`rbgp config plan`. Both `config plan` and `config apply` stream up to 384 MiB
of input in chunks of at most 1 MiB. This does not raise the 64 MiB limits
on the main config file read at startup or reload and on normalized TOML
written by a transaction.

The daemon spools the candidate beneath `<runtime_state_dir>/stream-plan-v1`;
a write failure names that folder and the operating-system cause. If the
runtime-state directory is unusable at startup and repaired later, the next
request retries preparation without restarting the daemon. The plan
receipt includes a single-use `plan_token` bound to the candidate digest,
length, and runtime snapshot. Supplying it with `--plan-token` skips the
automatic plan and applies only that exact reviewed candidate. A plan token
expires after 30 minutes, and a daemon restart forgets it. Apply then fails
before it changes anything and says `plan again`, as it does when the file or
the running config changed since the plan. Without a plan token,
`config apply` still requires `--expected-runtime-snapshot-token`; it first
streams a plan for the file as it is then and applies only a `COMMITTABLE`
result. `NOOP` and `REJECTED` return a non-mutating status without
calling Apply; the CLI prints that receipt and exits `0` for `NOOP` and `3` for
`REJECTED`. Older daemons are supported only when the streaming method is
explicitly `UNIMPLEMENTED`; Plan and automatically planned Apply then retry the
legacy unary RPC if the encoded request fits its four-MiB ceiling. An explicit
`--plan-token` fails closed when streamed Apply is unavailable because unary
Apply cannot honor the reviewed binding. Other streaming errors are terminal.

A plan compares configurations, not routes. To see which routes an export policy
would newly reject, use
[`rbgp policy compare`](rpol-language.md#comparing-a-candidate-with-the-installed-export-chain).
It takes a `.rpol` file, not the TOML candidate, and evaluates policy only.

For a safe deploy that should roll back unless explicitly confirmed, provide a
confirm handle and timeout on the same apply. The daemon applies the candidate
immediately, starts the timer, and rolls back when the timer expires unless the
same handle is confirmed:

```bash
rbgp config apply /tmp/new-config.toml \
  --plan-token 550e8400-e29b-41d4-a716-446655440000 \
  --expected-runtime-snapshot-token "$RUNTIME_SNAPSHOT_TOKEN" \
  --confirm-id deploy-20260605-1 \
  --confirm-timeout 120

rbgp config status
rbgp config confirm deploy-20260605-1
# or, to roll back immediately:
rbgp config abort deploy-20260605-1
```

Use at most 128 characters for a confirm handle. Include at least one
non-whitespace character and no control characters.
`--confirm-timeout` requires `--confirm-id`; the daemon default is
600 seconds and the maximum accepted timeout is 86400 seconds. The full window
starts after Apply commits, so a large candidate does not consume its own
confirmation time while it is still applying. Durable rollback authority is
published first; its stored deadline is derived at that pre-apply publication
and may already be past when a slow Apply returns, while `config status`
reports the live post-commit deadline. Boot recovery ignores the authority
deadline and reverts unconditionally.

The v3 commit-confirm journal caps the current accepted normalized config it
must retain as rollback authority at 384 MiB. If that prior exceeds the cap,
confirmed apply returns `FAILED_PRECONDITION` with the actual and limit byte
counts before publishing authority or mutating peer, persisted, or runtime
state. Apply without `--confirm-id`, or reduce the canonical config size.

A competing writer waits for the current change to finish. If a confirmed
transaction still awaits confirmation when the writer gets its turn, the
daemon refuses SIGHUP before reading the file (`rejected_no_effect`,
`transaction_pending`) and refuses other persisted config changes with
`FAILED_PRECONDITION`. The same restriction applies to `EnableNeighbor`,
but not `DisableNeighbor`. The fence clears only after the transaction is
terminal, including durable locator removal and parent-directory sync. If that
authority removal fails after a confirm or otherwise successful rollback, the
operation remains nonterminal and config mutations stay blocked; failure only
in the later exact metadata/raw cleanup or pending-directory `fsync` is
warning-only.

`rbgp config status` does not show a queued Apply. It reports `pending`
once the confirmed apply starts and again after it commits. Check the ID
and deadline before confirming:

- While the status says the transaction is applying, wait and check again.
  `rbgp --json config status` shows the confirm ID, zero `timeout_seconds`
  and `deadline_unix_seconds`, no committed sections and an empty runtime
  snapshot token.
- After commit, verify the change and confirm within `timeout_seconds`.
  The reported deadline assumes the wall clock hasn't stepped since commit.
  After the timer expires, `pending` can mean automatic rollback is waiting
  for the coordinator. Check status again for the outcome.

The terminal outcomes are `confirmed`, `aborted` and `auto_reverted` (the
timer expired and the daemon restored the pre-commit snapshot).
`auto_revert_failed` and `abort_failed` mean rollback did not finish.
The daemon may have restored the snapshot but failed to record removal of
the journal locator on disk. The transaction stays pending and blocks other
changes. Check `rbgp config status`. If it says recovery is required, neither
retrying nor confirming will work. Check the locator and boot result after
the supervisor restarts the daemon. Otherwise, retry the abort, confirm
the candidate or restart to boot-revert. After a failed abort the original
timer can still revert a pending candidate without a retry.
Session churn is not one of the causes: abort and
timer rollback restore the recorded pre-commit snapshot without checking a
runtime snapshot token, so peers flapping, dynamic peers arriving or expiring,
or an operator disabling a neighbor inside the window cannot make the rollback fail.
A dynamic peer connected at the address of a static neighbor that the rollback
puts back is disconnected, its routes go, and the static neighbor takes over,
disabled or drained if the operator had set that on the dynamic peer. Such a
disable also ends a restart countdown saved when the neighbor was deleted.
If the rollback replaces a disabled dynamic peer and then fails on another
neighbor, its router can reconnect enabled until the abort is retried or the
daemon restarts and boot-reverts; a successful retry puts the static neighbor
back disabled.
(Re-plan if the global RIB's update-group membership changes: that makes
a caller's Plan→Apply token stale. A VRF session flap alone does not.)
Losing Route Refresh inside the window does not block it either: the rollback
restores the prior import policy and applies it to the routes that the session
kept (`retain_pre_policy`), or asks the peer to resend them. This is decided
for each address family. An Established session is reset only if one of its
families needs a resend and the peer did not negotiate Route Refresh. `rbgp
config abort` and `rbgp config status` name each reset peer, and the rollback
logs a warning with them. A restore of policy, or of neighbors, groups and
policy together, that fails partway is not undone back to the candidate: the
daemon fences and exits 70, and the restart boot-reverts from the retained
journal (see the [settlement watchdog guide](../how-to/settlement-watchdog.md)).
Check the abort error and daemon log to tell a failed restore from a failure to clear the journal locator.
A confirmed apply that itself fails without proof of a terminal outcome (lost
persistence acknowledgement, post-persist finalization failure, or compound
rollback failure) likewise retains the journal and blocks all config mutations
until a restart boot-reverts.

An abort or timer rollback restores the `.rpol` policies that ran before the
transaction from memory and keeps the live datasets. It does not read their
files, so it also works if one was edited or deleted inside the window.
Confirm also leaves those edits on disk without loading them. Send SIGHUP
after the window to load them. A restart inside the window does need them: the boot
revert refuses to start if a policy or dataset file changed or is gone, until
you put back the earlier file.

The timer runs once. After `auto_revert_failed` the daemon does not retry on its
own. A common cause is a config file that somebody edited inside the window, or
a full disk: the new config keeps running and other config changes are refused.
Put the file back as the transaction wrote it, or free the disk, and run
`rbgp config abort ID`.

A neighbor the transaction deleted comes back from an abort or timer rollback
with the runtime state it had when it was deleted: a runtime
`rbgp neighbor <addr> disable` or `enable`, a graceful-shutdown drain, and a
max-prefix or session-crash latch. A disabled or latched neighbor starts no
session, and a running `max_prefix_restart_seconds` countdown goes on as if the
neighbor had not been deleted. While the neighbor is deleted, `enable` and
`disable` report that it does not exist, but `rbgp gshut --all` still sets or
clears its drain. Confirming the transaction discards this state, and so does a
restart: the boot revert starts the neighbor as the snapshot configures it, so
set `admin_down = true` on a neighbor that must stay down across a restart.

A dynamic range the transaction removed takes its disabled and latched peers
with it only when the transaction is final. Until then they stay listed and keep
their slots, and `enable` refuses them. After an abort or timer rollback they
are still disabled or latched. If a `max_prefix_restart_seconds` countdown ran
out meanwhile, the router can connect again right after the rollback.

A neighbor the transaction only changed keeps its runtime enable or disable. If
the change was to `admin_down` itself, the abort or timer rollback restores that
setting: a neighbor restored to `admin_down = true` is disabled, even if an
operator had enabled it, and one whose `admin_down` is taken back follows the
operator's latest explicit enable or disable: it is enabled unless that latest
command was a disable (before the transaction or since).

The timer rollback runs under the same runtime-config coordinator as every
other config mutation, so it waits for the current owner (a long apply, a
reload, or a runtime-config read) to finish. It never gives up that wait: the
status stays `pending`, and once the rollback is ten minutes past its deadline
the daemon logs a warning (repeated every ten minutes) and `rbgp config status`
says the automatic rollback is waiting for the coordinator, with the deadline it
missed. The rollback runs as soon as the owner releases and needs no operator
action; a confirm or abort issued meanwhile queues behind it for the same owner
and may time out with "coordinator busy".

Commit-confirmed also survives a daemon restart or crash inside the confirm
window. Before the candidate commits, the v3 writer publishes three objects in
order: the exact accepted normalized TOML at
`<runtime_state_dir>/commit-confirm-v3-prior.toml`, provenance and fixed-file
identity metadata at
`<runtime_state_dir>/commit-confirm-v3-metadata.json`, then the sole pending
boot authority at
`<absolute lexical config path>.commit-confirm-locator.json`. The
state directory and the directory of the config file (and of its target, if the
path is a symbolic link) must belong to the daemon's user and not be group- or
world-writable. Each object uses
write-temp + `fsync` + rename + parent-directory `fsync`; raw prior durability
precedes metadata durability, and both precede the locator. A publication
failure refuses the confirmed apply before candidate persistence unless the
locator rename may already be durable, in which case mutations stay fenced
until restart.

Startup checks the config-adjacent locator before opening or parsing candidate
contents. It may inspect launch-target metadata while pinning and binding the
authority. If the locator is present, the daemon verifies it, the complete
metadata and raw prior, config-target binding, retained TOML, external sources,
file identity, and digests,
then directly adopts that accepted snapshot for boot restore. The revert is
unconditional, regardless of how much confirm time remained, because the
operator's confirming session died with the old process (the NETCONF RFC 6241
§8.4 rule: session loss cancels a confirmed commit). The unconfirmed candidate
is saved once as `<recorded-target>.unconfirmed-<id>`, where `<id>` is 16 hex
digits derived from that transaction's pending metadata. Each reverted
transaction therefore keeps its own copy. The loud boot banner names the
transaction and the `.unconfirmed-<id>` suffix, and redacts locator-carried
paths and digests. A damaged,
unsafe, oversized, or
mismatched locator, metadata, or raw prior refuses boot before candidate
contents are opened and before candidate or backup mutation.

One case does not restore the raw prior. If the accepted config no longer
validates, for example because a file that it names is gone, or if that check
does not finish in time, an abort or timeout writes the running config instead
and drops the edits that waited for a restart. The daemon records the SHA-256
of that config in the metadata first. If it stops before the undo ends, the
next start uses the config file only if it has that digest. Its policy and
dataset files must still match the journal, as for the raw prior: if one changed
or is gone, the daemon refuses to start until you put back the earlier file. The
error names the first file that differs, or says that the list of files differs.
With the earlier files in place, it leaves the config file in place, saves no candidate, and says so in the boot
banner. A config file with another digest is not used, and the raw prior is
restored as above.

An older release does not read metadata with this digest. While the locator
exists, the older release refuses to start: start this release again so that it
finishes the undo. If the daemon stopped between the removal of the locator and
the cleanup, the metadata can remain without a locator. The older release then
starts but refuses every confirmed apply, and starting this release does not
remove the file. With the daemon stopped and no locator present, delete
`commit-confirm-v3-prior.toml` and `commit-confirm-v3-metadata.json` from
`runtime_state_dir` before a downgrade.

Abort, timeout, and boot restore durably restore the verified prior config
while all three objects remain. They then unlink the locator and `fsync` its
parent; only that durable locator absence is terminal. Confirm performs no
restore and starts by unlinking and syncing the locator. Exact metadata
removal, raw-prior removal, and pending-directory `fsync` follow all terminal
paths; failure there is a warning and locator-free residue cannot re-arm the
transaction. A later confirmed apply removes residue at those two fixed v3
names before it writes its own journal. A pair must match: the metadata must
name the raw prior by length, digest, device, and inode. A raw prior without
metadata is removed if it is a regular file with mode `0600` that the daemon
owns; its content is not read, so the policy files it lists may be gone. If a
check fails, the apply is refused and the files stay.

Production reads and writes v3 only. Retired authority makes v0.65.0 and every
later release refuse boot untouched. Finish before upgrading past v0.64.0,
recover with rustbgpd v0.64.0, or delete only after proving it
terminal/intended. Never delete a live v3 locator.

Boot revert creates a hard link to the unconfirmed candidate at
`<config>.unconfirmed-<id>` and syncs the directory before removing the
original name. If that sync fails, both names stay in place. Fix the storage
error and restart: the daemon recognizes its own link, retries the sync and
continues the revert. If a different file holds
that name, boot is refused with the candidate, the file and the pending
authority untouched. The daemon never deletes these copies: remove each one
once you have recovered what you need from it. That needs the config file and its directory to be
on a filesystem that supports hard links — every local filesystem does. On a
filesystem without hard-link support (some FUSE mounts, certain NFS setups),
the save-aside fails and the daemon **refuses to boot** with the journal left
intact, rather than risk an unsafe revert. Keep the config and
`runtime_state_dir` on a local filesystem (the default); this mainly matters
for containerized deployments that bind-mount the config from an exotic
backend.

The lexical config, metadata, and raw-prior paths are resolved to absolute
identities. A writer or present pending object requires daemon-owned real
parents that are not group- or world-writable. Locator absence carries no
authority and therefore does not impose that storage policy on an ordinary
launch path; confirmed writes remain unavailable until the config directory is
private, writable, and daemon-owned. Locator, metadata, raw-prior, and staging
files must be regular files owned by the daemon UID with mode `0600`; symlinks
and special files fail closed. Keep writable state private and on local
storage.

### The transactional quartet: check, compare, commit confirmed, rollback

Run `rbgp config history` to undo a committed change. **Do not assume
row 1 is the previous running config.** Row 0 is the newest retained row,
not necessarily what is running. History can miss writes or contain duplicates.

1. Find the intended pre-change snapshot by time, principal and hash.
   Choose a `recorded` row with index `N` above zero (`rollback_eligible`
   in JSON). If none matches, use your saved deployment copy instead.
2. Run `rbgp config diff --history N`. Check that the preview reverses
   only the intended changes. If another write intervenes, list and preview again.
3. Run `rbgp config rollback N` only if the preview is committable.
   A rollback restores a whole config, not just the last policy edit.

For operators coming from Junos, the four verbs map directly:

| Junos | rustbgpd |
|-------|----------|
| `commit check` | `rbgp config plan` (or `rustbgpd --check` offline) |
| `show \| compare` | `rbgp config diff` (with reload-impact annotations) |
| `commit confirmed` | [Plan, then apply with the snapshot token and a confirmation timer](../../crates/cli/README.md#config-transactions) |
| `rollback N` | `rbgp config rollback N` |

The daemon retains a bounded, best-effort history of up to 20 recognized rows
under `<runtime_state_dir>/config-history/`. Payload rows (v2/v4) and
metadata-only rows (v3/v5) share that count and sequence. If the newest
verified payload has the same TOML and manifest, the daemon keeps that row
and its original attribution. Unreadable and duplicate rows count; retired
TOML is ignored and retained. Transactions and gRPC CRUD record after writes. Boot and
successful SIGHUP reload also record the canonical validated snapshot on a
best-effort basis; SIGHUP does not rewrite the operator's file. History
survives restarts.

For a rollback that itself reverts unless confirmed, **instead of** the
plain rollback in step 3 run
`rbgp config rollback N --confirm-id undo-1 --confirm-timeout 120`.
Verify the result, then keep it with `rbgp config confirm undo-1`.

`principal` names the authenticated caller of an apply (including streamed
apply and gNMI Set), manual rollback or abort. Everyone with `sensitive_read`
access can see the label even after that principal leaves the configuration.
Boot, SIGHUP, timeout rollback and boot revert show `none (local or automatic)`
(JSON `""`), never the original committer. `unknown` (JSON `null`) means
unavailable: an older daemon or row, an unreadable row, or a label over
4 KiB. The daemon warns and omits oversized labels
rather than truncating them. Use the `grpc_authz` log for individual calls,
including requests that did not produce a new snapshot.
A boot row records what the daemon loaded, not who wrote the file. If a
transaction published the config but its history write failed, a new row
at the next boot shows `none (local or automatic)`.

At boot, history directory ownership and private permissions are checked before
gRPC starts serving. Recording then runs on the blocking pool, so a slow history
`fsync` does not delay the gRPC bind. Persisted config mutations and SIGHUP wait
for that recording attempt to finish under the shared config coordinator.
The blocking job retains admission ownership even if its async waiter is
canceled. History failures still warn and release admission; history is
best-effort, and the config file remains authoritative.
When the config and history share a slow disk, a single apply can wait
for several writes and syncs in sequence while health checks still pass.

During this interval, history readers can see the previous retained rows, an
empty history, or a complete newly renamed row whose final directory sync has
not finished. Staging files are never history rows. A crash may lose the new
row; startup still loads the config file and any pending commit-confirm
authority, then attempts to record that accepted snapshot again. History index
0 is not a promise that boot recording is durable or that mutations are ready.

`config diff --history N` previews a retained rollback without changing runtime,
persisted config, history, or confirmed-commit state. Choose either a candidate
file or `--history`, with an index of 1 or higher. The preview uses the rollback
source-provenance checks; retained secrets are never exported. A rollback that
would commit prints the redacted diff with its reload impact; a noop or rejected
one prints the plan receipt. JSON always carries the plan receipt, as `config
plan` does. Missing, unreadable, metadata-only, or source-mismatched
rows fail with a nonzero exit status.

The preview describes the state observed while planning. It does not reserve
the numeric history index or authorize a later rollback; new history rows can
shift indexes, and rollback checks the selected row again. If a config mutation
is in progress when the planner receives the preview, it returns `UNAVAILABLE`;
retry after the mutation settles. The dedicated
`PreviewConfigRollback` RPC is outside the v1 contract and available at
`sensitive_read` tier. Older daemons return `UNIMPLEMENTED`; the CLI reports an
error without calling a mutation RPC.

`config history` lists index, timestamp, normalized-TOML content hash,
provenance status, and—when recorded—a config-source hash over that TOML digest
plus the canonical accepted rpol/dataset source roster. It also shows a one-line
summary per entry, never config document contents. The listing also exposes
normalized byte count and a metadata-only reason. Valid payloads are `recorded`;
corrupt or duplicate-sequence rows are `unreadable` with both digests withheld.
Accepted normalized TOML strictly above 10 MiB produces a `metadata_only`
row, explicitly marked metadata-only and rollback-ineligible in human output
and with `rollback_eligible: false` in JSON. Exactly 10 MiB still qualifies for
a payload. The serialized source manifest must fit in 16 MiB and the entire
JSON row, including that manifest and the escaped TOML, in 32 MiB. Exceeding
either limit fails history recording; it does not produce a metadata row.
A metadata row contains hashes, byte count, recording identity and a redacted summary;
it never retains normalized TOML or the external-source roster. It is capped
at 64 KiB, with a 4 KiB summary limit. Only an identical verified newest metadata
row deduplicates a new metadata record, comparing both hashes and byte count.
An intervening payload or unreadable row prevents that deduplication. New large rows
can evict old rollback-capable rows; successful eviction counts appear in the
daemon log. Recording failure warns and leaves the accepted config authoritative.
A directory containing over twenty recognized finals fails listing before any
payload decode; a subsequent successful writer can repair the old roster.

For a payload row, the external-source manifest must fit in 16 MiB, with at
most 4,096 `.rpol` compilation units and 65,536 datasets. Count top-level
`policy.rpol_files` entries, not policy definitions. For example, two files
per member plus one shared file use 4,001 units at 2,000 members. Exceeding
a manifest limit prevents recording that payload, even if the config loads.
Check the log and `config history` before relying on a rollback index.
A confirmed apply needs the **prior** configuration's manifest for recovery,
even if history retained only metadata. Keep that manifest within the same
limits before using confirmed apply.

Metadata-only rows always refuse rollback before payload or external-source
access, planning, confirmed-commit authority, or mutation. Their hashes cannot
restore omitted bytes from live files or commit-confirm cleanup residue. Keep
an independent deployment copy of large configurations and their source data.

Index 0 means the newest config-history row, not
necessarily the running or currently persisted config. It is never a rollback
target. In `config history --json`, `rollback_eligible` is true only for
`recorded` rows with index 1 or higher. `config rollback N` still
accepts a payload only when one load reproduces TOML/manifest/source digests;
unreadable/mismatched rows fail closed before mutation. An eligible
row is routed through the **same transaction path as
`config apply`**: the same plan classification, the same reload-impact and
update-group annotations, and the same receipts and exit codes. Confirmed rollback
remains subject to that planner: a full-snapshot rollback with external policy
inputs is admitted only when the verified history row's `.rpol`/dataset identity is
byte-identical to the currently accepted one, and an unchanged-external-input
pure-`[[fib_tables]]` rollback can carry the provenance-verified history
row's exact accepted prior snapshot through v3 authority. Rolling back across
an external-content change stays rejected — reload the sources first.
There is no second apply engine —
a rollback whose entry contains sections the transaction executor cannot
commit live (for example restart-required `[global]` fields) is rejected
without mutation, exactly like an apply of that file would be. Rolling back
past the retained history fails cleanly, naming how many entries exist.

Each retained row includes the normalized-TOML digest. Payload rows also hash the
canonical accepted `.rpol` and dataset source roster, lengths, and content
digests, but do not archive those external bytes. Rollback performs one
detached load and requires the live sources to reproduce that identity exactly.
Keep the operator-authored TOML, `.rpol` graph, and datasets under version control or
another coordinated deployment system.

With `.rpol` or `[policy.datasets]` files declared, native config
plan/apply/rollback (commit-confirm included) work as long as the external
sources on disk are byte-identical to the accepted ones: the planner captures
every declared external file at plan and apply time and compares its identity
(canonical path, length, content digest — ADR-0130) against the accepted
snapshot before admitting any full-candidate change. Any drift — an edited
dataset, a touched `.rpol` module, even a comment-only rewrite — rejects the
transaction without mutation, and a missing or unreadable file fails the
candidate load. An abort or timer rollback of a confirmed transaction does not
read these files. Changed external content still deploys the old way: update the
TOML and external inputs together and send SIGHUP. gNMI Set is stricter — it
never verifies external inputs, so a gNMI full-candidate change is rejected
whenever they are present, even unchanged. A candidate without a config change
still returns `NOOP`, with one exception: a direct `ApplyConfigTransaction` call
with a `confirm_id` gets `FAILED_PRECONDITION` if a policy or dataset file is not
the accepted one. `rbgp config apply` plans first, so after an edit of such a
file it still prints `noop`. A transaction that changes only `[[fib_tables]]`
stages only the FIB table set, so it commits even if a dataset has other
contents than the accepted one. With `--confirm-id` it needs the accepted files like every other
transaction, because a restart in the confirm window checks them. The plan does
not know about the confirmation, so it can still say `committable`; the apply
is then refused before it changes anything.

For a static-neighbor edit, change the neighbor in the candidate file (for
example `hold_time`, `max_prefixes`, or ORF receive), run
`config plan`, then apply with the returned token. Changing only a neighbor's
own import or export chain keeps its session; combining that chain edit with a
session-changing field such as `hold_time` on the same neighbor resets it. The
text of a refused plan names the neighbors and their changed fields. The
transaction stages the candidate on disk first, so a config directory the daemon
cannot write refuses the change before the peer is touched. It then rebuilds
that peer, which resets its session, unless it can apply
[the changed fields in place](reload-matrix.md#neighbor-fields-that-keep-the-session),
and rolls back if apply or publication fails.

The live API returns redacted text / JSON diff buckets and never exports the
daemon's full config snapshot. Transaction apply is intentionally narrower than
SIGHUP. Edits of static `[[neighbors]]`, peer groups, named policies, neighbor
sets, global chains and [`[[networks]]`](reload-matrix.md#networks)
[can go together](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction).
These families need a transaction of their own (`[[fib_tables]]`,
`[[dynamic_neighbors]]`, the [SRv6 VPN edge](reload-matrix.md#srv6-vpn-edge),
and [adding profiles or editing or removing unused BFD profiles](reload-matrix.md#bfd_profiles)).
Policy, neighbor-set, peer-group and global-chain edits that only move the
resolved import/export policy chains of existing static neighbors or accepted
dynamic peers reach the live sessions without a reset. The daemon puts the old
chains back if apply or persistence fails. `[policy.explain]` and
`[policy.reject_retention]` can go alone or with any family except
`[[fib_tables]]` and `[[bfd_profiles]]`. Each neighbor uses them from its
next session, so reset a neighbor to use them now. `[bmp]` can go alone or with
[one kind of neighbor, group or policy change](reload-matrix.md#neighbors-groups-and-policy-in-one-transaction).
`[[networks]]` can go alone or with the same
families as `[policy.explain]`, and applies at once.

One confirmation covers the whole transaction. Peers can exchange routes before the
daemon publishes the file or you confirm. Even if the daemon rolls back the
change, other routers may already have selected or advertised those routes.

Because import-chain changes are re-evaluated with Route Refresh, every impacted
Established peer must have negotiated Route Refresh, or keep all its routes
under [`retain_pre_policy`](configuration.md#keep-pre-policy-routes-retain_pre_policy), or
the transaction is rejected without committing the candidate.
Peer-group/session reshape transactions can also rebuild affected sessions
(for example, a peer-group `hold_time` edit inherited by existing members):
static neighbors are reconfigured in place with captured prior peer configs and
rollback, and live dynamic sessions covered by an affected
`[[dynamic_neighbors]]` range are gracefully reset after persist so they
re-accept under the committed config on reconnect (ADR-0086). Until a
transaction is published, the daemon drops connections that would create a new
dynamic peer; the peer connects again later. Other combinations of
families, dynamic-range peer-group reassignments and unsupported sections are
rejected without mutation.
Output is grouped into two actionable sections plus a per-neighbor
effective-impact view:

- **Reload-applied changes** — `[[neighbors]]` deltas, neighbor sets,
  named policies, peer groups, global / per-neighbor policy chains, and
  `[[networks]]`, and the hot-applied `[global]` flags
  `honor_graceful_shutdown` and control-plane-only `honor_blackhole`. SIGHUP
  reconciles all of these.
  `[policy.explain]` and `[policy.reject_retention]` are listed here too, and
  apply at each neighbor's next session.
- **Restart-required changes** — `[global]` ASN/router-id/cluster-id,
  `[global.telemetry.grpc_*]` listener config (including TLS / mTLS),
  `[rpki]`, `[bmp]`, `[mrt]`, unsupported EVPN shapes, and
  `apply_bum_enforcement`. Supported EVPN edits are shape-aware and appear
  under Reload-applied, except the first L2VNI, the first `advertise_svi_mac`,
  or the first IP-VRF.
- **Effectively impacted neighbors (via inheritance)** — every
  neighbor whose resolved import / export chain would move at reload,
  with the upstream change(s) responsible (peer-group / policy /
  neighbor-set / global chain). The JSON form carries `kind` as
  `"policy_chain"` for pure live-policy impact or `"session_reshape"`
  when inherited peer-group/session state changes.
  Catches transitive references: a
  policy definition edit picked up via the global `import_chain`
  (chain list itself unchanged) or via a peer-group's chain
  (peer-group record unchanged) still flags every affected member.
  Direct `.rpol` term edits also append reasons such as
  `import rpol policy "customer-in(200)" term "customer-routes" changed`
  for static neighbors and dynamic ranges, in both text and JSON output.
  These name changed compiled terms when policy calls, ordered term names,
  defaults, and shared match tables still align. Compiler-generated `.1` /
  `.2` term suffixes are preserved. Changed sets, call arguments, term order,
  or other ambiguous structural edits retain the broader reasons; this is
  structural attribution, not a proof of changed route outcomes.

If SIGHUP would reject the candidate, the output lists no reload-applied
changes: it names the reason and ends with `Plan: the reload is rejected and
applies nothing`, followed by ` · daemon restart required for some changes`
when the candidate also changes restart-required settings.

Exit codes: `rustbgpd --diff` returns 0 = no actionable changes,
1 = actionable changes found, 2 = error (bad config, missing file).
`rbgp config diff <candidate>` follows the same `diff`(1) convention:
0 = no changes, 1 = changes present, 2 = error.
`rbgp config diff --history N` uses 0 = noop, 1 = committable, 2 = error,
3 = rejected. `rbgp config plan` keeps terraform-style codes: 0 = noop,
2 = committable, 3 = rejected, 1 = error.
`rbgp config apply` and `rbgp config rollback` use 0 = committed or noop,
3 = rejected, 1 = error. A rejected transaction still prints its full receipt,
including `--json` output, and changes nothing; the `status` field tells a
noop from a commit.

`rbgp config diff <candidate>` exits 1 for changed dataset entries even
when the paths and TOML match. For example, `dataset "customers"
("/etc/rustbgpd/customers.list"): 2 added, 1 removed` compares the file
with the dataset in use, not with a previous file on disk. A missing or
invalid dataset is an error (exit 2). The diff names changed `.rpol` files
and marks token, certificate and key file contents as `not compared`.
`.rpol` definitions are local to a file unless imported, so a configured
`.rpol` file whose module graph defines no named policy and that is imported
by no other file has no effect on routing and a content-only edit to it is
not compared.

## When config changes overlap

The daemon takes one config writer at a time. Sending SIGHUP does not reserve
a turn or save a copy of the file. An editor does not take the daemon's lock.

- **Reload and API write.** After a reload, a targeted change such as
  `dynamic-neighbor add` updates the file the daemon accepted, including
  [edits waiting for restart](#runtime-changes-rewrite-the-config-file).
  In the other order, the reload reads the file the API wrote unless someone
  has replaced it since. A saved but unadopted TOML edit blocks a new write.
- **Plan and apply.** A plan reserves nothing. If a reload or API write
  changes the normalized running TOML or an accepted restart-only edit, the
  old snapshot token fails with `FAILED_PRECONDITION`. Review the new diff
  and plan again. An apply replaces the document, not just the fields you
  meant to change.
- **Pending confirmation.** Wait for `rbgp config status` to show how the
  transaction ended, then retry a refused reload. Do not edit the main file
  during the window: the [file check](#runtime-changes-rewrite-the-config-file)
  can block even an abort or timeout rollback. Save your edit elsewhere,
  restore the exact file the apply wrote and retry the abort.
- **Dataset refresh.** SIGHUP reads the datasets with the TOML, even when
  only a dataset changed. A targeted write does not pick up new entries.
  It keeps the last accepted dataset until the next successful refresh.
  The snapshot token does not cover dataset bytes. A confirmed apply checks
  them separately, even when `config diff` shows no entry changes. Reload
  first and review the plan again.

`rbgp config history` records accepted documents and their sources, not
attempts. A dataset refresh can change `source_sha256` without changing
`sha256`. `config status` tracks confirmed transactions only. Use
`config last-reload` for the reload outcome and `config diff FILE` for what
still differs from the running configuration. A clean diff does not prove a
reload ran.

## Configuration reload (SIGHUP)

```bash
sudo rbgp reload               # signal, wait, print the receipt; exit status is the outcome
sudo systemctl reload rustbgpd # or: kill -HUP $(pidof rustbgpd); returns at once
```

`systemctl reload` and `kill -HUP` return as soon as the signal is sent, so
they cannot report whether the new config applied. `rbgp reload` sends SIGHUP
to the daemon behind its local Unix socket, waits for a reload attempt to
settle, prints the same receipt as
`rbgp config last-reload` (`--json` for automation), and exits 0 for
`complete` (including no changes), 2 for `known_partial`, 3 for
`rejected_no_effect` or `task_failed`, and 1 when it cannot signal the
daemon, sees the daemon restart while it waits, or reaches `--timeout` (600
seconds by default, bounding the whole command from connecting on; the error
says whether SIGHUP was sent) first. It needs the local
socket and permission to signal the daemon's process (its user or root).
It refuses to signal a process it cannot identify. On Linux it uses a pidfd
to guard against PID reuse. If `pidfd_open` returns `ENOSYS` or `EPERM`,
or on non-Linux hosts, it sends SIGHUP by PID after checking the process
identity, leaving a short PID-reuse window. Against a TCP endpoint it refuses and points to
`rbgp config last-reload`. The command takes a
`CLOCK_MONOTONIC` timestamp just before signaling and accepts the first
receipt it sees with a start time at or after that timestamp. Another
sender can start that reload. A [pending confirmation](#when-config-changes-overlap)
can stop it before it reads the file. A CLI timeout after signaling does
not cancel a reload waiting behind another writer.

If the daemon stays up but refuses the receipt RPC after signaling,
`rbgp reload` exits 1 and reports `SIGHUP was sent` with the RPC error.
For example, the reload can replace the very token the command used to
connect. Check `rbgp --token-file NEW config last-reload` before signaling
again. If you start the command with a token the daemon does not yet
accept, the first read fails and the command sends no signal.

One reload runs at a time. All SIGHUP notifications the daemon receives
during a reload request a single follow-up. Several signals can arrive as
one notification. When the running reload settles, whatever its outcome, one
follow-up reload tries the file again, so it can pick up a later edit or
a correction to a rejected candidate. Signals already queued
when a reload starts are served by that reload and do not schedule another.
Coordinated shutdown takes precedence: it discards a pending follow-up instead
of starting it and logs a warning. A SIGHUP sent during startup, before the
reload handler is installed, is held rather than terminating the daemon, and
runs one reload once startup reaches the signal loop.

What happens:

1. The daemon re-reads the TOML config file and its `.rpol` and dataset
   files from disk, pins restart-required fields to the live values, and
   classifies the candidate before any credential, listener, session, or
   catalog effect. A live edit that conflicts with a pinned field refuses the
   reload: make both changes with a restart. `rustbgpd --diff` and
   `rbgp config diff` print the route for changes visible to the config diff
   as `SIGHUP reload route`. The live diff includes dataset contents;
   `rustbgpd --diff` checks only their bindings. SIGHUP reads the files
   again and checks for load errors before applying changes.
2. **Generation route** — a candidate whose reload-applied changes are
   static or interface-only `[[neighbors]]`, `[peer_groups]`, BFD profile
   definitions or member attachments, inline policy definitions,
   neighbor sets, global chains, conditional-advertisement definitions and
   neighbor attachments, changed `.rpol` content (imports included),
   dataset contents, dataset bindings (added, removed, or re-mapped
   `[policy.datasets]` entries), or outbound
   prefix maxima settles as one owned runtime generation. The daemon resolves
   the complete candidate once and
   derives one action per static neighbor — unchanged, hot update in place,
   replace (one delete/re-add with the final policies), add, or remove —
   while the peer manager resolves every live peer's final chains against
   the same candidate and applies the changed ones through the
   rollback-capable policy snapshot. A group reshape plus an explicit edit
   of one member therefore rebuilds that session exactly once; policy-only
   and bystander sessions keep their identity. Removed definitions are
   simply absent from the adopted candidate. The prior config, compiled
   `.rpol` registry, resolved chains, dataset snapshots and loader errors,
   and captured session configs are retained through the operation: a later
   failure restores them from memory, the reload reports a clean rejection,
   the candidate file stays on
   disk for correction, and an identical retry re-derives the same plan.
   Dataset contents normally move in place through the live handles; when a
   session that reads them also changes its own policy, conditional
   advertisements or export settings, they arrive with the reinstalled chains
   instead ([reload matrix](reload-matrix.md#sighup-reload-routes)). An added or
   removed binding rides in the candidate config, so a route-server member
   join or leave with its own datasets applies on SIGHUP and a late failure
   restores the prior binding set with the prior config. A newly declared
   dataset must load cleanly or the candidate is rejected at load.
   `[policy.explain]` is carried with such a candidate; an explain-only change
   stays sequential.
3. **Sequential route** — a candidate with no generation-class change
   (`[[dynamic_neighbors]]` apart from an existing range's `bfd`, EVPN
   runtime tables, `[[fib_tables]]`, the honor
   knobs, TCP-AO rotation, listener MD5/GTSM inventory, explain-only,
   `[gnmi_dialout]`) runs the existing
   per-subsystem steps. A generation-class change combined with a TCP-AO
   rotation or an in-place listener MD5/GTSM edit also stays on this path
   when dataset contents, dataset bindings, and BFD profiles and attachments
   are unchanged and no change in step 4 is present.
   An in-place edit changes the password or GTSM setting of a neighbor that
   stays configured, or of a
   dynamic range. The daemon logs that the change runs without generation
   compensation, because the rotation is its own ordered protocol and the
   session reshape primitive refuses authentication changes. A static
   neighbor joining or leaving with its own `md5_password` or
   `ttl_security` takes the generation route. Its listener entry is
   installed before the session is added, withdrawn after the session is
   removed, and restored with the prior generation if the reload fails.
4. **Rejected changes** — dataset content/binding or BFD profile or attachment
   changes combined with TCP-AO rotation or an in-place listener MD5/GTSM edit
   reject before any effect. A generation-class or dataset change combined with
   `[[dynamic_neighbors]]` edits other than a range's `bfd` alone,
   EVPN runtime tables, `[[fib_tables]]`, or
   `honor_graceful_shutdown` / `honor_blackhole` also rejects: those families
   do not retain and restore priors. A sequential-route candidate (for
   example a TCP-AO rotation or listener MD5/GTSM edit) is also rejected
   when its peer-group edit adds or changes a config-file-only group field
   such as `role`, `strict_role`, `prefix_orf_receive`,
   `disable_ipv4_unicast` or `link_local_next_hop`, or when it changes a
   conditional-advertisement definition or attachment; the reason names the
   group and field or the definition or neighbor. It is also rejected when it
   adds, removes or edits an interface-only neighbor, directly or through its
   peer group, when it edits `[policy.route_flap_dampening]`, or when it
   changes both policy (definitions, inline rules or chain attachments) and
   export settings (for example `remove_private_as`, `local_ipv6_nexthop`,
   `route_server_client`, `families` or `add_path`) on any group or neighbor,
   even on different peers. It is also rejected when an import policy change
   comes together with a change of an inbound prefix limit or
   `max_prefix_action`, even on a different peer, or of
   `discard_path_attributes`, `accept_origin_validation_state`,
   `next_hop_ownership` or `allow_own_as` on a neighbor whose import policy changes in an earlier
   reload step. One neighbor record, or one peer-group definition, that changes
   its own import policy together with one of these settings is accepted.
   In these policy cases reload the authentication change first, then the rest
   together.
   See the
   [reload matrix](reload-matrix.md#sighup-reload-routes). Apply
   independently reloadable families in separate reloads.
5. **Automatic Route Refresh on import-policy hot-apply** — when a
   peer's effective import chain changes (whether triggered by a
   SIGHUP reload or a gRPC mutation), the peer manager requests a
   replay from Established peers. A missed state query alone no longer
   skips that request during an edit or rollback. Reloads that require
   a confirmed state still stop if they cannot obtain one. A successful
   request means the session accepted it, not that the peer has finished
   replaying its routes. A session that keeps all its routes under
   [`retain_pre_policy`](configuration.md#keep-pre-policy-routes-retain_pre_policy)
   accepts the request by re-evaluating those, and the peer is not asked.

   A session that missed its state query has 500 ms to accept the request,
   then one retry from two seconds of retry time that all peers of the
   operation share. Readiness is served during the wait. If the session has
   ended, the change stands and the refresh stays owed. If a live session
   never answers, a policy edit fails and is rolled back. A rollback gives
   the remaining peers their prior policy back before it reports such a
   failure. A rollback or an in-place neighbor update that ends this way is
   `known_divergence`, because routes accepted under the other policy may
   remain, and takes the
   [recovery fence](../how-to/settlement-watchdog.md#the-fence-reasons).
   An honor-knob change names the peer in its partial receipt instead.

Outside configuration transactions, a pending neighbor inventory or detail
snapshot allows a bounded batch of policy-statistics reads to proceed while
session-state replies are outstanding. Additional neighbor snapshots wait their
turn; peer mutations wait for the active snapshot to complete or be canceled.
The existing request deadlines still apply under sustained read load.

During a forward generation's export-destination prestaging, neighbor inventory
and policy-statistics reads can inspect the installed generation while the RIB
prepares the candidate destination. These reads retain their existing deadlines.
Once session policy application starts, operator reads wait for that
per-session step to finish; while the daemon then awaits the batched RIB
transition for the cohort, they are served again: the peer manager answers
session snapshots and import-statistics collections (each cohort session
already runs its new chains, so a per-session row may show either generation,
exactly as during prestaging), and the RIB answers general queries between its
pre-commit transition polls from the pre-commit state. Reads that arrive during
the RIB's short commit batches wait for the commit, which remains the single
switch point; a route listing started before the commit cannot be continued
across it. Forward API policy transactions and their policy-only
publication-failure compensation use these same admission points.
`TestPolicy` and `ComparePolicy` also use the operator lane for their live peer
context; their route pages retain their version fence, without a shared
generation pin across peer context and routes. `ComparePolicy` reads the
installed export chain in one RIB query before its first page, so a chain
installed after the walk starts is not its baseline. An import comparison asks
the peer manager only for the session to read. The chain, the peer context and
every page then come from that session, and a change to its routes or
validation data ends the walk with `ABORTED`.

When a reload's export-policy transition is rejected and rolled back, the peer
manager serves session snapshots, import-statistics collections,
and dataset status while it awaits enqueue or completion of the batched RIB
restore. These are live reads: a failed session restore can leave different
sessions on different policies, and peer-manager and RIB reads do not share
a generation pin.

The [operator-read design](../adr/0132-operator-read-path.md) also serves
bounded batches between completed serial steps. Individual session
acknowledgements remain fenced until corresponding manager bookkeeping is
complete. SIGHUP compensation remains fenced after an earlier ambiguous
restoration, such as
session knobs restored before a failed RIB refresh leaves manager metadata
unchanged. Successful earlier steps permit live reads during later policy and
dataset restoration; compensation alone does not imply a full fence. During
API publication compensation, chains restore before staged configuration;
reads report the current values of each source. Honor-only SIGHUP changes to
`honor_graceful_shutdown` and `honor_blackhole` use the same admission after
each acknowledged import-chain update, and answer one waiting read after each
neighbor whose update failed. Candidate classification keeps those
setters outside policy/dataset generation unwind; hot-knob restoration keeps
its existing fences. Desired configuration publication and ordinary mutations
retain their command ordering.

Forward RFC 8212 preflight, cohort selection, post-application state probes
and their clean-state retries, retained-route proofs and per-peer RIB export
replacement admit bounded reads. Dataset settlement inherits its owner's admission through
capacity and reply waits. Legacy dataset refresh retains its absolute
five-second reply deadline; generation settlement retains its existing reply
budget that excludes read servicing.

For synchronous RIB policy replacement and export-only dataset reevaluation,
the daemon captures numeric export statistics and neighbor RIB summaries once
before mutation. Bounded checkpoints serve those frozen values while ordinary
RIB queries and mutations stay fenced. The RIB uses one outer executor
handoff on the daemon's multi-thread runtime so independent RPC tasks can
consume their replies. This is a temporary observation, not an atomic fleet
snapshot or persistent cache. Capture cost and session collection can still
exhaust a read deadline.

The shared RIB backlog drain processes one existing route chunk or primary
update, serves bounded reads where the transaction permits, then yields.
Timer, destination-prestage and deferred-registration callers preserve
route-before-EoR ordering while allowing reads between units. This removes
a full-backlog drain fence; individual unit cost and sustained input can
still delay a response or destination preparation. During a policy reload,
the RIB yields after each page of a new export table but can use the rest
of its 20 ms slice for more pages before taking the next queued UPDATE.
If a timer or read interrupts the table comparison or export checks,
the RIB serves it and resumes those checks with the time left in the slice.
While a prepared export-policy destination has no members, churn updates
its table and reconciliation journal without building an unused shared
wire payload.
The later transition derives its announcements from that current table.

gNMI neighbor snapshots use the same live operator lane on listeners and
dial-out, retaining their two-second budget and snapshot failure behavior.
Periodic BMP sampling overlaps its independent session and RIB input waits;
each retains its 100 ms bound, including RIB admission and reply. Missing
inputs are omitted and output remains nonblocking, with existing drop counts.

Readiness retains its live actor checks and existing transaction seams.
Operator deadlines and complete-result requirements remain unchanged.
A queued peer departure, Route Refresh or End-of-RIB can split a prepared
grouped export-policy change once. This applies to SIGHUP, gRPC policy edits,
policy-only peer-group edits and config transactions, including
`rbgp config rollback N`. Reads between commits can see clients on different
policies. Restoring prior policies after a failed, aborted or unconfirmed
change does not pause for these events.
If the remaining clients can no longer move together, or their preparation
times out, the daemon applies their policies through the ordinary batched
path. It does not repeat the first part. If that fallback fails or the RIB
does not acknowledge the second commit, the daemon restores the whole
group's prior policies or enters recovery if it cannot confirm the restore.
The [paired native rollback receipt](../perf/artifacts/rib-summary-rollback-2026-09-12/README.md)
records successful baseline and candidate reads, including candidate calls
inside restore. It does not establish a baseline deadline failure. For
release-level operating evidence, see the [flagship soak receipts](../soaks/README.md#historical-receipts).

The serial work still scales with fleet size: 1,000 individual 100 ms state
probes have a theoretical 100-second ceiling, and 1,000 individual 500 ms
hot-apply acknowledgements have a 500-second ceiling per changed direction,
before outer ownership limits. These are component bounds, not measured
healthy-fleet timings; read service between completed steps avoids one
uninterrupted fleet-sized fence.

For a dataset content generation, every file must load successfully before
publication. The daemon retains prior snapshots and loader errors, reserves
generation numbers for both publication and compensation, settles policy
changes, then publishes the prepared batch without yielding. A changed dataset
advances from `g` to `g + 1`; compensation restores its prior contents as
`g + 2`, so generations never move backward. Content-equal reloads do not
advance the dataset generation. Each policy evaluation reads the changed
datasets as one set, never a mix of old and new contents. Peers do not all
switch at the same moment; see
[refresh and observability](rpol-language.md#refresh-failure-and-observability)
for what counts as a separate evaluation.

The generation refreshes the union of peers whose old or candidate chains
reference changed datasets, including dynamic peers. Export recomputation
preserves installed chain instances and counters. Established import dependents
must support Route Refresh or keep all their routes under `retain_pre_policy`. A positively down peer needs no import replay when
the RIB confirms it retains no GR/LLGR routes; any remaining export registration
is still recomputed. Unknown session state, lost acknowledgement, or unresolved
required refresh work cannot produce a successful settlement. Import refresh
acknowledgements prove local dispatch, not completion of the remote peer's replay.

gRPC credentials rotate only after the runtime generation is acknowledged,
so a rejected or restored candidate has no credential effect. The generation
route claims neither atomic wire visibility nor zero session resets: a
replaced session is reset once, and restoration after a late failure
re-applies the prior session configs through the same primitives.

Where settlement-owned policy work reaches a clean-session-state fence, the
state is a fail-closed proof rather than a best-effort hint. The ordinary query
is 100 ms. Only a typed timeout is retried, at most once, and all such retries
share one absolute two-second window for the operation. A positive
non-Established reply, a departed session task, or retry exhaustion rolls the
policy change back. RIB compensation is registered before rollback Route
Refresh work is issued and runs newest first: one batch per prior policy, at
most 100 peers each, then a few peers per RIB command for the peers whose
restore resyncs a whole table. A local timeout does not cancel the repair: the
late receiver remains daemon-owned and retry flags stay armed until a later
operation proves convergence.

How long an export-policy change takes depends on its shape. Peers that move
between the same pair of export policies are applied together, so their cost
is close to one table per policy pair. Peers whose export change is their own
(per-neighbor export policies) cost one RIB batch each, a pass over the full
table, so the change scales with distinct policy chains times table size: at
a full table, on the order of a second per such peer.

After a policy change, the session that prepares the shared table reads its
own client's messages only after it finishes that table. In a 700-client test
with 400,400 routes, this delayed incoming messages by about half a second
without dropping them.

The largest eligible pair goes first. The other pairs follow in order of
first appearance. A step can include all Established peers of a pair, even
more than 100. For additional pairs this requires an export-only change,
single best path, no dataset references in either export chain and a
successful destination preparation. Otherwise the manager takes up to 100
peers per step. If the RIB commit fails, every session in the current step
may already have switched and need its old policy restored.

The five-second preparation budget includes time waiting for the RIB to
retire the previous table. A timeout skips preparation for all later
pairs in this reload. A refusal skips only the current attempt. Session
events can run between session updates but wait during the whole-pair RIB
commit. Peers with different exportable families can switch as a pair and
still need separate RIB batches.

Each step does three things before the next one starts: the peers'
sessions take their new import and export policies, the RIB commits the
step's export change, and a Route Refresh is sent to each of its peers whose
import policy changed. Each of these peers is a step of its own: a peer with
retry state from an earlier failed change, a peer whose export policy does
not change (an import-only change), a peer whose change adds or removes its
import policy under `ebgp_requires_policy`, and every peer of a change that
names the same peer twice.

A peer the change has not reached yet runs its old policies on its session
and in the RIB. Inside its own step a peer is briefly in a mixed state.
From the session change until the RIB commit, the routes advertised to it
are still the ones its old export policy produced. From the session change
until its Route Refresh, its session applies the new import policy to every
UPDATE that arrives, while the routes it sent earlier stay in its Adj-RIB-In
as the old import policy accepted them; the refresh has the peer resend
them, and they are then accepted or dropped under the new policy. That
state lasts for the one step, its RIB batches and its refreshes, not for
the whole change. A step sends one RIB batch per update group, so its groups
can move at different moments. If the change fails part-way, only the peers of the steps
it reached were touched, and only those are restored.

Elapsed time does not roll the change back, and no walk has a total deadline.
After the first group of peers has moved, the forward walk and its rollback
have a two-minute stall timeout, measured from the last piece of work it
completed, inside the 30-minute settlement budget described in
[the settlement watchdog guide](../how-to/settlement-watchdog.md). For the
forward walk that is one peer's session policy change (or the whole change of
a peer that is a step of its own), one RIB command, or the Route Refreshes of
one step; for a rollback it is one RIB command. The first group of peers has
no two-minute stall check: if it stops making progress, only the settlement
budget ends it. A later walk is rolled back when a peer refuses or fails its
step, or when it completes nothing for two minutes; a rollback that stalls
the same way fences. The log reports a walk
over more than one peer with `authoritative policy walk started`, then a progress line about every ten seconds, as units
complete (`authoritative policy walk in progress`, or `paced export-policy
walk in progress` inside a batch), and the `reload generation phase timing`
line when it ends; a rollback logs `policy rollback: restoring export
policies in the RIB`, a progress line on the same rule and `policy rollback:
export policies restored in the RIB`.

A walk that is still progressing when the 30-minute settlement budget ends
is fenced like any other owner: the daemon exits 70 and every session drops.
At a full table that is roughly 1,200 neighbors with per-neighbor export
policies changed in one reload, or roughly 600 when the walk fails late and
must also be restored; a RIB that is slow for another reason reaches it
sooner. Split a change of that size across several reloads.

`rbgp reload` waits 600 seconds by default and exits 1 when that elapses,
although the reload it is waiting for may still commit. For a large change
of per-neighbor export policies, raise `--timeout` (at most 3600) and read
the outcome with `rbgp config last-reload`.

While the walk or a rollback runs, the peer manager serves readiness probes,
the operator reads its owner admits, its queued RIB updates and link-state
changes at any moment, so fast external failover does not wait for it.

Between two units of the walk it also serves the events of existing
sessions. A unit is one peer's session step, one RIB batch or paced command,
or, during a rollback, one restore command: at a full table, on the order of
a second for a peer with its own export policy. Served at each boundary
(a unit has at least two), at most eight of each kind per boundary:

- A BFD state change that takes a session down, and a `BfdDown` that is
  being retried because the session's mailbox was full. The BGP session is
  stopped within about one unit of BFD detecting the failure.
- Session up and down events and NOTIFICATION events, so event subscribers
  and the session history see them as they happen.
- A static neighbor's session notifications. A session task that crashed is
  replaced and restarted on the policy the walk holds for that neighbor at
  that moment (the new one once its step has run, the prior one before, and
  the restored one during a rollback). A neighbor held down by BFD has its
  session replaced but not started until BFD is Up or the peer reports remote
  `AdminDown`. The third crash in ten minutes latches the neighbor. A
  max-prefix breach stops the session and latches the neighbor. An OPEN
  collision is resolved. The exception is a
  crash during the rollback of a change to that neighbor's import policy,
  listed below.

The bound is on what a boundary takes from each queue, not on what a served
event's handler drains: session up and down events are taken whole, and a
round of notifications that retires, replaces or promotes a session handles
every session notification queued at that moment, as does a BFD Down that
ends an inbound collision candidate. When a session is replaced inside a
reload, operator reads of that peer's import counters show the old
session's values until the reload ends.

These still wait until the walk or rollback has ended:

- Inbound connections: a dynamic neighbor, or a session the peer dials,
  does not come up.
- The removal of a dynamic neighbor whose session went idle or whose task
  ended. It stays in the peer table, so a rollback can restore it, and is
  removed right after.
- The replacement of a static neighbor whose session task crashed while its
  changed import policy was being rolled back. Only the session that ran the
  rejected policy can show that the prior one is back, so it is replaced
  right after the rollback, on the prior policy.
- During a SIGHUP reload, a BFD Up and every other BFD change that would
  release a held session: the session is started once the reload has
  committed or rolled back. A policy change made over gRPC serves BFD Up
  between units like BFD Down.
- Max-prefix restart timers, interface-discovery events and the rebinding
  of an interface-only neighbor, configuration changes and peer lifecycle
  commands.

While waiting for the RIB to prepare a shared export destination, the peer
manager checks for session events and eligible BFD changes every 25 ms.
Handlers can take longer. Their time does not count against the five-second
preparation budget.
The `reload generation phase timing` line breaks `cohort_prestage_session_apply_us`
into `cohort_prestage_us` (initial preparation) and `cohort_session_apply_us`
(installing the policies on sessions).

The shared export commit itself has no session-event boundary. Session
events and BFD changes can wait for that commit, not for all pairs together.
Link-state changes, readiness and admitted reads continue. `cohort_rib_transition_us`
sums these waits; `cohort_targets` counts only the initial, largest pair.
If preparation already sees that a later pair permits different prefixes, or
that only the next hop of a route changes, that pair stays in batches of at
most 100 sessions.

The `reload generation phase timing` line reports this service:
`owned_wait_service_gap_max_us` is the longest interval in which no session
event could be served (one unit, or the shared transition),
`events_served` counts the events handled at the boundaries, including
every notification such a round drained, and
`event_service_us` is the time spent serving them. That time is not counted
against the two-minute stall timeout, and serving an event never renews it.

A first SIGTERM waits for the walk too; a second forces the fail-stop
exit described in the settlement guide. A SIGHUP that arrives meanwhile is
coalesced as described above. A peer whose session drops during the walk is
skipped. Once the session re-establishes it carries the new policy; a peer
that dials in can do so only after the walk, since inbound connections
wait. If the reload is rolled back, the peer is restored to the prior policy
with the others.

During a rollback the Route Refreshes that re-evaluate imports under the
prior policy are sent early, once the first restore command is queued. Until
a peer's own restore command runs, it can receive the results of those
refreshes under the rejected export policy; its restore then re-exports its
whole table under the prior one.

On the sequential route, reload halts at the first step failure. A typed
authoritative receipt records the exact successful peer effects, and the
peer-manager snapshot, config bridge/persister, tracing projection, and gNMI
dial-out targets all adopt that same complete or known-partial runtime state
before the owner settles. The operator can then fix the failing TOML and
reload again to converge. The RIB also returns to the outbound maxima of that
state: a neighbor that was not added, or that could not be added again after its
removal, leaves none behind. A live session that already advertises more than
the maximum it returns to keeps those prefixes, gets no new ones, and shows as
blocking until withdrawals make room. `rbgp config last-reload` shows only the
first failure of a reload. The
generation route applies the runtime configuration as a unit or restores the
prior generation. After it applies, a rejected withdrawal of removed neighbors'
listener entries (`listener_auth.withdraw`) or a failed gRPC credential
publication (`grpc_credentials.reload`) leaves the new generation in place
with a `known_partial` receipt. A lost listener acknowledgement instead
fences recovery. One sequential step does not halt: a `honor_graceful_shutdown` or
`honor_blackhole` fan-out that leaves EBGP peers behind (an unacknowledged
policy update, or a Route Refresh still owed) installs the knob, names each such peer as a
failure, and lets the reload continue to a `known_partial` receipt. The next
SIGHUP retries those peers, even with the file unchanged
([Honor-knob partial apply](reload-matrix.md#honor-knob-partial-apply)). A command
that was definitely not accepted before any prior effect is a clean rejection;
an accepted reply loss or non-authoritative reconcile instead recovery-fences
the daemon, makes `/readyz` fail, rejects another persisted mutation, and exits
70 after the five-second grace. Settlement-facing policy failures use closed
`policy_*` codes, never raw session, RIB, config, path, or credential-bearing
error text. `rbgp config last-reload` (`--json` for automation) reports the
latest process-local SIGHUP outcome, its closed reason code and failing bucket,
and a sanitized target. When the config file does not load, `rbgp reload` and
`rbgp config last-reload` print the file, line, column, and message, with the
suggested key for a misspelled one. They never quote the file, and a quoted value
in a message shows as `"..."`; numbers, key names, and neighbor addresses stay.
The daemon log and `rustbgpd --check` show the line itself. The RPC and
`--json` carry this text as `failure_detail`. The read-only outside-v1 `GetLastSighupReload` RPC
retains one record in memory; restart clears it. Only a settled reload
publishes a record, and each settled reload replaces the previous one; a
coalesced notification publishes none of its own. The record's
`pending_restart_required_fields` lists the field names this attempt found
pending a daemon restart. For settings pinned together, the list identifies
the section or shared control. For example, `[[dynamic_neighbors]].tcp_ao`
covers edits to a protected range as well as its keys. Repeated entries in
RPKI cache and BMP collector lists share one field name, such as
`[rpki].cache_servers[].refresh_interval`. Use `rbgp config diff` to see
which list entries changed. If the EVPN coordinator rejects a change to an
existing IP-VRF's VNI, VRF device, L3VXLAN device or table ID, the receipt
names the changed identity fields. A reload of the same edited file reports
the drift again. Reverting the file and reloading clears the corresponding
entries, and so does an apply or rollback that takes the edits out of the file.
`[[bfd_profiles]] (reload again, no restart)` means that this reload took away
the last user of a changed or removed profile; the next reload applies that edit.
`[policy.explain]` and `[policy.reject_retention]` need no restart and are never
in this list. A reload that changes them records `policy.explain.sync` with the
section name as an applied operation, and the CLI adds that the setting applies
at each neighbor's next session.
An attempt that fails before it can compare the configuration has an empty
list, except one that is refused because a transaction waits for its
confirmation: it keeps the list of the reload before it. Use the outcome and
failing bucket to distinguish an early failure from a completed reload with no
pending fields. The record's
`started_monotonic_micros` is the daemon host's `CLOCK_MONOTONIC` when that
reload started, which `rbgp reload` compares with its own reading taken
before it signals. `rbgp doctor` warns when the latest outcome is `rejected_no_effect`,
`known_partial`, or `task_failed`. A preflight rejection has no selected route.
For `known_partial`, applied identities come from acknowledged reload operations,
and unapplied identities are planned operations that failed or were not reached.
A `complete` reload can list `neighbors.stop <peer>` there: the reload disabled
that neighbor, but its session had not taken the stop yet
([Administrative state](reload-matrix.md#administrative-state)). A
`rejected_no_effect` reload lists it when the reload had enabled the neighbor
and undoing that left the stop waiting. A `complete` reload can also
list `neighbors.left_running <peer> (<what it kept>)`: a dynamic neighbor that no
range would accept into its peer group again keeps its old policy, session
settings or both
([Which dynamic members are reset](reload-matrix.md#which-dynamic-members-are-reset)).
One aggregate generation apply is one operation; startup-pinned fields and
no-ops are absent. Each list retains
at most 32 identities and reports total and omitted counts. Recovery-fenced
ownership remains parked and is not mislabeled `rejected_no_effect`; use the
settlement metrics and daemon health for that state. Structured
`bucket` / `target` / `error` logs retain further per-step detail.

For a `complete` reload, the response also carries its RIB-side outbound
convergence, measured when the request is served. `converging` counts the peers
with a RIB outbound resync still pending and the age of the oldest;
`converged` means no RIB outbound resync is pending; `applied` means the reload
committed its export view but the RIB did not answer within two seconds.
`converged` does not confirm that peers received the view: transport
processing and socket writes may still be pending, and
`bgp_peer_outbound_queue_depth` shows what each peer's writer still holds.
The count is the RIB's outbound-dirty set, the same state `bgp_rib_outbound_dirty_peers` and
`bgp_rib_outbound_dirty_oldest_seconds` sample and `rbgp neighbor` shows per
peer as Outbound Resync. It includes a peer made dirty by anything, because
each resync hands the transport the current view. A later generation that
re-marks a peer still pending joins that resync rather than queueing a second
replay, so the oldest age keeps running. `rbgp doctor` warns when a complete
reload is still converging after 60 seconds, the per-peer outbound resync
threshold. A policy replacement gives each affected peer a retry before its
reply. A complete reload can still report `converging` while unrelated dirty
peers await the resync tick or an affected peer's writer remains full. It also
does so while clients without an update group, such as Add-Path clients, get
their changes in pages. That includes routes that every source withdrew during
the reload, and a policy change or dataset update that arrives while such a
client still gets its first table. So does a client in an update group that a
dataset update reaches during its first table. If the export policy of a client
changes while the [restart window](configuration.md#planned-restart-window)
holds a family, the client is pending until the hold ends, provided that it was
already sent routes of that family: the hold freezes those routes. That also
applies if the new policy turns out to keep them all. A client that only waits
for its first routes, as after a start of the daemon, is not pending for that
reason. A pending client can still hold routes that the new policy denies, so
check for `converged` before you rely on a stricter policy
([RIB lifecycle](rib-lifecycle.md#policy-or-config-change)).

When a gRPC credential store is configured, an accepted SIGHUP also attempts
an atomic credential-generation publication, even if the config file is
unchanged. The receipt counts a successful publication as applied. A failed
publication keeps the previous credential generation active and settles as
`known_partial`, with `grpc_credentials.reload` and `[global.telemetry]` in
the receipt. The API result includes neither raw error text nor credential
paths; the existing credential reload metric and log also report failure.

Config validation runs before publication. For example, a truncated PEM
block rejects the reload at `parse.preflight` (`rejected_no_effect`) before
the credential counter changes. A complete certificate with the wrong
private key passes that first check and fails at `grpc_credentials.reload`.
Check `rbgp config last-reload` after SIGHUP to distinguish the two.

The first check reads the files that the edited config names. After you change
or remove a listener's path, the running listener needs its old files until
the restart. If you delete one of them earlier, each SIGHUP still applies the
other edits, but settles as `known_partial` at `grpc_credentials.reload`, and
no listener gets new credentials. The daemon log names the file. Restart to
use the new paths, or put the file back.

`bgp_sighup_reload_outcomes_total{outcome}` is process-global and
preinitializes four bounded outcomes: `complete` includes a clean no-op;
`known_partial` means the retained task settled with an authoritative partial
receipt; `rejected_no_effect` means it rejected before any runtime effect or
the generation route restored the prior generation after a later failure (a
replaced session may already have reset once); and `task_failed` means the
retained Tokio task itself failed. `bgp_sighup_signals_coalesced_total` is a
separate process-wide counter without labels. It counts SIGHUP notifications
the daemon receives during a reload. Several signals can arrive as one
notification. A follow-up reload records its own outcome.
Recovery-fenced ownership deliberately has no outcome row because it remains
parked. Diagnose that state with `bgp_runtime_config_settlement_active`,
`bgp_runtime_config_settlement_elapsed_seconds`,
`bgp_runtime_config_settlement_budget_seconds`, and
`bgp_runtime_config_settlement_fail_stops_total`.

Coordinated shutdown closes new SIGHUP and runtime-mutation admission first.
It does not abort an already-owned reload: the daemon waits for its typed
settlement before taking the warm checkpoint or tearing down required actors.
That wait belongs to the settlement watchdog alone. A coordinator permit that
no settlement owner holds (a holder that has taken the permit but has not
registered its owner yet) and the join of a SIGHUP task with no owner each get
five seconds; on expiry the daemon logs `runtime config coordinator permit is
still held outside settlement ownership` or `SIGHUP reload task is still
running with no settlement owner` at ERROR, skips the optional warm checkpoint
because its coordinator fence is missing, and continues teardown. The exit
status is unchanged.

A further SIGINT or SIGTERM after coordinated shutdown has begun (including
the first signal after a `Shutdown` RPC) means "stop waiting". With no
settlement owner the daemon logs `termination signal received during
coordinated shutdown` at WARN and skips every remaining wait that has no
deadline of its own: the unowned coordinator permit and SIGHUP join above, the
EVPN IMET withdrawal sweep, the peer-manager drain (peers may then see the
session drop without a Cease), the BMP shutdown enqueue, and the RIB event
conversion stage. Cleanup that carries its own deadline still runs, so kernel
routes, FDB entries, and BFD sessions are still withdrawn, and the exit status
is unchanged.

With a settlement owner still registered, the same signal accelerates the
[settlement watchdog](../how-to/settlement-watchdog.md)'s fail-stop instead
of skipping it: the owner is fenced as `operator_forced`, the daemon logs the
signal line at ERROR followed by the usual `runtime config settlement
fail-stop armed` diagnostic, and the process exits 70 after the five-second
grace with the owner's journal and pending transaction left on disk for the
next start. That is not a completed rollback and not a graceful teardown;
peers get no Cease and only the owner's own journaling is recorded. An owner
that settles before the signal is left settled and shutdown continues
normally; an operation that registers after the signal is refused by the
shutdown gate, never fenced. `SIGKILL` is no longer needed to end a stop that
is waiting on a mutation, and it still leaves the same durable state behind.

**Restart-required surfaces** (logged at reload, surfaced under
"Restart-required" in `--diff`): `[global]` ASN/router-id/cluster-id,
the RFC 8212 `config_epoch` / `ebgp_requires_policy` tuple,
`[global.telemetry.grpc_tcp]` and `[global.telemetry.grpc_uds]`
listener config (including any TLS / mTLS field), `[rpki]`, `[bmp]`,
`[mrt]`, `[flowspec]`, `[inbound_admission]`,
`[security.grpc]`, `[managed_netdevs]`, `[[bfd_profiles]]` definitions in
use, and `apply_bum_enforcement`. The [reload matrix](reload-matrix.md) is the full
per-field list. EVPN table edits are
coordinator-gated rather than blanket restart-required: SIGHUP uses the
same daemon actor converger as `EvpnService.ApplyEvpnRuntime` for supported
L2VNI/IP-VRF/ES shapes, additive build-up, atomic tenant teardown,
`ip_vrf` relink, and L2VNI-only mixed compositions. Static
`rustbgpd --diff` is shape-aware: supported EVPN edits appear under
Reload-applied, while unsupported mixed edits or L3VNI/device/table IP-VRF
identity changes, and the first L2VNI, the first `advertise_svi_mac`, or the
first IP-VRF, remain restart-required or rejected. If a required EVPN
actor was not part of the startup configuration, SIGHUP keeps the running
EVPN tables, reports the pending restart, and can apply independent edits.
An actor that failed to start or fails during convergence is a separate
runtime failure. `apply_bum_enforcement` remains
restart-required because it is a Gate 8b dataplane actor startup flag.

`[[fib_tables]]` is the exception to those restart-required tables: when the
ADR-0061 FIB reconciler is running (at least one table present at startup),
table add / remove / edit **hot-applies** on SIGHUP, with the in-memory
snapshot advancing only after the reconciler acks the new desired set. Only
*starting* the FIB subsystem from an empty config (0→N) still requires a
restart — surfaced under "Restart-required" in `--diff` as `[[fib_tables]]
(start FIB from an empty config)`. Deleting the last table does not stop the
reconciler, so a table can come back live. `rustbgpd --diff` compares only files
and still reports a restart then; `rbgp config diff` asks the daemon.

Use `rustbgpd --diff` to preview changes before reloading; the diff
buckets the changes by Reload-applied / Restart-required and surfaces
a per-neighbor "effective impact" view for transitive references
(policy edit picked up via global `import_chain`, peer-group's
chain, etc.).

---

## What state persists

| State | Where | Written / purpose | If deleted |
|-------|-------|-------------------|-----------|
| Neighbor add/delete via gRPC | Config file (atomic write) | Serialized with SIGHUP. A staging refusal leaves the peer alone. If publication fails after the peer change, the [daemon stops](#runtime-changes-rewrite-the-config-file) | Deletes the whole config file, not only this change: the running daemon keeps its configuration but refuses reloads and config writes, and the next start fails |
| Dynamic-neighbor add/delete via gRPC | Config file (atomic write) | Same as neighbor add/delete, including a stop if publication fails after the range changes | Same as above |
| GR restart marker | `<runtime_state_dir>/gr-restart.toml` | On coordinated shutdown; read at startup | The next start is a cold start: no restart bit, and route selection does not wait for End-of-RIB |
| Forwarding loss | `<runtime_state_dir>/gr-loss-{ipv4,ipv6,evpn,vpn}.toml`, and `gr-loss-{ipv4,ipv6}-vrf-NAME.toml` for a VRF with BGP neighbors | When the daemon stops, or cleans up at startup, and it forwarded for the family, and when the last neighbors of a VRF are deleted; keeps the forwarding bits clear while neighbors may hold the old routes | If the table, EVPN instance or VRF is also gone from the config, the next OPEN claims that forwarding survived |
| GR write check | `<runtime_state_dir>/gr-restart-check.toml` | Temporary write by `prepare-restart` | No restart state. Startup reads only `gr-restart.toml` |
| Config plan uploads | `<runtime_state_dir>/stream-plan-v1/` | Created at startup, mode `0700`. Holds the candidate of `rbgp config plan` or `rbgp config apply` while the daemon reads it, in a file that is already unlinked. After a restart the folder is used again; its plan tokens are forgotten. An empty `.candidate-*` file left by a crash is never read | While stopped: created again at start. While running: these commands fail until the daemon restarts |
| Optional shutdown warm checkpoint | `<runtime_state_dir>/warm-bundle-v1/` | On coordinated shutdown when `warm_cache_checkpoint_on_shutdown = true`; owner-private post-import-policy Adj-RIB-In snapshot and manifest, never restored on boot | No effect on routing or startup |
| General FIB receipt | `<runtime_state_dir>/fib-owned.json`, and `fib-owned-vrf-NAME.json` for a VRF with BGP neighbors | [Kernel route records](configuration.md#kernel-route-records), including pending installs and replacements | Without the receipt, the next start treats remaining routes as foreign |
| General FIB changes | `<runtime_state_dir>/fib-owned.json.delta`, `fib-owned-vrf-NAME.json.delta` | Changes since the full receipt. Keep the files together | Without the delta, the next start can miss new or changed routes. See [rollback](../how-to/deployment.md#rollback-with-kernel-route-tables) |
| Stale FIB changes | `<runtime_state_dir>/fib-owned.json.delta.stale`, `fib-owned-vrf-NAME.json.delta.stale` | Unusable or superseded changes | Diagnostic only |
| Stale FIB receipt | `<runtime_state_dir>/fib-owned.json.stale`, `fib-owned-vrf-NAME.json.stale` | Unusable receipt or a copy from before a table change | Diagnostic only |
| SRv6 service SIDs | `<runtime_state_dir>/srv6-v1-*` | One ownership record per local SID, tied to the boot and network namespace | Without a matching record a leftover SID can block VRF readiness |
| SRv6 imports | `<runtime_state_dir>/srv6-encap-v1-*` | Ownership records for imported routes by Linux table | Without proof of ownership the daemon can leave tunnels in the table. See [recovery and cleanup](../how-to/srv6-vpn-edge.md#check-readiness-and-recovery) |
| BLACKHOLE owned-state | `<runtime_state_dir>/blackhole-owned.json` | Exact daemon-owned BLACKHOLE prefixes; written before installs and after removals, mode `0600` (ADR-0060) | While stopped: routes left in the kernel are treated as foreign and never removed. While running: the daemon stops changing BLACKHOLE routes until it restarts |
| EVPN core-isolation receipt | `<runtime_state_dir>/evpn-core-isolation-owned.json` | Links taken down by an EVPN core-isolation hold | While stopped: nothing raises links that are still down; raise them by hand |
| EVPN core-isolation lock | `<runtime_state_dir>/evpn-core-isolation-owned.json.lock` | Empty lock keeping the daemon and `rustbgpd --release-core-isolation` apart | Recreated when needed; delete only while neither process runs |
| Commit-confirm v3 prior and metadata | `<runtime_state_dir>/commit-confirm-v3-prior.toml`, `<runtime_state_dir>/commit-confirm-v3-metadata.json` | Previous config and its metadata for a pending confirmed commit. They count only while the locator (next row) exists | While a commit is pending: the previous config is lost and the daemon refuses to start. Afterward: safe |
| Commit-confirm v3 locator | `<config file>.commit-confirm-locator.json` | Marks a confirmed commit as pending; read at startup before the config | While a commit is pending: a restart no longer goes back to the previous config and starts with the unconfirmed one |
| Unconfirmed config | `<config file>.unconfirmed-<id>` | The unconfirmed config that a startup rollback moved aside; can hold secrets; the daemon never deletes it | Loses only that copy |
| Retired commit-confirm journal | `<runtime_state_dir>/commit-confirm-journal.json` | Pending commit from v0.64.0 or earlier; never written now, and the daemon refuses to start while it exists | Delete only after proving that the old commit is finished and the current config is the intended one |
| Config last-persist marker | `<runtime_state_dir>/config-last-persist` | Modification time of the config file when the daemon last read or wrote it; only `rbgp doctor` reads it | `rbgp doctor` compares with the daemon's start time and can report the daemon's own write as an outside change, until the next start, reload or config write |
| Config history | `<runtime_state_dir>/config-history/` | Up to 20 accepted configs for `rbgp config history` and rollback, mode `0600`; can hold secrets. A config over 10 MiB keeps metadata only | Loses the history and rollback targets; the current config is unchanged |
| Panic reports | `<runtime_state_dir>/crash/panic-*.toml` | Panic message, location, thread, version and time; last write plus up to nine others by filename; `rbgp doctor` collects them | Loses crash diagnostics only |
| MRT dump files | `[mrt] output_dir` | On periodic timer or `TriggerMrtDump` | Loses those dumps only |
| gRPC UDS socket | `<runtime_state_dir>/grpc.sock` | Daemon lifetime | While running: clients cannot connect until the daemon restarts. Recreated on start |

There is no non-persisting mode: the daemon always takes a config path (the
positional argument, `/etc/rustbgpd/config.toml` by default), and the rows
above that name the config file always write to it.

After a daemon restart, check `rbgp rpki caches` before relying on origin
validation. The daemon fetches VRPs from the RTR caches again. If the caches
are unreachable, the previous process's validation table is unavailable.

The GR marker format is versioned. V1 is generationless and wall-clock-only;
v2 adds a required checkpoint generation; v3 adds a complete Linux boot and
time-namespace identity plus an absolute `CLOCK_BOOTTIME` deadline, with an
optional checkpoint generation. Full v3 protection requires Linux 5.6+ built
with `CONFIG_TIME_NS`, a readable valid
`/proc/sys/kernel/random/boot_id`, inspectable `/proc/self/ns/time`
device/inode, readable valid `/proc/self/timens_offsets`, and a sampleable
`CLOCK_BOOTTIME` value, with the overall marker identity and deadline fitting
their serialized representations. A missing or access-restricted procfs input
cannot establish clock-domain continuity; it selects the fallback rather than
proving that no time namespace exists.

Startup trusts the v3 boottime deadline only when the live boot ID, current
time-namespace device/inode, and both boottime-offset components match exactly.
Only that exact-domain path protects the shutdown-to-startup interval from
discontinuous `CLOCK_REALTIME` steps. Otherwise the daemon uses the marker's
wall deadline, bounded by the current maximum configured restart time. A
forward wall-clock step can therefore shorten or expire that wall fallback,
including the v1/v2 publication fallback. Publication logs a warning when
clock-domain sampling, checked arithmetic, or TOML's signed integer range
forces a complete v1/v2 fallback; partial v3 markers are never published.

Each concurrently running daemon requires its own `runtime_state_dir`.
Sharing the directory across live daemon processes is unsupported: its restart
marker, optional warm bundle, FIB ownership receipt, and Unix socket all assume
one writer. At startup, an enabled warm checkpoint runs a bounded cleanup of
canonical orphan snapshots and interrupted-write temporary files. A valid
byte-stable manifest protects its selected snapshot; an absent manifest allows
orphan cleanup; and an invalid or changed manifest deletes nothing. Cleanup
errors are warnings and do not disable the next coordinated-shutdown
publication attempt.

Warm checkpoint manifests now use format version 2, which requires corrected
RFC 8050 Add-Path encoding. Version-1 manifests are rejected before snapshot
decoding, including bundles without Add-Path. Regenerate them through a new
coordinated shutdown; the `warm-bundle-v1` directory name remains unchanged.
An old manifest can make startup cleanup skip work until the next successful
checkpoint replaces it.

**Not restored:** routing state, policy evaluation state, RPKI VRP tables, and
BMP client state. The optional warm checkpoint persists only eligible
post-import-policy Adj-RIB-In views as a future-use artifact; the daemon does
not load, select, install, or advertise any route from it. Loc-RIB and
Adj-RIB-Out are never checkpointed. The ADR-0061 FIB file is only an ownership
receipt for rows rustbgpd already installed; all route selection state is
rebuilt from peers after restart.

### Runtime changes rewrite the config file

Every persisted runtime mutation — `rbgp neighbor add/delete`,
`rbgp dynamic-neighbor add/delete`, `rbgp fib-table set/delete`, policy and
peer-group RPCs, `rbgp config apply`, `rbgp config rollback` — serializes the
daemon's whole config snapshot and replaces the file with it. On the **first**
such change, expect all of the following:

- comments are gone, and formatting and key order are re-derived;
- fields inside the sections the file keeps are written out with their
  resolved values, but optional feature sections still at their defaults
  (`[security]`, an all-default `[policy]`, `[flowspec]`, `[managed_netdevs]`,
  `[inbound_admission]`) are omitted, and selected
  default-empty inline-policy community lists are omitted because omission
  and `[]` decode identically;
- the temp-file + rename leaves the file owned by the daemon user at mode
  `0600`.

The rewritten file carries a header saying so. This is what makes the write
atomic and crash-safe, and it is the intended behavior — a persisted mutation
never patches your text in place.

Keep the annotated config under version control and treat the daemon's file as
generated output. A deployment that only ever edits the file and sends SIGHUP
keeps its comments; SIGHUP alone never writes the file.

**Edits that wait for a restart.** After a SIGHUP, the file can hold a
[restart-required](reload-matrix.md) edit that the daemon accepted but does not
run yet; `rbgp config last-reload` lists it. The rewritten file keeps that edit
for the neighbor, dynamic-neighbor, policy and peer-group commands, gNMI `Set`,
and the abort, timeout or startup revert of a confirmed transaction. The
running value does not change before the restart.

If such an edit names a file, for example `token_file`, and that file is missing
or invalid when a confirmed transaction starts or when its abort or timeout
begins, the revert still runs. It writes the running config, and a warning names
the edits that it drops from the config file. If the file disappears in the
confirm window and the daemon also restarts in it, the start is refused; put the
file back and start the daemon again.

A credential file that the running config itself names can also be missing at an
abort or timeout. The revert then restores the previous config as it was. A
warning names the file, because the daemon refuses to start with this config
until the file is back. An edit that waits for a restart stays in the file. If
that edit names a second missing file, the edit can stay too; the next start
then names each file in turn. If the file system does not answer, the revert
goes ahead after at most ten seconds and drops the waiting edit.

`rbgp config apply` and `rbgp config rollback` are different: they write the
document that you supply or select. A document that contains the waiting edit is
rejected as restart-required, and one without it removes the edit from the
file. This is also the way to take the edit back: if the document is the
running config, only the config file changes. The plan is then committable, and
its supported sections name each edit that goes, for example
`config file only: drop [global].worker_threads`. With `--confirm-id`, the edit
is out of the file from the apply on; abort, timeout and a restart in the
confirm window put it back, and that restart then runs with it. After a `Set` or
an undo that keeps the edit instead, `rbgp config last-reload` still lists it.

To keep the edit, restart the daemon first, so that it takes effect, and then
apply.
For example, after a gNMI `Set` that kept a waiting edit, `rbgp config rollback 1`
is refused as restart-required until the restart.

To protect an edit it has not adopted, the daemon checks for changes before
writing. The file must still hold the bytes the daemon last accepted
(at boot or SIGHUP) or wrote. The check runs when the mutation
stages its write, before any runtime change, and again just before the
rename.

- **An edit is pending when the mutation starts.** The mutation is refused
  with `FAILED_PRECONDITION` (`config persistence failed: … the config file
  changed on disk after the daemon last read or wrote it`), and nothing
  changes.
- **An edit lands while the mutation applies.** The publication is refused
  and the edit stays on disk.
  - A config transaction (`rbgp config apply`, rollback, gNMI `Set`)
    compensates its runtime change and returns `FAILED_PRECONDITION`.
  - A neighbor, policy, or peer-group RPC cannot undo its runtime change.
    The daemon [fences and exits 70](#runtime-config-settlement-fail-stop),
    so the call ends without a gRPC status. The supervisor restarts the
    daemon from the edited file.
  - A FIB-table RPC restores its previous table set and returns
    `FAILED_PRECONDITION` (`FIB candidate was not published: …`) with the
    [fully-compensated marker](api.md#error-taxonomy); the daemon keeps
    running. If that restoration cannot be proven, the daemon
    fences and exits 70 in the same way.

A persisted FIB-table mutation also refuses with `FAILED_PRECONDITION` while
the accepted config file's `[[fib_tables]]` differ from the running FIB
reconciler, for example after a SIGHUP adopted the file but its FIB step was
rejected. The error names the differing tables; nothing is changed. Another
SIGHUP retries the FIB step, or restart rustbgpd if it still cannot apply it.
To undo the rejected edit, change the file's `[[fib_tables]]` back to the
running tables and send SIGHUP.

For an edit the daemon has not adopted, `rbgp doctor` reports
`daemon.config_freshness.<pid>` yellow until a SIGHUP adopts the edit. After a
partly applied reload that adopted the file but could not apply its
`[[fib_tables]]` edit, `rbgp doctor` can report the config freshness green while
`SetFibTable` and `DeleteFibTable` still refuse. Once no pending edit or
FIB-table mismatch remains, mutations write the file again.
If you replace the file just after a successful daemon rename, the marker
still records the daemon's write. A different modification time on the
replacement warns of a pending edit even if the save finished before the
daemon acknowledged the mutation.

The check starts at boot, including after a commit-confirm boot revert. When
the config path is a symlink, the check reads the file the write will
replace, the symlink's target. The last check and the rename are still two
steps. A save in the brief interval between them, while the daemon reads
and hashes the file, is replaced without a refusal. Editors and the daemon
share no lock that could close that window. Avoid it by sending SIGHUP
after each edit and before the next runtime mutation.

---

## Upgrading

For native `.deb` and `.rpm` installs, follow the canonical
[package upgrade and rollback procedure](../how-to/deployment.md#package-upgrade-and-rollback).
It preflights the candidate binary against the live configuration **before**
the stop, stops rustbgpd cleanly so the restart marker is written, checks the
package manager's preserved-config files, and verifies the restarted daemon.
The package hooks do not stop or restart a running service. To check a fleet
after an upgrade, see the [version query](../how-to/grafana.md#reading-notes).

`rbgp neighbor` (alias `summary`) and single-peer detail now return managed
sessions even if the RIB times out or is unavailable. The table shows `?` for
an unknown `Tx Pfx`. A list warning on stderr means dynamic peers known only
through retained routes may be missing, even if the command succeeds with
an empty list. Retry the list for a complete inventory.

**Update scripts before upgrading.** Use `rbgp -j --json-version 2 neighbor`
instead of version 1. In both plain JSON and version 2, `prefixes_sent` is now
a number or `null`. Check `rib_status`: `available` includes a measured zero;
`timeout`, `unavailable` and `unbound` mean no count. Skip those samples rather
than converting them to zero. Other commands keep their existing version.
Upgrade RPC clients with the daemon: older clients can read an absent count as
zero. Older daemons still fail the whole call on timeout. See
[Partial neighbor listing](api.md#partial-neighbor-listing).

Native TLS expiry warnings remain off on upgrade unless
`tls_expiry_warning_seconds` is positive. Enabling the setting requires a
restart and makes matching expiry warnings fail `--check --strict`; ordinary
`--check` still returns 0. Before rolling back to a binary without this field,
remove it from the configuration, including a default `0` written by a newer
configuration edit.

Finish any pending confirmed transaction before any upgrade. Before upgrading
past v0.64.0, also clear retired v1/v2 authority — v0.65.0 and every later
release refuse to boot while it is present. The candidate binary's `--check`
validates the config only; it cannot inspect `runtime_state_dir` or
config-adjacent commit-confirm authority. If retired authority remains or is
inaccessible, recover it with exactly rustbgpd v0.64.0. Delete it only after
proving the transaction is terminal and the current config is intended.

`rbgp doctor --pre-upgrade /etc/rustbgpd/config.toml` gathers that live
evidence in one read-only run: it is red, with the next action, while a
confirmed transaction is pending, applying, rollback-failed, or ambiguous;
while a runtime-config settlement owner (a transaction, neighbor or FIB
change, or SIGHUP reload) is still settling; when the named file resolves to
a different RFC 8212 epoch/posture than the live daemon runs; and whenever
the evidence is unavailable, denied, or unimplemented. It never confirms,
aborts, rewrites, or stops anything. The checks sample the daemon at
different times. A transaction can start after its status check, even
before doctor finishes. Continue with the coordinated stop,
verify the service is inactive, then repeat the candidate `--check --strict`
and any offline authority checks before installing. See
[the check reference](#pre-upgrade-checks).

Moving a config between RFC 8212 epochs is a separate, offline step:
`rustbgpd --migrate-config pin-legacy|prepare-secure --offline
[--dry-run] CONFIG_PATH` rewrites the posture representation in place. Stop or
quiesce the daemon first — `--offline` is an operator assertion, not a daemon
probe — and see [`CONFIGURATION.md`](configuration.md) → `config_epoch` for
what each action writes.

When Graceful Restart is enabled (the default), run `rbgp prepare-restart`
immediately before `systemctl stop` or `systemctl restart` so neighbors with
plain graceful restart also keep rustbgpd's routes across the stop; a stop
without it costs seconds of traffic with such a neighbor. Leave out
`prepare-restart` if the host is staying down rather than restarting.
Both the CLI and the running daemon need v0.90.1 or later. For an earlier
daemon, drain traffic before stopping it. See
[Planned restart](#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors)
and [Graceful shutdown](#graceful-shutdown-daemon-exit). On the next start, the daemon advertises `R=1` to static peers, asking them to retain
eligible routes while sessions rebuild. Configured kernel
installers still advertise `forwarding_preserved = false`. Removing an
installer from the file while the daemon is down does not restore forwarding.
The daemon records affected families in `gr-loss-{ipv4,ipv6,evpn,vpn}.toml`
in the runtime state directory before teardown or recovery cleanup. Keep
these files with the restart marker. A second crash does not erase the
record. A [VRF with BGP neighbors](configuration.md#bgp-neighbors-in-a-vrf)
has files of its own, `gr-loss-{ipv4,ipv6}-vrf-NAME.toml`. Each loss lasts as
long as a neighbor may hold the old routes: `gr_restart_time` plus
`llgr_stale_time`, the longest of all neighbors in the config and in the OPENs
that the daemon sent in that VRF or outside VRFs since its start. A later stop,
a host reboot or shorter timers in the new config never shorten it. After a
crash only the timers of the new config are known. Removing the last FIB table
of a family, EVPN instance or SRv6 VRF, or the last neighbor in a VRF, while the
daemon runs records such a loss too: a neighbor that is down then misses the
withdrawals, and one in a VRF can come back after a restart. The daemon writes
it before it removes the routes, and such a loss lasts 40 minutes longer, for
sessions that end during the removal. If the files can't be read within 5
seconds at the start, the daemon goes on, and every family counts as lost until
the read ends. While a loss lasts, `rbgp prepare-restart` shows
`routes installed in the kernel` for neighbors with such a family, also after
the table is gone. A loss file alone never sets `R=1`. Older versions ignore
these files, and a stop on an older version leaves no record of what it
removed. Other control-plane-only families advertise F=1 under the
[role rules](rfc-notes.md#3--graceful-restart-capability).
This is not a forwarding-continuity guarantee.
Use a drained route-server pair or another traffic-shift procedure when
forwarding continuity matters.

In a matching domain, marker v3 makes the shutdown-to-startup deadline
resistant to discontinuous `CLOCK_REALTIME` steps and includes suspend time
before the new process resolves it. The daemon then uses its normal
process-local monotonic timer for the remaining live window; it does not claim
suspend-inclusive timing after startup.

Rolling back across the marker-v3 or commit-confirm-v3 boundaries needs the
state checks in the canonical procedure. A pre-marker-v3 binary rejects a v3
marker and cold-starts without restarting-speaker mode.

For zero-downtime upgrades in a route-server pair, drain traffic to the
standby, upgrade, then swap.

---

## Failure modes

### Clock changes and pauses

A wall-clock correction doesn't change a running daemon's hold, keepalive,
GR, LLGR, commit-confirm, injection lease or RPKI expiry timers. On Linux
these timers count time while the process is stopped, but not while the
host is suspended. After a long pause several timers may be due at once.
Don't rely on their order. Check `rbgp neighbor` and `rbgp config status`
on resume. A neighbor can time out the session while this host sleeps.
If rustbgpd detects the loss only on resume, any GR retention starts then;
a Hold Timer Expired NOTIFICATION requires negotiated Notification GR
to keep routes.
The [planned-restart marker](configuration.md#planned-restart-window)
uses a separate clock that includes suspend when available.

Keep the daemon, clients and monitoring hosts synchronized. A step can put
log entries and event timestamps out of order. Use route event IDs within
one daemon run. Check certificate validity against the corrected clock if
new TLS connections fail. MRT retention sorts by filename timestamp and
protects the dump just written. After a backward step, older dumps with
later timestamps can outlast subsequent dumps.
In `rbgp config history`, index 0 still identifies the newest recorded
entry even if its timestamp went backward.

A confirmed change's Unix deadline reflects the clock at commit. After a
clock step or suspend, `rbgp doctor` can report that deadline as past
while the daemon still counts down. Check the transaction status before
assuming the change rolled back.

### gRPC server dies unexpectedly

The daemon restarts an unexpectedly ended gRPC server in place and keeps BGP
running: a failure of the management plane says nothing about routing state.
BGP sessions and routes are unaffected. See
[ADR-0147](../adr/0147-management-servers-restart-in-place.md), which
supersedes the earlier fail-stop of
[ADR-0022](../adr/0022-grpc-server-supervision.md).

Each exit logs `gRPC server exited unexpectedly; restarting it in place` and
adds one to `bgp_management_server_crashes_total{server="grpc"}`. All
configured listeners restart together and bind their configured TCP
addresses and Unix socket paths again, after a delay that starts at 100 ms
and doubles per restart to a 10 second cap; a run that stayed up for 60
seconds starts over at 100 ms. A restart whose listeners cannot start (for
example, the port was taken during the gap) counts as another crash and is
retried. There is no restart limit: if every restart fails, the daemon keeps
running BGP with the API down and logs each attempt. `gRPC server restarted`
marks a restart whose listeners are all up.

While the server is down, `/readyz` answers `503 not ready: gRPC server is
restarting`, because the mutation path is unavailable; it returns to `200`
when the restarted listeners are up. The core actors are asked first, so a
PeerManager or RIB that stops answering in that state is still reported as
its own failure. `/readyz` turns red once the run that ended has finished
draining: about 2 s after its listeners stopped accepting, and up to 10 s
more for a saturated TLS listener (see below). `/livez`, the systemd
watchdog and `READY=1` are not affected. The shipped `BgpManagementServerCrashed` rule
fires on any increase of the counter.

The gRPC sockets are not held across a restart. During the gap the TCP ports
are unbound and the Unix socket path is absent: the run that ended removes
it and the restart creates it again. If another process binds a configured
TCP port in that gap, each restart fails with the bind error in
`startup_error` and is retried, at most 10 seconds apart, until the port is
free; `/readyz` stays 503 meanwhile. The same holds if a second daemon
instance starts listening on the Unix socket path: the restart refuses to
replace a live socket and retries, and `rbgp` over that path reaches the
other process until it is gone. A listener configured with port 0 binds a
new ephemeral port on each restart, logged as `bound_addr`.

What clients see:

- New connections are refused during the gap. Clients reconnect to the same
  configured addresses.
- Connections that were open when the listener failed take no new requests;
  new requests need a new connection. A finite request can finish during
  the one-second grace period. After that the caller can lose the reply.
  Open server-streaming RPCs such as `WatchEvents` and gNMI
  `POLL`/`STREAM` subscriptions end with `UNAVAILABLE` when their listener
  shuts down, releasing their watch slots or subscription permits.
- A caller whose connection is lost gets a transport error. A runtime-config
  mutation that had begun still runs to settlement (see
  [the settlement watchdog](../how-to/settlement-watchdog.md)); read the
  state back after reconnecting. No caller is told of a success that did not
  settle.

A gRPC listener whose socket becomes unusable (`listener socket unusable;
stopping its accept loop`) gives its open connections a one-second grace to
finish, then exits. The other listeners then get one further second before
the gRPC server ends, so the restart starts within about 2 s of the failure.
A TLS listener detects the failure only on its next accept, and it stops
accepting while all 64 concurrent handshake slots are busy. If stalled
clients hold every slot, detection waits for the first handshake to finish
or hit its 10 s timeout, which adds up to 10 s.

No restart begins after coordinated shutdown has started. A gRPC listener that
cannot bind or start at startup, or a metrics/readiness listener that cannot
bind at startup, still fails startup (once bound, a metrics/readiness first-run
start failure retries in place on the kept socket).

### RIB manager or peer manager exits unexpectedly

The daemon likewise treats any RIB manager or peer manager return or panic as
fatal. It logs `RIB manager exited unexpectedly` or `peer manager task exited
unexpectedly`, performs the ordinary coordinated shutdown (including peer
NOTIFICATIONs where the actor that sends them is still alive), and exits 1 for
`Restart=on-failure`. An intentional shutdown still stops the peer manager as
part of the ordered teardown and exits 0.

### Metrics/readiness server exits unexpectedly

When `prometheus_addr` is configured, the HTTP server behind `/metrics`,
`/readyz` and `/livez` is restarted in place if it ends on its own. A failure
of this server says nothing about routing state, so the daemon never exits
for it: BGP sessions, routes and the gRPC API are unaffected. Each unexpected
exit or failed start adds one to
`bgp_management_server_crashes_total{server="metrics"}` and, unless the
daemon is shutting down, logs `metrics/readiness server exited unexpectedly;
restarting it in place` with the cause and the delay.

- After a panic, a server thread that could not start, or a listener that
  could not join the server's runtime, the next run serves the same bound
  socket. The port stays bound throughout, and connections
  made during the gap wait in the kernel backlog for the next run.
- An accept loop that ended (`listener socket unusable; stopping its accept
  loop`) cannot recover on that socket, so the daemon closes it and binds the
  configured address again at once. If that bind fails it logs
  `metrics/readiness listener could not be bound again` and retries before
  each restart; requests are refused until a bind succeeds.

The delay starts at 100 ms and doubles per restart to a 10 second cap; a run
that stayed up for 60 seconds starts over at 100 ms. There is no restart
limit. If every restart fails, the daemon keeps running BGP with the listener
down and logs each attempt.

While the server is down nothing can report it: the signal is the failed
scrape or probe. The counter shows the crash once the server is back, and
the shipped `BgpManagementServerCrashed` rule fires on any increase.
`bgp_rib_stalled` keeps its last value until the restarted server's sampler
runs. The systemd watchdog, `READY=1` and the gRPC `GetHealth` RPC do not
depend on this server.

The 10 second cap keeps one restart gap under the failure window of the
[documented Kubernetes liveness probe](../how-to/deployment.md#kubernetes-probes)
(three consecutive failures, 10 seconds apart). A server that can never
restart still fails that probe, and Kubernetes then restarts the daemon.
An operator who wants BGP to outlive that must point liveness at something
other than this listener or raise `failureThreshold`.

No restart begins after coordinated shutdown has started: a server that ends
during teardown, or whose restart was still waiting when teardown began,
stays down and logs `metrics/readiness server not restarted: the daemon is
shutting down`. A failure to bind the configured address at
startup still fails startup.

### Injection lease expiry task exits unexpectedly

The task that expires [owner-scoped injection leases](api.md#leased-injection)
is supervised like the RIB, because leases would otherwise stop expiring and
a stopped controller's routes would stay announced. An unexpected return or
panic logs `injection lease expiry task exited unexpectedly`, performs the
ordinary coordinated shutdown and exits 1 for `Restart=on-failure`. When the
task stopped because the RIB manager was already gone, the daemon logs the
RIB manager failure instead.

### RPKI subsystem task exits unexpectedly

A panic in one cache's RTR client is not fatal. The client logs
`RTR client panicked; restarting its session with the held data retained`,
leaves a panic report, and handles the panic as an ordinary loss of that RTR
session. The cache's VRPs and ASPAs stay in use until expiry or replacement.
The client reconnects with a Reset Query on the
[ordinary retry schedule](#rpki-cache-unreachable). BGP sessions and the
other caches are not touched.
`bgp_rpki_rtr_client_restarts_total{cache}` counts these restarts; a cache
whose client keeps restarting shows `bgp_rpki_cache_connected` at `0` and
loses its data at the expire like any unreachable cache.

`rbgp doctor` reports any panic report as `crashes.recent` FAIL,
so it also flags a recovered RTR client panic while the
daemon kept running. Tell the two apart by the report's `location` and by the
daemon: a recovered client panic has a non-zero
`bgp_rpki_rtr_client_restarts_total{cache}`, the ERROR log above with that
cache as `cache` and its latest connected address as `server` (the configured
endpoint before the first connection), and no
`initiating coordinated shutdown` after it. The report is still worth
attaching to a bug report.

A panic in the VRP manager while it handles one message is not fatal either.
The manager builds every update before it installs any of it, so after the
panic each cache's VRPs and ASPAs, and the validation tables in use, are
exactly what they were before the message. It logs
`VRP manager panicked handling a message; continuing with its state as before it`
with `what` (and `cache` and `server` for a cache message), leaves a panic
report, counts the panic in
`bgp_rpki_task_restarts_total{task="vrp_manager"}`, and carries on. BGP
sessions, the other caches and their RTR sessions are not touched. What
follows depends on the message that was lost:

- **A full table or a serial delta.** The cache's last applied data stays in
  the tables, so import policy that matches on the validation state, export
  policy, best-path selection when `[rpki] rank_by_validation` is on, and what
  is advertised see no change: existing routes keep their states, and a route
  received now is validated against that same data.
  Nothing becomes NotFound because of the panic. The cache is marked
  `bgp_rpki_cache_resync_pending{cache}` `1`: the manager asks its client for a
  full table, and the client sends a Reset Query on the same RTR session
  after the effective retry interval, or sooner if the next poll falls due
  or a Serial Notify arrives while the session is idle. The manager drops
  serial deltas from that cache until the full table arrives because they
  apply to data it does not have. The gauge then returns to `0`. An unchanged
  table triggers no revalidation. Otherwise the RIB checks the routes covered
  by changed VRPs, or all routes if it lacks a baseline or the list of
  changes is larger than the new table.
- **Held data still expires on time.** While a cache is resync pending the
  manager itself drops the held data at the expire of the last End of Data it
  applied, because the client's own timer was renewed by the update that was
  lost. If the manager keeps losing tables from one cache, it keeps asking
  for a full table. At expiry that cache's data leaves the tables as for an
  [unreachable cache](#rpki-cache-unreachable). Routes that only this cache
  covered become NotFound.
- **A flush or an expiry.** The removal is carried out again at once and the
  remaining caches' tables are published. The cache is not marked resync
  pending: its client has already dropped its serial, so its next query is a
  Reset Query.
- **A connectivity change or a `rbgp rpki caches` query.** Only that
  notification or query is lost; the query's caller gets an error.

If the panic is in an observer instead, such as the code that updates the
cache metrics, the manager had already applied the message and keeps the
result. It logs `VRP manager observer panicked; keeping the applied state` and
counts the panic in the same metric. Only that notification is lost, so a
cache metric can be out of date until its next update.

The merged tables are the union of what each cache last delivered. A VRP that
a healthy cache has withdrawn therefore stays in force while a resync-pending
(or disconnected) cache's held data still has it, until that cache
resynchronizes or its data expires.

A panic in the validation-table forwarder is handled the same way: it logs
`validation-table forwarder panicked; forwarding the latest table again in full`,
counts in `bgp_rpki_task_restarts_total{task="vrp_forwarder"}`,
waits out a restart backoff (100 ms, doubling to 10 s) and
forwards the latest VRP and ASPA tables to the RIB and the sessions again. Until then they
keep the tables they last received; the forwarder keeps accepting newer tables
from the manager during the backoff, so the manager is not held up. Because the forwarder cannot know whether
the interrupted table arrived, it requests a full revalidation. Routes without
an ASPA source context keep their stored ASPA verdict, as described in
[known issues](known-issues.md). The shipped `RpkiTaskRestarted`
rule fires on any increase of the counter, and `RpkiCacheResyncPending` when a
cache stays pending for 15 minutes. `rbgp doctor` flags these panic reports
too, as described above. A panic in the restart-counter observer costs only
that notification; it does not interrupt table recovery.

Recovery is limited to boundaries where the retained state remains usable.
The daemon still treats these failures as fatal:

- A VRP manager panic outside its per-message and read-only inventory-query
  handlers: there is no proved checkpoint to resume from.
- A second panic while removing expired or flushed cache data: the manager
  cannot ensure the data leaves on time.
- A forwarder failure while reconstructing a full table, whether receiving
  an update, draining during backoff or redelivering: recovery cannot safely
  substitute an older table for the newest one.
- A manager, forwarder or RTR client task that returns unexpectedly: its
  channels, delivery or expiry duties no longer have a live owner.

These failures log
`RPKI subsystem task exited unexpectedly`, perform the ordinary coordinated
shutdown, and exit 1 for `Restart=on-failure`. Ordinary cache connection
failures and data expiry continue through the retry behavior below.

The daemon emits exactly one structured fatal receipt. `task` and `outcome`
name the primary observed result, preferring a recovered panic
(`VrpManager`, `VrpForwarder`, or `RtrClient`);
`panic_count` is the number of recovered panic results and
`resolution_complete` is boolean. `first_observed` records the initial
completion boundary as `<Task>:<outcome>`; it is context, not a claim of causal
order. After the first exit, the supervisor aborts and accounts for the
remaining tasks under a single one-second deadline.
Multiple recovered panics use `task=Multiple` and `outcome=multiple_panics`;
`panic_classes` is the bounded, sorted set of affected task classes and does
not claim causal order. An incomplete receipt instead reports the
still-unaccounted task classes and count.

### SRv6 VPN owner exits unexpectedly

On Linux with the [SRv6 VPN edge](../how-to/srv6-vpn-edge.md) configured, the
owner task is supervised like the FIB and EVPN owners. If it returns
unexpectedly or panics, the daemon logs `SRv6 VPN owner exited unexpectedly;
SRv6 VRFs stay unmanaged until the daemon restarts` at ERROR and keeps BGP
running. The VRF status stays not ready, and the SID receipts stay on disk so
the next start can take over or remove those rows. Restart the daemon to
manage the SRv6 VRFs again.

### RPKI cache loses records

A connected cache can lose a region's data. Routes that were `Invalid`
can become `NotFound`, and a second cache can hide the loss in the merged
VRP count. Compare `rbgp rpki caches` with the validator logs. Check that
the caches use the same trust anchors and have completed their updates.

- `RpkiCacheRecordDrop` fires when a cache loses **more than 2%** of its
  records in one accepted full table or serial update. The daemon logs
  the cache address and the previous and current counts once. The warning
  clears when the count reaches at least 98% of the pre-drop count.
- `RpkiCacheRecordDisagreement` names each cache with more than 10% fewer
  records than the largest cache on the same daemon for five minutes.
  It misses smaller differences, including a cache that never had a
  region accounting for only 3% of the total.

`rbgp doctor` checks both conditions from one metrics snapshot, without
the five-minute wait. If you deliberately removed a trust anchor, the
drop warning can persist while the cache keeps supplying the lower count.
After verifying the change, restart rustbgpd during maintenance to set a
new baseline. There is no manual reset. Expiry or flush also clears the
baseline.

Both checks count distinct IPv4 and IPv6 VRPs plus ASPA customer ASNs,
not individual providers. Equal counts do not prove equal records. The
first accepted set establishes a baseline. A disconnect or Cache Reset
alone does not change it. Expiry or flush removes the counts; an
accepted empty set counts as zero. These warnings do not
change validation or keep withdrawn records.

### RPKI cache unreachable

Each RTR client retries independently. If a cache refuses RTR v2 during
negotiation, the client tries v1 immediately. Without retained v2 data,
a disconnect or timeout before the cache accepts v2 can also trigger
fallback. Check the `error` field on `RTR v2 negotiation failed, falling
back to v1 (no ASPA)` before concluding that the cache lacks v2 support.
A client on v1 probes v2 again at the first refresh at least an hour later.

For ordinary retries the client waits for the effective retry interval.
If retained data expires during that wait, the client removes it at expiry
and tries v2 with a Reset Query when the retry is due. If both timers
expire together, the client retries immediately.
The client starts with `retry_interval` (default 600 seconds) and
`expire_interval` (default 7200 seconds). Nonzero timers in End of Data
replace these values, subject to protocol limits and the configured
`max_expire_interval` ceiling on expiry.

A cache configured by host name looks up the name with the system resolver
before each connection attempt (see [Cache host names](configuration.md#cache-host-names)).
Startup, config checks, and established sessions do not wait for a lookup. All
returned addresses are tried in order within one attempt, with at most 10
seconds per address and 30 seconds for the whole attempt including the
lookup. A failed or empty lookup, or a failed connect to every address, counts
as a failed connection attempt: it follows the same retry schedule, retained
data expires as usual, the failure is logged, and the reason appears in
`rbgp rpki caches` (`Last error: ...`) and `ListCaches` `last_error` until a
later connection succeeds. An attempt still in progress when the retained data
expires ends at that moment and is reported as canceled.

Log lines about a cache have its configured address or name as `cache`, as in
the metrics and `rbgp rpki caches`. Their `server` is the address of the latest
connection, which for a host name can change; before the first connection it is
the same as `cache`.

A cache that sends more records than `max_records_per_cache` allows, or
that would take all caches past `max_records_total`, is refused the same way:
its last accepted data stays, and it reconnects to ask for a full table. See
[record limits](configuration.md#record-limits); each refusal increments
`bgp_rpki_rtr_record_limit_refusals_total{cache,limit}` and `rbgp doctor`
flags the cache with the limit name.
The refusal counter counts sessions, not records. After each update the
limits count distinct VRPs and current ASPA providers per cache, not the
history of announcements. Check for queued transfers and allow room for
the old and new tables together during a full refresh.

The client also refuses an incremental update with a malformed or unexpected
PDU. It logs `RTR incremental update refused; asking for a full table next and
keeping the held data until then or its expiry` with `cache`, `server` and the
`serial` it holds, then asks for a full table after the retry interval. If the
log repeats, each update from that cache is bad. If the full table is refused
too, `RTR session ended` (or `RTR session ended after v1 fallback` on the v1
fallback path, with `cache`, `server` and `error`) repeats at the retry
interval, and the cache's data goes at its expiry.

Even if all RTR sessions are down, validation still uses each cache's last
accepted VRPs and ASPAs until replacement, expiry or flush. An ordinary
disconnect or Cache Reset leaves that data and the cache's End-of-Data
readiness intact. A fatal Error Report (for example Cache Shutdown) or a
corrupt Prefix PDU flushes that cache's contribution at once and clears
its readiness.

Origin validation can still return `Valid` or `Invalid` during an outage.
Once no retained VRP covers a prefix, the result is `NotFound`. A policy
that denies `NotFound` can then drop routes. Prefer `Valid` through policy,
deny `Invalid` and leave `NotFound` as a neutral fallback; the built-in
ranking step needs `[rpki] rank_by_validation`. Watch the session itself:

- `bgp_rpki_cache_connected{cache}` is `1` while the daemon has an RTR session
  to that configured cache and `0` otherwise, including at startup and while
  a retained contribution is still in use.
- The shipped `RpkiCacheDisconnected` alert fires after 15 minutes at `0`.
- `bgp_rpki_cache_end_of_data_age_seconds{cache}` is the seconds since that
  cache's last accepted End of Data, computed at scrape time from the
  daemon's monotonic clock. It appears with the first End of Data, keeps
  advancing through an ordinary disconnect, restarts on every new End of
  Data, and is removed on a flush or expiry.
- `RpkiCacheDataNearExpiry` compares that age with three quarters of the
  RTR client's latest effective expire interval. A failed handoff can leave
  the manager using the previous table and deadline. If the interval changed,
  the alert can arrive early or miss expiry. When `bgp_rpki_cache_resync_pending`
  is `1`, check the last applied interval rather than relying on this estimate.
- `rbgp rpki caches` shows each cache as `connected`, `retained` (session
  down, contribution still in use), `syncing`, or `disconnected`, with the
  age in seconds of the last accepted End of Data. The retained contribution
  expires on the deadline set by that transaction unless replaced or flushed:
  when `Age(s)` reaches `Expire(s)`. The cache's End of Data can replace your
  `expire_interval`. Set [`max_expire_interval`](configuration.md#rpki) to limit
  it. The RTR client's latest interval is also
  `bgp_rpki_cache_effective_expire_seconds` in `rbgp metrics`. A host-name
  cache whose latest dial failed also prints `Last error: ...` under its row,
  and JSON reports the same text as `last_error` (`null` when there is none or
  the daemon predates the field).

`rbgp doctor` reads the same inventory from the daemon (`ListCaches`). The
daemon-side `rpki.cache.<addr>.session` check is green while the session is
established and warns when it is down, stating whether a contribution is
still retained and its age. It matches the `ListCaches` row by the cache's
configured address, and a down detail includes that row's
`last_error` when present. That check needs a token that can read RPKI
cache state; without one it warns that the state is unavailable. The
daemon-side `rpki.vrp_table` check is green only when the merged VRP count is
nonzero and every configured cache reports retained accepted complete
End-of-Data readiness; it names configured caches whose readiness is `0`
separately from caches missing from the metric snapshot. Doctor also probes
every configured cache from the `rbgp` process
(`rpki.cache.<addr>.reachable_from_cli`); that raw connect reflects only the
CLI's network vantage and warns on failure. It resolves a host name with the
CLI's resolver and sends no TCP MD5 or TCP-AO credentials. A cache that
requires them can drop this probe. Different DNS answers can also cause
the probe to fail while the daemon is connected. Check `.session` before treating the
warning as an outage. In these check names, `<addr>` is the configured
address text.

`bgp_rpki_cache_end_of_data_ready{cache}` is `0` at startup, becomes `1` only
after an accepted, complete, validated End of Data (including an empty table),
and remains `1` while that cache's retained contribution stays usable through
disconnect or resynchronization. It returns to `0` after flush or expiry. This
is cache readiness, not connectivity (`bgp_rpki_cache_connected`), merged-table
availability, policy matchability, or a startup gate.

### BMP collector unreachable

`bmp_collector_connected{collector}` is `1` while a collector connection is
established and `0` from startup or after a disconnect. `rbgp bmp` shows the
same state for every configured collector together with its last error. The
gauge series is removed when a live change removes the collector.

A collector host that loses power or its network closes nothing. The daemon
ends the connection once the host has not acknowledged anything for two
minutes, so the gauge goes to `0` two to three minutes after the loss. The same
limit applies to a collector that stops reading: when its receive window stays
full for two minutes, the daemon disconnects it. It also disconnects a
collector when one write blocks for five seconds.

Each BMP client reconnects independently with backoff (default
`reconnect_interval` = 30s). During disconnection, BMP events for that
collector are dropped. No routing state is affected — BMP is purely
observational. On reconnect, the client sends a fresh Initiation message and
the manager replays cached Peer Up state. The `loc_rib` and `rib_in_post` views
then get a fresh table dump closed by End-of-RIB. For `rib_in_pre`, enable
`retain_pre_policy` on the neighbor to recover its IPv4 and IPv6 unicast
table, including rejected routes. Without retention, `rib_in_pre` resumes
live updates only. The `rib_out_post` view always resumes live updates only.

Use the drop counters to distinguish two queues:

- All neighbors and views share one queue of 4,096 live events *before*
  the daemon sends them to collectors. Check `bmp_source_drops_total` and
  `bmp_loc_rib_source_drops_total`. Splitting views across collectors
  does not isolate them at this queue.
- Each collector connection has its own queue of 4,096 messages for all
  its views. Table dumps and held changes wait when that queue is half
  full. Live messages outside the dump go straight to the queue without
  waiting. A burst can fill it even if the collector reads without delay.
  Check `bmp_collector_drops_total{phase="fan_out"}`.

If the shared queue drops a live change of the `loc_rib` or `rib_in_post`
view, the daemon closes the connection of every collector of that view.
A collector that also monitors `rib_in_pre` or `rib_out_post` then loses
any history outside those tables. For established IPv4/IPv6 unicast
sessions, the experimental
[`replay-out` operation](api.md#replay-one-peers-unicast-routes-with-terminal-eors)
can rebuild an eligible collector's outbound inventory by reannouncing routes
on the live BGP session. The CLI confirms scheduling; terminal BMP EoRs are
required for a complete capture.

If the shared BMP queue fills as a BGP session comes up, routing starts
without waiting for Peer Up. The daemon retries Peer Up on the next mirror
or after one second, behind any previous Peer Down. Until then it skips and
counts that session's route mirrors and statistics, and refuses `replay-out`.
Peer Up can stay pending as long as other sessions keep the queue full.
Collectors see no reset for these missed updates. If the session ends first,
they see neither Peer Up nor Peer Down. Loc-RIB monitoring remains independent.

Once `bmp_stream_diverged` clears, check `bmp_source_drops_total` for losses.
To rebuild Adj-RIB-In, discard the incomplete view at the collector and run
`rbgp neighbor 10.0.0.2 refresh-in` for a peer that negotiated Route Refresh.
This asks the peer to reannounce its routes. The collector sees the incoming
UPDATEs; command success does not mean the replay finished. Watch for further
drops during the refresh. `replay-out` rebuilds only the outbound view.

During coordinated shutdown, the BMP manager first queues final Peer Down
messages. Connected clients drain that queue, send BMP Termination, and flush.
Disconnected clients stop their active connect or backoff wait, and every BMP
client shares one aggregate two-second drain budget; a stalled collector cannot
multiply daemon shutdown latency by the number of configured collectors.

The RIB can still process departing peers after the BMP manager stops.
These last Loc-RIB changes can increment `bmp_loc_rib_source_drops_total`
with `reason="channel_closed"` even on a prepared restart. If a drop
coincides with shutdown, check for Loc-RIB Peer Down and Termination,
then compare the fresh dump after reconnect with the current RIB. A
closed channel during normal operation needs investigation.

### BMP collector switch still settling

A SIGHUP or config transaction that changes `[bmp]` collectors reports
configuration success once the new configuration is accepted; the daemon
applies it in the background, retrying across the RIB, BGP sessions and BMP
manager until the newest settings are in place. During that window
`bmp_switch_pending` is 1 and `rbgp doctor` reports `bmp.switch_pending`
yellow. BGP sessions continue throughout, and unchanged collectors keep their
sessions. Wait for the gauge to clear before assuming changed or added
collectors and views are live.

A step that takes longer than five seconds logs one warning that names it
(`RIB`, `session` or `collectors`). A large table can keep the RIB busy
for longer than that; the daemon keeps waiting and the switch finishes when the
RIB has caught up. The reload or transaction record says that the switch had
not finished when the record was written. It is not updated later, so use the
gauge for the current state.

### gNMI dial-out collector unreachable

Each `[gnmi_dialout]` target dials independently, retries with capped exponential backoff (`backoff_initial`, doubling to `backoff_max`), logs one `warn` per outage and one `info` on connect, and never affects BGP operation when down; repeated retries log at `debug`.
A target is connected (`gnmi_dialout_connected{target}=1`) when Publish response headers arrive, or on the first 250 ms observation tick after the outbound stream receives a response, whichever comes first; a stream that never reaches that point ends as a failed connection without a resync.
Response headers are optional for receive-only collectors. The 10-second connection limit covers TCP and TLS only; a peer that never speaks HTTP/2 is found by HTTP/2 keepalive after about 6.5 minutes.
A session reconnects when its local subscription queue stays non-empty without an outbound handoff for 600 seconds; the queue count includes terminal errors after the producer exits. A collector that stops reading while the queue is empty is not detected.
Behind a proxy that ends HTTP/2, the state of the collector behind it is unknown.
`gnmi_dialout_last_publish_timestamp_seconds{target}` records the last local transport handoff, not collector acknowledgement; an idle subscription is not a stall.
The retry delay and warning restart when the outbound stream received a response and the session lasted longer than the preceding delay, including stalls and other transport failures. A subscription error restarts them as soon as the stream received any response. Failed or refused connections grow the delay.
Session exit aborts that session's transport tasks; every (re)connection restarts the subscription from a fresh initial snapshot + `sync_response`, so the disconnect window is not replayed (BMP, Prometheus, and the daemon logs are the durable record).

### MRT dump failure

The output directory is created lazily when a dump is due. If it cannot be
prepared as a directory, the manager fails that dump before requesting a
full-table RIB snapshot. The manager records each failed dump with its stage
in `mrt_dump_failures_total{stage}` and logs one error line. A connected
`TriggerMrtDump` caller also receives the error. Count the RPC error and the
matching log entry as one failure. Periodic dumps continue on the next interval
without replaying missed intervals in a catch-up burst. The daemon does not
crash on MRT failures. Dump health is exported as the `mrt_*` metrics (see the
MRT table under Metrics below):
`mrt_dump_failures_total{stage}` names the failing stage and
`mrt_last_dump_success_timestamp_seconds` stops advancing. The shipped
`MrtDumpStale` alert (severity `warning`) compares Prometheus time with the
later of process start and the last successful dump timestamp. It fires if
that age exceeds twice `dump_interval` for five minutes. A slow daemon clock
can trigger the alert while files are arriving; a fast one can hide a stall.
Check clock sync and whether `mrt_dump_bytes_written_total` is increasing.
A slow file write or sync can delay `rbgp mrt-dump` without holding up
BGP sessions or health checks. Leaving `[mrt] max_files` unset retains every
periodic and on-demand dump indefinitely and can fill the filesystem holding
`output_dir`; `rbgp doctor` warns as `mrt.retention` when it is omitted.

If an on-demand request is already canceled when the RIB actor handles it, the
actor skips route materialization. Cancellation observed while the manager
awaits the RIB reply prevents encode and file publication. Snapshot cloning is
synchronous actor work: a clone already running cannot be interrupted.

### A directly connected link fails (fast external failover)

When the kernel's interface state shows that the interface carrying an eBGP
session lost carrier, went administratively down, was removed, or lost the
session's local address, the session closes at once rather than at hold-timer
expiry ([how a session qualifies](configuration.md#fast-external-failover)).
Look for:

- the `fast external failover: ...` WARN lines (see
  [Key log messages](#key-log-messages)), which name the interface and the
  reason;
- a neighbor last error such as
  `fast external failover: interface eth1 (ifindex 4) carrier lost`, which is
  also the `reason` of the `SESSION_LOST` event in `rbgp events`;
- `bgp_session_down_total{reason="local_no_notification"}` increasing.

The session's routes are withdrawn, not held under Graceful Restart, and the
session reconnects on its normal retry timer once the link is back. A
configuration change in progress does not hold the check until it ends: the
peer manager continues serving link-state changes while it waits on the RIB
or a session. A
confirmed interface-down that follows an earlier transport loss also purges
the routes that loss left under Graceful Restart, through the neighbor's
session. An idle `[[dynamic_neighbors]]` member has no session left to do
that: its retained routes stay until its GR or LLGR timers expire, a reconnect
completes the restart, or the member is deleted. On a confirmed
interface-down, rustbgpd checks the current state: a down that recovered
before the session checked, with the TCP connection still up, finds no
current local failure requiring teardown and leaves the session up. How short an outage this absorbs depends on scheduling
and is not a fixed threshold. A surviving session does not prove forwarding is
healthy; BFD and the hold timer still apply. Nothing is
stopped while the link state is unknown: when
`bgp_netlink_subscription_overruns_total{actor="fast_external_failover"}`
increases, sessions are checked again only after a fresh interface dump
succeeds, and the hold timer or BFD covers the gap.

Changing the default route alone does not trigger fast external failover;
if the change cuts the path to the peer, BFD or the hold timer can still
end the session. If BFD times out after fast failover has closed BGP, it
can still hold off reconnection until BFD reports `Up` or remote `AdminDown`.
Wildcard BGP and metrics listeners stay bound through link and address
changes and can accept connections on a new local address.

A session that keeps flapping with the link is reporting a flapping link.
Dampen carrier where it originates (for example the bond's `downdelay`). To keep
a session up until its hold timer instead, set
`fast_external_failover = false` on the neighbor or its peer group (hot-applied
on SIGHUP), or in `[global]` (restart-required).

### Peer max-prefix exceeded

Set [per-member limits](../cookbook/manrs-ixp-action1.md#per-member-prefix-limits)
on the neighbor or its peer group. To warn before the limit, set
`max_prefix_warning_percent` below 100. Keep `max_prefix_action = "shutdown"`
for a hard stop. `"block"` requires per-family limits without an aggregate
`max_prefixes`; `"warning"` keeps accepting routes.

With the default action, when a peer exceeds `max_prefixes`, `max_prefixes_ipv4_unicast`, `max_prefixes_ipv6_unicast`,
the pre-policy `max_prefixes_received_ipv4_unicast` / `max_prefixes_received_ipv6_unicast`
bounds, or a non-unicast `max_prefixes_<family>` bound (VPN, labeled unicast,
EVPN, FlowSpec, RT-Constrain, BGP-LS `linkstate` or BGP-LS VPN `linkstate_vpn`),
the daemon sends a NOTIFICATION and tears down the session. Without negotiated
Notification GR this is Cease/1 (Maximum Number of
Prefixes Reached). With the RFC 8538 N-bit, the daemon sends outer Cease/9
(Hard Reset) whose data encapsulates the same Cease/1 reason and RFC 4486 data,
preventing the over-limit routes from being retained as stale. By default the
peer is not automatically re-enabled — use `rbgp neighbor <addr> enable` or the
gRPC `EnableNeighbor` RPC to restart it.
A daemon restart clears the latch. Set `admin_down = true` before restarting
if the peer must stay down.

If a trial limit stopped a neighbor and the save failed, or a confirmed
transaction was aborted or expired, check the rejection or rollback result
before enabling it. After restoring the previous settings, rustbgpd requests
one restart if the reported count fits those settings. A restart request
does not mean the session is Established. Dynamic neighbors must reconnect
and interface-only neighbors need a binding. Earlier stops, later operator
actions and Add-Path violations still require normal recovery. See the
[reload matrix](reload-matrix.md).

`max_prefix_action` selects a non-teardown response instead. Under `"block"`,
a net-new prefix that would take a slot beyond a full per-family bound is
withheld — never installed, never delivered to the RIB — while the session
stays Established; attribute changes and new Add-Path identities for prefixes
already accepted still pass. The first withheld prefix opens a blocking episode
(one warn log line, `bgp_max_prefix_blocking{peer,family,stage}` = 1, the
`inbound_prefix_limits[]` row in `rbgp neighbor <addr>` reports
`blocking=inbound_prefix_limit_reached`) and increments
`bgp_max_prefix_blocked_total` once for that episode; prefixes withheld later in
the same episode are not counted again. When usage falls back under the bound (a
withdrawal, an enhanced-refresh sweep, or a raised limit), the bound is
removed, or the action leaves `block`, the episode ends and the daemon sends
one plain ROUTE-REFRESH per affected family so the peer replays what was
withheld. Without negotiated route refresh, peer reannouncement or a session
reset is required. With `retain_pre_policy`, the session keeps the unicast
routes an accepted-prefix bound withholds and evaluates them again as slots
free up, so the episode ends only when none is withheld, and no refresh is
sent. Otherwise a replay that overflows again opens a new episode, so a peer
churning at its bound can trigger repeated full replays — `block` is a
containment mode, not a steady-state one. Under `"warning"` the daemon only
reports and keeps accepting. Neither mode latches the peer or sends a
NOTIFICATION, and `max_prefix_action = "block"` requires the aggregate
`max_prefixes` to be unset.

For every negotiated Add-Path receive family (IPv4/IPv6 unicast, VPNv4/VPNv6
and IPv4/IPv6 labeled unicast), a nonzero `add_path.receive_max` also caps
retained path IDs **per prefix** (per RD + prefix for VPN). Unset or
zero, a default cap of 1024 path IDs per prefix applies and always behaves
as `"block"`, independent of `max_prefix_action`; it advertises no
Paths-Limit capability. Either cap counts accepted IDs, plus, for unicast,
rejected IDs only when that family's
`max_prefixes_received_*` bound enables rejected-identity tracking. Without
that bound, a denied path does not occupy a receive-cap slot; rejected-route
diagnostics remain separately capacity-bounded. An existing ID can be
replaced at the cap, and a withdrawal releases its slot. Under `"block"`, a
net-new over-limit ID is withheld; recovery requires peer reannouncement or
a session reset. With `retain_pre_policy` and no received-prefix bound, the
session keeps the withheld unicast ID and evaluates it again when its prefix
has room. Changing `"block"` to `"warning"` lets withheld IDs in: kept ones are
evaluated again, and for the others the session requests one route refresh for
each family that had an over-limit ID. Under `"shutdown"`, the peer receives
Cease/1 and is latched off as above, and the attempt counts as `"shutdown"` at any `receive_max`.
While the session evaluates
[kept routes](configuration.md#keep-pre-policy-routes-retain_pre_policy) again,
an over-limit unicast ID it keeps waits for the result instead. It counts as an
attempt also if there is room for it in the end. Evaluating a kept over-limit ID
again is no further attempt.
Under `"warning"`, the excess is admitted and counted as a warning only
below a hard ceiling of `max(receive_max, 1024)` path IDs per prefix; at the
ceiling it is withheld and counted as `"block"`. So `"warning"` warns only
between `receive_max` and 1024, and blocks at the cap when `receive_max` is
1024 or more. `receive_max = 65535` admits up to 65,535 paths per prefix. `bgp_add_path_receive_limit_attempts_total`
counts net-new ID admission attempts beyond the cap, including repeated
attempts to send a withheld ID. Replacing an already admitted ID does not
count. The counter is labeled by peer, family and action; the default cap
records `action="block"`. The
`bgp_max_prefix_*` gauges and counters continue to describe
unique-prefix bounds, not this path count. A `receive_max` config edit
rebuilds the session; a lower cap applies to the replacement session, not as
an in-place trim of previously retained paths.

`max_prefix_warning_percent` adds a threshold to any action. Each time usage
reaches that percentage of a bound, the daemon logs `max prefix warning
threshold crossed` and increments `bgp_max_prefix_warning_total{peer,family,stage}`.
Usage must fall below the threshold to re-arm it. If a `max_prefix_warning`
event for the same bound is still queued, `rbgp watch` shows one event with
the first crossing's values and the number of crossings.

Setting the inheritable, non-zero `max_prefix_restart_seconds` opts that peer
into exactly one restart attempt after the hold-down. A second breach creates a
new hold-down. Failure to deliver the timed session `Start` command consumes
that attempt and remains latched off until explicit enable; successful delivery
removes the latch and returns the session to ordinary TCP/OPEN retry. A dynamic
peer is never dialed: its attempt, like an explicit enable, removes it until it
connects again.
Peers whose hold-downs expire together share one 500 ms command-delivery window,
so a stalled session cannot multiply the restart delay across the due set.
`Start` delivery failure replaces `last_error` with the cause and the exact
`rbgp neighbor <addr> enable` recovery action.
A live edit of `max_prefix_restart_seconds` while a countdown is armed
reschedules the single pending attempt to now + the new duration; the
superseded deadline never fires. Removing the duration cancels the countdown,
and adding one to an already-latched peer does not retroactively restart it —
explicit enable remains the recovery path in both cases. Peer-group edits
inherited by dynamic peers follow the same rules. Session-generation
replacement, explicit disable, neighbor removal, and dynamic-range replacement
cancel an existing countdown rather than carrying it into new policy.

An operator disable or a configured `admin_down` reads as `Idle (Admin)` in
`rbgp neighbor` and its detail view, with `Admin State` naming the owner
(`disabled by operator` or `disabled by config admin_down`). A neighbor whose
session task crashed three times within ten minutes reads as `Idle (Crash)`,
with `Admin State` `latched down after repeated session task crashes` and a
`Last Error` that names the crash, its time and the enable command. The JSON
`admin_state` is `operator_disabled`, `config_admin_down`,
`session_crash_latched` or `max_prefix_latched`, and `enabled` otherwise;
`state` stays `Idle`. When several owners hold one neighbor, the crash latch
wins, then the max-prefix latch, then `admin_down`, then the operator (see
[Administrative state](api.md#administrative-state)). Disabling a session
does not replace its error, so for an operator or `admin_down` hold the detail
view labels it `Error Before Disable`: it is the failure from before the hold,
not why the neighbor is down. A plain `Idle` with no suffix is not held down
administratively; the daemon starts it when nothing else withholds it (strict
BFD, or an interface-only neighbor with no bound link-local address).
`rbgp doctor` reports a crash latch, or a max-prefix latch with no armed
restart, as a stuck peer that names the latch and the last error, rather than
as administratively disabled. It warns when a disabled neighbor's session is
still `Established` because it has not taken the stop yet, or does not answer
the state read. A hold reported by the daemon is shown even when the session
read is stale.

Before an explicit enable, inspect the latch:

```bash
rbgp neighbor <addr>
rbgp --json neighbor <addr>
```

Human output shows a latched neighbor's state as `Idle (PfxCt)` and reports
`Admin State` (`latched down after max-prefix shutdown`), the configured
`Max-Prefix Action` (`shutdown`, `block` or `warning`), the configured
`Max-Prefix Restart`, an active `Max-Prefix Hold-Down` countdown, and
`Last Error`. JSON keeps the effective disposition in `max_prefix_action`
(`restart` while a timed shutdown attempt is armed):
`admin_state` (`max_prefix_latched`), `max_prefix_action`,
`max_prefix_restart_seconds`, `max_prefix_restart_remaining_millis`, and
`last_error`. A configured timer has an armed attempt only while the remaining
field is present: after `Start` delivery failure consumes its one chance, the
effective action is `shutdown`, the countdown is absent, and explicit enable is
required. Successful delivery clears the latch and hands recovery to ordinary
TCP/OPEN retry; it does not mean that the session is already Established.
Explicit enable clears the latch, including any armed countdown, and requests
an immediate start (subject to strict BFD withholding).

From Prometheus, `bgp_max_prefix_latched{peer,interface}` (see the
[Health metrics](#health)) is 1 for exactly this latch. It returns to 0 on
explicit enable, or when the timed hold-down expires into a successful restart
or, under strict BFD, into the BFD withhold (BGP then starts on BFD Up or
remote `AdminDown`).
The latched peer also reads `bgp_peer_admin_enabled` = 0, so the shipped
`BgpSessionNotEstablished` alert stays silent for it. The shipped
`BgpMaxPrefixLimitExceeded` alert pages on the breach, naming its `family` and
`stage`, and resolves 10 minutes later; `BgpMaxPrefixLatched` keeps firing
until the latch clears. A
session-crash latched peer is the same shape: `BgpSessionCrashLatched` holds
until an explicit enable. For a
`max_prefix_action = "block"` episode, the shipped `BgpMaxPrefixBlocking` alert
warns after `bgp_max_prefix_blocking` has stayed 1 for 5 minutes, and
`rbgp doctor` warns on each blocking `inbound_prefix_limits[]` row.

Neighbor detail also reports the session actor's O(1) aggregate
max-prefix-counted NLRI identity count plus unique IPv4- and IPv6-unicast
prefix counts. Each count is paired with its effective finite limit and
remaining headroom;
an absent limit is rendered as `unlimited` and remains absent (never zero) in
JSON and gRPC. The aggregate includes all max-prefix-counted NLRI, while the
family counts cover unicast only. If the session query times out, the snapshot
is marked stale. The configured scalar limits remain visible, but
`inbound_prefix_limits` has no rows and `rejected_routes_retained` is absent.
Retry before computing headroom: the zero counts are placeholders.

Prometheus exposes the same live actor authority as
`bgp_max_prefix_usage`, `bgp_max_prefix_limit`, and
`bgp_max_prefix_headroom`, keyed by `peer`, `family` and `stage`. `family` is
`aggregate` or a canonical family label (`ipv4_unicast`, `ipv6_unicast`,
`l3vpn_ipv4_unicast`, `l3vpn_ipv6_unicast`, `ipv4_labeled_unicast`,
`ipv6_labeled_unicast`, `l2vpn_evpn`, `ipv4_flowspec`, `ipv6_flowspec`, `rtc`,
`linkstate`, `linkstate_vpn`).
`stage` is `accepted` (counted after import policy) or `received` (counted
before import policy). The two labels name the bound's configuration key:
`max_prefixes_ipv4_unicast` is `family="ipv4_unicast",stage="accepted"`,
`max_prefixes_received_ipv4_unicast` is `family="ipv4_unicast",stage="received"`,
and the neighbor-wide `max_prefixes` is `family="aggregate"`. Usage is the session actor's enforcement count, not an
alias for `bgp_rib_prefixes`: in particular, unicast Add-Path IDs collapse to
one unique prefix while the aggregate also includes max-prefix-counted
non-unicast identities. Join `bgp_max_prefix_usage{stage="accepted"}` and
`bgp_rib_prefixes` with `on(peer, family)` for IPv4/IPv6 unicast, EVPN and
FlowSpec. Aggregate, VPN-unicast, labeled-unicast, RTC and BGP-LS usage rows
have no `bgp_rib_prefixes` counterpart. The RIB side counts every Add-Path
path. Limit and headroom
series exist only for finite configured bounds. The `stage="received"` series
(`ipv4_unicast` and `ipv6_unicast` only) report the pre-policy count bounded by
`max_prefixes_received_*` (announced prefixes, accepted or rejected) and
exist — usage included — only while that bound is configured, because
rejected identities are not tracked otherwise. A non-unicast family series
exists only while its `max_prefixes_<family>` bound is configured; its usage counts unique accepted routes with Add-Path paths
collapsed, while the aggregate keeps counting VPN and labeled-unicast Add-Path
paths separately. All capacity families are
removed when the session goes down and republished from fresh actor state on
reconnect; GR-retained RIB rows therefore never appear as live session usage.

### Prefix limits far above real use

A limit far above what a neighbor sends does not stop a leak. This happens when
the number comes from PeeringDB, a peer group or a generator default rather
than from the session. `rbgp neighbor prefix-limits` compares every finite
inbound limit with the count it is enforced against, and suggests a lower one:

```text
$ rbgp neighbor prefix-limits
Neighbor    Family        Counted   Count  Limit   Ratio  Suggested  Note
192.0.2.11  ipv4_unicast  received    400  50000  125.0x        800  limit is more than 10 times the count
192.0.2.12  ipv4_unicast  accepted      3    100   33.3x          -
192.0.2.13  ipv4_unicast  accepted      -  50000       -          -  no suggestion: session is down
```

`Counted` is the limit's `stage`: `received` limits count routes before import
policy, `accepted` limits after it. The command is read-only. Name a neighbor
(`rbgp neighbor 192.0.2.11 prefix-limits`) to see only that one.

The suggestion is twice the current count and at least 100 above it. It is
shown only when it is below the limit; the command never suggests a higher
limit, because a count close to its limit can be a leak. The factor of two is
a rustbgpd choice. It uses one reading, so compare it with the neighbor's peak
in `bgp_max_prefix_usage` before you lower a limit: under the default
`shutdown` action, a limit below current usage tears the session down.

A limit is high when it is more than ten times the count, with counts below
100 treated as 100, so a limit of 1,000 or less is never high. In JSON the
result is `status`, and `note` gives the reason in words:

| `status` | Meaning | `suggested_limit` | In `rbgp doctor` |
|---|---|---|---|
| `ok` | The limit is not high | when below the limit | no |
| `high` | The limit is high | yes | yes |
| `few_routes` | The limit is high, but fewer than 10 routes are counted | yes | no |
| `no_routes` | The session is up and no routes are counted | no | no |
| `just_established` | The session has been up for less than 5 minutes | no | no |
| `session_down` | The session is not Established; `count` is absent | no | no |
| `unavailable` | The session did not answer, or the daemon is too old to report limits by family (before 0.79.0); `count` is absent, and `note` says which | no | no |
| `no_limit` | No finite inbound limit; `family`, `stage` and `limit` are absent | no | no |

The state of the session comes first. A neighbor without a limit shows
`no_limit` only once its session has been up for 5 minutes. Until then it shows
`just_established`, `session_down` or `unavailable`.

The daemon reports the limit in force, not where it was set. A limit inherited
from a peer group or taken from arouteserver's general limit is judged like any
other.

`--clients-yml` prints the suggestions as arouteserver `clients.yml` entries.
Add the keys to the client's existing `max_prefix` block and keep its other
keys: replacing the block drops a client's own `action` and `restart_after`. A
client limit takes precedence over PeeringDB and the general limit.

`count_rejected_routes` covers both address families, including one that has no
limit in rustbgpd but gets one from PeeringDB or the general limit. A client
whose IPv4 and IPv6 limits use different counting stages is therefore left out.
Comments name every suggestion left out and why; the aggregate, other families
and neighbors that are not route-server clients have no place in the file.

### Memory is high

`rbgp health` shows no memory use and the alert pack has no alert for it, so
alert on the limit of the service or container. Compare the use with the routes
before you restart anything: a restart ends every session and usually comes
back to the same size.

```bash
systemctl show rustbgpd -p MemoryCurrent -p MemoryPeak -p MemoryMax
rbgp metrics | grep -E '^(process_resident_memory_bytes|jemalloc_(allocated|resident)_bytes)'
rbgp metrics | grep -E '^bgp_rib_(prefixes|loc_prefixes|attr_intern_global_size)'
rbgp metrics | grep -E '^bgp_(rejected_routes_retained|peer_outbound_writer_bytes|update_group_residue_entries)'
```

| What you see | Meaning | Next step |
|---|---|---|
| `bgp_rib_prefixes` rose for one peer | It sends more routes than before | [Check its prefix limit](#prefix-limits-far-above-real-use); ask the peer, or lower the limit |
| `bgp_rejected_routes_retained` is large | Rejected routes are kept so that `--rejected` can show them | Lower the [retention limit](configuration.md#rejected-route-retention-policyreject_retention) |
| `bgp_peer_outbound_writer_bytes` stays high, or `bgp_update_group_residue_entries` keeps growing | A receiver reads slowly, and its updates wait here | [Find and isolate the slow peer](#slow-peers-detection-and-isolation) |
| `jemalloc_allocated_bytes` is far below `jemalloc_resident_bytes` | Memory from an earlier peak, such as a reload or a full refresh, that the allocator has not returned | Nothing to fix; the next peak uses it again |
| All of them are steady and the total fits the number of routes | The host is too small for the table | [Size the host](../how-to/size-a-host.md) |
| `jemalloc_allocated_bytes` keeps rising while the route counts stay level | Possibly a fault in the daemon | Collect `rbgp doctor` twice, an hour apart, and [report it](../../SUPPORT.md) |

After an unexpected restart, check `oom_kill` in the cgroup's `memory.events`
or `journalctl -k`: the kernel stops the daemon without a message in its log.

### SRv6 service route is visible but cannot be selected

An accepted route with a semantically unusable applicable SRv6 Service TLV
remains in Adj-RIB-In, but is excluded from best-path selection and export.
For unicast, `rbgp rib --prefix <cidr> --explain` reports
`srv6_sid_invalid`; an exact EVPN selector uses
`rbgp evpn explain ip-prefix --rd <rd> --prefix <cidr>`. This is distinct from
an import-policy rejection. For VPN, `rbgp rib --prefix <cidr> --rd <rd> --explain` reports
`srv6_sid_invalid` on the retained candidate. `rbgp rib vpn received <peer>`
(`ListVpnRibRoutes` with `view = FAMILY_ROUTE_VIEW_RECEIVED` and
`neighbor_address` set to the source peer) inspects Adj-RIB-In, and the export
trace `rbgp rib --prefix <cidr> advertised <peer> --explain --rd <rd>` reports
`srv6_sid_invalid` when every received candidate for that RD and prefix has an
unusable SID.

This is not malformed-attribute handling. A malformed recognized Service TLV
is treated as withdrawn; a malformed generic Prefix-SID attribute is discarded
while the route remains. See [SRv6 Service framing](path-attribute-registry.md#srv6-service-framing-within-prefix-sid)
and [service eligibility](path-attribute-registry.md#srv6-service-eligibility)
for the canonical rules. These reflection checks do not add SRv6 PE import,
service origination, Service TLV updates when the next hop changes, or
forwarding. The optional `reconstructed_sid` in VPN and EVPN inspection views
is display-only and does not affect selection.

The controlled [M111 VPN receipt](../artifacts/interop/m111-srv6-eligibility-20260906T200426Z/README.md)
records valid VPNv4 and VPNv6 reflection; it does not exercise invalid VPN SIDs.
The [M112 EVPN receipt](../artifacts/interop/m112-srv6-semantic-20260906T200333Z/README.md)
records invalid-candidate exclusion and recovery for one MAC-only Type 2 SID
Structure replacement.

### Shared VPN encoding

Clean VPNv4/VPNv6 update-group members with the same announcement inventory
share one route payload and encoded UPDATE stream. Source exclusion, differing
RT-Constrain membership, dirty recovery and exact-export rejection retain each
member's own view. Transport reuses the stream only when its export profile
produces the same wire bytes, including label, Add-Path and next-hop handling;
otherwise it encodes the member's payload locally. Withdrawals and terminal
markers remain ordered per member. This does not enable EVPN group ownership.

### Update-group recovery fallback

A grouped member whose outbound UPDATE could not be sent is marked dirty and
resynced by the RIB, retried every second. Before the group's shared view
advances, the RIB keeps a compact proof of the unicast and VPN keys that member
actually admitted, so the resync withdraws exactly what the peer holds and no
longer should. When that proof is unavailable, the member falls back to
conservative withdrawal: its resync withdraws every candidate prefix it may
have advertised, including some the peer never received, then re-announces
the current table. The session is not reset and EVPN recovery is unaffected,
but receivers see extra withdrawals, and a large fallback produces withdrawal
churn downstream.

Each fallback carries one cause, the `cause` label of
`bgp_update_group_recovery_fallback_total`:

| Cause | Meaning |
|-------|---------|
| `peer_limit` | One peer's proof would exceed the fixed 64 MiB per-peer recovery cap. Of the two key lists that clients share after a restart, one per unicast family, the cap counts only the larger |
| `daemon_limit` | All retained proofs would exceed the fixed 512 MiB per-daemon recovery cap, which counts each shared list once |
| `allocation_failure` | A proof allocation or checked capacity calculation failed |
| `missing_proof` | No complete pre-commit proof or valid admitted batch existed for the missed delivery. This is the ordinary outcome of some missed sends, not resource pressure |

During a restart hold, if a client's sent-route record cannot grow after an
export policy change, an update that needs more space waits as a unit, including
any withdrawals in it. The wait can last until the
[restart window](configuration.md#planned-restart-window) ends, then the paged
sweep of the old routes, subject to writer availability. The same applies to a
client whose paged first table stopped for lack of space and which still has
more than 1,024 routes to withdraw in the held family; its withdrawals in the
other family go out at once. Look for
`bgp_update_group_recovery_fallback_total` by cause and
`bgp_outbound_commit_refusals_total{reason="selection_gate"}` for the client.

IPv4 and IPv6 unicast are released separately. A client without a sent-route
record gets the released family right away, although the other one is still
held: every route once, and conservative withdrawals for everything else that
it may have. After that it gets only changes, those of its VPN routes
included. The same applies while a VPN family is held and unicast is released.
Its resync stays pending until the last family is released. That resync sends
the routes again, and it may send the same withdrawals again.

If the client changes or leaves its update group before the new policy's
routes reach it, rustbgpd may send route attributes again after the hold,
including unchanged attributes.

The two caps are compiled-in constants that account for reserved proof
capacity, not configuration settings or RSS limits. The daemon exports them as
`bgp_update_group_recovery_limit_bytes{scope="peer"}` and
`{scope="daemon"}`; compare `bgp_update_group_recovery_bytes` and
`bgp_update_group_recovery_peak_bytes` with the daemon cap to judge headroom.
The Grafana "Update-group recovery" panel plots the fallback rate by cause
with the charge, peak and both caps.

The daemon logs a warning naming the affected `peer` and `cause` when a
fallback starts. For a limit cause, the admitted-key warning also carries
`limiting_peer`, the peer whose recovery charge exceeded the per-peer cap
(`None` for the other causes), with the attempted per-peer and per-daemon
byte charges. The counter counts each peer once per fallback episode and never
resets before a daemon restart.

Per-peer state is in `rbgp neighbor <addr>` and `NeighborState`:

- `Outbound Resync: pending for <duration>` (`outbound_resync_pending`,
  `outbound_dirty_seconds`) while the resync is outstanding.
- `Recovery Fallback: <cause>` (`update_group_recovery_fallback`) until the
  member's resync completes.
- `Prefixes Sent: <n> (pending outbound resync)` (`prefixes_sent_pending`)
  while `<n>` is the group's desired count rather than delivered state, or
  leaves out routes whose withdrawal the resync still owes. The neighbor table
  shows the same count as `~<n>`. In this window, `rbgp rib advertised <addr>`
  refuses if the peer has no admitted baseline or its resync still owes unicast
  withdrawals. Otherwise it lists the baseline.

`rbgp doctor` adds two checks. `peer.<scoped-address>.outbound_resync` is
yellow while a fallback cause is set or outbound work has been pending for
60 seconds or more, and green for a shorter wait. Settled peers add no check.
The time includes policy and dataset changes in pages, even while the pages
are progressing. After an export-policy change during a restart hold, a
client can also be pending until the hold ends, bounded by the
[restart window](configuration.md#planned-restart-window).
Nothing is retried then, and the check, like the one of the latest reload, turns
green by itself after the hold. `rib.update_group_recovery` is yellow when the
`peer_limit`, `daemon_limit` or `allocation_failure` count is above zero since
daemon start, or when the current recovery charge is above 75% of the daemon
cap, and green otherwise; `missing_proof` alone stays green. A daemon that does
not export the cap gauge gets the counter verdict only. Both warnings retain
exit status 0.

**A new RTBH route during selection deferral.** While RFC 4724 selection
deferral is active, the RIB normally sends API-injected RTBH routes (see
[Graceful Restart](configuration.md#graceful-restart-rfc-4724)). If the RIB
could not keep a sent-route record for a member (`peer_limit`, `daemon_limit`
or `allocation_failure`) and the member's resync is on hold in a negotiated
unicast family, the RIB can send it a new RTBH route in that family
only when counts of what this daemon has advertised to the peer show that the
peer does not already hold a route at that prefix. It checks two counts. If
every route advertised to the peer in the family was injected locally, an RTBH
prefix of any length that is not among them is absent. Otherwise, for a /32 or
/128 RTBH route only, it is absent if every host route advertised in the family
was injected locally. Two cases fail both checks: a non-host RTBH prefix, such
as a /24 tagged BLACKHOLE, after this daemon has advertised the peer routes
learned from other neighbors in that address family; and a /32 or /128 RTBH
route after this daemon has advertised the peer a host route learned from
another neighbor in that family. Routes the peer learns over its other BGP
sessions play no part. In those cases the RIB holds the new RTBH route for that
peer until selection deferral releases, then sends it with the peer's resync.
With no record, changes to an RTBH route the peer already received do not
wait for selection to resume. If the writer was full,
the RIB retries the latest attributes when the writer drains, even if recovery
proof was refused after the change. The
[restart window](configuration.md#planned-restart-window) bounds selection
deferral, not the resync that follows. The
`peer.<scoped-address>.outbound_resync` doctor warning names these cases while
the fallback and an active selection deferral in a unicast family the peer
negotiated coincide.

A third exception applies if you change export policy during the hold and
the client's sent-route record cannot grow. The RIB keeps that record to
withdraw routes the new policy denies. A new RTBH host route that needs
space in the record, or the withdrawal of another route in the same update as
an announcement that needs space, can wait until the hold ends and the RIB
finishes sweeping the old routes. The same wait can apply if a paged first
table stopped for lack of space and more than 1,024 routes of the held family
still have to be withdrawn. A deleted RTBH route does not wait for that. If the
other address family is being released, it waits at most for that release. Check
`bgp_update_group_recovery_fallback_total` and
`bgp_outbound_commit_refusals_total{reason="selection_gate"}`.

If a peer reconnects outside an update group during deferral and then joins
one, the RIB keeps the counts from that session's advertised routes when
they describe the whole session. It can use them even if the proof runs out
of space after the join.

The RIB can also have no counts for such a member. It discards them when it
sends the member a change it cannot count, such as a VPN route or a route it
cannot prove is new to the peer, because an outdated count could make a route
the peer holds look absent. Any new RTBH route can then wait for the release in
the same way. The doctor warning does not name this case.

Two shipped alerts cover the same state. `BgpUpdateGroupRecoveryLimited`
(warning) fires while a limit cause increased in the last 15 minutes.
`BgpOutboundResyncStalled` (warning) fires when
`bgp_rib_outbound_dirty_oldest_seconds`, the age of the oldest dirty episode
among peers that are still dirty, reaches 900 seconds. An episode starts when
a peer becomes dirty and ends only when its resync completes, so a busy
reflector whose dirty set never empties under churn stays quiet while each
peer keeps resyncing; one peer that stays dirty raises it. The doctor's 60
second per-peer warning is the early point-in-time signal; the alert waits
longer because RFC 4724 selection-deferral holds, bounded by the
[restart window](configuration.md#planned-restart-window), and graceful
restarts of full-table peers routinely keep a peer dirty past a minute. Both
gauges are sampled from RIB state on every loop iteration and do not depend on
`bgp_rib_dirty_resync_total` outcomes. The
Grafana "Outbound dirty peers" panel, beside the dirty-resync panel, plots the
dirty count and the oldest age.

A persistent limit cause means recovery proofs outgrow the fixed caps: many
members going dirty against a large table at the same time. Find why members
miss delivery (slow receivers, `bgp_peer_outbound_queue_depth`, `slow_peer`)
before the next episode.

### Paced-job fallbacks

The RIB splits large jobs into bounded turns. `bgp_rib_paced_fallback_total{job,cause}`
counts each decision to decline a paced path, restart a job from the beginning,
finish a prefix over budget, or hand remaining work to recovery. The successor
can itself run in pages. For `per_client_best_build`, `lag` also counts a build
that fell behind and took priority over incoming updates. That build can
still finish. It counts `lag` at most once.
A cohort handoff counts once regardless of the number of members or routes.
The `paced job fallback` debug event includes the job, cause and, for a
peer-specific decision, the peer. [RIB lifecycle matrix](rib-lifecycle.md)

Below 10,000 routes, an eligible client joining a group that has shrunk
can still receive its table in pages. Other small initial tables are sent
in one turn and are not counted. Neither is an initial table that carries no
unicast routes (an EVPN-only or VPN-only session, or unicast held by selection
deferral), nor a reload batch that leaves every member's policy unchanged. A
selection-held session is excluded even when it is sent locally injected
routes that are exempt from the hold.

A new session can be `Established` with nothing advertised while it waits
for its initial table. Check the peer and cause in the debug event
`paced initial table waits for a replay slot`. `replay_cap` means all 64 slots are
busy. For `proof_budget`, compare `bgp_update_group_recovery_bytes` with
`bgp_update_group_recovery_limit_bytes{scope="daemon"}`. A smaller table
can wait behind a larger one even if it would fit. Waiting is not a fallback.
If a peer in recovery still needs a shared proof, finishing the other
replays won't free it. A table that still wouldn't fit takes the existing
one-turn fallback rather than waiting for that space.

**The queue has no time limit.** When a replay finishes or its session
ends, the RIB admits waiting peers in arrival order as room permits. A
session or profile change can also end the wait. The default send hold
time (480 seconds with the default hold time) applies to a stalled writer,
not to a waiting peer. A slow reader can keep making progress and hold its
slot longer.

For `reload_build`, a large batch that cannot start a paged build counts
once, when it builds its first missing destination table in one turn.
Reusing a table, including one the batch waited for, or deferring all
members without a build does not count. A paged build that starts and
then stops early counts its cancellation cause instead. If its repair log
overflows, the build starts over in pages, at most three times, and the
fourth overflow ends in the one-turn build. Each overflow counts
`scan_repair_limit` once, so one reload can add up to four. The build doesn't
start over once no client is left in the old group, for example because
slow-peer isolation moved them: it counts `source_changed` and ends in one
turn. A client without an update group has no shared destination table. Its
own table is compared with the new policy in pages, and each cause counts once
for each client.

For `source_departure`, a non-GR source with more than 1,024 physical unicast
slots normally retires its input in pages, including when an outbound prefix
limit is configured. A client that was at its limit can then hold fewer routes
than the limit while the pages run. Recovery fills the free slots,
normally within about one second after the departure. A backlog or a slow
reader can delay recovery. While the family is being released after a planned
restart, recovery waits for the end of that release.
`slot_busy` means another departure owns the cursor.
`selection_release` means that route selection still waits after a planned
restart, in a state in which the pages cannot run: no neighbor that a family
waits for has connected, the RIB has already selected a route of a unicast
family that waits (such as an injected one), a unicast family waits only for a
route refresh after a session collision, or a family other than IPv4 and IPv6
unicast waits. It is counted instead of `ineligible_shape` if both apply.
`ineligible_shape` covers BGP-LS routes, more than 1,024 labeled, FlowSpec and
RT-Constrain routes together (including retained labeled storage), configured
conditional advertisements, and enabled RFC 9117 FlowSpec validation.
Conditional advertisements and validation read several prefixes together, and a
page-by-page view can show them a state that never existed as a whole. These
causes count synchronous input selection. Receiver delivery can still run in
pages. If the detached input was refused, its subsequent receiver delivery adds
no second departure count. Deletion, failover, session replacement and GR entry
count `ineligible_shape` when they synchronously remove routes, with the
exceptions below. The EVPN and VPN routes of a session that ends leave in the
same pages, and up to 1,024 labeled, FlowSpec and RT-Constrain routes in the
turn before them, with the FlowSpec withdrawals in the first pages. More than
1,024 of them count one `ineligible_shape`, also when the source has only
FlowSpec rules, whose withdrawals still go out in pages. A table that stays in
place, as at GR entry, still counts `ineligible_shape` if it holds routes that
are not unicast. Cleanup of an empty peer adds zero.

When the restart timer or the last long-lived stale time ends and the neighbor
is still away, a table that is larger than one page leaves in the same pages,
if all of its routes expire. An expiry that removes routes in one turn counts
`selection_release` in the states above, and `ineligible_shape` otherwise.

A departure that is not otherwise counted adds one `ineligible_shape` if its
pages cannot look up the refused routes of clients with more than 1,024
export refusals. Each of those clients then has all its refusals read in one
turn. This happens while selection deferral holds a family, when the source
had FlowSpec, labeled or RT-Constrain routes, or when the number of those
clients times the highest path ID ever refused, plus one, exceeds 4,096. An
UPDATE during the departure can raise that path ID, which has the same effect.
For a source with VPN routes, path IDs refused for VPN and labeled routes count
too.
That highest path ID does not go down again until the daemon restarts. A restart that keeps every route
reads no refusals and adds zero.

GR entry and GR-to-LLGR promotion of more than 1,024 physical unicast slots
mark the retained routes, and re-select those whose result can change, in
pages of the same job. A table that cannot use the pages takes one turn and
counts once, even if it keeps
every route: `slot_busy` and `selection_release` as above, and
`ineligible_shape` also when a unicast family with routes is not retained,
when a new session replaces the old one before it ended, and when the restart
timer ends after the peer has returned. A smaller table that keeps every route
adds zero. An outbound prefix limit does not refuse these pages either, with
the same effect on a client at its limit. An IPv4 or IPv6 unicast End-of-RIB
after a restart removes the routes that did not come back in the same pages,
and counts once for the same causes when a table of more than 1,024 slots
cannot use them. The same holds when a long-lived stale time ends while the
neighbor replays such a table.

All of these pages also run while a selection release is under way, which waits
for them, and while IPv4 or IPv6 unicast still waits for a neighbor, also if the
source has routes of the family that waits or is the last neighbor that it waits
for. A GR entry that only marks routes stale uses them during any selection
hold. A table that cannot use its pages in that state takes one turn and counts
`selection_release`. If it has changes to send, that turn grows with the
source's routes, the export policy statements and the number of update groups.
While it runs, sessions stay up and `/readyz` stays 200, but updates from other
neighbors wait. A turn over 200 ms logs `slow RIB actor turn` with `kind`
`peer_lifecycle`, `peer_down` or `end_of_rib`. A timer that ends logs nothing
and shows in `bgp_rib_actor_slice_seconds`. See
[known issues](known-issues.md#open-issues).

After a cache update the RIB checks unicast routes in batches. When a
full VRP scan overlaps an ASPA update, the scan starts again with both
tables. A VRP delta keeps its own place and checks only its affected
ranges. Further updates of either kind wait for the last batch.
Different prefixes can reflect
different snapshots during the scan, but before choosing a best path the
RIB checks competing paths for that prefix against the same tables.
One exception affects ASPA: after the warning `route source context table
is full`, paths from new source combinations keep their stored ASPA verdict
on cache updates. See [known issues](known-issues.md#limitations-by-design-not-bugs).

| `job` | Paced work |
|-------|------------|
| `first_group_build` | A cold group's first table, including export-policy groups |
| `per_client_best_build` | A per-client-best founder's first table |
| `reload_build` | An export-policy reload's destination table, or the unicast table of a client without an update group in pages: compared with the new policy, sent again after a forced refresh, or recovered after the client fell off the list of changed routes |
| `initial_replay` | A grouped member's initial table, or the first unicast, labeled unicast, VPN or EVPN table of a client that shares no group table for it. A VPN table can start when the client's first Route Target arrives |
| `source_departure` | Withdrawals and replacements after a source session ends, marking and re-selection of the routes a restart keeps, and removal of the ones that did not come back |
| `release_selection` | Best-path selection during IPv4 or IPv6 unicast release |
| `release_fanout` | Delivery of rows released by RFC 4724 selection deferral |
| `grouped_resync` | The resync of a group member that fell behind, from 10,000 routes |
| `source_retirement` | The old group's table, released in pages after the last member disconnects (including graceful restart), or a clean transition, paced authoritative reload or rollback empties it |
| `clean_transition` | A fenced policy cohort handed back for authoritative application |
| `vrp_validation` | New routes extended a changed VRP's range beyond the original table size (`lag`). Validation finishes that range in fixed pages of the original route slots. |
| `authoritative_cohort` | An export-policy change or rollback could not move a cohort together, or had to retry an individual member separately |
| `destination_prestage` | Optional preparation of a clean policy destination |
| `policy_inventory` | A fenced rebuild after a missing or incomplete inventory, or retirement of a retained export proof |
| `owed_rows` | A receiver's owed-row drain or gated stream handed to resync |
| `grouped_distribution` | Ordinary grouped unicast route distribution |

| `cause` | Meaning |
|---------|---------|
| `group_changed` | The member's group, or the group table the job builds, changed under it |
| `already_dirty` | An existing dirty mark made the member restart its replay or hand it to resync. For a client that keeps its own unicast table, a resync, for example after an export-policy change or, with ORR, a change of the BGP-LS topology, started the pages of its initial table over, or sent the table in one turn if the client got an outbound prefix limit or a family that waits for its ORF meanwhile, holds more than 1,024 prefixes of a family that became sendable meanwhile, or still owes a resync that a restart selection hold of another family keeps open. For `reload_build`, a resync, for example after another policy change or an undo, started the pages of a client without an update group over. A resync that overtakes the pages of a first labeled unicast, VPN or EVPN table sends the rest in one turn |
| `scan_repair_limit` | More rows changed behind the job's scan than its repair log holds (4,096) |
| `cohort_lag` | A joiner fell 64 pages behind the Loc-RIB scan it shares with the other joiners of its group, and left that scan. Its writer stayed full while theirs drained, or many clients joined together while many routes changed |
| `change_outside_scan` | A change reached the member outside its scan's repair scope |
| `missing_proof` | The member's admitted-key proof was missing. For grouped VPN, recovery must then consider possible withdrawals from the old table and missed changes. |
| `peer_limit`, `daemon_limit`, `allocation_failure` | The member's admitted-key proof did not fit, as for `bgp_update_group_recovery_fallback_total`. A joiner whose replay reservation is refused as it starts reports the cap it hit |
| `writer_unavailable` | The member's writer was full, closed or not registered |
| `commit_refused` | A fail-closed commit gate refused the page; `bgp_outbound_commit_refusals_total` has the reason. For `initial_replay`, a page can also stop at a route that the client may have in an older form, because its address family waits again after a planned restart. A resync then sends the route; that counter does not count this stop |
| `release_fanout` | A selection-release fan-out reached a replaying member |
| `forced_resync` | An operator outbound refresh, a non-IMMEDIATE ORF reset, or a pre-End-of-RIB ORF IMMEDIATE change forced a resync of a replaying member or of a client that keeps its own unicast table amid its initial table (`initial_replay`) or its policy reload (`reload_build`) |
| `selection_release` | A family selection release, or a partial one, was pending. For `source_departure`, route selection still waits after a planned restart, as described above |
| `ineligible_shape` | For `initial_replay`, the registration's shape is not paced (see the lifecycle matrix), or a labeled unicast, VPN or EVPN table of 10,000 routes or more went out in one turn, for example to a client with an outbound prefix limit or Add-Path send for labeled unicast or VPN. For `reload_build`, the batch needs a one-turn build, for example because members come from different groups, take different policies or send different family sets. A group sending both IPv4 and IPv6 unicast can use the paged build. A policy change or forced refresh of a client without an update group also counts here if the client has an outbound prefix limit, waits for its ORF, is held by a restart selection hold, still owes a resync, or is apart from its group only because it is slow. For `authoritative_cohort`, it can also mean that the last step had already queued as many VPN routes as the group's unicast and VPN tables hold, because clients want different routes, or had compared sets of route targets with RT-Constrain interests 6,400,000 times; each remaining client that needs more moves alone. Interests of clients without room in their queue count as compared. The last list can pass its limit. The same cause counts each client that comes after the step has read RT-Constrain routes as many times as the two tables have rows (at least 10,000), and each client that has its first pages but still owes an End-of-RIB or single changes. For `source_retirement`, a policy change frees the old table in one pass if it stages VPN routes, owns EVPN routes or holds OTC entries. Exception: a paced authoritative reload or rollback can retire a VPN-staging table in pages. On disconnect, including graceful restart, only a shared table that owns EVPN routes takes this fallback. Reflectors keep EVPN output private |
| `ungrouped` | The member has no update group |
| `replay_cap` | Every one of the 64 replay slots was taken |
| `unpublished_table` | The member's group table was not published yet |
| `prefix_limit` | The member has an outbound prefix limit. For a paged initial table or resync under way, a limit that withheld routes from earlier pages was removed, so the pages started over |
| `retained_proof` | The member's admitted-key proof is held while its initial table waits on selection deferral |
| `orf_pending` | The member's initial table waits for its ORF ROUTE-REFRESH (RFC 5291) |
| `proof_state` | A member’s proof could not start a replay or seal a complete feed. For `policy_inventory`, a retained export proof became invalid before reuse. For `reload_build`, the pages found a route that could not be encoded, or a message too long for one of the clients, so the last step encoded the whole table again. A client for which a route is still too long is counted under `authoritative_cohort/exact_export` |
| `proof_budget` | The replay's proof fits under neither recovery cap, for a joiner that shares another registration's one-turn send. A joiner that sends alone reports `peer_limit` or `daemon_limit` instead |
| `policy_evaluation` | The export policy could not be evaluated privately, page by page (for example, a dataset that the new policy uses changed during the build, or evaluation hit more than one error) |
| `source_changed` | The reload lost its last eligible original session, its source or destination changed, or its RPKI/ASPA snapshot changed. A client whose control communities setting changed during the build also counts here |
| `lag` | A build or destination preparation exceeded its lag or rewind budget, or a clean cohort reached its precommit time limit. For `initial_replay` and `grouped_resync`, the replay rewound more than 8 times: churn overflowed its repair log, or policy moves, dirty marks, forced refreshes or releases arrived faster than its rescan could finish. For a client that keeps its own unicast table, its pages started over more than 8 times, or inserts moved the Loc-RIB's buckets under one pass over its initial table 64 times, and the table went out in one turn. The same limits apply to the pages of a policy reload (`reload_build`). For `release_selection`, a prefix finished over budget after the walk discarded eight partial selections. For the first labeled unicast, VPN or EVPN table of a client, inserts moved the Loc-RIB's buckets under its scan 64 times, and a resync sends the rest |
| `slot_busy` | Another paced build held the build slot. For `source_retirement`, the slot already held another table, so the old table was released inside the commit |
| `clean_transition` | A clean policy transition occupied or took over the requested slot |
| `owed_row_cap` | The receiver fell behind the owed-row list cap during the job and was evicted to a whole-table resync; `bgp_rib_outbound_owing_fallback_total` counts the same eviction |
| `inventory_missing`, `inventory_incomplete` | A dense scan started because a prepared inventory was absent, unfinished or no longer covered the cohort. For `reload_build`, the comparison made with the build pages did not cover both tables, so the last turn compared them again |
| `inventory_rejected` | The comparison of the old and new tables, during preparation or at commit, failed a check on group state, route identity, a next-hop-only change, or the groups' export denials. The smaller denial table can hold at most 16,384 prefixes. Each scanned prefix must have exactly one denied path. |
| `rs_control_changed` | A changed route's RFC 7947 control communities differ between the current and destination groups' copies of its source route, so a member's suppression or prepend could change. Both groups normally hold the same source route, so this cause marks a defensive check. Routes whose control communities are unchanged go through the clean transition under shared rules |
| `rs_control_member` | `authoritative_cohort` only: a route-server member held by selection deferral, holding an exact-export refusal, or named by more control-tagged routes than the shared turn may still look up could not take the shared move and took a whole-table resync alone. It counts once per member, not once per batch |
| `dirty_proof_retired` | Dirty-row reconciliation discarded a completed export proof. More than 1,024 rows needed probing or the changed-row probe failed. Withdrawals alone require no new encoded lengths. |
| `exact_export` | The cohort could not prove exact export of its announcements |
| `small_departure` | A nonempty source departure took the synchronous path at or below 256 receiver-keys (affected unicast prefixes and FlowSpec keys times registered outbound peers), or its EVPN and VPN routes fit into one page each. It had at most 1,024 labeled, FlowSpec and RT-Constrain routes together |
| `outbound_credit` | Outbound queue credit refused a page or a gated stream |
| `probe_cache_cap` | A shared unicast exact-export probe could not be retained because the group's probe cache reached its cap — 8 wire profiles per payload variant (16 per group) for length-bearing entries in ordinary distribution and initial replay, or 128 per payload variant (256 per group) for folded-maximum entries in clean and authoritative transitions — so later siblings in that profile re-probe. When one cohort has many distinct export profiles (for example, distinct local addresses), each distinct profile runs one full pre-commit check, and exceeding the 60 s limit falls back with `lag` |

An `initial_replay` can restart as a paced reconcile. The RIB counts each
new rewind, including one requested by a selection release, forced refresh
or overflow. Further notifications covered by the pending rewind share its
count. After eight re-arms the member takes a dirty resync with cause `lag`.

For `release_selection`, `lag` counts each prefix that finishes beyond the
1,024-step selection budget after eight partial selections have been
discarded in the same walk. All prefixes selected in one call share that
budget, so even a small prefix counts if it crosses the end of what remains.
Reaching eight discards adds zero until a prefix actually needs the extra
work.

A `grouped_resync` counts when a group member that fell behind, at a table of
at least 10,000 live routes or retained advertised keys, still takes its table
in one turn: `ineligible_shape`
(its initial table would not be paged either, or a route toward it is
OTC-blocked), `group_changed` (it still owes a regroup's withdrawals, or its
group changed during the reconcile), `prefix_limit`, `orf_pending`,
`missing_proof` or a proof cap, or `replay_cap` when 64 paced replays already
run. A reconcile that falls back after it
starts counts its own cause once, as an `initial_replay` does. A selection
hold, an owed-row cap eviction and a table below the threshold are not
counted.

When a grouped client catches up, the RIB can track edits to a full,
sorted record of its advertised routes without shifting the record on each
edit. If the recovery budget cannot cover the membership bits and one page
of additions plus merge space, it keeps editing the original record. Neither
choice alone counts as a fallback. Repeated replacements with new prefixes
can still exhaust the budget. A return to a single-turn resync then counts
under `grouped_resync` with the cause above.

A paged export-policy reload or rollback skips peers that have already
disconnected. If a writer closes during the build, the other ready members
keep their pages. The batch returns that peer for a separate policy check.
The session end and any reconnect wait behind the batch, so the surviving
members receive withdrawals for routes the old session supplied.
A returning member that finishes its initial table during the build can
share the policy change without receiving the whole table again. It must
still have the same session and writer and be fully caught up. An unfinished
replay or a build that falls back still requires a separate policy check.
If a unicast replay has started sending and its record of accepted routes
is complete, that check can move it to an existing group in pages. The
client receives End-of-RIB only after it has caught up under the new policy.
If the joiner accepts more than a page of keys outside its original
replay index, the next page gives way to the ordinary one-turn resync
(`group_changed` under `grouped_resync`). This can happen after a
policy starts allowing more routes or the source table changes.

For `authoritative_cohort`, a refused cohort counts once per batch command.
If 700 members of one cohort are submitted in seven batches of 100 and each
batch refuses the move, the counter rises by seven, not one or 700. Members
that take the shared update add zero. The counter can still rise for clients
handed back individually, even when their siblings move together.
If no originally caught-up member can reserve delivery, `source_changed`
counts each completed joiner whose reservation was released. The original
writer's refusal keeps its own cause.
`ineligible_shape` covers mixed destinations
within a source group; incompatible group keys; a move into an occupied
destination while the RIB has not yet applied a dataset change to either
table or, if either policy reads a dataset, while route selection of one of
their families waits for End-of-RIB; a per-client-best source that cannot use
a speculative destination; or an empty cohort. While route selection waits for
End-of-RIB, it also counts each client handed back because the records of sent
routes would gain more routes in one command than the old and new tables have.
When no member is ready for a shared move, the batch counts
`ineligible_shape` only if it did not already count a member refusal for that
cohort.
`missing_proof` counts each client handed back because it connected while
route selection waits for End-of-RIB after a restart, the new policy's table
has routes that must wait, and the RIB has no record of what it sent that
client. The shared move makes that record first for most clients. It leaves
out, for example, a client with an outbound prefix limit or with a route that
its session cannot carry.
`slot_busy` means another job held the needed slot. `unpublished_table` means
the source table was absent. `inventory_rejected` means the source had
OTC-blocked routes or the shared delta could not represent the members'
exports. `rs_control_changed` means a route's RFC 7947 control communities
differ between the two groups' copies of its source route; routes whose
control communities are unchanged move with the shared cohort under shared
rules. `rs_control_member` counts each route-server member that the shared
move hands to its own whole-table resync instead: one held by selection
deferral, or one holding an exact-export refusal, while the moved routes
carry RFC 7947 control communities, or one left over after earlier members'
control-tagged routes used up the turn's lookups. A held member whose admission proof was
refused takes the paced per-member policy change instead. Each such handback
counts once under `peer_limit`, `daemon_limit` or `allocation_failure`, even
when other members move together. These decisions are separate from an earlier
`clean_transition` handoff, if there was one.

With at least 10,000 routes in the local RIB, a grouped unicast client
that needs its own retry stays on its previous export policy until its
turn. If a precheck or inventory failure rules out the shared update for
the whole group, the counter rises once. Individual refusals count once
per client, even if every client is refused: `already_dirty` for missed
updates or outstanding withdrawals, `writer_unavailable` for a full or
closed writer, or `exact_export` for an export check that failed. Other
eligible clients receive the shared update. The paced walk moves at most
one client per retry command, including during rollback. A lagging client
can catch up in pages against an active destination group if the RIB still
knows exactly which routes its writer accepted. This avoids copying the old
table's withdrawal keys for that client. Other retries can still read the
whole table. A full writer does not hold up the policy change.

#### Upgrading policy-transition dashboards

The existing outcome series keeps its definition. Apply this mapping to
samples from binaries that export `job="clean_transition"`. The new
series exists at zero from startup. During a rolling upgrade, group by
instance and start the comparison window after that instance restarted
on the new version.

| `bgp_rib_policy_transition_total` outcome | Corresponding paced event |
|---|---|
| `committed` | A completed cohort contributes zero terminal `clean_transition` fallbacks. Its inventory may have used a replacement scan or discarded a dirty proof. |
| `fallback_handoff` | One `clean_transition` event under the original refusal cause. Cleanup succeeded. |
| `fallback_cleanup_error` | One `clean_transition` event under the original refusal cause. Cleanup failed. |

For either fallback outcome, group the new series by the initiating cause.
Member and slot checks report `ineligible_shape`, `group_changed`,
`already_dirty`, `forced_resync`, `orf_pending`, `selection_release` or
`slot_busy`. Inventory and send checks report `inventory_rejected`,
`rs_control_changed`, `exact_export`, `source_changed`, `writer_unavailable`
or `commit_refused`.
The precommit watchdog reports `lag`. A five-second preparation timeout
counts once as `destination_prestage` / `lag`, including a timeout before
the RIB starts the work.

After a successful destination scan, the RIB releases temporary export
results in pages. It can process queued updates between pages and keeps
the new table current until the policy switch. A superseding policy change
or a peer joining that table can still force synchronous cleanup.

```promql
sum by (instance, cause) (increase(bgp_rib_paced_fallback_total{job="clean_transition"}[15m]))
```

To count discarded proofs, query `increase(bgp_rib_paced_fallback_total{job="policy_inventory",cause="dirty_proof_retired"}[15m])`.
An existing proof discarded for incomplete lengths or encoder owner or generation
drift instead adds one `policy_inventory/proof_state` event. A cold probe with
no prior proof adds neither event. Both series count decisions to discard proof.
The subsequent probe can commit, reject an export or stop before reducing the
lengths, so neither counter measures the rows scanned.

Keep the outcome query for committed cohorts, handoffs and cleanup errors.

```promql
sum by (instance, outcome) (increase(bgp_rib_policy_transition_total[15m]))
```

Compare the sum across causes with the sum of `fallback_handoff` and
`fallback_cleanup_error`. Adding the new series to those outcomes counts
the same decisions twice. Historical outcome samples have no
per-cause breakdown. A prepared-inventory replacement, a Prepare refusal
and a later authoritative reload refusal each have their own job label.

The compatibility series `bgp_rib_outbound_owing_fallback_total` sums
`owed_rows` decisions and release or departure cursor evictions at scrape
time. `bgp_update_group_recovery_fallback_total` records a conservative proof recovery
when complete withdrawal evidence is missing. A live session with a
recorded recovery cause suppresses repeats until it leaves recovery. `bgp_outbound_commit_refusals_total` counts
refused transaction attempts by peer and reason. Use those series for the
proof and writer states that explain a handoff.

Occasional fallbacks are expected: a regroup or a flap during a join takes
one. A rate that tracks ingest, such as `scan_repair_limit` on every first
group build, means churn outruns the job's repair log.

---

## Key metrics to watch

Metrics and HTTP probes are exposed on the Prometheus endpoint if
`prometheus_addr` is configured. If omitted, metrics are still collected
internally and available via gRPC `GetMetrics` and `GetHealth` RPCs, but the
HTTP `/livez` and `/readyz` probes are disabled.

Metric names are split by prefix on purpose: `bgp_*` covers the BGP core
(sessions, RIB, policy, RPKI/ASPA, GR, event stream, FIB) and
`evpn_*` covers the EVPN/VTEP dataplane surface — the two subsystems have
different cardinality profiles and are typically dashboarded and alerted
separately. `bfd_*` names the BFD liveness metrics; `bmp_*` and `mrt_*`
cover the BMP exporter and MRT dump export. A ready-to-load
Prometheus alert-rule pack covering the high-signal `bgp_*` metrics ships
at [`examples/prometheus/rustbgpd-alerts.yml`](../../examples/prometheus/rustbgpd-alerts.yml).

For route-server and route-reflector deployments, the series to build on are
listed under `metrics.stable_series` and, for scoped reflector families,
`metrics.scoped_rr_only_series` in the
[v1 inventory](v1-stable-surface.json). Each entry gives the series' type,
label set and meaning. Series matching a `metrics.diagnostic_series` pattern
expose RIB actor, scheduler, update-group and recovery internals. They are
diagnostic, carry no compatibility promise, and can change in any release. See
the [v1 contract](v1-stable-contract.md#stable-surfaces).

These counters outside that pack also deserve an alert:
`evpn_runtime_decomposed_fail_stops_total` increments when a decomposed
`ApplyEvpnRuntime` sequence leaves unrestored effects and pins the coordinator
(see [EvpnService](api.md#evpnservice)), and
`bgp_grpc_credential_reloads_total{outcome="failure"}` counts gRPC credential
publication failures. Also alert on
`bgp_sighup_reload_outcomes_total{outcome="rejected_no_effect"}` for
earlier failures, such as a missing key file that the config names (see
[security.md](security.md)).

### Automation alerts

Check the `instance` label first. The [scrape example](../how-to/grafana.md#alert-rules)
shows how to opt in to the two controller alerts and silence empty inbound
tables on send-only targets.

| Alert | What to check |
|-------|---------------|
| `BgpLogLinesDropped` | The daemon lost log lines in the last ten minutes. Check disk space, the output reader and its queue. Compare the controller's records with the [audit log](#grpc-audit-and-resource-guardrails). The counter cannot identify a lost line or see a downstream collector discard it. |
| `BgpGrpcServerCertificateExpiring` | Renew the [active server leaf](#native-grpc-certificate-expiry) at seven days remaining or less. Reload and open a new connection. Monitor client expiry where you issue the certificates. |
| `BgpGrpcRepeatedFailures` | For five minutes, each five-minute window showed an increase for the same TLS reason or RPC decision labels. Check the [handshake reasons and audit queries](#grpc-audit-and-resource-guardrails). The warning covers authentication and authorization denials, plus invalid arguments, permission denials, failed preconditions and exhausted resources on mutating or operator-only calls. It does not identify a single retrying client. |
| `BgpConfigRollback` | Check `rbgp config status`, `rbgp config effective` and the deployment log for a timer or startup revert or a failed abort. A deliberate timeout also warns. A successful explicit abort or confirmation does not. |
| `BgpInjectionLeaseExpired` | Check the owner's renewal loop and the expiry log's `unicast_withdrawn` and `flowspec_withdrawn` counts. Compare `ListInjectionLeases` with desired state. The `_other` label groups owners beyond the first 64. `literal:_other` identifies the owner named `_other`. |
| `BgpFlowSpecExportShortfall` | Compare `rbgp flowspec` with `rbgp flowspec advertised PEER` by family, then check the router. Check negotiation, policy and outbound limits. A down session has its own alert. The comparison needs an Adj-RIB-Out series and cannot detect a missing peer or a rule absent from both tables. |

The rollback and lease counters first appear at the first event. Both alerts
look for increases over ten minutes and also catch a positive first sample
on a process started in that window or a target scraped successfully ten
minutes ago with the same target labels but without that series. After adding
or relabeling an older target, you can miss a first event until you have that
baseline. Scrape gaps and restarts can hide
increments. A counter alert clearing means the event aged out, not that
the controller recovered.

During planned restarts expect `RustbgpdRestarted` and, if the outage lasts
two minutes, `RustbgpdDown` or `BgpSessionNotEstablished` on other daemons.
A refused SIGHUP can raise `BgpSighupReloadRejected`. Check the deployment
receipt even if no alert fires: an isolated refused RPC, a renderer that
never ran and a pending confirmation before its deadline need separate
checks in the deployment job.

### gRPC calls by method

| Metric | What it measures |
|--------|------------------|
| `bgp_grpc_requests_in_flight{method}` | Calls waiting for headers or still sending a response. A watch counts until the server finishes its response body or drops it, including after a client disconnect. |
| `bgp_grpc_request_duration_seconds{method,result}` | Time from dispatch to response headers or earlier failure or cancellation. For a watch this measures opening the stream, not how long it stays open. Histogram bounds in seconds: 0.001, 0.01, 0.1, 0.5, 2 and 10, plus `+Inf`. |

`method` is the full [inventory](grpc-method-inventory.md) path, for example
`/rustbgpd.v1.EventService/WatchEvents`. Unknown and retired paths share
`unknown`. Series appear on first use across TCP and Unix listeners. They
include incoming gNMI `Subscribe`, not outgoing dial-out `Publish`. Calls
refused before dispatch, including authentication and authorization failures,
appear only in `bgp_grpc_authz_decisions_total` among these RPC metrics.

`result="response"` means the headers showed no error. Even a unary call
can report its final status in trailers. `error` means an HTTP, gRPC or
service error before or at headers. `cancelled` means a `CANCELLED` status
at headers or a call dropped before headers, including a handler panic.
Later stream errors do not change this observation.

To find slow methods, compare the 95th percentile of time to headers with
the number of calls still open. A stuck call contributes to the gauge but
not yet to the histogram. A long-lived watch can keep the gauge high even
when new watches open quickly. If you read these metrics through `GetMetrics`,
the gauge includes that call. An HTTP `/metrics` scrape adds no gRPC call.

```promql
histogram_quantile(0.95, sum by (instance, method, le) (
  rate(bgp_grpc_request_duration_seconds_bucket{result="response"}[5m])
))
```

### HTTP probes

Keep the HTTP request line within 8,192 bytes, including the newline.
A longer line returns `400 Bad Request` with `Request Line Too Long`.

The telemetry HTTP listener exposes these read-only paths:

| Path | Success | Failure |
|------|---------|---------|
| `/metrics` | `200` Prometheus text exposition | `500` if metrics encoding fails; `503` when the scrape's wait for the render slot plus the render itself exceeds 5 s (the render keeps running), or at once when 56 scrapes are already in flight (waiting, rendering or writing). Scrapes alone cannot fill the 64-connection budget, so `/livez` and `/readyz` stay reachable while a render is stuck |
| `/livez` | `200 ok` once the listener accepts connections | No actor checks. While all 64 connections are in use, the listener closes connections that have not sent their request line within 250 ms of being accepted, oldest first, so idle or slow-sending clients cannot keep `/livez` and `/readyz` waiting for a connection |
| `/readyz` | `200 ready` when PeerManager and RIB respond within 200 ms total and the gRPC server is not being restarted | `503 not ready: <reason>`; `gRPC server is restarting` between an unexpected gRPC server exit and its restart |
| `/dp-readyz` (opt-in alpha) | `200 dataplane workers ready` after each configured FIB/EVPN worker has completed an initial attempt and continues making progress | `404` when disabled; `503` when not configured, starting, unavailable, closed, stale, or an EVPN L3 write remains unresolved for more than two dump intervals (`evpn kernel held L3 write`) |

The listener runs on its own thread with a single-threaded runtime, separate
from the daemon's `worker_threads` runtime. Accepting a connection and reading
its request line do not wait for the daemon's workers, so `/livez` and
`/metrics` answer while those workers are saturated. `/readyz` still asks
PeerManager and the RIB, which run on the daemon runtime: if they cannot be
scheduled, it returns `503` once the 200 ms deadline passes. The listener costs
one OS thread, plus a short-lived thread while a scrape renders. If the OS
refuses to start the render thread, `/metrics` returns `500` and logs
`cannot start metrics renderer`. The next scrape tries again. Check the
service's thread and process limits.

`/readyz` does not bound route-processing latency. While the RIB actor runs
a long checkpointed operation, it answers the readiness lane between
bounded steps: `/readyz` keeps answering `200` for the first 30 seconds of
that work while inbound route updates wait behind it. A green `/readyz`
therefore means the actors answer, not that an UPDATE received now is
processed promptly. After 30 seconds the answer becomes
`503 not ready: RIB ... stalled` until the work finishes; that is a report of
slow progress, not of a dead actor, and it is not a reason to restart the
daemon.

Nothing restarts a daemon in that state automatically. The systemd watchdog
pings for as long as the RIB answers, so a unit of work that keeps passing its
checkpoints can answer "stalled" indefinitely and is never aborted. This is
deliberate: a restart would drop every session and repeat the same work.
Bound it with alerting instead. The daemon samples the RIB every 5 seconds
and exports `bgp_rib_stalled` (1 while the latest sample was a stalled
answer, 0 after a ready one). The sample is the daemon's own, so it needs only
a `/metrics` scrape, not `/readyz` requests, and a scrape sends the RIB
nothing. The shipped `BgpReadinessRibStalled` rule warns once the gauge has
read 1 on every evaluation for ten minutes; an evaluation that reads 0
resets it, so stalls that clear within ten minutes stay quiet.
`bgp_rib_readiness_query_wait_seconds{seam}` identifies the
serving checkpoint. The HTTP failure reason names the operation. An operator who judges that the work is not finishing restarts
the daemon by hand.

Readiness is actor responsiveness, not routing policy. A daemon with zero
configured peers, zero Established peers, or zero routes can still be ready.
EVPN, FIB, and peer-count health are surfaced through their own
metrics and status commands rather than as v1 readiness gates.

Enable the separate alpha dataplane probe with
`dataplane_readiness = true` under `[global.telemetry]`, alongside
`prometheus_addr`. Both the option and the monitored worker inventory are
startup-only. With no FIB tables, EVPN instances, IP-VRFs or managed netdevs
configured at startup, it returns `503 dataplane not configured`. A configured
worker whose netlink setup failed remains in the inventory as `unavailable`.
Removing all its tables at runtime still monitors that worker's empty passes;
adding a previously absent worker requires a restart.

The probe reads compact worker-owned observations: general FIB, EVPN intent
producer, and EVPN kernel reconciler. Each records its own work checkpoints,
including within multi-operation passes. Forwarding a cached route report
cannot refresh any worker's observation. Startup fails until an initial attempt
returns, and task exit closes its observation channel immediately. Individual
install failures, unresolved next hops, filtered routes and normal retries do
not themselves mean that a worker stopped progressing.

The default observation windows follow the workers' existing cadences:

| Worker | Idle cadence | Stale after no checkpoint for |
|---|---|---|
| General FIB | 30 seconds | 60 seconds (idle cadence plus the 30-second planning budget) |
| EVPN intent producer | 5 seconds | 10 seconds (two poll intervals) |
| EVPN kernel reconciler | 60 seconds | 120 seconds (two resync intervals) |

Stale means **no observed worker progress**, not proof that a task is dead.
A single unbounded dependency wait, kernel dump or monolithic computation
longer than its observation window can produce this result. The probe does
not cancel that work or change its recovery behavior. Empty idle tables remain
healthy across their normal cadence, and successful checkpoints restore a
stale worker's verdict. The HTTP request performs no route scan, metrics scrape
or netlink operation.

This is worker readiness only: it does not prove packet forwarding, route
convergence, or successful installation of every route. It remains outside
the v1 contract and does not change `/readyz`, GetHealth, the systemd watchdog,
or the daemon's treatment of optional dataplane failure.

Each `/readyz` response reports the current probe result; the endpoint has no
internal failure-count hysteresis. The shared 200 ms core-actor deadline is
not a bound on total HTTP wall-clock time: runtime scheduling and response
delivery can take longer, and a successful probe observed after the deadline
is rejected.

Every `503` from `/readyz` increments
`bgp_readiness_probe_failures_total{reason}` once, with the failing component
as a closed `reason`: `deadline` (the probe missed the shared deadline or
succeeded only after it), `peer_manager_unavailable` (PeerManager channel
closed or reply dropped), `peer_manager_timeout`, `rib_unavailable` (RIB
channel closed or reply dropped), `rib_timeout`, `rib_stalled` (the RIB readiness owner
reached its 30-second bound) and `daemon_unavailable` (a runtime-config settlement recovery
fence, coordinated shutdown, or a gRPC server that is being restarted). The `503` body and the WARN log keep the exact error. Probes that
succeed are not counted, including slow ones that only log a delayed-phase
warning.

Consumers choose their own failure policy. Kubernetes defaults to three failed
probes, a 10-second interval, and a one-second timeout; an HTTP 503 still fails
that probe even when it arrives within one second. The flagship RS soak instead
requires HTTP 200 within 250 ms and fails on three consecutive breaches at its
default 30-second sampling interval. Missing observations fail its gate.
Isolated breaches remain visible findings but do not automatically block a
release when all agreed acceptance gates pass. See the
[readiness acceptance and Kubernetes comparison](../soaks/soak-acceptance-gates.md#readiness-acceptance-and-kubernetes-probes)
for the precise observation rules and the separate RR gate.

### The `peer` label

Every `peer`-labeled series — session, RIB, policy, max-prefix, BFD, BMP —
identifies the peer the same way, never by the transport endpoint's
`addr:port`. `sum by (peer)` therefore returns one series per peer, and a
`by (peer)` join across any two families matches.

- A numbered global neighbor uses its bare address: `192.0.2.1` or `2001:db8::1`.
  A VRF neighbor adds a prefix, for example `vrf=blue/192.0.2.2`.
- An IPv6 link-local neighbor's value is its scoped address, `addr%interface`,
  for example `fe80::1%eth0`. The scope is always present, even when no other
  neighbor uses that address, so adding a second neighbor never renames the
  first one's series.
- An interface-only neighbor (configured by interface, with no address) uses
  `peer="interface:<name>"`, for example `peer="interface:swp1"`, in every
  family. That value stays the same when the learned link-local address
  changes; the learned address is exported as separate metadata
  (`bgp_unnumbered_peer_address_info`), not in `peer`.

The current administrative and session-state gauges also carry the configured
`interface` label (empty for unscoped peers), so exact
`on (instance, peer, interface)` joins keep working unchanged.

### Per-peer series lifecycle

All `peer`-labeled series are removed when the peer is **deleted** — a static
neighbor delete (CLI/gRPC/config reload) or a dynamic peer's auto-removal
when its session ends. Prometheus marks the removed series stale at the next
scrape, so deleted peers stop appearing in instant queries instead of
freezing at their last value. A session flap or admin disable does not remove
durable counters or history. The deliberate exceptions are gauges that describe
the live session: the usage, limit, headroom and blocking gauges of
`bgp_max_prefix_*` and `bgp_outbound_prefix_*`, and `bgp_peer_update_group`.
They are absent while the session is down.
If a deleted peer is later re-added, its per-peer counters restart from zero —
PromQL `rate()` / `increase()` treat that as an ordinary counter reset, so
dashboards see no negative-rate artifacts. Deleting a peer does not remove
process-global counters or families keyed by another identity (AFI/SAFI, VRF,
VNI, BMP collector).

The exact `bgp_peer_admin_enabled{peer,interface}`,
`bgp_max_prefix_latched{peer,interface}`,
`bgp_session_crash_latched{peer,interface}`,
`bgp_peer_session_established{peer,interface}`,
`bgp_peer_session_state{peer,interface,state}`, and
`bgp_peer_info{peer,interface,remote_asn,description,peer_group}` identity is
removed after its session actor terminates, including abort-on-timeout
teardown. Its matching `bgp_session_down_total{peer,interface,reason}` history
is reaped at the same identity boundary. If a scoped sibling shares the bare
address, its exact rows and the shared bare-address history remain.

`bgp_peer_info` holds exactly one row per exact `(peer, interface)` identity.
Editing a neighbor's description or peer group, or learning the ASN from OPEN
on an accept-any dynamic range, replaces that row rather than adding a second
one beside it, so `group_left` joins never match two identities for one peer.

### Health

| Metric | What it tells you |
|--------|-------------------|
| `bgp_peer_admin_enabled{peer,interface}` | Effective administrative state: 1 enabled, 0 disabled. 0 covers an operator disable, a max-prefix shutdown latch, a session-crash latch and a dampening capacity block, even though the configuration still says enabled. `bgp_max_prefix_latched` and `bgp_session_crash_latched` separate the two latches |
| `bgp_max_prefix_latched{peer,interface}` | 1 while a max-prefix shutdown latch holds the peer off, from the breach until an explicit enable, or until the timed hold-down expires into a successful restart or, under strict BFD, into the BFD withhold; 0 otherwise. Seeded and reaped with the other exact peer-identity gauges. The shipped `BgpMaxPrefixLatched` alert holds on it after the 10-minute `BgpMaxPrefixLimitExceeded` event alert resolves |
| `bgp_session_crash_latched{peer,interface}` | 1 while a repeated session-task crash latch holds the peer off, from the third crash within the window until an explicit enable; 0 otherwise. A reconfigure keeps it, as the latch survives a reconfigure. Seeded and reaped with the other exact peer-identity gauges. The shipped `BgpSessionCrashLatched` alert holds on it, because the latched peer reads `bgp_peer_admin_enabled` = 0 and stays silent in `BgpSessionNotEstablished` |
| `bgp_session_task_crashes_total{peer,interface}` | Session tasks of this peer, or of its inbound collision candidates, that ended without a shutdown request (a panic or a run-loop error). Seeded at 0. The peer manager restarts the session (or retires a dynamic peer or candidate as if it went Idle) after the first and second crash within ten minutes, and latches the neighbor disabled on the third, counted across dynamic reconnects; `last_error` names the latest crash while latched or for ten minutes after it. A reconfigure keeps the latch; explicit enable or deleting the neighbor clears it. Reaped with the other exact peer-identity series |
| `bgp_peer_session_established{peer,interface}` | Current active-primary session truth: 1 Established, 0 otherwise |
| `bgp_peer_session_state{peer,interface,state}` | Active-primary one-hot FSM state between transitions; `state` is `idle`, `connect`, `active`, `open_sent`, `open_confirm`, or `established` |
| `bgp_peer_info{peer,interface,remote_asn,description,peer_group}` | Configured identity of each exact peer, always `1`, including interface-only neighbors still waiting for discovery. For metrics without `interface`, use `* on (instance, peer) group_left(remote_asn, description, peer_group) bgp_peer_info`: `peer` already includes the link-local scope. Use `on (instance, peer, interface)` when both sides have `interface`. `remote_asn` is the configured ASN, or the ASN learned from OPEN for an accept-any dynamic range or a static neighbor configured with `remote_asn = "external"` (`0` until then). `description` defaults to the neighbor address. An interface-only neighbor uses `interface:<name>` while unbound and the learned address while bound. Dynamic peers without a range description carry `dynamic:<peer_group>`; `peer_group` is empty for ungrouped neighbors. `description` and `peer_group` are scrubbed — control characters dropped, surrounding whitespace trimmed, and bounded to 128 characters |
| `bgp_session_established_total{peer}` | Per-peer cumulative sessions that reached Established (resets on process restart and when the peer is deleted) |
| `bgp_session_flaps_total{peer}` | Per-peer cumulative exits from Established |
| `bgp_fsm_stale_timer_events_total{peer,state,timer}` | Timer expiries the FSM ignored because the timer should not run in that state. The event does not close the session. An increase points to a local timer bug. |
| `bgp_hold_timer_rearmed_pending_input_total{peer}` | Times the daemon restarted the hold timer at expiry because peer input was still pending. Includes bounded extensions while input waits for RIB admission. |
| `bgp_send_hold_expirations_total{peer}` | RFC 9687 send-hold expirations reported by the peer's writer. An expiry on the current connection closes it locally without a NOTIFICATION. An old writer can report an expiry after its session ended for another reason. Check `bgp_session_down_total` for the cause. The shipped `BgpSendHoldExpired` alert is critical on any increase |
| `bgp_session_down_total{peer,interface,reason}` | Established active-primary sessions that ended. `local_notification` means a locally initiated NOTIFICATION teardown even if best-effort delivery failed; `remote_notification` means a received NOTIFICATION; `local_no_notification` includes forced local close such as send-hold expiry and fast external failover, and the close for a [prepared restart](#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors); `remote_no_notification` means remote TCP close without a NOTIFICATION; the remaining bounded values are `transport_error` and defensive `unknown`. |
| `bgp_session_state_transitions_total{peer,from,to}` | Per-peer FSM state transitions by source and destination state |
| `bgp_build_info{version}` | One sample with value `1` per daemon. Its only label is the running version shown by `rbgp health` (`GetHealth.daemon_version`). |

The shipped `BgpSessionNotEstablished` alert requires effective administrative
state 1 and Established state 0 for the same `(instance, peer, interface)` for
two minutes. It therefore covers never-established and previously-down peers
without paging on disabled peers. A max-prefix latched peer reads effective
administrative state 0, so it is silent here and covered by
`BgpMaxPrefixLatched` instead. A session-crash latched peer reads the same 0
and is covered by `BgpSessionCrashLatched`; find the crash cause in the log
first (the latch event carries the last error), then enable the neighbor.
Flap-rate alerting remains based on `bgp_session_flaps_total`. Aggregate Established counts and daemon uptime are
also available via `ControlService.GetHealth` / `rbgp health`; that RPC uses
the same 200 ms core-actor deadline and daemon gate as `/readyz`, so during
coordinated shutdown or the settlement recovery fence it fails and
`rbgp health` prints `daemon not ready (DAEMON_SHUTTING_DOWN)` or
`daemon not ready (RUNTIME_CONFIG_RECOVERY_FENCE)`. `rbgp health --liveness`
uses the Read-tier `ControlService.CheckLiveness` instead: it proves only that
an authenticated gRPC handler answered and prints `alive` (JSON: a
pretty-printed object with `"alive": true`).
HTTP `/livez` is the corresponding non-disclosing HTTP alternative when the
metrics listener is configured. Neither liveness path checks actor readiness,
BGP convergence, or forwarding. Successful Read authorization audits are DEBUG;
authorization counters still include every request, and sensitive reads,
mutations, denials, and errors retain their existing audit levels.

For a current state view that also catches a broken one-hot invariant:

```promql
sum by (instance, peer, interface) (bgp_peer_session_state) == 1
```

To break recent Established-session losses down by their bounded cause:

```promql
sum by (instance, peer, interface, reason) (
  increase(bgp_session_down_total[5m])
)
```

### Routing

An interface-only neighbor's series belong to the neighbor, not to one learned
address. A change of address, carrier loss or interface removal ends the
session but keeps the `peer="interface:<name>"` series, so counters carry
across endpoints; only removing the neighbor's stanza removes them.

### Interface-only neighbor metrics

Interface-only neighbors
([ADR-0142](../adr/0142-interface-only-unnumbered-neighbors.md)) add these
families:

| Metric | Type | Labels | Meaning |
|--------|------|--------|---------|
| `bgp_unnumbered_peer_address_info` | gauge | `peer`, `interface`, `address` | Always 1; one series while an address is bound, naming it. Absent while the neighbor is unbound |
| `bgp_unnumbered_address_changes_total` | counter | `peer` | Times the neighbor was bound to a different peer address than the one it last used |
| `bgp_unnumbered_ra_conflicts_total` | counter | `peer` | A second router seen on the link: an address other than the Established peer's, or, with no Established peer, than the bound address, from a Router Advertisement or an inbound connection (`multiple_routers_on_link` in the log) |
| `bgp_unnumbered_ra_dropped_total` | counter | `reason` | Router Solicitations and Advertisements discarded by discovery: `hop_limit`, `source_not_link_local`, `non_zero_code`, `too_short`, `malformed_option`, `unspecified_source_with_lladdr`, `unexpected_type`, `own_address`, `candidate_limit`, `stale_link`, `address_inventory_unavailable` |
| `bgp_unnumbered_ra_socket_open_failures_total` | counter | — | Failed opens of an interface's raw ICMPv6 discovery socket; each is retried with backoff up to 60 s |

Join the learned address onto any per-peer family with
`* on (peer) group_left(address) bgp_unnumbered_peer_address_info`.

Dynamic-neighbor admission capacity is process-global and deliberately
label-free. The three slot gauges are materialized when `PeerManager` starts:
`used` counts accepted dynamic peers that still own a slot, `limit` mirrors
`global.dynamic_neighbor_limit`, and `headroom` is the saturating difference.
Ordinary Idle removal and config-rollback reaping return a slot; a terminal
max-prefix peer retained disabled for explicit recovery still owns one, and so
does an idle peer kept for graceful restart retention until it is deleted
(see [`dynamic_neighbor_limit`](configuration.md#global) for the bound).
`bgp_inbound_connections_dropped_total` breaks inbound connection drops, on
accept or later while the connection competes with an existing session, down by
a bounded `reason` vocabulary (ADR-0120): `unconfigured` (source matched no
static neighbor and no dynamic range, including a link-local connection that
an interface-only neighbor refused to learn on its interface), `rate_limited` (the opt-in
`[inbound_admission]` per-source token bucket was empty),
`dynamic_limit` (a matching inbound dynamic connection dropped because all
slots are occupied), and
`notification_backoff` (a configured neighbor dialled in while its session
waited out an escalated NOTIFICATION reconnect wait; see
[Debugging a session that won't establish](#debugging-a-session-that-wont-establish)),
`rib_cleanup_pending` (a deleted neighbor's RIB cleanup was still waiting
for room in a full RIB mailbox: a connection that would create a new RIB
identity, a new dynamic neighbor or a collision candidate beside one kept for
graceful restart, is refused until it drains, and so is any connection under
the deleted neighbor's own `peer` label, including an interface-only neighbor
learned from an inbound connection, and, after the delete of a peer group with
an outbound limit, any connection; the neighbor reconnects on its own timer),
`bfd_unavailable` (a `[[dynamic_neighbors]]` range runs BFD but the new
session's BFD session could not be registered without waiting on the BFD
actor, because a BFD membership change was in progress or the range's socket
family is not open; the peer retries), and `session_state_unknown` (the
neighbor's existing session did not answer a state query within 100 ms, for
example because it was busy; it may be Established, so it is kept and the new
connection is dropped on accept, when its OPEN arrives, or after the
existing session reported that it went idle; the peer retries).
The metric HELP text lists the same seven canonical `reason` values.
There is deliberately no per-source label — source cardinality is unbounded
exactly under the floods these drops account for.
The WARN lines for unknown-source, unmatched link-local, dynamic-limit and
rate-limited drops, for unmatched sources while the configuration is staged or
fenced, and for a transient accept error are each limited to one line per
second, and those for connections refused by TTL security or TCP-AO on the
listener to one line per second for each source address; a line's `suppressed`
field counts the events of its kind not logged since the previous one. The drop
counter still counts every drop with one of the reasons above.

For each configured neighbor or address in a dynamic range, the first ten
connections in ten seconds get the usual session logs. After a
`peer connects repeatedly` WARN, further connections log session events at
DEBUG until they reach Established. The same limit covers peer-manager
admission, collision promotion and timeout messages. When the ten seconds
end, the INFO line `earlier connections of this peer were logged at debug
only` has the number of quiet connections in `suppressed`. Many addresses in a
dynamic range each get their own ten: to limit the connections themselves,
enable
[`[inbound_admission]`](configuration.md#inbound_admission).

The Grafana overview graphs every reason in "Inbound connection drops by
reason". `BgpInboundNotificationBackoffDrops` (warning) fires when a
`notification_backoff` drop was recorded in the last 15 minutes: a configured
neighbor keeps dialling in while its session is in a NOTIFICATION loop. The
alert carries no neighbor label; `rbgp neighbor` and the throttled log line
name it.

| Metric | What it tells you |
|--------|-------------------|
| `bgp_rib_loc_prefixes{family}` | Loc-RIB size (best paths) by canonical family: `ipv4_unicast`, `ipv6_unicast`, `ipv4_flowspec`, `ipv6_flowspec`, `l2vpn_evpn`, `linkstate`, `linkstate_vpn`, `l3vpn_ipv4_unicast`, `l3vpn_ipv6_unicast`, `ipv4_labeled_unicast`, `ipv6_labeled_unicast`, `rtc`, `l3vpn_ipv4_flowspec`, `l3vpn_ipv6_flowspec`. A family's series appears after the RIB publishes a count for that family, so families not yet counted are absent: the IPv4 and IPv6 unicast series can be absent until the first unicast count update, and the other non-VPN families appear when their table is counted. The two VPN FlowSpec series count selected local IPv4 and IPv6 VPN rules separately from global rules and are exported at 0 from startup. Summing every present `family` gives the whole Loc-RIB |
| `bgp_rib_prefixes{peer,family}` | Adj-RIB-In size per peer (received) by canonical family: `ipv4_unicast`, `ipv6_unicast`, `l2vpn_evpn`, `ipv4_flowspec` and `ipv6_flowspec`, each Add-Path path counted individually. The synthetic peer `0.0.0.0` reports configured and injected unicast routes and locally injected FlowSpec rules, including rules not selected into Loc-RIB; its `l3vpn_ipv4_flowspec` and `l3vpn_ipv6_flowspec` series count local VPN rules across RDs separately from global IPv4/IPv6 rules. Counts update on network configuration changes, injection, deletion and lease expiry. Received VPN FlowSpec is discarded, and VPN unicast, labeled-unicast, BGP-LS and RTC routes are not counted here |
| `bgp_rib_adj_out_prefixes{peer,family}` | Adj-RIB-Out size per peer (advertised) for each of the 14 canonical families listed for `bgp_rib_loc_prefixes`, each initialized to 0 when the peer registers. Update-group members report their synthesized per-family view |
| `bgp_dynamic_neighbor_slots_used` | Dynamic peers currently consuming the process-global admission limit, including idle GR/LLGR-retained neighbors and retained disabled max-prefix recovery targets |
| `bgp_dynamic_neighbor_slots_limit` | Effective process-global `dynamic_neighbor_limit` |
| `bgp_dynamic_neighbor_slots_headroom` | Saturating `limit - used`; at zero, a new matching address is rejected unless a retained neighbor kept only because it may hold our routes can be evicted |
| `bgp_dynamic_neighbor_retained_until_timestamp_seconds{peer,range,retention}` | An idle dynamic neighbor that keeps its slot for graceful restart retention, with the accepted `range`. `retention="its_routes"` while the RIB retains its routes, valued at the RIB's next GR or LLGR deadline (or the next re-check, at most 30 seconds away, when the RIB reports no timer armed); `retention="our_routes"` while it may retain ours, valued at the latest it can. Unix seconds. A neighbor kept for both has both series. Until a retention check first answers, `its_routes` is valued at the time of the first check, and stays at that value while the RIB does not answer. A value already past is awaiting the neighbor's next check, which removes or renews it; until then a past `its_routes` value still holds the slot. Absent while a reconnect from the address is live, and removed when the neighbor is deleted. `rbgp doctor` reports these as `dynamic_neighbors.retained` |
| `bgp_inbound_connections_dropped_total{reason}` | Inbound connection drops, on accept or later while competing with an existing session, by bounded reason: `unconfigured`, `rate_limited` (ADR-0120 `[inbound_admission]`), `dynamic_limit`, `notification_backoff` (a configured neighbor held by its escalated NOTIFICATION reconnect wait), `rib_cleanup_pending` (a deleted neighbor's RIB cleanup was waiting for RIB mailbox room), `bfd_unavailable` (a BFD range's new session could not register its BFD session without waiting), or `session_state_unknown` (the neighbor's existing session did not answer a state query in time and was kept). All seven series are exported at 0 from startup |
| `bgp_bmp_identity_conflicts_total{outcome}` | Neighbors admitted at a link-local address another BMP-monitored neighbor holds: `refused` before the session starts, or `excluded` from BMP when every collector sets `on_identity_conflict = "exclude"`. Both series are exported at 0 from startup |
| `bgp_bmp_identity_excluded_neighbors` | Neighbors whose sessions currently report nothing to BMP for an identity conflict |
| `bgp_import_retained_routes{peer}` | IPv4 and IPv6 unicast routes the session keeps under [`retain_pre_policy`](configuration.md#keep-pre-policy-routes-retain_pre_policy), accepted, rejected by import policy or withheld by an accepted-prefix or path limit. About 210 bytes each besides their attributes. 0 while the session is down; a family whose routes were dropped at its ceiling adds nothing. Absent while the setting is off, also when `[rpki] local_revalidation` keeps routes. |
| `bgp_max_prefix_usage{peer,family,stage}` | Live session-actor max-prefix enforcement count. `family` is `aggregate`, `ipv4_unicast`, `ipv6_unicast`, or a non-unicast family (`l3vpn_ipv4_unicast`, `l3vpn_ipv6_unicast`, `ipv4_labeled_unicast`, `ipv6_labeled_unicast`, `l2vpn_evpn`, `ipv4_flowspec`, `ipv6_flowspec`, `rtc`, `linkstate`, `linkstate_vpn`); `stage` is `accepted` (after import policy) or `received` (before import policy, unicast only). Series are absent while the session is down, and the `received` and non-unicast family series are absent while their bound is unset |
| `bgp_max_prefix_limit{peer,family,stage}` | Effective finite bound for the same family and stage; absent means unlimited, never zero |
| `bgp_max_prefix_headroom{peer,family,stage}` | Saturating `limit - usage` for a finite bound; absent when unlimited or disconnected |
| `bgp_max_prefix_blocking{peer,family,stage}` | 1 while a `max_prefix_action = "block"` episode is open for a finite bound — net-new prefixes are being withheld until usage falls back under the bound, or with `retain_pre_policy` until no kept route is withheld by an accepted-prefix bound; present for every finite bound, reaped with the other capacity series. `"block"` is refused together with an aggregate `max_prefixes`, so the `family="aggregate"` row is always 0 |
| `bgp_add_path_receive_limit_attempts_total{peer,family,action}` | Net-new received Add-Path ID admission attempts beyond the per-prefix cap for a negotiated Add-Path receive family: `ipv4_unicast`, `ipv6_unicast`, `l3vpn_ipv4_unicast`, `l3vpn_ipv6_unicast`, `ipv4_labeled_unicast` or `ipv6_labeled_unicast`; a repeated withheld ID counts again, but an admitted-ID replacement does not. `action` is `block`, `shutdown`, or `warning`. No prefix label or per-prefix gauge. Reaped when the configured peer is deleted |
| `bgp_orf_capacity_rejections_total{peer,family}` | Address-Prefix ORF groups rejected because an ADD would exceed the 4,096-entry cap for `ipv4_unicast` or `ipv6_unicast`; the installed filter is retained. Reaped on configured peer deletion |
| `bgp_outbound_prefix_usage{peer,family}` | Distinct prefixes admitted into a peer's ADVERTISED unicast state (ADR-0113), `family` = `ipv4_unicast` or `ipv6_unicast`. Post-policy, post-OTC, post-exact-export — the same truth the neighbor API reports, never the shared update-group table's count. Absent while unique-prefix usage is unknown during incomplete admission recovery; restored when known. Series reaped on session teardown |
| `bgp_outbound_prefix_limit{peer,family}` | Effective finite `max_prefixes_out_*` for the same family; absent means unlimited, never zero. A family that becomes unlimited drops this series rather than keeping a stale value |
| `bgp_outbound_prefix_headroom{peer,family}` | Saturating `limit - usage`; absent while the family is unlimited or unique-prefix usage is unknown |
| `bgp_outbound_prefix_blocking{peer,family}` | 1 while a blocking episode is open — the peer's advertised view is intentionally diverging from group intent until capacity recovers |
| `bgp_outbound_prefix_blocked_total{peer,family}` | Net-new prefixes dropped from this peer's outbound vector by its configured maximum. Deliberately carries no prefix label: the blocked set is exactly the unbounded quantity the limit exists to contain — use `rbgp rib advertised <addr>` (or `rbgp rib --prefix <P> advertised <addr> --explain` for a single prefix's gates) against the export policy to find what is missing |
| `bgp_rib_attr_intern_global_size` | Unique attribute sets shared across peers. The last 4,096 EVPN events can keep both the previous and new best paths' attributes alive after a withdrawal. Unused sets can also wait for a sweep. Under steady churn, check for continued growth after the history turns over and sweeps finish, not just a rise while the history fills. Replaces the per-peer `bgp_rib_attr_intern_size{peer}` gauge |
| `bgp_rib_export_attr_sets` | Diagnostic gauge of live export-modified attribute sets across the process. Routes sharing a set count once. Separate copies count separately even if their contents match. This includes temporary policy results, so compare settled samples after updates and reloads drain. The intern table can also hold export results; don't sum the two gauges. |
| `bgp_injection_leases` | Owners in the ADR-0141 injection lease table, live or awaiting expiry |
| `bgp_injection_lease_expiries_total{owner}` | Lease generations that expired. The daemon withdraws any remaining routes and FlowSpec rules, but an empty lease also counts. The first 64 distinct owners to expire per process get individual labels (`literal:_other` for an owner named `_other`). Later owners share `_other`. |
| `bgp_messages_received_total` | Inbound BGP messages by type. `type="unknown"` counts a message type this build decodes but cannot handle |
| `bgp_messages_sent_total` | Outbound messages by type. Counts frames accepted by the writer, not completed TCP writes. The writer counts its own periodic KEEPALIVEs when it starts sending them. |
| `bgp_notifications_received_total{peer,code,subcode}` | Increments once per decoded inbound BGP NOTIFICATION, even if its shutdown text is malformed. [Registered pairs](notification-registry.md) and legacy Cease without a reason (`6/0`, now reserved) keep decimal labels. Other reserved or unassigned subcodes use `subcode="other"`. Reserved or unassigned codes set both labels to `other`. Logs and session events retain the original numbers. A label combination is absent until first seen and disappears when the daemon removes the peer's series. |
| `bgp_notifications_sent_total` | NOTIFICATIONs accepted by the writer, by peer, code and subcode. A failed enqueue does not count. |
| `bgp_outbound_route_drops_total{peer}` | Outbound BGP work of any address family (unicast, FlowSpec, EVPN, BGP-LS, VPN, labeled unicast, RT-Constrain) not handed to the peer writer because its channel was full or closed, or the peer had no registered writer. Unlike inbound RIB backpressure, the work leaves the producer, but it is not lost for good: ordinary route updates and initial dumps enter dirty-peer resync; a peer-refresh response stays owed and is sent once the channel has room, without a resync; prefix-limit recovery remains queued for automatic family-scoped retry; a closed channel belongs to a session that is going down, and the next session receives a full initial advertisement. Collision-failback inbound ROUTE-REFRESH requests retain one peer/session-generation-scoped intent and retry on the same bounded cadence, so temporary saturation of that request does not increment this counter; a closed matching session does increment it. Private-family updates deferred before staging because the channel is already full remain owed and do not increment this counter. Fail-closed refusals are counted in `bgp_outbound_commit_refusals_total`, not here |
| `bgp_outbound_eor_deferrals_total{peer}` | End-of-RIB markers not handed to the peer writer because its channel was full or closed. An End-of-RIB is not route work, so it is counted here and not in `bgp_outbound_route_drops_total`. The marker stays pending and is retried after the peer's next resync, so a deferred marker delays the peer's End-of-RIB rather than losing it. An End-of-RIB is otherwise sent by the event that clears its last hold. If the resync tick finds one that nothing holds and no refused send explains, it sends it and logs `End-of-RIB left to the resync tick` at WARN (see [Key log messages](#key-log-messages)). Reaped with the peer's other series |
| `bgp_outbound_commit_refusals_total{peer,reason}` | Outbound transactions refused fail-closed before the peer writer; the peer stays dirty and resyncs once the condition clears. `reason` is `selection_gate` (the batch intersects an active RFC 4724 selection deferral; expected during graceful-restart convergence), `missing_encoder` (the peer registered without an exact export encoder, so route-bearing updates cannot be checked for wire exportability and no announcement is sent until a new session registers), `evpn_recovery` (EVPN recovery admission declined the batch), or `outbound_credit` (the updates already queued for the peer hold its whole outbound row credit, or another whole-table update for it, such as a resync or refresh response, is still queued or being sent; the peer resynchronizes from current state once it drains, and a refused refresh response is sent then without a resync). For ordinary updates to a family the peer holds in its own Adj-RIB-Out, the RIB checks credit and channel capacity before staging. If either is exhausted, it records which routes it owes and sends each from current state, by diff, once both are available, without a resync. Reaped with the peer's other series |
| `bgp_peer_outbound_queue_depth{peer}` | Coalesced update frames buffered for a peer's outbound writer. Like `bgp_peer_slow`, this can read 0 before the first Established session, even on a peer with `admin_down`. Check `bgp_peer_session_established` for session state. Sampled once per enqueue batch and once per writer drain pass. A value pinned near the writer's bulk-buffer capacity marks a slow or stuck client; a healthy peer's depth returns to 0 after each burst. |
| `bgp_peer_outbound_writer_bytes{peer}` | Encoded UPDATE and marker bytes the session has handed its outbound writer that are not yet written to the socket. Each session caps its unwritten bytes at 655,358 B (just under 640 KiB: two 256 KiB coalesced writes plus one extended message each). Before building each ordinary frame, the session requires room for the negotiated maximum message size; shared frames require room for their exact size. Admission pauses below the cap until completed writes leave enough room, then resumes at the first unsent route. This byte cap excludes the original route payloads and temporary attribute preparation; preparation is released before the session waits for writer space. The RIB's row credit bounds work queued behind the writer. A shared update-group encode stream that a paused member has not yet read is held once per group and not counted here. Reaching the budget is not an error and does not tear the session down while writes keep completing; a peer that stops reading altogether is closed by the RFC 9687 send hold timer or, with `send_hold_time = 0`, by the admission deadline (Cease/8). Sampled with `bgp_peer_outbound_queue_depth`. Series reaped with the peer's other series |
| `bgp_outbound_writer_bytes` | Sum of `bgp_peer_outbound_writer_bytes` over every session: the encoded outbound backlog the daemon holds |
| `bgp_peer_update_group{peer}` | Which update group a peer currently belongs to — the "which group is this client in" lookup that `bgp_update_group_members{group}` (member counts) cannot answer. The value is the numeric group id (matches the `group` label of `bgp_update_group_members`), stable while the policy content remains live; reinstalling a fully retired policy gets a new ID; the sentinel `-1` marks a peer on the per-peer/ungrouped fallback path (peer-context policy, Add-Path send, per-client-best on a VPN/RTC session, ORR vantage, negotiated ORF, conditional advertisement, or slow-peer isolation). Refreshed on every membership change; the peer's series is removed when its outbound registration ends, including session-down and graceful-restart teardown |
| `bgp_update_groups` | Update groups with at least one member peer in the RIB manager's live shared outbound-staging registry |
| `bgp_update_group_keys` | Update-group fingerprint IDs allocated since process start; retired IDs are never reassigned and reinstalling a retired policy creates a new chain and group ID |
| `bgp_update_group_interned_chains` | Export-chain contents currently retained by the update-group registry for live groups and policy transitions; unused compiled policy payloads are released after their final group or transition |
| `bgp_update_group_regroups_total` | Times an already-registered peer's update-group membership changed (moved between groups, between grouped and ungrouped, or changed its ungrouped fallback reason); a content-identical policy reload does not increment it |
| `bgp_update_group_fallback_peers` | Peers using private distribution due to peer-context policy, Add-Path send, per-client best on a session that has no unicast family or also has VPNv4, VPNv6 or RT-Constrain, ORR vantage, negotiated ORF, conditional advertisement, or recoverable slow-peer isolation |
| `bgp_update_group_runner_up_entries` | Exception-lane runner-up entries currently staged across per-client-best update groups; populated only for prefixes with a distinct-source permitted runner-up, so it tracks announcement overlap |
| `bgp_update_group_residue_entries` | Withdrawal residue held for dirty update-group members (group tombstones plus per-member pending withdraws). While any member of a group is behind, each newly withdrawn prefix adds an entry to the group's shared list, with no size limit. That list is freed only when every member has caught up or its session has ended. A member's own pending withdrawals are freed when that member catches up or its session ends. The resync timer alone frees neither. No withdrawal is lost; the cost is memory. The shipped `BgpUpdateGroupResidueGrowing` alert fires when rolling 1-hour net growth stays positive for over an hour, which may point at a slow or stuck member. Find that member with `bgp_peer_slow{peer}` (1 while flagged slow) and `bgp_peer_outbound_writer_bytes{peer}` (encoded bytes not yet written to the socket) |
| `bgp_update_group_recovery_entries` | Unicast/VPN admitted keys retained for dirty or interrupted update-group recovery, including captures in progress. Healthy members retain no key proof |
| `bgp_update_group_recovery_bytes` | Current recovery capacity charge: fixed ledger/owned headers and exact reserved metadata/key capacities. Freed keys release their charge; deleting a key alone retains capacity. The fixed ledger header remains counted when no proof is retained. Excludes allocator bookkeeping and RSS |
| `bgp_update_group_recovery_peak_bytes` | Highest recovery capacity reservation charge, including full overlapping replacement allocations and reservations rolled back after allocation refusal. This is a conservative accounting high-water mark, not a cgroup-memory measurement |
| `bgp_update_group_recovery_limit_bytes{scope}` | The fixed recovery capacity caps the charge is compared against: `scope="peer"` (64 MiB, one peer's proof) and `scope="daemon"` (512 MiB, all retained proofs). Compiled-in constants, not configuration |
| `bgp_update_group_recovery_fallback_total{cause}` | Recoveries entering conservative unicast/VPN withdrawal fallback because complete admitted proof is unavailable. Fixed causes: `peer_limit`, `daemon_limit`, `allocation_failure`, `missing_proof`. The peer and, if different, the limiting peer appear in diagnostics rather than metric labels |
| `bgp_peer_slow{peer}` | 1 when the writer's frame or byte backlog stays at or above `slow_peer_threshold_pct` for `slow_peer_duration` seconds. See [Slow peers](#slow-peers-detection-and-isolation). Clears when both fall below threshold or the session ends. Deleting the peer removes the series |
| `bgp_route_refresh_in_progress{peer,family}` | Active inbound Enhanced Route Refresh window for a peer/family (1 = active, 0 = inactive) |
| `bgp_route_refresh_stale_entries{peer,family}` | Routes still awaiting replacement before EoRR or timeout during an inbound Enhanced Route Refresh window |
| `bgp_rib_route_refresh_actor_duration_seconds{operation}` | Wall-clock RIB-actor time for accepted inbound Enhanced Route Refresh work. The closed `operation` label is `begin` (BoRR's full stale snapshot/count/gauge update), `eorr` (an active EoRR's complete stale sweep, recompute, distribution, and cleanup), or `timeout` (the same active finisher after expiry). Duplicate accepted BoRRs are counted; stale-session markers and EoRR/timeout markers without an active family are not. Uses the standard RIB actor duration buckets. |
| `bgp_rib_outbound_registered_peers` | Global count of peers currently registered for outbound route distribution. It has no `peer` label and cannot identify an unregistered Established peer. Confirm a suspected gap with the peer's session state and `bgp_peer_update_group{peer}`: its series is absent when no outbound membership exists; absence can also persist while initial registration is deferred behind queued imports; there is no fixed maximum delay |
| `bgp_rib_outbound_registration_pending_peers` | Established sessions the RIB holds a live-session record for but has not registered for outbound distribution: an initial registration deferred behind queued imports, or one that never completed. Counted from the session records rather than the deferral queue, so a registration lost from the queue stays counted. Unlabeled; sampled at most once per second. See [delayed outbound registration](#delayed-outbound-registration) |
| `bgp_rib_outbound_registration_pending_oldest_seconds` | Age in whole seconds of the oldest wait counted above, 0 when none. A wait starts at the session's `PeerUp`, or at a collision failback onto a survivor whose earlier registration had completed, and ends when the registration completes or the session goes down. It keeps rising while the actor is otherwise idle. An investigation signal, not a readiness condition: import deferral is bounded only for a client whose update group table is ready and goes out in pages |
| `bgp_rib_outbound_registration_replaced_total{peer}` | `PeerUp` re-registrations that replaced a still-registered outbound sender for the same address — two sessions overlapped (collision window); the replacement resets the prior session's RIB state and keeps the superseded session live for failover; its `PeerDown` is matched by session identity. Also counts a replacement that registers before the retired session it names has ended; that session is not kept for failover |
| `bgp_rib_stale_peer_down_ignored_total{peer}` | `PeerDown`/`PeerGracefulRestart` events discarded because their session id didn't match the registered session — a stale teardown from a superseded collision-loser session; the surviving session's state is untouched. Also counts a late `PeerDown`, delivered for an aborted session after its task ended, that finds no session registered while the peer's graceful-restart retention was created by a different session, and the same for any `PeerDown` from a session its replacement named as superseded |
| `bgp_rib_stale_session_message_ignored_total{peer,kind}` | Session-scoped RIB messages discarded because they belong to a superseded session or a peer with no registered session. This includes route data and End-of-RIB or route-refresh begin/end/timeout markers from an unregistered peer whose routes are retained under Graceful Restart. A deferred `PeerUp` already owns ingress and remains accepted. `kind` labels: `routes`, `bgpls`, `vpn`, `labeled`, `rtc`, `eor`, `refresh`, `orf`, `slow_peer`, `family_sendable`. These identify the combined unicast / FlowSpec / EVPN `RoutesReceived` envelope, the separate BGP-LS, VPN, labeled-unicast, and RT-Constrain route-message variants, End-of-RIB, route-refresh request / RFC 7313 BoRR/EoRR, RFC 5291 ORF push, slow-peer state, and a family made sendable mid-session (IPv6 unicast unlocked by a reloaded `local_ipv6_nexthop`) respectively. The registered session's state is untouched |
| `bgp_rib_outbound_registration_failover_total{peer}` | Outbound registrations handed to another live session for the same address after the active session's `PeerDown`/GR-down (the symmetric collision interleaving: the loser's `PeerUp` replaced the winner's registration before the loser went down). The exact nonzero, unambiguous survivor enters `awaiting_refresh`, is re-registered, receives the staged initial table without EoR, and is asked for an inbound ROUTE-REFRESH; matching post-failback BoRR/EoRR completes convergence |
| `bgp_rib_dirty_resync_total{outcome}` | Dirty-peer resync timer outcomes: `still_dirty` when a tick leaves a dirty peer or another retry pending and the timer re-arms; `owing` when a tick leaves only owed private-family routes. A drain that ran out of time can resume between polls after queued updates get a turn. The RIB still polls every 10 ms for returned credit or channel capacity. A whole-family drain behind a live operation wakes when that operation completes. `cleared` means a tick drained the work, or the RIB loop noticed at the end of an iteration that a message handler such as session teardown drained it. A drain on a loop path that continues before that check is not counted, so a missing `cleared` does not prove that resync is stalled. Retries of a refused End-of-RIB marker and the paced release of markers after selection run on their own timers and record no outcome here. Every series is exported at 0 from startup |
| `bgp_rib_outbound_owing_fallback_total` | Peers that owed private-family routes and fell back to a whole-peer resync instead: the owed routes could not be sent for a reason other than a full channel or spent credit (a missing export encoder, EVPN recovery admission), or a gated update was refused for credit, or a receiver that fell behind (it stopped reading, or read more slowly than new routes replaced old ones) had more of the list of changed unicast, labeled-unicast, VPN, EVPN, FlowSpec or BGP-LS routes still to read than twice the family's peak plus 4,096 routes, where the peak is the most routes one pass accounted for while a receiver was owed the family: the family's table after the pass plus the routes the pass carried. That takes one to three tables' worth of prefixes the list has not held before (three after a selection release); one large withdrawal, a peer loss or a selection release does not reach that cap. Every receiver that far behind is counted and marked for resync after the pass, and the list is cut back to the cap there. Each such resync is one whole-table operation outside the receiver's credit, in one RIB turn that grows with the table; only the resync tick runs it, one receiver per unit, and no update pass does. A receiver with a live whole-table operation or a full channel waits at the ordinary retry interval. While receivers wait for it, the other receivers' drain steps still run on every tick, for about 20 ms per resync. A ROUTE-REFRESH from a receiver waiting for it is answered after the resync and the initial End-of-RIB, with its BoRR and EoRR. The recovery build is timed in `bgp_rib_outbound_eviction_recovery_seconds`. Expected to stay at 0 |
| `bgp_rib_outbound_owing_flips_total` | Private families a receiver began to owe whole rather than route by route: its owed set exceeded its byte cap (a quarter of the family's Loc-RIB plus the peer's Adj-RIB-Out at the estimated per-key cost, with a 64-key floor), or a FlowSpec, BGP-LS or RT-Constrain update was deferred by spent credit, a full channel, or an End-of-RIB retry that must precede data, or joined an already owed whole-family pass; an RFC 4724 selection release also owes the released family whole to each such receiver, and a client with Add-Path send starts by owing its unicast initial table if that [goes out in pages](rib-lifecycle.md#session-comes-up). Every family except RT-Constrain, owed whole, drains as bounded steps over the routes that changed since, each an ordinary update charged against the receiver's credit; its owed set (FlowSpec and BGP-LS have none) is kept and stops growing, and the family stays owed whole (so it is counted once) until that set is empty and every later change has been sent. RT-Constrain drains by one family-scoped diff once credit and channel capacity are available |
| `bgp_rib_outbound_eviction_recovery_seconds{outcome}` | Wall-clock duration of one receiver's recovery by the resync tick: after the owed-row list cap evicts it, or after a resync inside an EVPN, BGP-LS or labeled-unicast selection hold left the rows of the held family it holds to a rebuild that follows the release. Timing starts after whole-table operation preflight and ends after that receiver's build, commit handling and cleanup. For a unicast table that is recovered in pages it excludes the pages. `processed` means the data commit succeeded or the diff needed no send. `commit_refused` counts a build whose data commit failed. A retry can supply another observation. Other dirty resyncs and preflight refusals supply none. Both outcomes start at zero. The debug event `owed-row cap eviction recovery built` carries the peer, elapsed duration and commit refusal flag. |
| `bgp_rib_outbound_owed_drain_step_seconds{scope}` | Wall-clock duration of one owed-route drain step toward one receiver on the RIB actor. The closed `scope` set is `cursor` (up to 1,024 keys of a unicast, labeled-unicast, VPN, EVPN, FlowSpec or BGP-LS family owed whole, sent as a charged ordinary update), `keyed` (up to 1,024 keys of a receiver's owed set) and `whole` (one whole-family pass of RT-Constrain, including one sent for a waiting End-of-RIB). A step runs to completion, so every other peer's updates wait for it; a resync tick runs steps for about 20 ms. `cursor` and `keyed` steps do not grow with the table; a `whole` step does. Bucket edges include 0.05 and 0.25. Every series is exported at 0 from startup |
| `bgp_rib_outbound_dirty_peers` | Peers currently marked dirty and awaiting outbound resync, sampled from the RIB's dirty set once per manager loop iteration. A group member whose resync reconciles in pages counts until the reconcile completes, a client without an update group until the pages of its policy reload are read, and a group member whose export policy changed during a restart hold until the hold releases the routes it was sent. A healthy episode returns to 0 within seconds; under steady churn it can stay above 0 while every peer keeps resyncing. `rbgp doctor` and `rbgp neighbor` identify the peers |
| `bgp_rib_outbound_dirty_oldest_seconds` | Age in whole seconds of the oldest wait counted in `bgp_rib_outbound_dirty_peers`, 0 when no peer waits; sampled with `bgp_rib_outbound_dirty_peers`. A wait ends when the resync or its pages complete, including the pages that follow a restart hold, so the value tracks the longest-waiting peer, not churn. `BgpOutboundResyncStalled` fires at 900 seconds |
| `bgp_next_hop_tracking_degraded`, `bgp_next_hop_tracking_watched`, `bgp_next_hop_tracking_unreachable` | Present only with [next-hop tracking](configuration.md#next-hop-tracking). `degraded` is 1 while the kernel route read fails or the reader stops: the shipped `BgpNextHopTrackingDegraded` alert fires when it stays 1 for a minute. `watched` counts the next hops inside the ranges and `unreachable` those known to be down: when the two stay equal and above 0, every watched next hop is down, which usually means the ranges do not fit the kernel routes or this host lost the IGP. Run `rbgp nexthop` for per-address state and example dependent prefixes. |
| `bgp_rib_paced_fallback_total{job,cause}` | Paced RIB refusals, restarts, over-budget prefix selections and recovery handoffs by owning job and cause. See [Paced-job fallbacks](#paced-job-fallbacks) for the labels |
| `bgp_rib_outbound_credit_rows` | Raw count of private-family rows in ordinary outbound updates queued for or being sent by sessions, summed over all peers. Each announcement or withdrawal counts once, regardless of size. Sampled once per manager loop iteration |
| `bgp_rib_outbound_credit_units` | Weighted credit in use for the same rows. Each costs one unit except [large global and VPN FlowSpec rules](../adr/0145-flowspec-outbound-credit.md). For example, a destination prefix with 16 ports and eight packet-length ranges costs six units. At 150 peers, that lets a peer queue about 18,500 such rules instead of 111,000. A rule with both prefixes, a protocol and one port costs two. Families on a peer share its allowance. When the peer spends it, the RIB records owed keys or families and drains from current state once credit returns. A refusal at the commit boundary increments `bgp_outbound_commit_refusals_total{reason="outbound_credit"}` and schedules resync |
| `bgp_rib_outbound_operations_live` | Whole-table outbound operations (initial advertisement, refresh response, resync, complete EVPN feed, operator replay) still queued or being sent, at most one per peer. They carry no row credit, so each is a whole table held for a peer until it is delivered. Sampled with `bgp_rib_outbound_credit_rows` |
| `bgp_rib_ingest_channel_depth` | Queued `RibUpdate` messages (one per inbound UPDATE or control event, not routes) waiting for the RIB manager, sampled once per manager loop iteration: the ingest channel plus the updates the manager has already received and not yet admitted (one held while a distribution window decides whether to extend, or up to 1,024 read ahead while it looks for a small UPDATE that may pass queued session work). Producers block only when the channel itself is full, so a reading can exceed the channel capacity by up to 1,024; a sustained reading at or above the channel capacity means the channel is full or close to it |
| `bgp_inbound_rib_backpressure_total{peer,cause}` | Counts episodes in which a session stops reading its socket while a route message or a prefix-filter (ORF) update waits for RIB admission. `channel_full` means the RIB input channel was full (ADR-0078); a sustained rate means the RIB is not keeping up. `fleet_budget` means the message was waiting for a share of the fleet's 16,384 units, for example when many peers answer Route Refresh at once. An UPDATE of 1 to 16 routes uses no units while fewer than two of the session's earlier such free UPDATEs are still queued or being applied. An UPDATE with no routes uses no units. Every other UPDATE costs its route count, with a minimum of 16 and a maximum of 16,384. Large unicast UPDATEs are charged in chunks of about 1,536 routes, without splitting a prefix. A pause for the session's own ingest budget is not counted |
| `bgp_rib_inbound_overtake_total{seam}` | Small unicast UPDATEs (at most 16 routes) the RIB admitted ahead of other sessions' queued bring-up, teardown, IPv4 or IPv6 unicast End-of-RIB and route messages. With at least 10,000 unicast prefixes in the Loc-RIB, an UPDATE can also pass queued unicast Route Refresh requests at `drain` and `receive`. The closed `seam` set is `departure` (between two key pages of a paced source departure, once it has completed 16,384 receiver-keys of its own work), `drain` (between queued updates while paced work is pending) and `receive` (at the ordinary receive). A session's own messages always keep their order, and so do two sessions' messages for the same prefix. It stays flat while a conditional advertisement is defined, any outbound prefix limit is configured, RFC 9117 FlowSpec validation is enabled or a planned restart's selection deferral may still hold a family, because the queue then keeps strict arrival order. Report-only: a flat counter during a flap means every queued UPDATE kept arrival order, which is the behavior before this counter existed. See [RIB lifecycle](rib-lifecycle.md#overview) |
| `bgp_rib_policy_transition_in_progress` | Whether the RIB actor owns an atomic export-policy transition (`1` = in progress). General RIB queries are served from the pre-commit state between pre-commit polls and wait only through the commit batches; public-channel mutations wait for the transition to settle, while a sealed seam can still admit queued unicast UPDATE turns for receivers outside the transition's groups. The dedicated core-readiness lane remains responsive throughout |
| `bgp_rib_policy_transition_last_duration_milliseconds` | Monotonic elapsed duration of the most recently completed atomic export-policy transition; retained across idle periods for post-event diagnosis |
| `bgp_rib_policy_transition_actor_poll_duration_seconds{poll_kind}` | Duration of each real RIB actor transition poll. Bounded `poll_kind` values are `bounded` (chunked phase work), `prefix_snapshot` (destination and inventory setup polls), `finalize` (pre-commit validation), and `commit` (`CommitMembers` batches, at most eight members flushed per poll, with retries for affected peers in the terminal batch) |
| `bgp_rib_policy_transition_total{outcome}` | Terminal actor-owned policy transitions. `committed` counts each part that commits, not reloads. A group that pauses for a peer event and commits the remaining clients together counts twice. `fallback_handoff` means uncommitted cleanup succeeded and authoritative per-peer apply is required; `fallback_cleanup_error` means that cleanup failed. Empty, rejected, missing, in-progress, abandoned, continued, pre-ownership, and synthetic actor-exit paths do not increment it. `BgpPolicyTransitionFallback` fires when either fallback outcome increased in the last 15 minutes |
| `bgp_readiness_probe_failures_total{reason}` | Failed `/readyz` probes, one per `503` response, by the closed `reason` set described under [HTTP probes](#http-probes): `deadline`, `peer_manager_unavailable`, `peer_manager_timeout`, `rib_unavailable`, `rib_timeout`, `rib_stalled`, `daemon_unavailable`. All seven series are exported at 0 from startup |
| `bgp_management_server_crashes_total{server}` | Unexpected exits and failed starts of a management server. The daemon restarts the server in place unless it is shutting down. `server` is `metrics` (the `/metrics`, `/readyz` and `/livez` HTTP server, see [Metrics/readiness server exits unexpectedly](#metricsreadiness-server-exits-unexpectedly)) or `grpc` (the gRPC server with all its listeners, see [gRPC server dies unexpectedly](#grpc-server-dies-unexpectedly)). Both series are exported at 0 from startup. The metrics server reports its own crashes, so that increase is visible only after it is back; while it is down the signal is the failed scrape. `BgpManagementServerCrashed` fires on any increase |
| `bgp_log_lines_dropped_total` | Log lines, `grpc_authz` audit records included, that could not be written: the reader of the daemon's output had stalled and the queue was full, or the write failed. Exported at 0 from startup. See [gRPC audit and resource guardrails](#grpc-audit-and-resource-guardrails) |
| `bgp_rib_stalled` | 1 while the daemon's latest sample of the RIB actor (every 5 seconds, 5-second deadline, independent of `/readyz` requests) got a stalled readiness answer: a readiness owner has run for 30 seconds or more. 0 after a ready answer and at startup. A sample that gets no answer leaves the value unchanged; silence is covered by `bgp_systemd_watchdog_pings_skipped_total`. The gauge is always exported but sampled only when the telemetry listener is configured and startup completed; without a sampler it stays 0. `BgpReadinessRibStalled` fires when it reads 1 on every evaluation for ten minutes |
| `bgp_policy_routes_total{peer,policy,direction,action}` | Routes evaluated through an import or export policy chain, attributed to the denying member (`policy`), `chain_default_permit` for a nonempty-chain Permit, or `inline` for an anonymous denial or an absent or empty chain |
| `bgp_policy_eval_errors_total{direction,kind}` | One count per failed policy evaluation, by `kind`, even if the daemon does not use the result. An import or export error denies the route. A group of peers that shares one failed export evaluation adds one, not one per peer. See `rbgp policy stats --direction both` for the failing policy and term. `direction="condition"` is described under [Conditional advertisement state](#conditional-advertisement-state) |
| `bgp_rib_outbound_prefix_limit_actor_duration_seconds{operation}` | Duration of complete synchronous outbound prefix-limit work on the RIB actor. The closed `operation` set is `apply` (one active transaction after its identity/epoch gates, including the live-peer precondition recheck and any successful installation) and `recovery` (one non-empty scheduled batch that replays at least one live peer/family). An apply whose live precondition recheck rejects still contributes its real scan time; discarded, missing, superseded, idempotent, and empty paths do not contribute samples |
| `bgp_rib_actor_work_duration_seconds{work_unit}` | Wall-clock duration of RIB actor work components. The closed `work_unit` set includes `source_departure_input` (one page of a source's unicast routes or of its conflict index after the source is lost, or one page of the routes that a restart marks stale or that a stale timer or End-of-RIB ends, including any best-path selection), `source_departure_private` (one page of up to 1,024 entries from detached advertised routes, regroup baselines, OTC records, exact export rejections and the last member's unicast and VPN group tables on disconnect, including graceful restart and per-client best paths. The group's pending withdrawal lists are not paged. Ordinary teardown also frees export-denial history. Reconnects, other departures, reloads and regrouping wait for cleanup; independent unicast updates, and EVPN or VPN updates of other peers, can run between pages. Cleanup that finishes in the same turn records none), `route_chunk` (construction and processing of one bounded route chunk, excluding its drained-batch tail), `distribute_flush` (one outbound pass across the peer set per distribution window: a route batch plus any unicast-only route messages that were already queued when it drained, up to 256 messages, 4,096 routes, 1,024 changed prefixes or 5 ms, so one observation can cover many UPDATE messages and the series count is windows, not messages; includes readiness servicing at peer boundaries), `exact_export_retire` (retiring exact-export rejections when that window settles), `attribute_gc` (one page of attribute collection on a split table or one deadline-triggered sweep of an unsplit table), and `flowspec_validation` (a receive-side feasibility slice, including completed selection/distribution). Validation slices cap candidate visits; dependency discovery, peer inventory, and distribution add work outside that visit count. For small, unsplit tables, `distribute_flush` includes inline attribute collection for unicast UPDATEs and `route_chunk` includes it for other chunked families. Split tables record each page under `attribute_gc`. Compare the `le="0.2"` bucket against the series count to count components above 200 ms; `le="0.25"` is an edge too, for a 250 ms bound. These are component timings for correlation with readiness waits, not uninterrupted stalls, a bound on probe latency, or coverage of all actor work |
| `bgp_systemd_watchdog_pings_skipped_total` | Liveness samples that withheld the systemd `WATCHDOG=1` ping because PeerManager or the RIB gave no answer within the sample deadline (5 s under the shipped unit): a timeout, a closed channel or a dropped reply. A ping that the notify socket refused is counted too. A RIB "stalled" answer is not counted and keeps the ping. Zero without a systemd watchdog. Under the shipped `WatchdogSec=5min`, a count that keeps rising means PID 1 aborts the daemon about five minutes after the last delivered ping; a silent actor adds one every 6 seconds and logs a WARN naming it. The counter also moves during a stop, once the peer manager starts draining sessions; systemd no longer enforces the watchdog by then. The shipped `BgpSystemdWatchdogPingsSkipped` rule fires once skipping has continued for about two and a half minutes (at least 15 skips in two minutes, sustained for another minute); a single transient skip does not fire it |
| `bgp_rib_actor_turn_duration_seconds{kind}` | Wall-clock duration of one RIB actor turn: the synchronous handling of one inbound RIB message from any lane (primary updates, general queries, operator summaries), labelled by message kind. The closed `kind` set is `routes`, `end_of_rib`, `peer_up`, `peer_down`, `peer_lifecycle`, `peer_state`, `outbound_policy`, `outbound_replay`, `route_refresh`, `injection`, `validation`, `dampening`, `query`. `peer_lifecycle` is neighbor deletion, release, rebind and graceful-restart entry; `peer_state` is per-session context such as policy, ADD-PATH, ORF and slow-peer state; `outbound_policy` is export-policy replacement and re-evaluation, outbound prefix limits and conditional advertisement; `outbound_replay` is a forced outbound replay or refresh; `injection` is API route, FlowSpec and EVPN injection and lease expiry; `validation` is RPKI and ASPA table updates; `query` covers every read, explain and subscription. A turn never yields, so it lies within one actor poll; readiness queries answered at checkpoints inside it are included in its time. Operator summaries answered at synchronous replacement checkpoints count toward the turn or work unit that holds the replacement. The dispatcher observes only queries served as separate turns. VPN, BGP-LS, labeled and RTC messages are processed and distributed inside their `routes` turn. Unicast, FlowSpec and EVPN messages are only admitted there; their chunk processing and distribution windows run later and appear as `route_chunk` and `distribute_flush` in `bgp_rib_actor_work_duration_seconds`. A clean policy transition's later polls appear in `bgp_rib_policy_transition_actor_poll_duration_seconds`. Attribute GC and FlowSpec validation slices are their own work units (`attribute_gc`, `flowspec_validation`). Other timer expiries (GR and LLGR stale sweeps, refresh windows, End-of-RIB holds, selection deferral, conditional advertisement), dirty-resync ticks, destination pre-staging and deferred initial table dumps are not message turns, and no histogram covers the whole unit; they show in `bgp_rib_actor_slice_seconds`. Use this histogram to find which message kind holds the actor. Bucket edges include 200 ms and 250 ms. A turn of 200 ms or longer (the `/readyz` deadline, an exact bucket edge) also logs `slow RIB actor turn` at WARN with `kind`, `elapsed_ms`, and `peer`, `routes` (the batch size, or the departing peer's unicast routes) or `members` (cohort size) where they apply. The log is limited to one line per 10 seconds and its `suppressed` field counts the slow turns not logged; the histogram counts all of them. All series are exported at 0 from startup |
| `bgp_rib_readiness_query_wait_seconds{seam}` | Wall-clock delay from admission to the dedicated RIB readiness lane until actor service. The closed `seam` set is `actor_loop` (ordinary drains, including in-pass ingest servicing and the registration, regroup and outbound-teardown units that run with no policy transition), `policy_transition_fence` (frozen-count checkpoints, including policy commands, initial table export, route refresh and detached peer cleanup), `route_selection` (synchronous work that changes selected routes: selection-deferral release, graceful-restart entry and stale sweeps, FlowSpec validation, local injection, and route-refresh finish), and `peer_teardown` (source-key collection and removal recomputation/distribution, including an injection lease expiry batch). Records service even after a caller times out, but queries canceled before admission or never served contribute no sample. Excludes channel admission wait, the prior peer-manager probe, and reply delivery; it is not full `/readyz` latency or a probe-timeout rate |
| `bgp_rib_actor_slice_seconds{stage}` | Wall-clock durations of RIB actor work. `stage="actor_poll"` is one whole poll of the actor task, including executor handoffs during which other tasks run; it is not uninterrupted worker occupancy. A long poll is not a query-service outage: readiness checkpoints answer queries synchronously inside a poll and the loop drains queries before yielding. The other closed stages split each poll at every 64th readiness checkpoint and at the poll end, and label each slice by the most recent checkpoint at or before its end, so work after the last checkpoint keeps that checkpoint's stage: `selection`, `retirement`, `update_group`, `flowspec`, `refresh`, and `other` (unnamed checkpoints). Checkpoints fire per item in long loops and the clock is read only at a split, so a gap between two checkpoints is never divided. A slice above 200 ms is wall-clock work labelled by its stage, not necessarily a single unchecked gap: it can span up to 64 checkpoints, at which pending queries were answered. Slices of a poll with no checkpoint appear only in `actor_poll`. Buckets run from 1 ms to 2 s, dense around 25, 50, 100, 200, and 500 ms |
| `bgp_rib_actor_slice_max_microseconds{stage}` | Longest `bgp_rib_actor_slice_seconds` slice per stage, in microseconds, since the previous metrics render; `0` when none completed. Every `/metrics` scrape and `GetMetrics` call starts a new window, so with several scrapers each one sees the maximum since whichever render came last |
| `bgp_runtime_scheduler_lateness_seconds` | Delay between the scheduled and actual wake of a 10 ms tokio interval probe. Tokio timers resolve to 1 ms, so samples above a few milliseconds mean every runtime worker was busy or blocked, which delays every ready task (sessions, HTTP probes, the RIB actor), not only the probe. Compare with `bgp_rib_actor_slice_seconds{stage="actor_poll"}` to tell RIB actor occupancy from worker saturation by other tasks. Same buckets as the RIB slice histogram |
| `bgp_runtime_worker_busy_microseconds_total{worker}` | Microseconds each tokio runtime worker spent busy rather than parked, from tokio's stable runtime metrics and refreshed by the lateness probe. `rate()` divided by `1e6` is the per-worker busy ratio; workers near `1` with rising lateness are saturated |
| `bgp_peer_manager_operator_query_wait_seconds{seam}` | Wall-clock delay from send on the peer manager's operator-read lane until actor service begins, including bounded-channel admission wait. The closed `seam` set is `unfenced`, `prestage` (policy preflight, cohort selection, destination prestage and session setup), `forward_transition`, `commit_batches`, and `rollback`. The label is the current command's policy marker, or the latest completed marked command overlapping the wait; intervening ordinary commands preserve it. Markers include trailing command work. A wait spanning several phases is recorded once under one label, not split by cause. Fenced phases produce samples only when reads are eventually drained, so their counts depend on arrival timing and are not phase load. Service after caller timeout still counts; sends canceled before admission and reads never drained do not. Excludes work before the send, service execution, and reply delivery; this is not RPC latency or a timeout rate. The 0.1 s, 0.5 s, and 2 s edges match per-peer, explain, and aggregate budgets; `count - bucket{le="2"}` counts waits over 2 s |
| `bgp_orr_input_objects{classification}` | Inputs considered by the ORR default-topology builder before NLRI deduplication. Exactly five classifications exist: `included_default`, `excluded_nondefault`, `malformed_topology`, `malformed_attribute_29`, and `default_with_ignored_flex_algo`. The Flex series is a subset of included default objects: its base object and classic metric remain usable. All series reset to zero when no vantage is configured |
| `bgp_orr_topology_nodes` | Nodes in the cached RFC 9107 ORR topology graph (BGP-LS Adj-RIB-In union); zero while no `orr_vantage` is configured |
| `bgp_orr_topology_links` | Usable directed links carrying an IGP metric in the cached RFC 9107 ORR topology graph; zero while no `orr_vantage` is configured |
| `bgp_orr_spf_runs_total` | RFC 9107 ORR SPF computations, one per distinct resolved vantage per BGP-LS topology rebuild and per newly bound resolved vantage. Counts since the daemon started. Without an `orr_vantage` it stops rising but, unlike the ORR gauges, does not return to zero |
| `bgp_orr_unresolved_vantages` | Configured RFC 9107 ORR vantages that do not resolve to a BGP-LS topology node; their peers fall back to the standard best path |
| `process_cpu_seconds_total` | Total user and system CPU time spent in seconds |
| `process_max_fds` | Maximum number of open file descriptors |
| `process_open_fds` | Number of open file descriptors |
| `process_resident_memory_bytes` | Resident memory size in bytes |
| `process_start_time_seconds` | Process start time in seconds since the Unix epoch |
| `process_threads` | Number of OS threads in the process |
| `process_virtual_memory_bytes` | Virtual memory size in bytes |
| `jemalloc_active_bytes` | Bytes in active pages allocated by the application (`stats.active`), including allocator fragmentation |
| `jemalloc_allocated_bytes` | Bytes allocated by the application (`stats.allocated`) |
| `jemalloc_mapped_bytes` | Bytes in active extents mapped by the allocator (`stats.mapped`) |
| `jemalloc_resident_bytes` | Bytes in physically resident data pages mapped by the allocator (`stats.resident`), jemalloc's contribution to RSS |

The shipped alert pack raises `BgpPolicyTransitionStalled` when
`bgp_rib_policy_transition_in_progress == 1` for one minute, and
`BgpPolicyTransitionFallback` when a transition ended in `fallback_handoff` or
`fallback_cleanup_error` within 15 minutes. A handoff is correct but slower:
the reload continues on the authoritative per-peer path. A change that always
falls back keeps raising it on every reload. Independently,
readiness remains healthy during bounded progress below 30 seconds, then fails
closed with `RIB export-policy transition stalled` until commit or a cleaned-up
fallback restores it. Synchronous work that changes selected routes
(selection-deferral release, graceful-restart entry and stale sweeps, FlowSpec
validation, local injection and route-refresh finish) shares that 30-second
bound and reports `RIB route selection stalled`. Its readiness waits use the
`route_selection` seam. Between startup unicast release batches the actor
answers readiness on its ordinary lane using the last complete count.
Source-peer removal, an injection lease expiry batch withdrawing the
expired owners' local routes, and a new `[[networks]]` list use
changing-count checkpoints under
`peer_teardown` and fail closed after the same bound with `RIB peer teardown
stalled`. Readiness counts include completed changes across all Loc-RIB families;
general queries and primary mutations remain queued until teardown completes.
Ordinary ingest at this limit reports `RIB ingest stalled` under the
`actor_loop` seam. Standalone frozen-count work such as route refresh reports
`RIB work stalled` under `policy_transition_fence`. These metric labels identify
where a probe was served. The HTTP reason identifies which operation held
the checkpoint. Nested helpers keep the outer owner's reason and age until
it finishes. Ingest or teardown work that starts while a policy transition is
pending counts from the transition's start and reports `RIB export-policy
transition stalled`. Use the poll-duration histogram to distinguish many
bounded polls from one long O(table) snapshot or finalization poll; the
retained terminal duration still describes the previous completed transition
while one is active.
A readiness request that arrives after general queries have queued can overtake
them on its dedicated lane. The PeerManager half is a constant-time actor ping
and does not fan out session-state queries. It cannot preempt an O(table)
general query that was already executing when the request arrived; that actor
call must return before either the transition or readiness probe can advance.

### Export-policy reload source retirement

A SIGHUP generation logs `reload policy batches complete` with its native
`operation_id` and batch count. Match each `reload policy batch acknowledged`
to the same operation and its one-based ordinal. A `batch_id` exactly one
greater than `before` identifies that RIB command. Concurrent commands can
advance the serial further and make that observation ambiguous.

For each RIB `policy source batch complete`, `groups` counts committed
`policy source disposition` events for that batch. Each records the old and
new group IDs, the number of movers and the members remaining in the source.
A retained source stays live. A synchronous source is released by batch
completion. A paged source emits `policy source retirement complete` with the
same batch and old group IDs after its last physical page, which can follow
both the RIB acknowledgement and the SIGHUP settlement. A handoff needs its
subsequent authoritative batch. Deferred residual work and untracked duplicate
replacements cannot establish complete source retirement from these records.

### Policy artifact freshness

For deployments whose policy is rendered by an external pipeline
(IRR toolchain, config generator, cron + SIGHUP), these metrics answer
"when did the daemon last *accept* new policy artifacts" — which is the
staleness signal that matters. File mtimes only say when something was
written to disk; a render that produces a config the daemon rejects
leaves the old generation live, and these timestamps deliberately do
not advance on a rejected load.

| Metric | What it tells you |
|--------|-------------------|
| `bgp_policy_generation_loaded_timestamp_seconds` | Unix time of the last accepted policy change — initial load, SIGHUP reload (stamped even when the reloaded content is unchanged: the daemon re-accepted it), config transaction, or a successful runtime policy catalog edit or rpol sync. Frozen across rejected changes |
| `bgp_policy_dataset_loaded_timestamp_seconds{dataset}` | Unix time the named `[policy.datasets.<name>]` external dataset last swapped in a loaded generation (initial load, or a refresh whose content changed). A failed refresh keeps the prior snapshot serving and does not advance this. Series reaped when the dataset is removed from config |
| `bgp_policy_dataset_refresh_errors_total{dataset}` | SIGHUP candidates in which the named, already-running dataset's file failed to load or parse (a newly declared dataset that fails to load rejects the candidate at parse time instead, without counting). The daemon counts the failure before routing the reload; `rbgp policy stats` shows the reason only if the broken dataset is why the reload is refused, while a refusal for another reason still increments the counter and keeps the previous dataset status. The prior snapshot keeps serving, the reload has no runtime effect (`SIGHUP reload rejected without runtime effect`), and neither timestamp advances. Series reaped when the dataset is removed from config |

**Alerting on pipeline staleness.** Export ages, not the raw
timestamps, and let Prometheus do the arithmetic. If your pipeline
refreshes every 6 hours, page when nothing has been accepted for a few
missed cycles:

```promql
# Full policy apply older than 3 refresh intervals (here: 3 × 6h).
time() - bgp_policy_generation_loaded_timestamp_seconds > 3 * 21600

# A dataset whose last accepted swap is stale, or whose refreshes are
# actively failing.
time() - bgp_policy_dataset_loaded_timestamp_seconds > 3 * 21600
increase(bgp_policy_dataset_refresh_errors_total[6h]) > 0
```

The dataset timestamp advances only when a refresh swaps in *changed*
content, so pair the dataset-age expression with the refresh-error
counter: age alone can also mean "the data legitimately hasn't
changed", while age plus rising errors means the pipeline output is
being rejected. A malformed dataset file also freezes the full-apply
timestamp, because it rejects the whole reload. That timestamp has no
data-unchanged caveat — it is
stamped on every successful SIGHUP — so it is the primary "pipeline
stuck or daemon rejecting everything" pager. A successful runtime policy
catalog edit or rpol sync also advances it, which can hide a stuck pipeline.

### Conditional advertisement state

These series describe conditional advertisement (ADR-0137). The label
`name` is an installed definition name; only definitions attached to at
least one static neighbor (directly or through its peer group) are
installed, and a dropped definition's series are removed. For the settle
timer and per-prefix observations, run `rbgp policy conditional-advertisements`.

| Metric | What it tells you |
|--------|-------------------|
| `bgp_conditional_advertisement_condition{name,state}` | Observed condition as a state set: one series per `state` (`present`, `absent`, `unknown`); the current state's series is 1 and the others are 0. `unknown` means a `condition_policy` evaluation error with no clean match; the applied gate holds its last state while it lasts |
| `bgp_conditional_advertisement_permitted{name,advertise_if}` | Applied gate: 1 when the definition's controlled routes may be advertised, 0 when suppressed or still pending after startup. `advertise_if` is the configured mode |
| `bgp_conditional_advertisement_transitions_total{name}` | Changes to the applied state. Each one also logs `conditional advertisement transition` at `info` |
| `bgp_policy_eval_errors_total{direction="condition",kind}` | `condition_policy` evaluation errors, one per erroring condition candidate per re-evaluation. Unlike `import` and `export`, an error here denies no route; it can make the condition `unknown` |

The applied gate follows the observed condition after `settle_time`.
Compare it with the mode-adjusted expectation, excluding `unknown`, and
alert only on a mismatch that lasts longer than the largest configured
`settle_time`, because startup and every settle delay produce a
temporary mismatch. The matches ignore only `state` and `advertise_if`,
so each scraped speaker (`instance`, `job`) is compared with itself:

```promql
(
  (
    bgp_conditional_advertisement_permitted{advertise_if="present"}
      != ignoring(state, advertise_if)
    bgp_conditional_advertisement_condition{state="present"}
  )
  or
  (
    bgp_conditional_advertisement_permitted{advertise_if="absent"}
      != ignoring(state, advertise_if)
    bgp_conditional_advertisement_condition{state="absent"}
  )
)
unless ignoring(state, advertise_if)
  (bgp_conditional_advertisement_condition{state="unknown"} == 1)
```

### RFC 8212 explicit-policy enforcement

Both 0/1 gauges exist for every configured peer, including zero-valued series
while `[global] ebgp_requires_policy = false` (ADR-0112). They reflect the
installed chains. For an interface-only neighbor awaiting discovery, they
reflect the effective configuration, including inherited policies. Removing
the neighbor removes its series.

| Metric | What it tells you |
|--------|-------------------|
| `bgp_rfc8212_missing_import_policy{peer}` | 1 when this external session has no explicit operator import policy, so the reserved internal deny is installed and no route it announces becomes eligible, in any negotiated family. 0 otherwise, including for iBGP and while enforcement is off |
| `bgp_rfc8212_missing_export_policy{peer}` | 1 when this external session has no explicit operator export policy, so nothing enters its Adj-RIB-Out in any negotiated family. 0 otherwise, including for iBGP and while enforcement is off |

```promql
# Any peer fail-closed on a missing operator policy in either direction.
(bgp_rfc8212_missing_import_policy
 + bgp_rfc8212_missing_export_policy) > 0
```

PromQL's bare `or` is a left-biased set union, not a boolean OR of sample
values; because both directional series have the same labels, it would hide an
export value of 1 behind an import value of 0. The shipped directional warnings
use `== 1` with a five-minute hold. Alert on those rather than on readiness:
`/readyz` stays green for a healthy daemon whose reserved deny is doing exactly
what it was configured to do.

### Ingress rejection / route-leak detection

Mechanisms that block routes for protocol-correctness reasons: most
reject at the session boundary before the route reaches the RIB. Egress OTC
and exact-export checks instead reject an outbound advertisement after policy
but before Adj-RIB-Out commit. If a previously advertised route becomes
blocked, the RIB withdraws it and removes the logical advertised entry. Where a
metric's `reason` values come from `crates/telemetry/src/reason_labels.rs`, they
match the log's `reason` token. Other metrics define their own bounded `reason`
values. Check the [v1 inventory](v1-stable-surface.json) before relying on a
series across upgrades. Metrics without a `reason` label encode the mechanism
in the metric name.

| Metric | What it tells you |
|--------|-------------------|
| `bgp_otc_routes_blocked_total{peer,reason}` | Only-to-Customer route-leak blocks (ADR-0071). `reason` is `ingress_from_customer_rsclient` (OTC-tagged route arrived while we act as Provider / Route Server), `ingress_peer_mismatch` (lateral Peer session, OTC value is not the peer's ASN), `ingress_rs_mismatch` (local RS-Client role, OTC value is not the route server's ASN), `malformed_length` (OTC attribute undecodable; announcements dropped treat-as-withdraw style per RFC 7606), or `egress_to_upstream_via_otc` (post-policy route rejected before grouped/private Adj-RIB-Out commit toward a Provider / Peer / Route Server). Ingress counts rejected unicast announcements; egress increments once per transition of a peer/route identity into the blocked disposition, and permit, withdrawal, or session reset re-arms it. Export explain remains current decision truth; transport retains a defense-only check. |
| `bgp_next_hop_ownership_blocked_total{peer,reason}` | Strict-peer next-hop ownership unicast announcements rejected before import policy (ADR-0107). `reason` is `foreign_next_hop`, `unverified_link_local_companion` (only on IPv6 link-local sessions), or `unscoped_link_local`. Counts every rejected route identity, not only logged WARNs; the WARN schedule stays 1, 2, 4, 8, ... per reason per connection and reconnect re-arms it. Configured-peer deletion reaps the peer's series. |
| `bgp_role_mismatch_total{peer,local_role,remote_role}` | OPENs refused with RFC 9234 Role Mismatch (NOTIFICATION 2/11). `local_role` is the configured Role, or `none`. `remote_role` is the first assigned Role in the OPEN (`provider`, `route_server`, `route_server_client`, `customer`, `peer`); `unrecognized` when the OPEN carries Role capabilities with only unassigned values (5-255) or a length other than 1, with the raw value in the warning log's `remote_role_raw` field; `none` when the OPEN carries no Role capability (a `strict_role` rejection). See [RFC notes](rfc-notes.md#rfc-9234--roles-and-only-to-customer). |
| `bgp_as_path_loop_detected_total{peer}` | Announced NLRI rejected because our own ASN appears in the received `AS_PATH` (RFC 4271 §9.1.2), counted across every address family, including EVPN and FlowSpec. No `reason` label — the mechanism is the metric name; withdrawals in the same UPDATE are still processed |
| `bgp_rr_loop_detected_total{peer}` | UPDATEs rejected by route-reflection loop detection (RFC 4456 §8). No `reason` label; the debug log line emitted with each increment carries `reason=originator_id` (received `ORIGINATOR_ID` equals our router-id) or `reason=cluster_list` (our cluster-id already in `CLUSTER_LIST`) |
| `bgp_bgpls_nlri_discarded_total{peer}` | Known BGP-LS NLRIs dropped for incorrect TLV order or malformed, repeated or unordered Node Descriptor sub-TLVs (RFC 9552 fault management). The affected NLRI is isolated and the session is preserved; each increment carries a `family=bgp_ls` debug log line. Fatal BGP-LS framing/length errors are not counted here — they still reset the session |
| `bgp_vpn_flowspec_nlri_discarded_total{peer}` | Received IPv4 and IPv6 VPN FlowSpec NLRIs (AFI 1 or 2 / SAFI 134), announced or withdrawn, decoded and then discarded before the Adj-RIB-In. The counter combines both families per peer; the debug log identifies `family=l3vpn_ipv4_flowspec` or `family=l3vpn_ipv6_flowspec`. Both families are scoped to local origination, so received rules are never stored, selected, reflected or validated. Counted only when the session negotiated the corresponding family. A malformed NLRI takes the FlowSpec malformed-input path instead. |
| `bgp_evpn_recovery_provenance_exhausted_total{cause}` | EVPN recovery-provenance resets executed by the exact captured connection. The counter stays zero while EVPN grouping is inactive. `cause` is `peer_limit`, `daemon_limit`, `allocation_failure`, `capture_unavailable`, or `admission_invariant`; there are no peer or generation labels. Full queues and rejected or dropped execution receipts retain a bounded retry. Stale, closed, duplicate, or merely queued requests do not increment this counter. One structured WARN includes the reset peer/session, attempted peer/daemon byte charges and both caps when the reset is accepted; it identifies a distinct limiting peer when shared metadata resizing would exceed another peer's cap. A separate bounded warning reports a missing execution receipt. Fixed actor acknowledgement/control slots are separate from charged route-key provenance. This is a session reset after recovery admission was refused, not transparent recovery. |
| `bgp_evpn_nlri_discarded_total{peer}` | Unrecognized or unsupported EVPN typed NLRIs discarded under RFC 7606 §5.4 while supported routes in the same MP attribute and the session are preserved. This existing counter remains the peer aggregate across announcements and withdrawals. Malformed EVPN framing and malformed payloads for supported types are not counted here and retain their existing decode-error handling. |
| `bgp_evpn_nlri_discarded_by_type_total{peer,route_type}` | The same discards separated by EVPN route type: IANA-assigned route types (`1`–`11`) use their decimal wire value, while reserved (`0`) and unassigned (`12`–`255`) types map to `other`. One WARN per raw type per TCP connection identifies the peer, `family=evpn`, `route_type`, and initial `discarded` count; DEBUG records retain every per-type count per UPDATE. Repeated discards continue incrementing both counters. Ordinary reconnects preserve counters and re-arm warnings; configured-peer deletion reaps all type series. Use this counter to identify unsupported routes sent by a peer, such as multicast types 7–8; these routes do not enter the RIB or get reflected. |
| `bgp_path_attribute_discarded_total{peer,type_code}` | Surviving decoded attributes removed by effective `discard_path_attributes`, plus well-formed ORIGINATOR_ID (`9`) and CLUSTER_LIST (`10`) received from an external neighbor, which RFC 7606 §7.9/§7.10 discard without any configuration (an attribute matching both counts once); `type_code` is the decimal wire type. Increments once per removed attribute occurrence in an UPDATE, not once per NLRI, and each peer/type/update produces one bounded DEBUG record. RFC 7606-removed malformed attributes do not increment it; their reported causes appear in `bgp_update_malformed_causes_total`. Ordinary session resets preserve the counter; configured-peer deletion reaps all of its type-code series. |
| `bgp_update_malformed_total{peer,disposition}` | Malformed UPDATE messages by the RFC 7606 disposition applied: `attribute_discard` (offending attribute dropped, UPDATE proceeds), `treat_as_withdraw` (every route in the UPDATE handled as withdrawn, or only those with this router's own address as next hop; session stays Established), or `session_reset` (NOTIFICATION + teardown, retained where the NLRI cannot be trusted — including the §5.2 escalation when a treat-as-withdraw-class error arrives with no reachable NLRI). One increment per malformed UPDATE, labeled with the strongest-action disposition that governed it (§3 (h)). A malformed UPDATE logs one WARN, once its final action is known, with that action (`disposition`), the decoder's strongest disposition and cause, the record count, and repeated duplicates, at the 1st, 2nd, 4th, 8th, … such UPDATE per TCP connection. Attribute-discard and treat-as-withdraw UPDATEs each keep their own count, so discards do not delay a withdrawal's warning. The same gate covers that UPDATE's treat-as-withdraw, `UPDATE validation error`, ASPA first-AS, and malformed-OTC warnings, each of which carries the `malformed_updates` count; an UPDATE that resets the session always logs its cause. DEBUG carries one line per cause and the §6 full-message hex capture |
| `bgp_update_malformed_causes_total{peer,type_code,reason,disposition}` | Causes reported while processing malformed UPDATEs, with the final applied disposition on every cause. `type_code` is the decimal wire value for IANA-assigned path attribute codes (`1`–`42`, `128`–`129`, `241`–`243`), `none` when no attribute type is attributable, or `other` for reserved and unassigned wire values (raw type codes remain in structured logs). Multiple independent causes can occur in one UPDATE or attribute; this is neither an UPDATE nor an NLRI count. A prohibited AS-set contributes one `as_set_prohibited` cause per attribute type in an UPDATE, and a duplicated attribute type contributes one duplicate cause, however many times either repeats. A missing mandatory attribute caused by the decoder removing that same malformed attribute adds no second cause. Counters survive session resets; configured-peer deletion reaps them. |
| `bgp_exact_export_rejections_total{peer,family,reason}` | Post-policy announcements rejected before Adj-RIB-Out commit because the session's exact one-route encoder could not produce a legal wire message. `family` is a canonical configuration family label (BGP-LS is `linkstate` / `linkstate_vpn`); `reason` is `encoding`, `missing_ipv6_next_hop`, `missing_ipv4_next_hop`, `ipv4_requires_extended_next_hop`, `message_too_long`, or `multiple_labels_not_negotiated`. `missing_ipv4_next_hop` counts an IPv4 unicast route that needs the session's own IPv4 next hop (eBGP rewrite, next-hop self, injected next-hop-self route) on an IPv6-transport session without Extended Next Hop, which has no local IPv4 address; the route is withheld and a copy already sent is withdrawn, rather than sending the router ID. Set the next hop with export policy `set_next_hop` to send it. Its zero series exists only for `ipv4_unicast`. `multiple_labels_not_negotiated` counts a labeled-unicast or VPN route whose NLRI binds more than one MPLS label: rustbgpd does not advertise the RFC 8277 Multiple Labels Capability, so such a route is withheld from every peer and a copy already sent is withdrawn. Its zero series exists only for those four families. `missing_ipv6_next_hop` counts a route that needs the session's own IPv6 next hop when it has none, including export next-hop self on an iBGP or route-server-client session; set `local_ipv6_nexthop`. It also counts a link-local next hop withheld because the destination is not on the interface where it was learned (warning detail: `link-local next hop cannot be advertised outside its interface scope`), with or without capability 77. Alert on a sustained increase, then correlate the peer/family with the warning log's bounded route identity and detail. Series are reaped only when the configured peer is deleted. |
| `bgp_export_family_suppressed_total{peer,family,reason}` | Session establishments at which a negotiated family was withheld from export, counted once per establishment rather than per route. The family stays withheld until a reload supplies what it lacks; that restores export on the live session, so the counter records that suppression began, not that it is still in effect. Part of the v1 RS/RR metric floor: the labels and the values below are stable, and further bounded `family` and `reason` values may be added. Today the only series is `family="ipv6_unicast"`, `reason="missing_ipv6_next_hop"`: an eBGP session (not a route-server client) with no `local_ipv6_nexthop` and no usable local IPv6 address, typically IPv6 unicast over IPv4 transport. No IPv6 unicast route, local or learned, reaches that peer, and `bgp_exact_export_rejections_total` does not count them because they never reach the exact-export probe. The zero series exists for every peer configured with `ipv6_unicast`. Alert on `increase(...) > 0`. To fix, set `local_ipv6_nexthop` and reload: an established session then exports the family without a reset, and the counter does not move again. `rustbgpd --check` names the affected static neighbors. Series are reaped only when the configured peer is deleted. |
| `bgp_max_prefix_exceeded_total{peer,family,stage}` | Max-prefix shutdowns under `max_prefix_action = "shutdown"`, one per breach of the bound named by `family` and `stage`; the labels use the same values as `bgp_max_prefix_usage`: `family="aggregate"` for the aggregate `max_prefixes`, a canonical family label for a per-family `max_prefixes_<family>` cap (unicast or non-unicast), and `stage="received"` for a pre-policy `max_prefixes_received_<family>` cap, with `stage="accepted"` for accepted bounds. Each increment is followed by the teardown: bare Cease/1 (not wrapped in Hard Reset) without Notification GR, or RFC 8538 Hard Reset encapsulating Cease/1 when the N-bit was negotiated (see "Peer max-prefix exceeded" above). A teardown for the per-prefix Add-Path receive cap (`receive_max`) does not increment it; `bgp_add_path_receive_limit_attempts_total` with `action="shutdown"` counts those. Each bound starts at zero. Changing its value keeps the count, including a shutdown under a lower trial limit that you later undo. Removing the bound drops its series even while the session is down. Adding it again starts at zero. Undoing a trial drops any series for a bound only the trial configured. Deleting the neighbor drops all its series. |
| `bgp_max_prefix_blocked_total{peer,family,stage}` | Blocking episodes opened for a per-family bound under `max_prefix_action = "block"`, counted once when the first net-new prefix is withheld by a full bound — not once per withheld prefix. `"block"` is refused together with an aggregate `max_prefixes`, so there is no `family="aggregate"` series. Each increment marks a `bgp_max_prefix_blocking{peer,family,stage}` transition to 1; the bound must recover to 0 before another withheld prefix increments the counter again. Read it as how often a peer has driven a bound to full, never as how much it sent: a `rate()` over it measures episode frequency, the gauge answers whether prefixes are being withheld right now, and the peer's replay after recovery, or `rbgp rib received <addr>`, shows what is installed. Carries no prefix label: the withheld set is exactly the unbounded quantity the limit exists to contain |
| `bgp_max_prefix_warning_total{peer,family,stage}` | Crossings of `max_prefix_warning_percent` (or the bound itself under `max_prefix_action = "warning"`). Each crossing logs one warning and increments the counter once. A queued `max_prefix_warning` event can report several crossings of the same bound |

Other repeatable inbound WARNs use independent per-connection counts for
non-negotiated `MP_REACH_NLRI` families, IPv4 body NLRI from scoped link-local
peers, strict-peer next-hop rejection (one count per `reason`), and policy OTC
rejection. Each class logs at counts 1, 2, 4, 8, ... and includes its count as
`warning_updates`. Reconnect re-arms every class. Suppressing a warning does
not change route handling. `bgp_messages_received_total{type="update"}`,
`bgp_otc_routes_blocked_total` and
`bgp_next_hop_ownership_blocked_total` still count every event. Non-negotiated
`MP_REACH_NLRI` and scoped-peer body NLRI still have no counter:
`warning_updates` shows them only to power-of-two resolution. `rbgp rib
received <peer> --rejected` lists retained next-hop rejections.

Ignored ROUTE-REFRESH messages use the same schedule, with an independent
per-connection count for each "ignoring …" class: an unknown AFI/SAFI, an unnegotiated family, BoRR or EoRR
from a peer without Enhanced Route Refresh, BoRR before End-of-RIB from a
Graceful Restart peer, an unknown or unsupported subtype (one shared class),
and ORF entries for a family where ORF was not negotiated. Each class logs at
counts 1, 2, 4, 8, ... and includes its count of ignored messages on the
current TCP connection as `warning_messages`. Reconnect re-arms every class.
Only `bgp_messages_received_total{type="route_refresh"}` counts these messages;
there is no per-reason counter, so `warning_messages` shows each reason only to
power-of-two resolution.

Malformed UPDATE cause reasons are bounded to `attribute_list`,
`unrecognized_well_known`, `missing_well_known`, `attribute_flags`,
`attribute_length`, `invalid_origin`, `invalid_next_hop`, `optional_attribute`,
`invalid_network`, `malformed_as_path`, `as_set_prohibited`, `as_path_limit`,
`aspa_first_as_mismatch`, `srv6_service_tlv`, and `other`. Only typed RFC 9774
AS_SET / AS_CONFED_SET findings use `as_set_prohibited`; separate malformed
path, flag, length, or other-attribute findings remain visible. Reasons and type
codes never contain raw diagnostic text, ASNs, or prefixes. The theoretical
bound is 49 type labels (47 assigned codes plus `none` and `other`) × 15
reasons × 3 dispositions = 2,205 series per peer; only observed combinations
are created.

For a cumulative inventory excluding the known prohibited-set cause:

```promql
bgp_update_malformed_causes_total{reason!="as_set_prohibited"} > 0
```

This query covers the counter lifetime, not a recent time window. A new cause
series first appears at one: `increase()` alone can miss that first event until
another increment is observed. Keep the existing `BgpMalformedUpdate` aggregate
alert for complete recent malformed-message detection; its three disposition
series are initialized at zero. Use the detail counter and warning logs to
identify causes and tune local alert policy.

The shipped `BgpMaxPrefixNearLimit` example alert warns after a finite scope
has remained at or above 80% usage for ten minutes. This threshold lives in the
editable Prometheus rule, not daemon configuration. Unlimited and disconnected
scopes cannot fire because their limit series is absent. After a teardown,
the `BgpMaxPrefixLimitExceeded` counter alert pages on the breach, naming its
`family` and `stage`, and resolves 10 minutes later. One neighbor can alert
once per bound it breaches. `BgpMaxPrefixLatched` holds while the peer stays
latched.

The shipped `BgpMaxPrefixLimitTooHigh` example alert applies the
[high-limit test](#prefix-limits-far-above-real-use) to the highest usage of
the last 30 days. Prometheus keeps 15 days by default; with a shorter retention
the rule uses the samples it has.

### Event Streams

| Metric | What it tells you |
|--------|-------------------|
| `bgp_session_event_source_dropped_total{kind,reason}` | Session `state_change` or `notification` events dropped before peer-manager publication because the bounded source channel was `channel_full` or `channel_closed`. All four bounded series exist at zero from startup. |
| `bgp_session_event_history_evicted_total` | Session lifecycle events evicted from the bounded `ListSessionEvents` ring (4096 events, all peers). The oldest `state_changed` row goes first, even if it was the only such event for that peer. With none left, the oldest event goes. The ring uses insertion order, even when timestamps go backward |
| `bgp_event_stream_lagged_total{service,source}` | Events missed by a live subscriber or by a shared FIB or BFD bridge. Bridge losses count once, regardless of watcher count. `service` is `watch_events`; `source` is `route`, `session`, `policy`, `evpn`, `dataplane`, `dataplane_route`, or `bfd` where applicable |
| `bgp_event_stream_subscribers{service,source}` | Current live stream subscriber count by service/source |
| `bgp_route_event_history_depth` | Current number of unicast route events retained for `ListRouteEvents` / `rbgp events` history queries |
| `bgp_route_event_history_capacity` | Fixed capacity (4096) of the bounded unicast route-event history ring |

These counters identify distinct loss boundaries. A non-zero
`bgp_session_event_source_dropped_total` means the peer manager never received
the named event kind. For `state_change`, take a fresh neighbor snapshot before
consuming further incremental state events. For `notification`, consult the
structured daemon logs for the corresponding BGP NOTIFICATION (logged at DEBUG
for a quiet connection) or local teardown cause.
`WatchEvents` is a live tail, not a durable queue. Non-zero
`bgp_event_stream_lagged_total` means a subscriber or shared bridge fell behind.
On a `stream_lagged` warning, open a new live watch, then take a fresh
snapshot. `ListRouteEvents` is bounded history and cannot guarantee recovery
of missed events. There is no durable event cursor: a
consumer that reconnects opens and buffers a new watch before re-reading state,
because separate RPCs give no atomic handoff and a change between a state read
and a later watch is lost with no lag signal. gNMI `Subscribe` ON_CHANGE
subscribes before its snapshot internally. BMP to a collector, Prometheus,
and the daemon logs are the durable record.

### gNMI dial-out

| Metric | What it tells you |
|--------|-------------------|
| `gnmi_dialout_connected{target}` | 1 after optional Publish response headers, or on the first 250 ms observation tick after the outbound stream receives a response, whichever is first; 0 while disconnected or retrying. A refused stream that never gets there is a failed connection without a resync. Refreshed on both transitions; the series exists (at 0) from startup even when the collector is down, and is reaped when the target is removed from config (SIGHUP) |
| `gnmi_dialout_resync_total{target}` | Connected dial-out sessions that ended and entered the reconnect path, where the next connection starts a fresh initial snapshot. Failed connections and dials do not increment it; the series exists at 0 from startup and is reaped with the target |
| `gnmi_dialout_queue_depth{target}` | SubscribeResponse items waiting in the bounded local subscription queue, including terminal errors. Sustained non-zero depth identifies a target whose transport is not consuming the queue; it returns to 0 on disconnect and the series is reaped with the target |
| `gnmi_dialout_last_publish_timestamp_seconds{target}` | Unix time the last SubscribeResponse was handed to the local gRPC transport, or 0 before the first publish. Use `time() - <metric>` for publish age. This is not a collector acknowledgement; the series is reaped with the target |

### BMP

| Metric | What it tells you |
|--------|-------------------|
| `bmp_stream_diverged{peer}` | 1 while Peer Up is pending or a dropped Route Monitoring event requires a Peer Down/Peer Up reset. Clears when Peer Up is queued or the session ends. Removed when the peer is deleted |
| `bmp_switch_pending` | 1 from the moment a SIGHUP or config transaction accepts a changed BMP collector set until the background switch applies the newest settings to the RIB, BGP sessions and BMP manager; 0 at startup and once settled. Exported on every instance. A reload or transaction reports configuration success while it is 1; `rbgp doctor` reports the same state as `bmp.switch_pending` |
| `bmp_loc_rib_source_drops_total{event,reason}` | Loc-RIB source losses across all collectors. `route_monitoring` with `encode_error` counts each live or dump announcement that could not be encoded. A withdrawal replaces it, but the selected route still counts in statistics. A failed live handoff (`channel_full` or `channel_closed`) invalidates Loc-RIB collector connections so they can restart with a fresh dump. A `stats` loss skips one periodic report only. |
| `bmp_collector_connected{collector}` | Whether a BMP connection to this configured collector is established: `1` connected, `0` not connected. Present from startup for every configured collector and removed when a live change removes it. `rbgp bmp` shows the same state with the last error |
| `bmp_collector_drops_total{collector,phase,reason}` | A queue or table dump failure on one collector. `phase="fan_out"` with `channel_full` or `channel_closed` closes that connection without BMP Termination. The client retries after one second. `phase="rib_in_post_dump"` covers both Adj-RIB-In tables and closes the connection on failure. `phase="loc_rib_dump"` suspends that view until reconnect, except that `live_buffer_full` closes the connection. On reconnect the daemon replays Peer Up and rebuilds the configured [tables](#bmp-collector-unreachable). Live changes can arrive before End-of-RIB |
| `bmp_control_event_drops_total{collector,kind,reason}` | Collector lifecycle transitions that failed to reach the BMP manager. `kind` is `collector_connected`, `collector_bootstrap_complete`, or `collector_disconnected`; `reason` is `channel_full`, `channel_closed`, or (for the connected and bootstrap kinds only) `channel_timeout`. Any increase means manager state may not match the collector connection lifecycle |
| `bmp_replay_attempts_total{collector}` | Peer Up cache replay attempts on a collector's initial connection and each reconnect, including attempts with an empty cache |

The sibling `bmp_source_drops_total{peer,reason}` counts per-peer loss before
the BMP manager. `channel_full` / `channel_closed` cover the
PeerSession/PeerManager→BmpManager path, including a periodic report omitted
because the connection's Peer Up still waits for room there. `state_query_timeout`
means the periodic statistics tick could not obtain a current session snapshot
within its bounded deadline; `no_stats_available` means zero statistics were
available for that peer on that tick (for example, the RIB stats query missed
its deadline for an EVPN-only peer or an Add-Path-receive peer without
rejected-route retention), so the zero-count report was omitted per RFC 7854
§4.8. `encode_error` means that a received route was too long to rebuild and is
missing from a `rib_in_pre` table, whose family then has no End-of-RIB.
`batch_over_limit` means that one change of a neighbor's routes for
`rib_in_post` had more rows than the BMP queue holds;
`rib_in_post_channel_full` means that queue was full. In either case, affected
collectors reconnect for a fresh table. `rib_in_post_channel_closed` means
the BMP manager has stopped. Check the daemon logs and restart rustbgpd to
restore collection; collectors cannot reconnect on their own. Neither
`state_query_timeout` nor `no_stats_available` is a Peer Down signal.
The report is retried on the next tick.

The periodic sampler gathers session, peer-RIB, and Loc-RIB values concurrently
under their existing 100 ms input budgets, including RIB channel admission.
These are independent observations, not an atomic cross-actor snapshot.
Unavailable RIB values are omitted for that tick; BMP output uses nonblocking
sends, with the source-drop counters above recording output backpressure.

The shipped alert pack
([`examples/prometheus/rustbgpd-alerts.yml`](../../examples/prometheus/rustbgpd-alerts.yml))
fires `BmpSourceDrops`, `BmpLocRibSourceDrops`, `BmpCollectorDrops`, and
`BmpControlEventDrops` on any 10-minute increase of the corresponding loss
counters. `BmpStreamDiverged` fires when the new gauge remains 1 for five
minutes, identifying a repair that has not completed rather than a historical
drop that already recovered. `BmpCollectorDisconnected` fires when
`bmp_collector_connected{collector}` stays 0 for five minutes; removing the
collector removes the series and resolves the alert.

### MRT

| Metric | What it tells you |
|--------|-------------------|
| `mrt_dump_interval_seconds` | The configured `[mrt] dump_interval`. Exported on every instance: 0 when `[mrt]` is not configured, otherwise always > 0. `MrtDumpStale` checks only positive intervals and uses the wall-clock age described above |
| `mrt_last_dump_success_timestamp_seconds` | Unix time the last periodic or on-demand dump was published successfully; 0 until the first success after start. A failed dump does not change it. `time() - <this>` estimates age only when clocks agree |
| `mrt_last_dump_duration_milliseconds` | Wall-clock duration of the last successful dump from trigger to published file (RIB snapshot, encode, write, rename) |
| `mrt_dump_bytes_written_total` | Bytes of dump files published on disk (after compression) |
| `mrt_dump_failures_total{stage}` | Failed dumps by bounded stage: `preflight` (output directory), `snapshot` (RIB actor query), `encode`, `write`. The manager logs each failure at error level and returns on-demand failures to the connected caller. Cancellation does not count as a failure |

## Delayed outbound registration

`BgpPeerOutboundUnregistered` warns after five minutes of continuously observed
Established sessions without `bgp_peer_update_group` membership for that
`instance` and canonical `peer` label. Any present value, including group `0` or the
private-path sentinel `-1`, means registered. Queued imports take priority over
initial outbound registration. For every 64 registration turns that find
input queued, one eligible client can join [in pages](rib-lifecycle.md#session-comes-up)
from its group's ready table or its own private unicast table. Add-Path send,
ORR, peer-context export policy, conditional advertisements and slow-peer
isolation can each give a client a private table. To join under continuous
imports, a private client must send only IPv4/IPv6 unicast (an empty FlowSpec
table is also allowed) and have no outbound prefix limit or pending unicast ORF.
A restart selection hold must leave a unicast family free to send.
Clients that need a one-turn send can wait indefinitely under continuous
imports. These include clients with an outbound prefix limit and **grouped**
clients with BGP Role `route_server_client`, `customer` or `peer`.
Five minutes is an investigation policy, not a guaranteed startup budget or
proof that registration was lost. Inspect peer state and RIB backlog before
attributing the absence to a fault; slow-peer and writer-queue signals can stay
quiet when no outbound registration exists.

The RIB also reports the wait itself.
`bgp_rib_outbound_registration_pending_peers` counts Established sessions with
a live-session record but no outbound registration, and
`bgp_rib_outbound_registration_pending_oldest_seconds` is the age of the oldest
such wait, measured from its `PeerUp`, or from a collision failback onto a
survivor whose earlier registration had completed. Both come from the daemon,
so they need no join across series and also cover a registration lost inside the RIB. The
age is unlabeled: it shows how long the worst wait has lasted, and the
per-peer `bgp_peer_update_group` absence identifies which peers are
waiting. A deferred registration normally clears within seconds once queued
imports drain. A steadily rising age while the import backlog
(`bgp_rib_ingest_channel_depth`) is empty points at a registration that will
not complete on its own. The age is an investigation signal like the alert:
readiness does not use it and no release gate depends on it. The flagship
soaks and the EVPN route-reflector soak fail a run whose maximum sampled
age exceeds 300 seconds.

`rbgp doctor` adds a yellow `peer.<addr>.outbound` check when a successful,
non-stale neighbor/RIB snapshot shows an Established session older than five
minutes with an empty `update_group`. The message reports session age and
current absence. When doctor's metrics read includes the gauges above, the
message also reports the count and oldest wait from that read. Doctor reads
metrics before the neighbor snapshot, so these are an earlier, independent
sample: they neither bound this peer's wait nor show whether its registration
completed. Without the gauges, the duration of missing registration is
reported as unknown.
Unavailable snapshots and stale session observations do not establish absence. An empty
field also requires a recognized daemon health version of at least `0.50.0`,
a release that exposes membership; a release candidate of a later version counts.
Missing, older, or malformed version strings leave registration unknown; any
nonempty group remains evidence of registration. The warning does not change readiness or make doctor exit red.

RIB membership uses the same canonical `peer` label as the session metrics.
Same-address IPv6 link-local sessions on different interfaces have distinct
`bgp_peer_update_group` series, so one registered sibling cannot mask another's
missing registration. The aggregate `bgp_rib_outbound_registered_peers` remains
an unlabeled total.

## Slow peers (detection and isolation)

A **slow peer** has a persistent outbound backlog. Receiving KEEPALIVEs
does not rule out a stalled write or prevent send-hold expiry.
On a route reflector or route server with
shared update-groups, one such client can drag the shared staging pass
for its whole group. Typical causes: an undersized control plane on the
client, a congested or lossy path (small effective TCP window), or a
client busy with its own convergence.

Detection is on by default and purely observational: once a peer's
outbound backlog stays at or above `slow_peer_threshold_pct` (default
50%) of the writer's frame queue, or of its byte admission ceiling (the
byte budget less one maximum-size UPDATE, plus one byte; see the
[neighbor reference](configuration.md#neighbors)), for `slow_peer_duration`
seconds (default 30), the daemon

- raises the `slow_peer` flag in `rbgp neighbor <ip>`, `rbgp neighbor
  --json`, and the `GetNeighborState`/`ListNeighbors` gRPC surface; the
  `rbgp neighbor --wide` fleet view marks it with `!` in the `Slow` column,
- sets `bgp_peer_slow{peer}` to 1, and
- logs a warn (`peer flagged slow: session alive but outbound queue
  persistently backlogged`).

The flag and gauge clear when both backlogs fall below their thresholds
or the session ends. Look for `slow-peer flag cleared` in the log after
the queue drains. Set
`slow_peer_duration = 0` on a neighbor or peer group to disable
detection.

What to do when it fires:

1. Check both `bgp_peer_outbound_queue_depth{peer}` and
   `bgp_peer_outbound_writer_bytes{peer}`. Large frames can fill the
   byte budget while the frame count stays low.
2. Check whether the whole group is slow (many peers flagged →
   suspect the local box or an upstream burst) or one client lags its
   group-mates (→ suspect that client / its path).
3. For a chronically slow client on a shared update-group, enable
   `slow_peer_isolation = true` for it (or its peer group): the daemon
   moves the flagged peer onto its own per-peer update path
   (`bgp_peer_update_group` shows the ungrouped sentinel `-1`, reason
   `slow_peer`) so the rest of the group converges at full speed, and
   regroups it automatically when it recovers. Isolation trades the
   shared-encode saving for that one peer against group convergence —
   it is off by default. For a large, caught-up eBGP unicast peer with
   a shared single-best table and no locally originated rows, the daemon
   prepares one move at a time in pages. The old path continues sending
   changes until the switch, so the group gauge can trail the slow flag.
   Tables with local routes use the ordinary resync to preserve withdrawals
   across a restart. A missed send, a changed group or too many changes to
   reconcile can also require a full resync in one turn. Updates to other
   peers wait for that turn, so on a large table each such move delays them.
   Leave isolation off to keep detection without these moves.
4. A peer that stops draining *entirely* is handled by the existing
   guards, not this feature. A write that exceeds `send_hold_time` closes
   the socket with local error `8/0`, without a NOTIFICATION. A full frame
   queue has a separate admission deadline. Each completed bulk write restarts
   it. Expiry triggers `Cease/Out of Resources` (`6/8`). The interval is
   `send_hold_time` or, if zero, `max(480, 2 × hold_time)` seconds. When
   the next frame lacks byte capacity, even if the frame queue is also
   full, only the write deadline applies. With send hold disabled, the
   admission deadline covers both kinds of wait instead.
   The same Cease closes a session whose peer input has
   waited for the RIB for about three hold times since its last processed
   message, logged as `RIB admission stalled past local budget` (ADR-0078).
   Input waits for the RIB while its channel is full. A session also leaves
   its socket unread while 1,536 routes it already sent are unfinished in
   the RIB (its ingest budget). Each hold expiry then processes one pending
   message from the peer, and a peer with none pending gets Hold Timer
   Expired. A hold expiry that instead finds the connection closed by the
   peer, or failed, ends the session as that TCP failure and sends no
   NOTIFICATION, so a graceful-restart peer's routes are retained as stale.
   Messages the peer sent before closing are processed first: a
   NOTIFICATION among them ends the session as a received NOTIFICATION
   (routes deleted, or retained only under RFC 8538), and UPDATEs ahead of
   it reach the RIB before the session end. A close behind more unread
   input than two maximum-size messages is not found while input waits for
   a full RIB channel; that wait ends with the Cease below. After eight consecutive such expiries without the RIB returning
   the budget, no further message is processed and the same three-hold-time
   bound applies, so that wait closes the session with this Cease after
   about ten hold times.

## Native gRPC certificate expiry

`bgp_grpc_tls_certificate_not_after_seconds{kind}` reports certificate
`notAfter` as Unix seconds from the active credential generation. Its only
label is `kind`:

| Kind | Meaning |
|------|---------|
| `server_leaf` | First certificate in the configured server PEM bundle |
| `server_bundle_min` | Earliest date across every certificate supplied in that bundle, including an optional root |
| `client_ca_bundle_min` | Earliest date across every certificate supplied in the client trust bundle |

These are raw certificate dates. A bundle minimum does not determine the
effective peer certification path or its handshake cutoff. In particular,
the client CA bundle is not an inventory of client leaf certificates, and a
trust anchor's date is not an automatic rustls handshake cutoff.

```promql
# Active server leaf is within seven days of notAfter, including past dates.
bgp_grpc_tls_certificate_not_after_seconds{kind="server_leaf"} - time() <= 604800
```

Without native TLS, the family has no series. Unavailable metadata is omitted;
if any supplied bundle member cannot be inspected, that bundle minimum is
omitted rather than calculated over an incomplete subset. Metadata parsing
does not add a credential rejection rule. File changes alone do not alter
these gauges: successful SIGHUP credential publication replaces the snapshot,
while failed reloads retain the prior snapshot. Existing connections cannot
overwrite the active values.

Set `tls_expiry_warning_seconds = 604800` in
`[global.telemetry.grpc_tcp]` to request warnings within seven days, including
past dates. The default `0` disables expiry warnings while preserving metrics
and successful-client metadata logs. The setting requires a restart. Warnings
appear at startup, after successful credential reload, and during `--check`;
ordinary `--check` returns 0 for warnings, while `--check --strict` returns 1.
The setting does not reject startup solely because a certificate date is past.

After each successful native TLS handshake, the `grpc_tls_client_certificate`
log event reports the observed client's leaf `certificate_not_after_seconds`
when available, and the connection's negotiated `key_exchange_group`
(`X25519MLKEM768` or `secp384r1`). A positive warning window also enables the
`grpc_tls_client_certificate_expiry` warning event. These records describe
clients that completed a handshake, not unseen clients or a guarantee about
future connections. RPC role authorization remains a separate check. There
is no per-client expiry metric or client certificate inventory.

<a id="grpc-authorization-audit-and-resource-guardrails"></a>
## gRPC audit and resource guardrails

ADR-0064 v1 uses the daemon's structured log path plus Prometheus metrics
as the operational gRPC authorization audit and resource-guardrail surface.
rustbgpd does not run a separate in-daemon audit file writer or remote audit
sink in this release.

Every log line, audit records included, goes through a bounded in-memory queue
to one thread that writes stdout. If the reader of stdout stops reading, for
example because a disk, a syslog daemon or a collector stalls, only that
thread waits. Routing, gRPC and the probes continue. The queue holds up to
8 MiB of lines. When it is full, new lines are dropped and counted in
`bgp_log_lines_dropped_total`, so a long stall can lose audit records. A line
whose write fails, for example because the reader is gone, is counted too. The
counter rises at once. Once the queue is empty again, the daemon logs one WARN
line with the number `dropped`; with a backlog that never empties, that line
comes late. Alert on any increase of the counter if the audit trail must be
complete.

An exit waits up to one second for the queued lines, so the last ones can still
be lost, and are not counted, if the reader is slower. The exit with status 70
after a failed settlement does not wait.

Panic messages and the `RUST_LOG` warning of a reload go to stderr through a
queue of their own, of 256 KiB, with the same counter. A panic is also recorded
in `<runtime_state_dir>/crash/`. Before any session runs, the startup banner
and startup errors are written directly and wait for a stalled reader. They
come after the lines logged before them, for which they wait up to one second.

For production, collect stdout/stderr with journald, syslog, or your log agent
of choice and apply retention outside the daemon:

- Retain `grpc_authz` records for at least the same window as management-plane
  change approvals and incident timelines. Thirty to ninety days is a practical
  minimum for most environments; regulated deployments should use their own
  audit policy.
- Store gRPC authorization logs where only network operators, security
  responders, and the log-collection service account can read them. The records
  mask known credential-bearing fields, but they still expose management-plane
  method names, principals, listener posture, peer names, and topology context.
- Rotate locally before the filesystem can pressure the daemon host. With
  journald, bound `SystemMaxUse` / `RuntimeMaxUse`; with syslog or a file-based
  collector, use normal logrotate or collector retention controls.
- Export logs to remote storage when `operator_only` actions, role denials, or
  authentication failures need tamper-resistant evidence.

`handler_cancelled` means the handler returned `CANCELLED` or the server
dropped the call before it received a response, for example after a client
disconnect or deadline. The audit includes the principal and any redacted
summary available at that point. A config transaction can still commit
after the call ends. Check transaction status and history before retrying.

Useful local queries follow. `operator_only` decisions log at WARN except
successful `RenewLease`, `RenewGuardedLease` and `IssueMutationWindow` calls,
which log at INFO; most other decisions log at INFO, while every successful
`read`-tier call (for example `CheckLiveness`) logs at DEBUG, so these queries
omit such calls unless debug logging is enabled;
`bgp_grpc_authz_decisions_total` still counts every request. The queries
below need `log_format = "json"` (the `edge` and `route-server` profile
default; the `lab` profile writes text). The JSON log nests event fields
under `.fields`, so `tier`, `result` and `principal` are read as
`.fields.tier` and so on. The unit's journal also holds the plain-text
startup banner from stderr, so the queries read raw lines (`jq -R`) and skip
any line that is not JSON (`fromjson?`).

```bash
# gRPC authorization records at the configured log level from a systemd unit.
journalctl -u rustbgpd -o cat --since -24h \
  | jq -R 'fromjson? | select(.target == "grpc_authz")'

# Operator-only calls, including forwarded and denied attempts.
journalctl -u rustbgpd -o cat --since -24h \
  | jq -R 'fromjson? | select(.target == "grpc_authz"
      and .fields.tier == "operator_only")'

# Listener-cap, role, and authentication denials to investigate.
journalctl -u rustbgpd -o cat --since -24h \
  | jq -R 'fromjson? | select(.target == "grpc_authz"
      and (.fields.result == "listener_tier_denied"
        or .fields.result == "principal_unmapped"
        or .fields.result == "role_tier_denied"
        or .fields.result == "authn_failed"))'

# Mutating/operator activity grouped by principal.
journalctl -u rustbgpd -o cat --since -24h \
  | jq -nR '[inputs | fromjson? | select(.target == "grpc_authz"
      and (.fields.tier == "mutating" or .fields.tier == "operator_only"))]
      | group_by(.fields.principal)
      | map({principal: .[0].fields.principal, count: length})'

# Who targeted one neighbor or all sessions (peer=all), including failed calls.
# Match the first field only. A quoted name can contain spaces and "peer=".
journalctl -u rustbgpd -o cat --since -24h \
  | jq -R 'fromjson? | select(.target == "grpc_authz"
      and ((.fields.request_summary // "") | split(" ")[0]
        | . == "peer=192.0.2.10" or . == "peer=all"))
      | {timestamp} + (.fields | {principal, method, result, request_summary})'
```

TLS handshake failures occur before request authorization and increment
`bgp_grpc_tls_handshake_failures_total{reason}` once per rejected handshake,
including the ten-second handshake timeout. The fixed reasons are
`missing_certificate`, `certificate_expired`, `certificate_not_yet_valid`,
`unknown_issuer`, `invalid_certificate` (other certificate validation failures),
`tls_error` (other typed TLS errors), `io_error` (transport failures), and
`timeout`. All eight series start at zero. These failures do not increment
`bgp_grpc_authz_decisions_total`; successful handshakes and TCP accept errors
also do not increment the handshake-failure counter. Labels contain no
certificate contents, principal, listener address, or peer address. TLS alert
delivery to the client remains best effort; use the server metric to observe
its rejection reason.

Prometheus should watch handshake failures, authorization volume, and stream pressure:

```promql
# Rejected TLS handshakes, including clients that never reach an RPC.
sum by (reason) (increase(bgp_grpc_tls_handshake_failures_total[5m]))

# Any denied management-plane call in the last five minutes.
sum by (tier, result, authn, listener_max_tier) (
  increase(bgp_grpc_authz_decisions_total{
    result=~"listener_tier_denied|principal_unmapped|role_tier_denied|authn_failed"
  }[5m])
)

# Operator-only calls, successful or denied.
sum by (result, authn, listener_max_tier) (
  increase(bgp_grpc_authz_decisions_total{tier="operator_only"}[5m])
)

# Events missed by live subscribers or shared bridges.
sum by (service, source) (
  increase(bgp_event_stream_lagged_total[5m])
)

# Current live stream fan-out.
sum by (service, source) (bgp_event_stream_subscribers)
```

Resource-abuse posture for v1 is intentionally operational rather than a new
daemon-side rate limiter. The existing controls are listener `max_tier`,
per-principal tier enforcement, pagination on large route-list RPCs, bounded
event-history rings, bounded stream broadcasts, subscriber gauges, and lag
counters. Keep accepted clients on a management network and use separate
listeners when monitoring, automation, and operators need different ceilings.

For BMP Loc-RIB collectors,
`bmp_loc_rib_dump_live_buffer_depth{collector}` reports live rows currently
held behind bootstrap or a table dump, while
`bmp_loc_rib_dump_live_buffer_high_watermark{collector}` retains that
connection generation's peak. The label is the configured `SocketAddr`
including port. Current depth returns to zero when storage is released; the
high-water mark resets only after the next validated connection.

The RPCs that deserve the most attention are:

| Class | Examples | Guardrail |
|-------|----------|-----------|
| Large sensitive reads | `ListReceivedRoutes`, `ListBestRoutes`, `ListAdvertisedRoutes`, `ListPrePolicyRoutes`, `ListFlowSpecRoutes`, `ComparePolicy`, `GetMetrics` | Prefer pagination or narrow filters, set client deadlines, and alert on sustained `sensitive_read` volume |
| Live streams | `EventService.WatchEvents` | Keep clients draining, reconnect after `stream_lagged`, and alert on subscriber count or lag spikes |
| History queries | `ListRouteEvents`, `ListSessionEvents`, `ListPolicyEvents` | Histories are bounded and process-local; use explicit limits for dashboards |
| Mutating calls | Neighbor, policy, peer-group, injection RPCs | Use listener `max_tier`, role enforcement, and audit alerts on `mutating` volume |
| Operator-only calls | `Shutdown`, `PrepareRestart`, `TriggerMrtDump`, `SetGracefulShutdown`, selected policy/global changes | Restrict to operator principals/listeners and page on unexpected `operator_only` activity |

Clients should set realistic deadlines on unary inventory queries and avoid
opening idle streams that do not continuously read responses. For long-lived
streams, use keepalive settings conservatively; aggressive keepalives can
create avoidable load and disconnected streams fail like any other RPC. After a
lag warning, treat the stream as a live tail after a gap and refresh state with
a snapshot or bounded history query.

### Kernel updates under steady route changes

The general FIB, BLACKHOLE and EVPN workers schedule a pass 200 ms after
the first route event they receive. Later changes join that pass without
moving its deadline. Each worker also leaves a gap as long as its last
pass before starting another event-driven pass. The two waits overlap.
The same rule applies to kernel drift and link-up retries because kernel
notifications can include the daemon's own withdrawals. Periodic checks
still run every 30 seconds for FIB and BLACKHOLE and every 5 seconds for
EVPN intent.

For a change just after a scan starts, allow roughly three pass durations
plus 200 ms: the rest of the current pass, the gap and the next pass.
This estimates the worst scheduling delay, not a deadline for installation.
In one Linux FIB test with a million IPv4 routes and 20 changes per second
(half withdrawals), a pass took up to 4.6 seconds during steady churn.
That gives about 14 seconds of scheduling delay in the worst case. The
last changes reached the kernel 6.3 seconds after the stream stopped.

The daemon used about 62% of one CPU core during that minute, up from
38% with the old timer, which left long gaps between updates. Smaller
tables cost much less. Allow CPU headroom for repeated full-table scans.

A failed event pass does not retry itself. Without another relevant
event, the next attempt waits for the periodic check.
Unresolved next hops and slow kernel writes can delay convergence further.
EVPN applies the published intent in a separate worker.

### RFC 7999 BLACKHOLE discards

| Metric | What it tells you |
|--------|-------------------|
| `bgp_blackhole_discard_installed_total` | Successful kernel discard-route installation events |
| `bgp_blackhole_discard_active` | Current receipt-authorized discard rows, including adopted rows pending reaping |
| `bgp_blackhole_discard_withdrawn_total` | Successful daemon-owned kernel discard-route removal events |
| `bgp_blackhole_discard_adopted_total` | Startup adoption events for marker-matching kernel discard routes |
| `bgp_blackhole_discard_reaped_total` | Post-startup cleanup events for adopted-but-unclaimed kernel discard routes |
| `bgp_blackhole_discard_rejected_total{reason}` | Pre-install rejection transitions; `reason` is bounded to `broad_prefix`, `not_ebgp`, `active_limit_exceeded`, or `install_rate_limited` |
| `bgp_blackhole_discard_kernel_failures_total{action}` | Kernel-operation failure events; `action` is bounded to `setup`, `install`, `remove`, or `dump` |
| `bgp_dataplane_reconcile_planning_failures_total{actor="blackhole_discard",reason}` | Pre-kernel planning aborts; `reason` is bounded to `send_failed`, `reply_dropped`, `query_failed`, or `timeout` |

Use `rbgp rib blackholes` for the current per-prefix decision details.
Reconcile planning is bounded to 30 seconds with two-second RIB query slices.
If planning cannot complete, the previous status and all kernel and ownership
state remain unchanged. Under configured install guardrails, observed route
churn may surface `route_churn_deferred`; it consumes no install token and a
later event or periodic pass retries it.

A missing kernel reply does not prove that a discard route was rejected.
The worker keeps the receipt for an unconfirmed install, and ownership for an
unconfirmed delete, until a fresh main-table route dump establishes the row's
presence. Neither a failed dump nor shutdown is evidence that the route is
absent.

### General Unicast FIB

Configure at least one `[[fib_tables]]` entry at startup to install routes.
With none, [recovery](configuration.md#shutdown-and-table-retirement) can still remove old routes.

If the route socket cannot open or the daemon lacks `CAP_NET_ADMIN`,
`rbgp health` reports `fib_tables_error` while tables are configured.
The daemon keeps running. A green `/readyz` does not mean the kernel
has installed any routes.

| Metric | What it tells you |
|--------|-------------------|
| `bgp_fib_routes_installed_total` | Configured-table routes successfully installed or replaced in the Linux kernel |
| `bgp_fib_routes_withdrawn_total` | Daemon-owned configured-table routes successfully removed from the kernel |
| `bgp_fib_routes_unresolved` | Current desired Add/Replace rows held after Linux returned the family-specific route-level unreachable errno for an unscoped, same-family, non-link-local target, or `ENETDOWN` for a target with a scoped IPv6 link-local next hop on a down interface; one uncovered ECMP member can hold the whole route, and relevant route/link-up events plus the periodic reconcile trigger retries |
| `bgp_fib_next_hop_lookup_failing` | 1 while the daemon cannot read the routing table in [`resolve_via_table`](configuration.md#resolving-a-next-hop-through-another-table). Installed routes keep their last gateway, also if that path is gone; new next hops stay `unresolved`. Alert when it stays 1 for a minute |
| `bgp_fib_routes_rejected_total{reason="foreign_route_exists"}` | Desired route suppressed because a kernel row already exists at the same table / metric / prefix and is not daemon-owned. In the `main` table a row for the prefix at any metric counts |
| `bgp_fib_routes_rejected_total{reason="covers_neighbor_or_next_hop"}` | Only in the [`main` table](configuration.md#install-into-the-main-table): the route would take over the host's path to a neighbor or next hop |
| `bgp_fib_routes_rejected_total{reason="preferred_source_missing"}` | The [preferred source address](configuration.md#preferred-source-address) of the table is not on this host |
| `bgp_fib_routes_rejected_total{reason="default_route_not_allowed"}` | Only in the `main` table: a default route without `allow_default_route = true` |
| `bgp_fib_routes_rejected_total{reason="owned_route_drifted"}` | A row rustbgpd previously owned was externally changed; rustbgpd released ownership and preserved the live kernel row |
| `bgp_fib_routes_rejected_total{reason="next_hop_family_unsupported"}` | Desired route suppressed because the table family and BGP next-hop family do not match |
| `bgp_fib_routes_rejected_total{reason="next_hop_unspecified"}` | Desired route suppressed because its next hop is unspecified: a route injected with next-hop self, or a `[[networks]]` prefix without `next_hop`, has no gateway to install |
| `bgp_fib_routes_rejected_total{reason="link_local_next_hop_scope_missing"}` | Desired route suppressed because an IPv6 link-local next-hop was selected without the egress interface needed to resolve it in the Linux FIB |
| `bgp_fib_routes_rejected_total{reason="peer_not_allowed"}` | Desired route suppressed by a `[[fib_tables]]` peer / peer-group allow-list |
| `bgp_fib_routes_rejected_total{reason="policy_denied"}` | Best routes the table policy rejected, including examples omitted from status |
| `bgp_fib_routes_rejected_total{reason="route_limit_exceeded"}` | The table had no slot for a route. Check the [limit and restart rules](configuration.md#fib-route-limits) and [sampling](#view-general-fib-route-status) |
| `bgp_fib_kernel_failures_total{action="setup"}` | At startup, the runtime could not open the Linux FIB programming surface, or the daemon had no `CAP_NET_ADMIN` |
| `bgp_fib_kernel_failures_total{action="dump"}` | Runtime could not dump configured route tables during a reconcile pass |
| `bgp_fib_kernel_failures_total{action="install"}` | An add failed or its outcome is unknown; classified unresolved next hops are counted separately |
| `bgp_fib_kernel_failures_total{action="replace"}` | A replacement failed or its outcome is unknown; classified unresolved next hops are counted separately |
| `bgp_fib_kernel_failures_total{action="remove"}` | A removal failed or its outcome is unknown |
| `bgp_fib_owned_state_persist_failures_total` | A [FIB ownership write](configuration.md#kernel-route-records) failed, for example on a full or read-only filesystem. While the write fails, route installs and replacements are held with status `failed` / `owned_state_persist_failed:*`; removals continue, and the next reconcile retries the write |
| `bgp_dataplane_reconcile_planning_failures_total{actor="general_fib",reason}` | Pre-kernel planning aborts; the last successful status snapshot and all kernel/ownership state remain unchanged |
| `bgp_fib_consecutive_planning_failures` | Consecutive pre-kernel planning failures, capped at 3. A complete plan for the active tables clears the gauge, even if a later kernel operation fails. No configured tables and no owned routes also clears it. Cancellation, a failed receipt write or a rejected table edit cannot clear the streak |
| `bgp_kernel_route_notify_dropped_total{actor,reason="channel_full"}` | Kernel route-event wake feed dropped an event before the FIB or BLACKHOLE reconciler could consume it; periodic reconcile remains the repair backstop |
| `bgp_kernel_route_notify_subscription_failures_total{actor,group}` | The FIB or BLACKHOLE reconciler failed to subscribe to an IPv4/IPv6 route or link (`general_fib` only) multicast group and is running with degraded kernel-drift / link-up repair (periodic backstop still applies) |
| `bgp_netlink_subscription_overruns_total{actor}` | The kernel reported a receive-buffer overrun to the `link_carrier`, `general_fib`, `blackhole_discard`, `fast_external_failover`, or `evpn` NETLINK_ROUTE actor. Each increment is one overrun notification—not a count of lost events—and proves only that one or more multicast events may have been lost. The `evpn` socket carries neighbor, link and route events, so its count alone does not show that a MAC event was lost |
| `bgp_session_notification_outstanding` | Current lossless session notifications from sender entry through successful PeerManager dequeue. This includes synchronous in-flight reservations plus queued notifications; handling occurs after the value is decremented. |
| `bgp_session_notification_outstanding_high_watermark` | Monotonic daemon-lifetime high-water mark of that outstanding population. It resets only when the daemon restarts and is not an exact per-flap or per-round peak. |

If the general FIB worker loses the kernel's reply to a route change, it
reports the operation as failed. The route may still have changed. The worker
uses a fresh socket to check the kernel table before deciding whether to retry.
`/dp-readyz` reports worker progress, not whether a particular route was installed.

Alert on recent planning aborts without assuming the status RPC was refreshed:

```promql
increase(bgp_dataplane_reconcile_planning_failures_total[10m]) > 0
```

The shipped `BgpFibPlanningStalled` alert fires when Prometheus observes three
consecutive planning failures. A prefix withdrawn from the RIB may still be in
the kernel. Compare `rbgp rib fib --json` with `ip route show table TABLE`;
clearing the alert does not prove that a particular route was removed.
`/dp-readyz` can stay ready because the worker is still making attempts.

`BgpFibKernelFailures` fires while Linux refuses route changes, also when the
daemon has no `CAP_NET_ADMIN` and no route yet. `BgpFibRoutesRejected` fires
while BGP routes are missing from Linux because another program has the prefix,
the table is at its limit or Linux has no route to the next hop. List them with
`rbgp rib fib --reason REASON`, where `REASON` is the alert's `reason` label.
Both need 6 minutes, so a failure that the next
pass repairs does not fire them. `/readyz` and `healthy` in `rbgp health` describe
BGP only: both stay green in these cases. `rbgp health` adds a `Kernel tables`
line if the daemon found at startup that no route can be installed. The line
goes when you remove all `[[fib_tables]]`; the alert for this case stays until
a restart, because it reads a counter.

When another program changes a row of rustbgpd, the daemon logs one warning,
`another program changed a BGP route in Linux`, with both next hops, and
leaves the changed row in place. It notices the change within 30 seconds.

Correlate `actor` and bounded `reason` with the structured warning; its `stage`
field is diagnostic context, not a metric label. General-FIB shutdown
cancellation is not counted.

The five netlink-overrun series are materialized at zero. A non-zero value
does not identify which multicast group lost events and does not prove that a
later 10 s link-carrier poll or 30 s route reconcile repaired the resulting
drift. Preserve the counter as incident evidence; `rbgp doctor` includes all
five series in `system/metrics.prom`.

Use `rbgp rib fib --json` as the per-route companion to these counters.
The actor streams bounded Loc-RIB pages and exactly revalidates owned prefixes
that disappear from provisional intent before any removal. A planning timeout
or dropped query causes no kernel dump or state publication. Route churn
freezes Add/Replace for capped tables, while uncapped tables and exact safe
cleanup continue; peer-group churn similarly freezes programming for tables
whose eligibility depends on `allowed_peer_groups`.
For `foreign_route_exists` or `owned_route_drifted`, compare the live
route with the [ownership records](configuration.md#recovering-kernel-routes).
After a [prepared restart](configuration.md#prepared-restart), the table
signature alone does not tell you which routes the daemon kept.

### Route-safety alerts

For a missing announcement or an alert without a clear cause, start with
[doctor and the checks outside the daemon](#what-doctor-can-and-cannot-see).

The shipped Prometheus rule pack alerts only on actionable route-safety event
counters, using a 15-minute increase window:

- `BgpExactExportRejected` means a post-policy announcement was withheld before
  Adj-RIB-Out commit; correlate `family` and `reason` with the daemon warning
  and `rbgp rib --prefix <prefix> advertised <peer> --explain`.
- `BgpMalformedUpdate` reports one or more malformed UPDATEs by their strongest
  RFC 7606 `disposition`.
- `BgpSelectionDeferralTimedOut` means a family gate used its configured timer
  fallback before every planned-restart convergence signal arrived.
- `BgpSelectionDeferralLedgerOverflow` means the bounded identity ledger fell
  back to a complete release sweep. Safety is preserved, but table scale and
  retained-key pressure merit investigation.
- `BgpPolicyEvalErrors` reports policy evaluation errors. An `import` or
  `export` error denied a route; find the failing policy and term with
  `rbgp policy stats --direction both` and fix the policy rather than
  silencing the alert.
  The rule also matches `direction="condition"`; such an error denies no
  route but can leave a conditional advertisement's condition `unknown`.

### Graceful Restart

After a client disconnects, run `rbgp --json rib received PEER` and look for
`"stale": true` on each retained unicast route. For long-lived graceful
restart, check `llgr_stale` too. The counters below cover more than one
family. See [how to enable retention](../cookbook/rr-pair-day2.md#gr-settings-sanity).

| Metric | What it tells you |
|--------|-------------------|
| `bgp_gr_active_peers` | 1 while the peer has an active GR or LLGR retention phase; 0 otherwise |
| `bgp_gr_stale_routes` | Routes currently held stale (GR-stale or LLGR-stale); falls as the peer re-advertises or withdraws them before End-of-RIB |
| `bgp_gr_timer_expired_total` | GR timer expirations, including promotion to LLGR. The final LLGR sweep does not increment this counter |
| `bgp_gr_eor_grace_released_total{peer,reason}` | Planned-restart End-of-RIB grace windows that ended and released any held End-of-RIB toward the peer (an End-of-RIB that another hold still keeps, or whose table is still owed to the peer, stays pending until that hold ends or the resync ticks send the table; the release log names it in `pending_families`); `reason` is `deadline` (the window's deadline passed) or `replay_complete` (every controller listed in [`gr_eor_replay_owners`](configuration.md#planned-restart-end-of-rib-grace-window) signaled replay complete first); see [`gr_eor_grace_time`](configuration.md#planned-restart-end-of-rib-grace-window) |
| `bgp_selection_deferral_active{family}` | Planned-restart family convergence/release gate (1 = active); it remains active while collision failback waits for EoRR even after route selection is staged, and with no waiter left until the pages of the last source are done. On a cold start there is no gate, so both this series and the waiter count can be absent |
| `bgp_selection_deferral_waiters{family}` | Frozen-roster peers still blocking family convergence/release, including an `awaiting_refresh` survivor after route selection is staged |
| `bgp_selection_deferral_releases_total{family,reason}` | Family gates released after `all_eor`, `collision_refresh`, `all_excluded`, or `timer` |
| `bgp_selection_deferral_timeouts_total{family}` | Family gates released by the selection-deferral timer |
| `bgp_selection_deferral_ledger_overflows_total{family}` | Gated families whose next identity would exceed the process-wide one-million-identity or 64 MiB logical retained-key-data ledger and therefore use a complete release sweep |

Retention during the hold window is an Adj-RIB-**In** property, and the
routing metrics say so. `bgp_rib_prefixes` keeps counting the peer's retained
(stale) received routes, alongside `bgp_gr_active_peers` and
`bgp_gr_stale_routes`. `bgp_rib_adj_out_prefixes` drops to zero for that peer
instead: entering GR tears down the session's outbound registration and its
Adj-RIB-Out with it (`bgp_rib_outbound_registered_peers` decrements for the
same reason), so there is nothing left to advertise until the peer returns and
the table is rebuilt. A zero advertised-count for a peer whose received-count
is still high is the expected shape of a restart in progress, not a lost
table.

**How long can a failed peer's routes stay preferred?** While the session
is Established, check `Negotiated Hold Time` and `GR When Peer Restarts`
in `rbgp neighbor <address>`. For a silent failure detected by the hold
timer, add the remaining hold time to the effective retention shown for
the peer's GR families. The default `gr_peer_restart_time_max` of 4095
seconds lets the peer's full advertised Restart Time apply. After reconnect,
`gr_stale_routes_time` bounds a different wait, for End-of-RIB.
See [GR timers and exceptions](configuration.md#graceful-restart-rfc-4724).

The roster and its family gates are fixed at startup. A family added to a
roster peer by a reload (SIGHUP, config transaction or gRPC) during the
restart window gets no waiter and no End-of-RIB grace hold for that family.
With no gate for the family, it is selected and advertised at once and its
End-of-RIB can go out before the peer's. With another roster peer's gate
active for the family, the gate still holds it, but releases without waiting
for that peer's End-of-RIB. The peer
never negotiated the family before the restart, so no stale routes are lost;
expect only the churn of a new family coming up. To avoid it, make family
edits after the [restart window](configuration.md#planned-restart-window)
closes.

For active gates, `rbgp neighbor <address>` and
`NeighborService.GetNeighborState` also show the peer's waiter state, stamped
session, blocking-waiter count, and remaining time. A released row retains its
reason for the daemon lifetime. A ledger-overflow warning is emitted once per
family; release then enumerates the complete Adj-RIB-In and Loc-RIB family so
withdrawals that already left Adj-RIB-In are still removed before EoR. The
64 MiB bound is deterministic accounting for retained key data (including
nested FlowSpec terms and BGP-LS payload bytes), not a promise about process
RSS, allocator capacity, or hash-table overhead. An identity that lands exactly
on either cap is retained; the family of the next identity that would exceed a
cap enters overflow fallback.

An ordinary same-address replacement remains an EoR waiter, and stale EoR from
its predecessor is rejected. If collision resolution fails registration back
to the exact nonzero, unambiguous survivor, only that survivor enters
`awaiting_refresh`; other waiters remain blocking. The current Loc-RIB is staged
as soon as ordinary waiters finish, but downstream EoR and route-refresh
responses stay held until a post-failback BoRR is followed by the matching peer
EoRR. Ordinary EoR, stray EoRR, and the local refresh timeout do not satisfy the
waiter. A full survivor outbound channel retains one session-generation-scoped
request and retries it through the bounded RIB resync cadence. A closed channel
retires the request without spinning; the original selection-deferral deadline
remains the bounded fallback.

For a peer whose stale routes "won't go away", `rbgp neighbor <address>`
(and `GetNeighborState`'s `gr_retention`) shows a **Stale Route Retention**
row per family the RIB tracks in a GR or LLGR phase, including while the
session is down: the phase (`gr_restart`: session down, restart timer
running; `gr_awaiting_eor`: re-established, waiting for End-of-RIB before
`gr_stale_routes_time` expires; `llgr`: long-lived stale), the time remaining
until the RIB's next deadline for that family (GR expiry sweeps the routes or
promotes them to LLGR; LLGR expiry sweeps them), and the stale-route count.

In Idle, Connect or Active, BFD Down withdraws the previous session's
retained routes without waiting for either stale timer. If a newer session
has taken ownership, its routes stay. A BFD failure can trigger this
withdrawal in either mode. In strict mode, an unacknowledged BFD reload
or a link-local BFD scope move can also trigger it. So can a reload that
enables strict mode or replaces a strict peer's BFD session (profile or
`multihop` change) when BFD does not permit BGP.

A strict admission hold alone stops a new connection attempt but preserves
the previous session's retained routes. For example, this happens when the
remote peer leaves `AdminDown` and BFD enters `Init`.

If stale routes go away as soon as a peer is back, before it announces them
again, its new OPEN did not confirm that forwarding survived: it omits the
family, or its Forwarding State bit (F bit for LLGR) is clear. The log has a
`peer did not preserve` line with the peer. `rbgp neighbor` does not show the
bit; a BMP Peer Up message or a packet capture has the whole OPEN. If the peer
is a control-plane speaker whose forwarding does survive, configure it to set
the bit, for example `bgp graceful-restart preserve-fw-state` in FRR.

The RIB tracks stale-route counts per family, so the neighbor list
(`rbgp neighbor`, `--json` included) and `rbgp doctor` report them too
without scanning any peer's received routes during a mass restart event. The
row disappears once nothing is retained. A dynamic neighbor leaves the neighbor inventory when its
session goes idle; while the RIB still retains its routes it stays listed as a
retention-only row (source `retention only (no session or configuration)`,
`"retention_only": true` in JSON) with the same retention rows, and
`rbgp neighbor <address>` still shows it. Doctor runs only the retention
check for such a row. The neighbor keeps its RIB identity and its
dynamic-neighbor slot until that retention ends and, when its last session
made it our helper (any GR capability does, including one that lists no
family), until it can no longer hold our routes: our restart time,
plus our `llgr_stale_time` when both sides advertised LLGR, plus the hold time
after the session ended. A session that ended with a Hard Reset, or with a
NOTIFICATION when the RFC 8538 N bit was not negotiated, leaves the peer
nothing of ours to hold. One `idle dynamic neighbor keeps its identity while graceful restart retention lasts`
INFO line names what is held and for how long, and while the neighbor stays
idle `rbgp doctor` lists it, with its range, reason and deadlines, as
`dynamic_neighbors.retained` (from
`bgp_dynamic_neighbor_retained_until_timestamp_seconds`), including one kept
only because it may hold our routes, which has no neighbor row. A reconnect from the address
in that window becomes the same neighbor once its OPEN validates, so its
End-of-RIB completes the restart. An ordinary failed reconnect that never
reaches Established leaves the retention as it was. An administrative reset
or BFD Down can still purge the routes rustbgpd retains before Established
if the reconnect has already resumed the old neighbor identity. An OPEN from
a different AS is a new speaker: it gets a new identity, and what was retained
for the last one is purged. A neighbor with
nothing retained either way is deleted when it goes idle; removing its range,
a configuration rollback without the range, or a static neighbor added at the
address deletes it at once. A later interface-down does not purge an idle
dynamic neighbor's retained routes (see
[fast external failover](#a-directly-connected-link-fails-fast-external-failover)).
`llgr_stale_time` can hold a
route for up to about 194 days by design, so `rbgp doctor` reports each
family in the `llgr` phase as a `peer.<scoped-address>.llgr_retention.<family>`
warning that names the stale-route count and the time left, not as a failure.

The `active` and `waiters` gauges, plus ordinary `all_eor`,
`collision_refresh`, and `all_excluded` releases, are dashboard context rather
than alert conditions. This avoids paging on normal planned-restart progress;
use `rbgp neighbor <address>` to correlate the live per-family waiter state.

### BFD

| Metric | What it tells you |
|--------|-------------------|
| `bfd_session_up{peer}` | Per-peer BFD session state (1 = Up, 0 = not Up) |
| `bfd_session_flaps_total{peer}` | BFD session flaps (transitions out of Up) per peer |
| `bfd_transmit_drops_total` | BFD control packets dropped because the UDP send failed or would block, across all sessions |

Removing a BFD attachment on SIGHUP removes its BFD metric series while keeping
the neighbor's BGP history. An administrative neighbor disable retains the BFD
series at Down; a session flap retains its counters.

### Config transactions

| Metric | What it tells you |
|--------|-------------------|
| `bgp_config_transaction_lifecycle_total{operation, outcome}` | Confirmed config transaction lifecycle transitions. `operation` is `confirm`, `abort`, `auto_revert`, or `boot_revert` (an unconfirmed transaction reverted at daemon startup, counted only as `success`); `outcome` is `success` or `failure`. |

`BgpConfigRollback` includes `outcome="failure"`: an operator abort or timer-driven
auto-revert attempted rollback but could not complete.
`GetConfigTransactionStatus` / `rbgp config status` reports the still-pending
transaction with status `abort_failed` or `auto_revert_failed` and human
advice; while a rollback has fenced the daemon, that advice says supervised
recovery is required and a retry or confirm will not help. For the cause,
check the failed `rbgp config abort` response or,
for auto-revert, the daemon log. The daemon also tries to mark the failure in
the retained v3 journal for boot diagnostics, without storing the error text. The counter
intentionally omits `confirm_id`, candidate content, peer labels, and free-form
error text.

### RPKI / ASPA validation

The VRP counts reflect the new snapshot as soon as the RIB installs it.
Existing routes are checked in batches. During convergence, two prefixes can
show results from different snapshots. Before selecting a route for a prefix,
the RIB checks all its paths against the new snapshot, including retained
paths. The `validation` turn covers installation and the first batch; later
batches run between messages.

The `cache` label in every RPKI cache metric is the configured `address`: a
numeric `IP:port` in canonical form, or a host name and port as written. A host-name cache keeps
one label and one set of series across address changes. Two configured entries
that resolve to the same server remain two series.

| Metric | What it tells you |
|--------|-------------------|
| `bgp_rpki_vrps{afi="ipv4"}` | IPv4 VRP entries loaded. `rbgp rpki list` can show fewer rows: it merges entries that differ only in maximum length. |
| `bgp_rpki_vrps{afi="ipv6"}` | IPv6 VRP entries loaded |
| `bgp_rpki_cache_records{cache,kind}` | Distinct retained `ipv4` VRPs, `ipv6` VRPs or `aspa` customers per cache, before merging. Absent without an accepted contribution. |
| `bgp_rpki_cache_record_drop{cache}` | `1` during a [large record loss](#rpki-cache-loses-records), otherwise `0` while the cache has an accepted contribution. |
| `bgp_rpki_cache_effective_expire_seconds{cache}` | Effective RTR expire per cache: the cache-advertised expire after the RFC 8210 two-day maximum and the configured `max_expire_interval` ceiling. Set at client start and after every End of Data |
| `bgp_rpki_cache_end_of_data_ready{cache}` | Per-cache retained End-of-Data readiness: `0` at startup and after flush/expiry; `1` after validated End of Data, including an empty table, and through reconnect/resync |
| `bgp_rpki_cache_connected{cache}` | Per-cache RTR session state: `1` while a session to that configured cache is established, `0` at startup and whenever it is down, whether or not a contribution is still retained (compare `bgp_rpki_cache_end_of_data_ready`) |
| `bgp_rpki_rtr_client_restarts_total{cache}` | Times that cache's RTR client panicked and restarted its session. `0` from startup for each configured cache. The client retains data as for an ordinary disconnect and sends a Reset Query on the [ordinary retry schedule](#rpki-cache-unreachable) |
| `bgp_rpki_rtr_record_limit_refusals_total{cache,limit}` | RTR refusals when retained records and pending transfers exceed `max_records_per_cache` (`limit="per_cache"`) or `max_records_total` (`limit="total"`). Applied updates count distinct VRPs and current ASPA providers per cache. The cache keeps its last accepted data and retries with a Reset Query. `0` from startup for each configured cache and limit; `rbgp doctor` warns per cache and names the limit |
| `bgp_rpki_task_restarts_total{task}` | Panics the VRP manager (`vrp_manager`) or the validation-table forwarder (`vrp_forwarder`) recovered from in place. Both series are `0` from startup. BGP sessions are not affected and the validation tables in use are kept; see [RPKI subsystem task exits unexpectedly](#rpki-subsystem-task-exits-unexpectedly). `RpkiTaskRestarted` fires on any increase |
| `bgp_rpki_cache_resync_pending{cache}` | `1` while the VRP manager waits for a full table from that cache after losing one of its updates to a recovered panic, `0` otherwise and from startup. While `1`, until its expire, validation uses the cache's last applied VRPs and ASPAs, unrefreshed (`bgp_rpki_cache_end_of_data_age_seconds{cache}` is their age); after it the cache contributes nothing and the gauge stays `1` until the full table is applied. `RpkiCacheResyncPending` fires after 15 minutes |
| `bgp_rpki_cache_end_of_data_age_seconds{cache}` | Seconds since the cache's last accepted End of Data, computed at scrape time from a monotonic clock (the age `rbgp rpki caches` shows). Absent until the first End of Data and after a flush or expiry; advances through an ordinary disconnect. Subtract this age from the effective expire interval only when both refer to the same transaction |
| `bgp_aspa_records` | ASPA customer records loaded in the merged table. Renamed from `bgp_aspa_records_total` (a gauge must not carry the counter `_total` suffix) |
| `bgp_validation_import_refreshes_total{dependency, outcome}` | Import re-evaluation after an `rpki` or `aspa` change for peers whose import policy matches that validation state. Outcomes count peers, not packets: `eligible` (those peers), `refreshed` (the session accepted the refresh request), `skipped_not_established`, `skipped_state_unknown` or `failed`. `revalidated_locally` counts peers re-evaluated from retained input; `fallback_refresh` counts attempts to refresh instead, including failed attempts. |

`refreshed` does not prove a ROUTE-REFRESH went out or replay finished.
With [`retain_pre_policy`](configuration.md#keep-pre-policy-routes-retain_pre_policy),
the session can replay unicast routes from memory even when
`local_revalidation` is off. A peer can count under both `revalidated_locally`
and `refreshed` if another family needs a refresh.

A state-query or re-evaluation-request timeout increments both
`skipped_state_unknown` and `failed`. A refresh request timeout increments
`failed`. A busy session keeps one request across repeated changes. It
rechecks retained input or requests replay when it can, including any
outstanding policy or dataset refresh. It logs that work without counting
it again here. Reconnecting first drops the request because the peer
sends its routes again.

A sudden drop in VRP count likely means a cache connection was lost or the
cache itself has stale data. A non-zero `failed` outcome on
`bgp_validation_import_refreshes_total` means the cache update arrived, but one
or more validation-dependent peers could not be refreshed immediately; check the
daemon log for the peer-specific reason. A peer that only timed out is refreshed
once its session has time again.

These counters cover import-policy re-evaluation. With
`[rpki] rank_by_validation` and no import policy that matches validation state,
a cache change re-selects affected paths in the RIB and sends no Route Refresh,
so `bgp_validation_import_refreshes_total` does not move.

`NotFound` includes startup/no validated data and after all applicable retained
cache contributions flush or expire. The readiness gauge cannot be matched in
policy.

For a point check against the daemon's current authoritative table, run:

```bash
rbgp rpki validate 203.0.113.0/24 64496
rbgp rpki aspa 64497
rbgp rpki verify-path --role peer --neighbor-asn 64496 "64496 64497"
rbgp rpki list 203.0.113.0/24 --below
```

The `rpki list` command pages through the effective VRP table; see [RpkiService](api.md#rpkiservice).

The verdict always uses the complete table. The accompanying list is capped at
256 effective covering VRPs and reports `complete` plus exact `omitted`; AS0
rows are shown but never authorize. `temporarily unavailable: no authoritative
VRP snapshot is available yet` means a cache is configured but no authoritative
snapshot is available. `precondition failed: no authoritative VRP snapshot:
no RPKI cache is configured` means there is no cache to wait for. A `not_found`
verdict with a complete empty list means the authoritative snapshot has no
covering VRP. This command does not diagnose individual cache readiness or provenance; use the
per-cache readiness metrics and RTR logs for those questions.

### EVPN VTEP alpha

| Metric | What it tells you |
|--------|-------------------|
| `evpn_local_originations_total{action="inject"}` | Locally learned MACs that the originator successfully handed to the RIB as Type 2 advertisements |
| `evpn_local_originations_total{action="withdraw"}` | Locally aged / deleted MACs that the originator successfully handed to the RIB as Type 2 withdraws |
| `evpn_local_originations_total{action="svi_inject"}` | SVI MACs that the originator successfully handed to the RIB as Type 2 advertisements |
| `evpn_local_originations_total{action="svi_withdraw"}` | SVI MACs that the originator successfully handed to the RIB as Type 2 withdraws |
| `evpn_local_origination_errors_total{action="inject"}` | Failed local Type 2 inject attempts: RIB channel closed, RIB rejected the inject, or the reply was dropped |
| `evpn_local_origination_errors_total{action="withdraw"}` | Failed local Type 2 withdraw attempts: RIB channel closed, RIB rejected the withdraw, or the reply was dropped |
| `evpn_local_origination_errors_total{action="svi_inject"}` | Failed SVI Type 2 inject attempts: RIB channel closed, RIB rejected the inject, or the reply was dropped |
| `evpn_local_origination_errors_total{action="svi_withdraw"}` | SVI Type 2 withdrawals where the RIB channel closed or the reply was dropped. A declined withdrawal, including an already absent route, counts as neither success nor error |
| `evpn_local_observations_dropped_total{reason="channel_full"}` | Kernel local-MAC observations classified by the netlink notify loop but dropped because the originator channel was full |
| `evpn_local_observations_dropped_total{reason="channel_closed"}` | Kernel local-MAC observations classified by the netlink notify loop after the originator receiver was gone |
| `evpn_duplicate_ip_moves_total{vni}` | Conflicting IPv4/IPv6 ownership observations counted by the optional detect-only IP detector |
| `evpn_duplicate_ip_threshold_exceeded_total{vni}` | Per-IP M/N threshold crossings; each crossing logs the VNI, IP, observed MAC, threshold, and window without changing routes |
| `evpn_duplicate_mac_moves_total{vni,mac}` | MAC moves detected by local learning (RFC 7432 §15.1): a local learn or local port move of a MAC that another segment advertises. Remote announcements and withdrawals alone do not count |
| `evpn_duplicate_mac_first_move_timestamp_seconds{vni,mac}` | Unix timestamp of the first observed duplicate-MAC / mobility contention event for that key |
| `evpn_duplicate_mac_threshold_exceeded_total{vni,mac,action}` | RFC 7432 §15.1 M/N threshold crossings. `action` is `detect` or `suppress_local` from the per-instance config |
| `evpn_duplicate_mac_quarantine_active{vni,mac}` | `1` while `action = "suppress_local"` is actively suppressing local Type 2 originations for that key; returns to `0` after timed recovery. `mac="_other"` holds the number of suppressed MACs without their own label value |
| `evpn_ip_vrf_observed_routes{vrf}` | Kernel routes currently eligible for Type 5 origination from each configured IP-VRF |
| `evpn_ip_vrf_observed_routes_filtered_total{vrf,reason}` | Filtered kernel route observations. Each scan counts the routes it rejects, even if the list has not changed |
| `evpn_ip_vrf_origination_suppressed_total{vrf,reason}` | Type 5 candidates withheld because the IP-VRF is not ready, the address family does not match, or the overlay index (interface-less, GW-IP or ESI form) is invalid |
| `evpn_ip_vrf_originated_routes{vrf}` | Locally originated Type 5 routes currently advertised from each IP-VRF |
| `evpn_ip_vrf_installed_routes{vrf}` | Our remote Type 5 routes in each IP-VRF kernel table. A route that the kernel has lost does not count until it is back |
| `evpn_ip_vrf_remote_prefix_drops{vrf,reason}` | Current remote Type 5 drops of the projection and the kernel install, by bounded IP-VRF/reason labels. Overlay-index reasons include `overlay_index_no_linked_l2vni`, `unresolved_overlay_index_gateway`, and `ambiguous_overlay_index_gateway`; `unsupported_esi_overlay_index` counts routes with a non-zero ESI, which are not installed; `vrf="_unscoped"` means the drop happened before a configured IP-VRF could be selected. `non_zero_ethernet_tag` counts routes for a configured IP-VRF that carry a non-zero Ethernet Tag; Type 5 VLAN-aware bundle routes are not imported. `router_mac_not_updated` counts routes in the kernel that still use the old Router MAC, or drop their packets because it is at another VTEP now and their new rows are not written. It does not count routes whose neighbor or FDB row the kernel lost: the log lines about repairs start with `drift:`, and refused repairs count in `evpn_current_apply_failures{kind="l3"}`. |
| `evpn_l2_remote_route_drops{vni,reason}` | Current remote Type 1 EAD-per-EVI, Type 2 and Type 3 IMET routes that select a local L2VNI but that the VTEP does not program, by local VNI and reason. A route selects an instance by VNI (the IMET PMSI label) and route target, or a VLAN-aware bundle member by route target and Ethernet Tag. `ethernet_tag_mismatch` means the route carries another Ethernet Tag than the instance (`0` for `vlan_based` rows). `vni_mismatch` means a bundle member's route target and Ethernet Tag select the route but its VNI differs (locally assigned VNIs are unsupported). `multihoming_unsupported` counts multi-homed Type 2 and EAD-per-EVI routes for a bundle member. The routes stay in Adj-RIB-In and are still reflected. `rbgp evpn instances` shows the same counts per instance. |
| `evpn_current_apply_failures{vni,kind,class}` | Still-current Linux apply failures. L2 kinds include operations suppressed after a permanent error, which run again at each periodic kernel check, and those waiting for transient backoff. `kind` is one of `fdb`, `flood`, `fdb_nhg`, `bum_port`, `ac_gate`, `managed_netdev`, `l3`; `class` is `transient` or `permanent`. `l3` counts the IP-VRF route, neighbor and Router MAC writes that the kernel refuses, also those that repair a lost row, under the L3VNI and always as `permanent`; a route that only waits for one of them is not counted, and neither is a write whose IP-VRF is not `Ready` at the check, because it is not tried (`rbgp evpn vrfs` shows the reason). `vni="unscoped"` identifies bridge-port and managed-netdev operations without per-instance attribution. The actor removes a resolved or retired tuple; absent series mean zero. While the kernel link list is incomplete, a `bum_port`, `ac_gate` or `managed_netdev` failure stays until a complete list settles it. No MAC or interface name is a label. |
| `evpn_foreign_replaces_blocked_total` | Installs or replaces withheld because an exact-key foreign kernel row already exists |
| `evpn_foreign_deletes_skipped_total` | Deletes skipped after the live kernel row ceased to be rustbgpd-owned |
| `evpn_foreign_owned_relinquished_total` | Owned keys released after another writer replaced the live kernel row |
| `evpn_fdb_nhg_drift_members_repaired_total` | Per-VTEP nexthop members repaired after kernel drift. Repeated growth means recovery is working but another writer or unstable kernel state needs investigation; correlate with dataplane logs and `ip nexthop show`. |
| `evpn_fdb_nhg_drift_groups_replaced_total` | FDB nexthop groups re-created or replaced after kernel drift. Investigate sustained increases alongside member repairs for competing kernel writers. |
| `evpn_fdb_nhg_drift_l3_fdb_repaired_total` | L3VXLAN Router-MAC FDB rows (both nexthop-group and single-destination forms) reinstalled after going missing or drifting in the kernel. Repeated growth indicates another writer modifying or flushing L3VXLAN FDB rows; inspect `bridge fdb show dev <l3vxlan>` and dataplane logs. |
| `evpn_fdb_nhg_orphans_cleaned_total` | Unreferenced rustbgpd-tagged FDB nexthops removed by ownership-aware garbage collection. Sustained growth outside restart recovery indicates unstable group membership or cleanup churn. |
| `evpn_fdb_nhg_drift_disabled_total` | Permanent dump failures that disabled FDB-NHG drift recovery for this daemon lifetime. Any increase means automatic repair is unavailable; use the accompanying error to correct kernel support, privilege, or netlink-message failures, then restart the daemon. |
| `evpn_fdb_nhg_pending_deletes{layer,reason}` | Retired rustbgpd-tagged FDB nexthop IDs waiting for cleanup, split by `layer` (`l2` or `l3`) and `reason` (`held_by_reference` for IDs still named by a live kernel FDB row or surviving group and checked again every 60 seconds (the periodic drift sweep can add one more check in that interval), `delete_failed` for transient kernel delete failures retried on each reconcile pass, and `pending` for newly retired IDs not yet checked by a full kernel FDB and nexthop reference check). Lets operators separate reference-held groups from stuck kernel deletes; one of rustbgpd's own rows can also hold an ID for up to about 60 seconds after a lost kernel reply. |
| `evpn_fdb_nhg_census_deferred_total` | Nexthop reference checks (full kernel FDB and nexthop dumps) that failed or timed out; cleanup was put off until a complete check succeeds (nothing is deleted without a complete same-pass reference check). |
| `evpn_single_active_backup_active` | Distinct (VNI, ESI, Ethernet Tag) single-active groups currently retargeted to a backup PE during the post-failover window |
| `evpn_single_active_backup_swaps_total` | Single-active FDB nexthop groups atomically swapped to the backup PE on EAD-per-ES mass-withdraw; one `NLM_F_REPLACE` retargets every MAC behind the group and the rows stay untouched |
| `evpn_single_active_teardowns_total` | Single-active FDB nexthop groups torn down with their MAC rows (rows removed before the group, standby garbage-collected with the intent), including the no-survivor mass-withdraw flush and the degrade-to-single-dst conversion |
| `evpn_fdb_single_dst_adopted_total` | Single-destination `extern_learn` FDB rows adopted at startup from a previous daemon lifetime (ADR-0079) |
| `evpn_fdb_single_dst_reaped_total` | Adopted single-destination FDB rows reaped after the ADR-0079 deferral because no EVPN route re-claimed them |
| `evpn_l3_neighbor_adopted_total` | Permanent `extern_learn` L3 neighbors on managed L3VXLAN devices adopted at startup from a previous daemon lifetime |
| `evpn_l3_neighbor_reaped_total` | Adopted L3 neighbors reaped after the ADR-0079 deferral because no Type 5 route re-claimed them |
| `evpn_l3_route_adopted_total` | `proto-bgp` onlink routes in configured IP-VRF tables adopted at startup from a previous daemon lifetime |
| `evpn_l3_route_reaped_total` | Adopted IP-VRF routes reaped after the ADR-0079 deferral because no Type 5 route re-claimed them |
| `evpn_l3vxlan_fdb_adopted_total` | `extern_learn` L3VXLAN FDB rows adopted at startup from a previous daemon lifetime |
| `evpn_l3vxlan_fdb_reaped_total` | Adopted L3VXLAN FDB rows reaped after the ADR-0079 deferral because no Type 5 route re-claimed them |
| `evpn_foreign_nhid_range_conflicts_total` | Foreign kernel nexthop objects found inside a rustbgpd-reserved NHID range (fail-closed quarantine), counted once per conflicting ID |

The observed, filtered and installed `evpn_ip_vrf_*` series use the live
operator-facing IP-VRF name, so a runtime add appears under its configured name
rather than the L3VNI. The observed and installed gauges are removed when the
IP-VRF leaves the configuration; `evpn_ip_vrf_observed_routes_filtered_total` is
a counter and keeps its last value, so a deleted VRF's old label remains until
restart and a re-add under a new name starts a new series.
`evpn_ip_vrf_originated_routes` is removed with its IP-VRF too. A series of
`evpn_ip_vrf_remote_prefix_drops` or `evpn_l2_remote_route_drops` exists only
while its count is not 0.

For `self_originated` drops, the daemon checks the next hop against local
VTEP addresses before it checks route targets. When several IP-VRFs share
a VTEP address, the first match gets the count. That label does not
identify the originating tenant. Select **All** in the EVPN dashboard to
include `_unscoped` drops that have no corresponding IP-VRF in the CLI.

For an instance with `duplicate_ip_detection.enabled = true`, investigate an
increase in `evpn_duplicate_ip_threshold_exceeded_total` alongside the
`EVPN duplicate-IP threshold exceeded; action is detect-only` warning. The
warning identifies the IP and observed MAC; compare the local neighbor table
with received EVPN Type 2 routes before changing host addressing. Counters
are cumulative per VNI rather than per-IP labels. A normal one-off host
rebind can increment `evpn_duplicate_ip_moves_total`; it need not indicate a
persistent duplicate. The detector neither suppresses routes nor provides an
IP clear/quarantine command. See the [configuration reference](configuration.md#evpn_instances)
for defaults, exclusions, and window semantics.

During M37 or a synthetic MAC-churn soak, the inject and withdraw counters
should follow the `bridge fdb add` / `bridge fdb del` cadence. Any non-zero
observation-drop counter means the kernel event reached the notify loop but
not the originator; any non-zero origination-error counter means the
observation reached the originator but did not complete at the RIB boundary.
`evpn_duplicate_mac_moves_total` and
`evpn_duplicate_mac_first_move_timestamp_seconds` are intentionally per
`(VNI, MAC)`; alert on threshold crossings rather than on one-off
mobility during planned host moves. At most 256 MACs per daemon have their own
`mac` value in the `evpn_duplicate_mac_*` series. When all are in use, a new
MAC takes over the value of a MAC with neither a move in its detection window
nor an active quarantine; if there is none, it counts under `mac="_other"`.
Deleting or redefining the L2VNI removes its series. Default
`duplicate_mac_detection` behavior is detect-only. When an instance opts into
`action = "suppress_local"`, active quarantine withdraws/suppresses only
locally-originated Type 2 routes for that MAC and automatically retries after
`recovery_seconds`; remote EVPN route visibility stays intact, while dataplane
receive-side intent for the quarantined key is filtered out of the local FDB
reconciler. After confirming the loop condition is gone, an operator can clear
one active quarantine immediately:

```bash
rbgp evpn clear-duplicate-mac --vni 100 --mac aa:bb:cc:dd:ee:ff
```

The clear path returns success with `cleared=false` if no active quarantine
exists. When it clears an active key, the originator resets the active gauge
to `0`, republishes the quarantine set, and replays still-live local MAC or
MAC+IP state through the normal recovery path.
`rbgp evpn instances` also reports each L2VNI's
`readiness=ready|not-ready|unbound|unknown` and
`originated-local-macs=N`, `current-apply-failures=N`, plus
`remote-route-drops=[reason=N,...]` when
remote L2 routes for the VNI are not programmed;
`rbgp evpn instances --json` exposes the same values as `readiness`,
`not_ready_reason`, `originated_local_macs_count`, and
`remote_route_drop_counts`, along with the bounded
`latest_permanent_apply_error`. `rbgp evpn diagnose` summarizes the
per-instance failure count and includes the current gauge samples. Its
host-wide overview and `ListEvpnInstances` response-level unscoped count/error
cover BUM, AC, and managed-netdev failures even when no EVI is configured.

---

## Key log messages

rustbgpd uses structured logging: JSON under `log_format = "json"` (the
`edge` and `route-server` profile default) or human-readable text under
`log_format = "text"` (the `lab` profile default).

For individual BLACKHOLE discard routes, use `rbgp rib blackholes` or start
the daemon with `RUST_LOG=info,rustbgpd::blackhole=debug`. For individual
rows adopted or removed during EVPN restart cleanup, use
`RUST_LOG=info,rustbgpd_evpn_linux::reconcile=debug`. On a large table,
per-row logging can exceed the journal's rate limit and cause it to drop
other daemon messages.

Key messages to watch for:

| Message | Level | Meaning |
|---------|-------|---------|
| `starting rustbgpd` | INFO | Runtime setup has begun. Check `/readyz` for readiness. |
| `changed BLACKHOLE discard routes` | INFO | One line per pass with changes to the main table or its ownership records. `installed`, `removed`, `adopted`, `claimed`, `reaped` and `released` count actions, not distinct prefixes. A route can be adopted and claimed in the same pass. `released` means the daemon gave up ownership without deleting a route. |
| `failed to install BLACKHOLE discard route` | WARN | `routes` counts failures with the same `error`. `prefix` and `peer` identify one new or changed failure. Unchanged install failures stay visible in `rbgp rib blackholes` without another warning. |
| `failed to remove BLACKHOLE discard route; keeping it owned` | WARN | `routes` counts withdrawals and restart cleanup attempts that failed with the same `error` in this pass. `prefix` is one example. The daemon retains ownership and retries. |
| `EVPN restart cleanup` | INFO | One line per pass with changes. `fdb_adopted` and `fdb_reaped` count unicast and flood entries. `l3_adopted` and `l3_reaped` count VRF routes, neighbors and L3VXLAN FDB entries. `stale_fdb_removed` counts stale tagged FDB entries removed during drift repair. |
| `failed to reap EVPN rows; will retry` | WARN | `rows` counts failures in one `table` with the same kind of `error`. `example` identifies one row. Removal and EVPN cleanup warnings can recur each pass because these retries do not retain the previous kernel error. |
| `periodic MRT dump failed` | ERROR | `error` gives the reason the scheduled dump failed. |
| `on-demand MRT dump failed` | ERROR | `stage` identifies the failed step and `error` gives the reason. |
| `session established` | INFO | BGP session reached Established |
| `session down` | INFO | BGP session left Established. `cause` has the words of the session event in `rbgp events sessions`: a NOTIFICATION with its direction and code, a TCP or timer failure, or `closed without NOTIFICATION` when the other side closed the connection with none |
| `graceful restart withheld: the import policy changed and the peer's routes were not all replayed under it` | INFO | The peer negotiated Graceful Restart, but its routes are withdrawn at this session loss, not kept as stale. `waiting` says what each family still owed. Without Enhanced Route Refresh the wait lasts up to five minutes after the refresh request. See [Import replay and graceful restart](reload-matrix.md#import-replay-and-graceful-restart) |
| `fast external failover: interface down, closing session without NOTIFICATION` | WARN | A session whose own connection runs over that interface stopped without waiting for its hold timer |
| `fast external failover: interface down, purging routes retained from the lost connection` | WARN | A session's earlier connection had already failed and its routes were held under Graceful Restart; its interface is now down, so they are withdrawn |
| `TCP connect failed` | INFO / WARN | First socket failure in a failed-connect episode; WARN after an Established epoch, INFO for a peer that has not established yet |
| `TCP connect task failed` | WARN | First internal connect-task failure in a failed-connect episode |
| `log lines were dropped because the log output could not be written` | WARN | The reader of the log output stalled long enough to fill the queue, or writes failed, and it works again; `dropped` lines are missing before this one. Logged under every `RUST_LOG` level; only a directive for fields of the target `rustbgpd_telemetry::log_writer` can hide it. Counted in `bgp_log_lines_dropped_total` |
| `received SIGTERM` / `received SIGINT` | INFO | Process signal received |
| `shutdown initiated via gRPC` | INFO | `Shutdown` RPC called |
| `termination signal received during coordinated shutdown; skipping waits that have no deadline` | WARN | A further SIGINT/SIGTERM arrived after shutdown began with no settlement owner; waits without a deadline are skipped |
| `termination signal received during coordinated shutdown; the owned runtime-config settlement is already fenced and the daemon will fail-stop` | WARN | A further SIGINT/SIGTERM arrived after the owner had already been fenced; `fence_reason` names why, and exit 70 was already in flight |
| `termination signal received during coordinated shutdown; the owned runtime-config settlement is fenced and the daemon will fail-stop` | ERROR | A further SIGINT/SIGTERM arrived while a runtime-config owner was still settling; it is fenced as `operator_forced` and exit 70 follows after the grace |
| `runtime config coordinator permit is still held outside settlement ownership; continuing shutdown without the coordinator fence` | ERROR | Shutdown stopped waiting for an unowned coordinator permit (`reason` is `deadline_expired` or `second_signal`) and continues without the warm checkpoint |
| `SIGHUP reload task is still running with no settlement owner; continuing shutdown without joining it` | ERROR | Shutdown stopped waiting to join the reload task and continues |
| `gRPC server exited unexpectedly; restarting it in place` | ERROR | A run of the gRPC server ended on its own, or a restart could not start its listeners (`startup_error`). Not fatal: BGP keeps running, `/readyz` is 503 until the restart is up, and the server restarts after `restart_in_ms` (100 ms doubling to a 10 s cap). Counted in `bgp_management_server_crashes_total{server="grpc"}` |
| `gRPC server restarted` | INFO | Every configured gRPC listener is up again after a restart; `/readyz` no longer reports the server down |
| `gRPC server not restarted: the daemon is shutting down` | INFO / WARN | WARN: the server ended during coordinated shutdown. INFO: shutdown began while its restart was waiting. It stays down for the rest of the shutdown. The crash is still counted |
| `gRPC supervisor exited unexpectedly; the gRPC API stays down until the daemon restarts` | ERROR | The task that restarts the gRPC server ended, which is a defect. Not fatal: BGP keeps running without the API and `/readyz` stays 503 |
| `RIB manager exited unexpectedly` | ERROR | Fatal — coordinated shutdown follows |
| `peer manager task exited unexpectedly` | ERROR | Fatal — coordinated shutdown follows |
| `RPKI subsystem task exited unexpectedly` | ERROR | Fatal — coordinated shutdown follows |
| `RTR client panicked; restarting its session with the held data retained` | ERROR | One cache's RTR client panicked (`cache`, `server`). It removes expired data on schedule and retries after the retry interval. Not fatal |
| `VRP manager panicked handling a message; continuing with its state as before it` | ERROR | The VRP manager lost one message (`what`, `cache`, `server`) to a panic; validation data is as before it, and a cache whose data update was lost resynchronizes with a Reset Query. Not fatal |
| `VRP manager observer panicked; keeping the applied state` | ERROR | The VRP manager applied a message, then the code it notifies panicked (`what="observer"`). The change stays and no resynchronization follows. Not fatal |
| `validation-table forwarder panicked; forwarding the latest table again in full` | ERROR | The validation-table forwarder panicked; after `restart_in_ms` it forwards the latest tables again and the RIB revalidates once. Not fatal |
| `data held for a cache awaiting resynchronization reached its expiry` | WARN | A resync-pending cache (`cache`, `server`) delivered no full table before its held data expired; that data now leaves the tables |
| `serial delta dropped: cache is awaiting resynchronization` | WARN | A serial delta from a resync-pending cache (`cache`, `server`) was discarded; its full table replaces the held data |
| `BGP listener task exited unexpectedly` | ERROR | Fatal — coordinated shutdown follows |
| `BGP accept-forwarding task exited unexpectedly` | ERROR | Fatal — coordinated shutdown follows |
| `metrics/readiness server exited unexpectedly; restarting it in place` | ERROR | The `/metrics`, `/readyz` and `/livez` server ended on its own. Not fatal: BGP keeps running and the server restarts after `restart_in_ms` (100 ms doubling to a 10 s cap), with `exit` naming the cause. Counted in `bgp_management_server_crashes_total{server="metrics"}` |
| `metrics/readiness listener could not be bound again` | WARN | After an unusable listening socket was closed, binding `prometheus_addr` again failed with `error`. Retried before each restart |
| `metrics/readiness server not restarted: the daemon is shutting down` | INFO / WARN | WARN: the server ended during coordinated shutdown. INFO: shutdown began while its restart was waiting. It stays down for the rest of the shutdown. The crash is still counted |
| `metrics/readiness supervisor exited unexpectedly; /metrics, /readyz and /livez stay down until the daemon restarts` | ERROR | The task that restarts the server ended, which is a defect. Not fatal: BGP keeps running without the listener |
| `metrics/readiness thread panicked` | ERROR | The metrics/readiness thread panicked outside its serving task; logged when the thread is joined before its restart, after the panic report |
| `End-of-RIB left to the resync tick: the release of its last hold did not send it` | WARN | The resync tick found an End-of-RIB toward `peer` for `families` that nothing held and that no refused send explains, and sent it. The hold that ended last should have sent the marker itself, so it was delayed by at most one tick. Logged once per marker, whether or not the peer's writer had room; a refused send is retried without another log line |
| `planned restart: End-of-RIB toward Graceful Restart helpers waits for the configured Graceful Restart neighbors to return` | INFO | Logged once at the start after a planned restart. A neighbor without a session is waited for until `return_limit_secs` after daemon start; see [Planned-restart wait for returning neighbors](configuration.md#planned-restart-wait-for-returning-neighbors) |
| `planned restart: End-of-RIB no longer waits for these Graceful Restart neighbors; when End-of-RIB reaches a helper, it removes the routes it still holds stale from before the restart` | WARN | A limit of that wait passed: `neighbors` (up to 16 of `count`) did not return within 30 seconds of the start, lost their session after that before sending End-of-RIB, or had not sent it when the [restart window](configuration.md#planned-restart-window) ended. A helper keeps the routes learned only from them until End-of-RIB reaches it, which another neighbor or another hold can still delay; they return when the neighbor sends them |
| `injection lease expiry task exited unexpectedly` | ERROR | Fatal — coordinated shutdown follows |
| `listener accept failing; backing off` | ERROR | A gRPC TCP, gRPC UDS or metrics listener hit resource exhaustion (EMFILE, ENFILE, ENOMEM or ENOBUFS). Accepts back off from 100 ms, doubling to a 1 s cap; the line is logged once per episode and then every 60th failure, with `listener`, `failures` and `backoff_ms` |
| `listener accept recovered` | INFO | The next connection was accepted after a backoff episode; `failures` counts the episode |
| `listener socket unusable; stopping its accept loop` | ERROR | A management listener socket itself failed (for example EBADF or EINVAL). A gRPC listener then ends the gRPC server, which the daemon restarts in place; the metrics/readiness listener is closed and its address bound again |
| `config reload complete` | INFO | SIGHUP reload completed; the generation route logs `config reload complete (one runtime generation)` |
| `SIGHUP reload rejected without runtime effect` | ERROR | The candidate was rejected before any effect, or a generation-route failure restored the prior generation; the candidate file is unchanged |
| `reload generation failed; the peer manager restored the prior generation and the candidate file is left for correction` | ERROR | A generation-route step failed after effects began and compensation restored the prior generation |
| `reload generation left runtime state uncertain; fencing` | ERROR | Generation-route compensation could not be proved; the daemon recovery-fences |
| `config reload stopped at this step; settling the acknowledged partial runtime authority before another reload may begin` | ERROR | A reload step failed after the coordinator established the resulting authority; inspect the structured `bucket`, `target`, and `error` fields |
| `detected GR restart marker` / `finished GR restart marker publication for coordinated shutdown` | INFO | Restart marker read at startup or written at coordinated shutdown |
| `neither publication attempt made a new GR restart marker visible — restarting-speaker mode is not guaranteed on the next start` | WARN | An otherwise orderly stop still exits 0. The next start may not advertise the Graceful Restart state bit. Check the marker path and the preceding write errors. |
| `the GR restart marker could not be written again before the sessions close; it runs out earlier` | WARN | The first marker is still there, but its time began before the sessions closed. Start the daemon again soon, and check the `error` field and the marker path. After `rbgp prepare-restart`, every neighbor is sent a Cease. |
| `prepared restart: the restart marker was not written, so every neighbor is sent a Cease` | WARN | With Graceful Restart disabled on all neighbors, expect this warning after `prepare-restart`: there is no restart window to record. Otherwise check the preceding marker errors before counting on route retention. |
| `the prepared restart had run out, so every neighbor is sent the ordinary Cease` | WARN | `rbgp prepare-restart` was run more than 5 minutes before this SIGTERM or SIGINT, and was neither repeated nor canceled. Neighbors with plain graceful restart remove the routes. |
| `published GR restart marker with wall-clock fallback because boottime protection was unavailable` | WARN | Clock-domain sampling or representation failed; a complete bounded v1/v2 marker was selected. Check `publication_durability` on the final publication log for directory-sync status. |
| `max prefix exceeded` | WARN | Peer exceeded its aggregate max-prefix bound and the session closes with Cease. Per-family variants: `per-family max prefix exceeded`, `pre-policy received max prefix exceeded` and `per-prefix Add-Path receive limit exceeded`, each with `afi`/`safi` |
| `peer latched disabled after max-prefix breach; one automatic restart scheduled` | INFO | The breach latched the peer down. For the aggregate bound, `error` starts with `aggregate max-prefix limit exceeded:`. A per-family breach names the family. The `explicit enable required` variant means no automatic restart is configured |
| `config enables the peer, but its <hold> keeps it disabled; run 'rbgp neighbor <addr> enable' to restart it` | WARN | A configuration change asked for the peer enabled, usually a reload that cleared `admin_down`, but a max-prefix latch, a session-crash latch or a dampening capacity block (field `hold`) keeps the peer down. Logged whether the reload applies in place or rebuilds the session, and not when a failed change is rolled back. The cleared key is recorded, and the reload succeeds. Run the named enable to acknowledge the incident; an armed `max_prefix_restart_seconds` countdown still restarts a max-prefix latch on its own |
| `session cannot export routes with this next hop` | WARN | First refusal per session, family and cause, not at establishment. Logged only for refusals that carry session advice: `ipv4_requires_extended_next_hop` and `missing_ipv6_next_hop` with a local or link-local-scope remedy. For `ipv4_requires_extended_next_hop`, negotiate Extended Next Hop for that family or provide an IPv4 next hop. For `missing_ipv6_next_hop`, check `detail`: set `local_ipv6_nexthop` if the route needs a local IPv6 next hop (`no usable local IPv6 next-hop`), or use a reachable global IPv6 next hop if a link-local address would leave its original link. Capability 77 does not extend interface scope. A live policy or capability change does not reset the warning; a new session does. A `missing_ipv6_next_hop` refusal where the route itself has no IPv6 next hop logs only the per-route warning below. |
| `route rejected before Adj-RIB-Out commit because its exact wire form is unexportable` | WARN / DEBUG | One route withheld from one peer. DEBUG for refusals with session advice and `missing_ipv4_next_hop`. For other refusals, including `missing_ipv6_next_hop` without session advice, WARN for the first and then each power-of-two route per session, family and reason, with the count in `refused_routes`; DEBUG for the rest. `bgp_exact_export_rejections_total` still counts each newly refused route. |
| `peer connects repeatedly; its further connections are logged at debug until the interval ends` | WARN | One neighbor, or one address in a dynamic range, opened more than ten connections in ten seconds. Check why its sessions do not stay up |
| `IPv6 unicast negotiated but withheld from export for this session: no usable local IPv6 next hop; set local_ipv6_nexthop to export it` | WARN | Once per session, at establishment, for an eBGP session (not a route-server client) with no IPv6 next hop to advertise. Fields `peer`, `family`, `reason`; counted in `bgp_export_family_suppressed_total`. Set `local_ipv6_nexthop` and reload; no session reset is needed |
| `local_ipv6_nexthop now provides an IPv6 next hop: exporting IPv6 unicast` | INFO | A reload supplied a next hop to a session that withheld IPv6 unicast. The session keeps running and receives its full IPv6 unicast table and End-of-RIB |
| `the config directory is open to other users: direct changes are saved, but 'rbgp config apply --confirm-id' will be refused; 'rbgp doctor' has the details` | WARN | At startup. The daemon can write the directory of its config file, but another user owns it or can write there too, and could replace the config that the next start uses. `reason` names the directory and, where it is safe, the command that fixes it. See [security](security.md#config-directory) |
| `gRPC TCP listener bound to a non-loopback address` | WARN | Security posture warning |
| `changed general FIB routes` | INFO / DEBUG | Kernel routes that one pass or small update changed: one line per table and `family`, with the counts `installed`, `replaced`, `removed`, `released` and `refreshed`, and `elapsed_ms`. INFO at startup, after a table change, in the periodic 30-second pass however few the changes, and for work with at least 1,000 changes over all its lines; DEBUG for smaller work that a route event started. For single routes see [general FIB route status](#view-general-fib-route-status) |
| `unnumbered: peer address learned` | INFO | Discovery saw a new Router Advertisement source on an interface-only neighbor's link (`interface`, `address`) |
| `unnumbered: peer address learned from an inbound connection` | INFO | An interface-only neighbor bound the source of a connection that arrived on its interface |
| `unnumbered: peer address changed` | INFO | An interface-only neighbor was bound to a new address (`previous`, `address`); counted in `bgp_unnumbered_address_changes_total` |
| `unnumbered: ending the bound session` | INFO | An interface-only neighbor's endpoint is retired; `reason` is `peer_address_changed`, `link_down`, `interface_removed`, `session_exited`, `binding_expired` (no binding left and nothing retained) or `neighbor_reconfigured` (a bind-time setting changed). The `PeerRemoved` and `PeerAdded` session events carry the same reason |
| `unnumbered: a second router advertises on an interface-only link` | WARN | `reason = "multiple_routers_on_link"`: another router advertises on a link that has one peer. One record can stand for several conflicts queued together, given by `conflicts`. The inbound-connection variants log the same reason. Counted in `bgp_unnumbered_ra_conflicts_total` |
| `cannot open RA socket` | WARN | The interface's discovery socket could not be opened; retried with backoff and counted in `bgp_unnumbered_ra_socket_open_failures_total` |
| `invalid interface-only FIB restart configuration` | ERROR | Startup cannot resolve the interface-only neighbors needed for the `[[fib_tables]]` restart roster; the daemon exits 1. `error` names the cause |
| `failed to install configured outbound prefix maxima or own prefixes — exiting` | ERROR | The RIB could not install the configured outbound prefix maxima or `[[networks]]` prefixes at startup; the daemon exits 1. `error` names the cause |
| `no route in [[fib_tables]] can be installed` | ERROR | Startup found no usable kernel route writer, for example without `CAP_NET_ADMIN`. The daemon stays up, `rbgp health` reports `fib_tables_error`, and `/readyz` still describes BGP only. `reason` has the detail |
| `BLACKHOLE ownership receipt unavailable; kernel mutations disabled until the receipt is repaired and the daemon restarted` | WARN | The startup ownership receipt could not be used (`error`). BLACKHOLE kernel changes stay off until the receipt is repaired and the daemon restarts; `rbgp rib blackholes` reports `ownership_state_unavailable`. See [RFC 7999 BLACKHOLE discards](#rfc-7999-blackhole-discards) |
| `BLACKHOLE ownership receipt unreadable; kernel mutations disabled until the receipt is repaired and the daemon restarted` | WARN | Reading the ownership receipt during a pass failed (`error`). BLACKHOLE kernel changes stay off until the receipt is repaired and the daemon restarts |
| `BLACKHOLE ownership receipt write failed; retrying next pass (check the runtime-state directory and free space)` | WARN | The ownership receipt could not be written (`error`). Kernel changes stop for this pass and retry on the next; check the runtime-state directory and free space |
| `core-isolation receipt publication failed; check the runtime-state directory and free space` | ERROR | Writing the core-isolation receipt failed (`error`, `reason`). Held links stay as they are; check the runtime-state directory and free space |
| `core-isolation receipt unreadable; no link is touched — repair or move the receipt aside after raising any held links` | ERROR | The core-isolation receipt could not be read (`error`, `reason`). No link is changed; repair or move the receipt aside after raising any held link |
| `another program changed a BGP route in Linux or joined it; leaving the route alone. To get ours back, delete the changed route` | WARN | Another writer replaced or joined a daemon-owned general FIB route. The daemon leaves the live row alone, reports both next hops (`prefix`, `table`, `table_id`, `metric`, `our_next_hop`, `kernel_next_hop`, `routes`) and notes that the metric is reserved for rustbgpd; `rbgp doctor` warns while the BGP route is missing |
| `general FIB restart withdrawal hold` | INFO | After a crash or prepared restart, withdrawals of owned routes can wait for replay (`ipv4`, `ipv6`, `until_boot_ms`). See [general FIB route status](#view-general-fib-route-status) |
| `prepared restart: retaining general FIB routes` | INFO | A prepared restart left `owned_rows` installed general FIB routes in the kernel for the next start |
| `general FIB shutdown in progress` | INFO | The general FIB worker is draining (`remaining_owned_rows`, `keep`). An entry can wait up to the shutdown budget |
| `general FIB shutdown complete` | INFO | The general FIB drain ended with `remaining_owned_rows` unconfirmed rows |
| `general FIB drain left unconfirmed routes` | WARN | The shutdown drain ended with owned rows unconfirmed (`table_id`, `metric`, `remaining_owned_rows`). The next start reconciles them when the table configuration still matches |
| `general FIB route removal was not confirmed; stopping the shutdown drain` | WARN | A kernel delete got no answer (`error`, `table_id`, `metric`, `prefix`). The shutdown drain stops and keeps ownership for the next start |
| `could not mark the general FIB routes as kept; the next start takes them over only in tables with unchanged settings` | WARN | Saving the restart withdrawal hold failed. Installed routes are taken over only by tables with unchanged settings |
| `no reliable boot clock; not holding general FIB withdrawals` | WARN | The boot clock could not be read (`error`), so startup does not hold withdrawals for retained general FIB routes |
| `could not record restart limit; not holding general FIB withdrawals` | WARN | The restart hold file could not be written, so startup does not hold withdrawals for retained general FIB routes |
| `discarding general FIB receipt from a different or unverifiable boot` | WARN | An ownership receipt names another boot (`path`). Startup discards it and does not adopt those routes |
| `failed to save the general FIB drain intent; withdrawing the routes anyway` | WARN | The drain-intent file could not be saved. Shutdown still withdraws the owned general FIB routes |
| `general FIB delta needs a full receipt before apply` | WARN | A delta cannot be applied without a complete ownership receipt (`error`). The worker falls back to a full reconcile |
| `general FIB delta could not retire attempted targets` | WARN | Retiring delta targets failed (`error`). The next pass retries |
| `retaining previous FIB policy after catalog mismatch` | ERROR | A hot FIB table update named a policy that does not match the catalog (`error`). The previous policy stays active |
| `cannot subscribe to next-hop changes; using periodic reads`, `next-hop notifications stopped; using periodic reads` | WARN | The reflector still checks routes, normally every 500 ms. Check access to Linux routing notifications. With notifications, the reader groups changes for 25 ms. Either way, it checks a loss again after 200 ms and holds a return for about five seconds. Slow reads can extend both waits. See [next-hop tracking](configuration.md#next-hop-tracking). |
| `every tracked next hop is unreachable; check this host's routes and the [global.next_hop_tracking] ranges` | WARN | Check the tracking ranges and the host's routes (`watched`, `lost`). A reachable or untracked alternative can still win. Ordinary ranking breaks ties between down paths |
| `tracked next hops changed` | INFO | Reachability changed (`watched`, `unreachable`, `lost`, `back`). The last two fields list up to eight addresses each |
| `kernel next-hop reads keep failing, so unreachable next hops count as reachable again` | WARN | Kernel route reads kept failing for the tracking window (`watched`, `unreachable`). The daemon stops treating those next hops as down; the degraded gauge stays raised while reads fail |
| `retaining previous kernel next-hop answers` | WARN | A kernel next-hop read failed (`error`). The daemon keeps the previous answers and marks tracking degraded |
| `kernel next-hop answers are current again` | INFO | A kernel next-hop read succeeded after a failure. The reflector again uses kernel next-hop answers |
| `graceful restart retention ended without End-of-RIB` | INFO | A peer's graceful-restart retention ended without End-of-RIB, so the caller removes its stale routes (`peer`). Replaces the earlier `peer down during graceful restart` warning |
| `LLGR retention ended without End-of-RIB` | INFO | The same for long-lived graceful-restart retention (`peer`). Replaces the earlier `peer down during LLGR` warning |
| `peer did not preserve any retained family — removing its stale routes` | INFO | The new OPEN preserved no retained family (`peer`, `routes`). The daemon removes all stale routes. Family variants: `peer did not preserve a retained family — removing its stale routes`, `peer did not preserve a retained family for GR but did for LLGR — removing only its GR-stale routes` and `peer did not preserve a retained family (omitted from its GR/LLGR capability or forwarding bit clear) — removing its stale routes` |
| `RTR v2 negotiation failed, falling back to v1 (no ASPA)` | INFO | The cache refused RTR v2 or dropped before a v2 table (`cache`, `server`, `error`). The client falls back to v1; read `error` before concluding the cache lacks v2 support |
| `RTR incremental update refused; asking for a full table next and keeping the held data until then or its expiry` | WARN | A malformed or unexpected incremental PDU arrived (`cache`, `server`, `serial`). The client keeps the held data until the full table arrives or it expires; repeated lines mean each update from that cache is bad |
| `BMP collector switch is still running; waiting for this step` | WARN | The step (`stage`: `RIB`, `session` or `collectors`) failed or took over five seconds. The daemon waits for a late answer and retries a failed step. See [BMP collector switch still settling](#bmp-collector-switch-still-settling) |
| `BMP bootstrap completion target id unknown, ignoring` / `BMP disconnect target id unknown, ignoring` / `BMP connect target id unknown, rejecting connection` | WARN | The event names a collector the manager no longer knows. Compare `collector_id` with the active connection before treating this as a collector failure |
| `BMP collector updates channel closed` | INFO | The BMP manager has stopped receiving collector changes and begins shutdown |
| `BMP manager failed` | WARN | The BMP manager task ended with an error (`error`) during shutdown |
| `BMP shutdown timed out` | WARN | The BMP manager did not finish its bounded shutdown drain in time; the task was aborted |
| `BMP client did not retire before the deadline; aborted its task` | WARN | A removed or changed collector did not close its connection in time (`collector_id`, `timeout_ms`). The daemon closed it, so the BMP Termination may be missing. A changed collector connects again after this |
| `BMP clients did not stop before the aggregate deadline; aborting remaining tasks` | WARN | The shutdown drain exceeded the aggregate client deadline (`remaining`, `timeout_ms`); remaining client tasks were aborted |
| `failed to synthesize Loc-RIB BMP UPDATE` / `failed to synthesize BMP UPDATE` | WARN | A BMP route monitoring message could not be built or encoded (`error`). Read `what` for the affected update: even the first message can refer to post-policy Adj-RIB-In |
| `BMP event channel full or closed, dropping post-policy Adj-RIB-In route monitoring` | WARN | The post-policy BMP channel could not take a route monitoring message (`error`, `suppressed`). The collector misses that update; `suppressed` counts repeats |
| `post-policy BMP batch exceeds channel capacity; signaling loss for table resync` | WARN | One peer's post-policy BMP batch exceeds the channel limit (`peer`, `changes`, `limit`, `suppressed`). The daemon signals a table resync so collectors recover |
| `live Adj-RIB-In buffer exceeded its bound; closing incomplete BMP generation` | WARN | A collector's live messages behind an Adj-RIB-In dump exceeded the bound (`collector`, `discarded`). The daemon closes the incomplete generation so the next connection gets a fresh dump |
| `route left out of the BMP pre-policy table; its family gets no End-of-RIB (logged once per family)` | WARN | A retained route could not be placed in the pre-policy BMP table (`error`, `peer`, `prefix`, `path_id`). That family ends without End-of-RIB |
| `Adj-RIB-In dump or flush failed; closing collector generation` | WARN | A post-policy Adj-RIB-In dump or flush failed (`collector`, `generation`, `reason`, `buffered_dropped`). The incomplete generation closes so the collector reconnects and gets a fresh dump |
| `duplicate BMP collector address in update; ignoring later entry` / `invalid BMP collector address in update; ignoring entry` | WARN | A runtime collector update named the same `address` twice or gave an invalid address (`address`). Only the first valid entry is used |
| `SRv6 VPN not ready` | WARN | An SRv6 VPN VRF is not ready (`vrf`, `reason`); the reason matches `rbgp vrf` and the [SRv6 VPN edge](../how-to/srv6-vpn-edge.md) |
| `SRv6 VPN activation pending` | WARN | Startup cannot activate the VRFs yet (`reason`). The daemon has not announced their routes |
| `SRv6 VPN plan pending` | WARN | A reloaded plan could not be applied yet (`reason`). Old bindings can remain while the daemon retries |
| `SRv6 VPN imports waiting` | WARN | A VRF's imports wait for a source or route (`vrf`, `reason`); one line per distinct reason |
| `SRv6 VPN owner failed` | ERROR | The SRv6 owner returned an error (`error` or `reason`) during drain or cleanup. SID receipts stay for recovery |
| `SRv6 VPN owner exited unexpectedly; SRv6 VRFs stay unmanaged until the daemon restarts` | ERROR | The SRv6 owner task ended unexpectedly (`result`). BGP keeps running and SRv6 VRFs stay unmanaged until restart; see [SRv6 VPN owner exits unexpectedly](#srv6-vpn-owner-exits-unexpectedly) |
| `SRv6 VPN drain incomplete` | ERROR | Withdrawing imports during shutdown failed (`reason`). Receipts stay for recovery |
| `SRv6 VPN drain timed out; SID receipts retained for recovery` | ERROR | The bounded SRv6 drain timed out and the owner was aborted. SID receipts stay for the next start |
| `SRv6 VPN cleanup incomplete` | ERROR | Removing SIDs after sessions closed failed (`reason`). Receipts stay for recovery |
| `SRv6 VPN cleanup timed out; SID receipts retained for recovery` | ERROR | The bounded SRv6 cleanup timed out and the owner was aborted. SID receipts stay for the next start |
| `SRv6 VPN stop did not see the peer sessions close cleanly; SIDs and receipts kept for recovery` | WARN | The planned stop did not see sessions close cleanly. SIDs and receipts stay for the next start |
| `SRv6 VPN-edge settings include changes that require a restart — the pinned fields stay at their running values; live SRv6 edits in the same file still apply` | ERROR | SIGHUP left restart-only fields at their running values (`sections`). Check the [reload matrix](reload-matrix.md#srv6-vpn-edge) before restarting |
| `SRv6 orphan SID receipt cannot be verified; ownership evidence retained` / `SRv6 orphan encap receipt cannot be verified; ownership evidence retained` / `SRv6 orphan encap receipt has no matching kernel row to prove its VRF identity; ownership evidence retained` / `SRv6 orphan encap receipt retained: ownership not proven` | WARN | Orphan SRv6 receipt checks could not prove ownership (`error`, `reason`, `sid`, `table`). The daemon keeps the evidence for recovery; see [SRv6 VPN edge](../how-to/srv6-vpn-edge.md) |
| `SRv6 orphan SID conflicts with a kernel route or address; ownership evidence retained` / `SRv6 orphan encap ownership changed; ownership evidence retained` | WARN | An orphan SRv6 SID or encap row conflicts with kernel state. The daemon keeps the ownership evidence instead of removing the row |
| `EVPN runtime config differs but needs an actor that the daemon starts only for its startup configuration; restart rustbgpd to apply [[evpn_instances]], [[evpn_ip_vrfs]], [[ethernet_segments]], or [evpn_core_isolation] edits. The running EVPN tables stay until then.` | ERROR | SIGHUP could not start the required EVPN component. Restart to apply these edits |
| `kernel rejected the NDA_PROTOCOL ownership stamp twice on an L3 neighbor install` | WARN | Linux accepted only the unstamped write. Stamping stops for this run. A restart cannot adopt those neighbors. [Check ownership](known-issues.md#resolved) before removing any |
| `IMET inject was not applied` | WARN | An EVPN Type 3 inject failed (`vni`, `key`, `error`). Existing IMET state stays |
| `VRF route snapshot failed; retrying` | WARN | Reading a VRF's kernel routes failed (`table`, `error`). The pass retries |
| `failed to prepare the config history directory; check the runtime-state directory owner and mode` | WARN | The config history directory could not be prepared (`path`, `error`). History is best-effort; check ownership and mode |
| `failed to record applied config in the config history; check the runtime-state directory and free space` | WARN | Writing a history row failed (`path`, `error`). The accepted config stays authoritative; check free space |
| `refusing the reload before any runtime change` | ERROR | A reload was refused before any actor changed (`error`); the candidate file is unchanged |
| `refusing reload before changing dynamic authentication` | ERROR | A reload would change dynamic TCP-AO authentication outside the live rotation shapes (`reason`); the reload is refused before changing it |
| `dropping inbound connection: arrived on wrong local address` / `dropping dynamic inbound connection: arrived on wrong local address` | WARN | Compare `expected_local` with `actual_local` and check which address the peer dials |
| `dropping inbound connection on a different port from the learned neighbor` | INFO | The link-local address arrived on a different interface from the one learned. Check the interface, not the TCP port |
| `connection from this host dropped: a local probe, or a local BGP speaker that is not configured` | INFO | Check local health probes and BGP processes if these connections are unexpected |
| `neighbor connected again, closing its older connection without an OPEN` / `collision: the neighbor opened the older connection too or never answered on it, promoting the newer one` | INFO | The new connection replaces an older attempt. If the peer was removed or disabled meanwhile, `peer was removed or disabled while its silent connection was closed, dropping connection` explains why neither survives |
| `a connection from another AS shares the retained identity: closing it` | INFO | The new connection's `peer_asn` differs from the retained peer's AS. Check the neighbor and dynamic range definitions |
| `earlier connections of this peer were logged at debug only` | INFO | The connection flood window ended (`peer`, `suppressed`); `suppressed` counts the quiet connections logged at DEBUG |
| `retained routes were dropped before they were evaluated again, and the peer cannot send them again; resetting the session` | WARN | The peer cannot re-send routes that were dropped before re-evaluation (`peer`); the daemon resets the session to recover its table |
| `discarded undefined RFC 8097 origin validation state; routes kept` | WARN | An UPDATE used a reserved origin-validation state and the peer may not send it (`peer`, `state`, `warning_updates`). The routes are kept |
| `ignoring multicast destination in unicast NLRI` | WARN | A unicast NLRI carried a multicast destination (`peer`, `prefix`, `warning_updates`). The entry is ignored |
| `local next hop; treating affected routes as withdrawn` | WARN | A received route names the local address or local IPv6 next hop (`peer`, `next_hop`). The affected routes are treated as withdrawn |
| `prepared restart: start the daemon again now; the first neighbor removes the kept routes in this many seconds at most` | INFO | A prepared stop completed with `seconds` left before the first neighbor removes kept routes. Start the daemon again now; the sibling message says `the time that neighbors keep the routes is not known` when no bound is available |
| `the prepared restart is not used because no signal stopped the daemon, so every neighbor is sent the ordinary Cease` | WARN | `rbgp shutdown` or another stop without SIGTERM/SIGINT discarded a live preparation. Every neighbor is sent the ordinary Cease |
| `SRv6 import write failed` | WARN | An imported SRv6 route could not be written to `table` (`error`, `table`). The VRF keeps waiting and retries |
| `VPN import feed overrun; walking selected routes` | WARN | The import feed missed changes. The daemon reads the selected routes again to rebuild imports |
| `VPN import read admission timed out; retrying` | WARN | Reading a selected VPN import route did not get admission in time. The read retries |
| `VPN import read reply timed out; still waiting` | WARN | A VPN import read reply has not arrived yet. The daemon keeps waiting |
| `VPN import state changed` | INFO | A VRF's waiting or rejected import reasons changed (`vrf`, `waiting`, `rejected`); `rbgp vrf` shows the same counts |
| `removing an incomplete SRv6 SID receipt` | WARN | An incomplete record cannot have authorized a SID install. The daemon removes the record (`sid`, `table`) |
| `named RTR cache dial failed` | WARN | A host-name RPKI cache could not be resolved or connected on this attempt (`cache`, `error`). The ordinary retry schedule applies |
| `routes from before an earlier import policy change may still be accepted under the old policy; reset the session to apply the installed policy to them` | WARN | A neighbor still owes a refresh for routes received under an older policy (`peer`, `error`). Reset the session if those routes must follow the installed policy now |
| `checked for an owed import policy refresh` | INFO | After a busy session missed a change, look for `checking the kept routes again after a change this session was too busy to take`, `requested an inbound refresh after a change this session was too busy to take` or `nothing to send after a change this session was too busy to take` per family |
| `could not refresh received routes after a change this session was too busy to take` | WARN | Check `peer`, `afi`, `safi` and `error`. Verify whether the session still needs a refresh under the new policy |
| `could not verify missing FIB withdrawals; retaining ownership` | WARN | Checking whether missing FIB rows were already removed failed (`error`). The daemon keeps ownership so it can settle them later |
| `failed to read general FIB delta receipt` / `ignoring unusable general FIB delta receipt` | WARN | Startup cannot safely use the base record alone. It sets the pair aside and starts without adopting those routes. Check kernel rows before cleanup |
| `quarantined ignored general FIB delta receipt` / `failed to quarantine ignored general FIB delta receipt` | WARN | Check `reason`, `path` and `stale_path`. A delta from a different generation cannot override the base |
| `failed to retire general FIB delta receipt` / `failed to invalidate general FIB delta entries for changed tables` | WARN | Check write access and space in the state directory. Do not restore either file alone |
| `ignoring general FIB owned-state with unsupported version or protocol encoding` / `ignoring general FIB owned-state whose payload shape contradicts its declared version` | WARN | A saved general FIB ownership receipt has an unsupported or inconsistent version (`path`, `version`, `latest_version`). Startup discards it and does not adopt those routes |
| `skipping general FIB owned-state routes outside the signature-matched table set` | WARN | A saved receipt holds routes for tables that no longer match the configuration (`path`, `routes`, `table_id`, `metric`, `prefix`). Startup skips those routes |
| `applied general FIB delta receipt` | INFO | Startup combined the saved changes (`entries`, `path`) with the base ownership record |
| `updated general FIB restart withdrawal hold` | INFO | The families still waiting for replay changed (`ipv4`, `ipv6`) |
| `BFD profiles requiring a restart` | ERROR | SIGHUP kept the running definitions. The message lists the profiles and their users. This differs from `BFD profiles in use until this reload`, which calls for a second reload |
| `RPKI caches are configured, but no neighbor's policy matches validation state` | WARN | Validation results are visible but affect neither policy nor ranking. To reject Invalid routes, add separate import denies for RPKI and ASPA |

Later socket or task retries in the same failed-connect episode stay at DEBUG
to avoid one default-visible record per ConnectRetry interval. Every retry still
refreshes the neighbor's `Last Error`; a successful TCP connection re-arms both
records for a later outage.

---

## Debugging a session that won't establish

1. **Check peer state:**
   ```bash
   rbgp neighbor
   ```
   Look at the FSM state. `Active` means we're trying to connect but TCP
   isn't establishing, or, with `passive = true`, that the neighbor has not
   connected yet. `OpenSent`/`OpenConfirm` means OPEN exchange is
   failing.

   `Idle` with a `Reconnect In` row in `rbgp neighbor <addr>` means the
   daemon is waiting out the deferred reconnect that follows an unplanned
   teardown. The wait is also `reconnect_in_seconds` in the JSON output and
   in `NeighborState`. The API field is absent on older daemons, while JSON
   omits it when absent or zero.

   The first retry starts at `connect_retry_time` (default 5 s). Repeated
   NOTIFICATION errors double the wait up to 300 s. Examples include an ASN
   mismatch during OPEN, hold-timer expiry and automated EVPN recovery resets
   on provenance exhaustion. A peer dropping TCP without a NOTIFICATION in
   `OpenConfirm` or `Established` also lengthens the wait, but doesn't count
   toward the inbound hold.

   For a Cease from the peer, check the subcode. For Hard Reset (6/9), use
   the enclosed cause.

   | Received Cease | Next retry and inbound connections |
   |---|---|
   | Administrative Reset (6/4), Other Configuration Change (6/6) | Start over at the base interval. Accept inbound immediately. |
   | Administrative Shutdown (6/2), Peer De-configured (6/3) | Clear prior errors. Double the outbound wait up to 60 s on repeated failures. Accept inbound immediately. |
   | Connection Rejected (6/5) | Double the outbound wait up to 60 s. Keep any prior error count without adding to it. |
   | Collision Resolution (6/7), BFD Down (6/10) | Use the base interval without changing either count. |
   | Prefix limit (6/1), Out of Resources (6/8), unknown or malformed Hard Reset | Count as an error, with the usual 300 s cap. |

   The streak belongs to the primary session. An error on a competing
   connection that never becomes primary does not add to it. From the
   second error in the streak, the daemon closes inbound connections
   during the Idle reconnect wait without sending an OPEN. It increments
   `bgp_inbound_connections_dropped_total{reason="notification_backoff"}`,
   logs the count and remaining wait at a limited rate, and drops a pending
   collision candidate instead of promoting it. An accepted inbound connection
   inherits only the error count, not the outbound-only retries.
   The streak clears after the session stays Established for five minutes, on
   `rbgp neighbor <addr> enable` while the session is in Idle, or on an
   operator administrative reset (`rbgp neighbor <addr> reset`). In `Connect` or `Active`, a refused dial gets two
   1 s retries and then the same doubling curve; a dial that gets no answer
   doubles the interval from `connect_retry_time` on each miss, up to 300 s.
   A dial that times out first (the 30 s connect timeout or the kernel's SYN
   retries) waits for the rest of that interval, so the curve is not cut
   short.
   These dial misses do not advance the reconnect streak. Every retry wait is
   jittered down by up to 25% (RFC 4271 §10), so the reported wait can be
   shorter than the doubled value.
   [`connect_retry_time`](configuration.md#connecting-to-the-neighbor) sets the
   base interval. The doubling, the cap and the jitter are fixed. After a max-prefix
   shutdown, the peer stays down until explicit enable, a configured restart
   attempt or a daemon restart.

2. **Check logs for the peer:**
   ```bash
   journalctl -u rustbgpd | grep "10.0.0.2"
   ```
   Look for NOTIFICATION codes, capability mismatches, or hold timer expiry.

3. **Common causes:**
   - **TCP not reaching:** Firewall, wrong address, peer not listening on 179
   - **Wrong source address (iBGP between loopbacks):** the other router
     refuses or closes the connection because it comes from the address of the
     outgoing interface. Until the session has been up once, `Last Error` names
     that address: `connected from ADDRESS because local_address is not set`. Set `local_address` on the neighbor or group,
     or `listen_addresses` for the whole daemon; `router_id` sets neither.
   - **Bad Peer AS (2/2):** Check `Last Error` in `rbgp neighbor 10.0.0.2`.
     If we **sent** the notification, compare the ASN in the peer's OPEN with
     our `remote_asn`. If we **received** it, ask the peer which ASN it
     expects from us. After a config change, the last `lost` event can
     describe the old session, not the failed OPEN on the new one.
   - **Router ID collision:** Two speakers with the same router ID
   - **Unacceptable Hold Time (2/6):** Check for a proposal of 1 or 2 seconds,
     or one below the receiver's `min_hold_time`. A zero proposal and a
     nonzero proposal normally negotiate zero: neither side sends periodic
     BGP KEEPALIVEs. A configured [minimum](rfc-notes.md#hold-time-floor)
     rejects a peer proposal of zero.
   - **Capability mismatch:** Check address family negotiation in OPEN logs
   - **MD5 mismatch:** Linux silently drops segments with a bad TCP MD5
     signature. The dialer can stay in `Connect` without a BGP NOTIFICATION
     or TCP reset. Run `nstat -az TcpExtTCPMD5Failure TcpExtTCPMD5NotFound`
     on the receiving side before and after a connection attempt, in the
     peer's network namespace; without `nstat`, read `/proc/net/netstat`.
     `TCPMD5Failure` rises for a wrong key, `TCPMD5NotFound` when the sender
     uses no MD5. The counters cover the whole namespace, not one peer.
     Check the configured keys at both ends.
     The `rbgp doctor` MD5 advisory covers static neighbors only. On a dynamic
     range the kernel can reject the SYN before there is a neighbor to report.
   - **TTL security:** Both GTSM speakers must transmit TTL / Hop Limit 255.
     With `ttl_security_hops = N`, rustbgpd accepts packets at or above
     `255 - (N - 1)` (`256 - N`); the knob changes only this receive floor and
     cannot make a peer that transmits an ordinary lower TTL compatible.
     Bounded multihop is supported, with distance-aware GTSM configured on
     both sides. Packets below rustbgpd's receive floor are discarded by the
     kernel before BGP processing and therefore produce no BGP NOTIFICATION.

   There is no separate `ebgp_multihop` mode that disables GTSM. Without
   GTSM, rustbgpd uses the kernel default outbound TTL and does not require an
   eBGP peer to be directly connected. That permits routed peers, but an
   off-subnet address typo is attempted instead of failing an intent check.

   GTSM setup failures are socket-scoped: an active open fails before connect,
   a passive accepted socket is discarded, and an affected listener-family
   socket is rejected. The process fails startup only if no listener family
   remains usable or strict explicit endpoint binding fails; do not interpret
   one family/socket rejection as an unconditional daemon startup failure.

4. **Verify from the remote side:**
   Check FRR/BIRD/peer logs for their view of the session attempt.

---

<a id="support-bundles-and-triage-checks-rbgp-doctor"></a>
## Support bundles with `rbgp doctor`

`rbgp doctor` runs red/green triage checks live (daemon reachable and
healthy, peers stuck outside Established with time-in-state, flap loops,
TCP-AO configuration against the daemon's kernel capability probe, RFC 8212
directional policy presence, daemon `nofile` rlimits, recent panic reports)
plus first-deploy environment probes, and writes one redacted
`rustbgpd-doctor-<ts>.tar.gz`.

Run `rbgp doctor --output ./support.tar.gz` during the incident, before
restarting the daemon or retrying a reload. Use the local Unix socket for
host evidence. Record the UTC time, the affected peer and address family,
and what you expected to see. **Review the archive before sharing it.**
Redaction does not hide routing policy or topology. The archive and the files
in it are created with mode `0600`; `--output` replaces an existing regular
file with a fresh `0600` file, so a reader holding the old file keeps the old
bundle. A symlink is followed and its target is narrowed to `0600` when
regular.

Each lightweight gRPC collection call has a 30-second response deadline,
including response-body transfer, for both TCP and Unix sockets. A timeout
names the RPC and budget, preserves successful evidence, and marks the
affected section incomplete. The effective-config collection has a separate
30-minute-and-30-second allowance; doctor can therefore take longer than
30 seconds overall. No timeout triggers an automatic retry; the one retry
doctor makes is described under `daemon.healthy` below. Native one-shot
CLI reads, including config status and history, use the same 30-second limit
per call or RIB page. `rbgp config effective` uses the effective-config
allowance. Long-running config diff and plan, config mutations and streams,
and live watches keep their existing budgets and lifetimes.

`daemon.healthy` reads `GetHealth` from the running process. It does not
verify the installed package or predict whether the service will restart.
When the daemon answers `UNAVAILABLE`
(a core actor missed the 200 ms probe deadline), doctor waits one second and
asks once more. The miss may be transient, as briefly while a reload settles,
or persistent, from a wedged actor. A healthy second answer is yellow and
names the first miss; a second miss is red. An `UNAVAILABLE` that names a
daemon-gate reason (`DAEMON_SHUTTING_DOWN`, `RUNTIME_CONFIG_RECOVERY_FENCE`)
is red at once without a retry, because it lasts until the daemon exits. Any other
error, including doctor's own 30-second response deadline, is red at once
without a retry, as is a snapshot reporting `healthy=false`.

`fib.kernel_failures` is yellow if any `bgp_fib_kernel_failures_total`
counter is positive. It counts failed or unconfirmed operations since
the daemon started, including failures that have since cleared. Check
`rbgp rib fib`, the kernel table and the daemon logs. For `EPERM` on a
systemd host that programs routes, follow the
[dataplane drop-in instructions](../how-to/deployment.md#kernel-dataplane-opt-in-privilege-drop-in).

`fib.startup` is red if the daemon found at startup that it cannot install any
route in `[[fib_tables]]`, usually because `CAP_NET_ADMIN` is missing. It does
not need a route to find this.

`fib.table.<name>.<family>.lookup_rule` is yellow if no `ip rule` looks up a
table in `[[fib_tables]]`: its routes are installed, but
[traffic does not use them](configuration.md#forward-traffic-through-a-table).
If the daemon cannot read the rules, the check says so and stays green.

`fib.<reason>` is yellow while BGP routes are missing from Linux for a reason
that lasts until you act, for example `fib.route_limit_exceeded` or
`fib.foreign_route_exists`. It names the first such route. Routes that
an allow-list leaves out are not reported.

`fib.next_hop_lookup` is yellow while `bgp_fib_next_hop_lookup_failing` is 1:
routes that use `resolve_via_table` follow the last gateways the daemon could
read. The check goes away with the next complete read.

`peer.<addr>.rfc8212_policy` is the ADR-0112 check. It is green for
`not_required` — the compatibility default, so it never turns an existing
deployment yellow — and for `present`. It is **red** when a direction reports
`missing`, naming import, export, or both: the reserved internal deny is
installed there and no route crosses it. It is yellow against a daemon that
does not expose the status, because "no evidence" is not "no problem". A red
verdict here never affects `/readyz`: missing operator policy is a
configuration state to repair, not a daemon that cannot serve traffic.

Interface-only neighbors
([ADR-0142](../adr/0142-interface-only-unnumbered-neighbors.md)) are checked
by interface:

- `interface_only.<if>.discovery` is red when the interface does not exist
  and yellow while its link is down. While the link is up with no peer
  address learned, it is green for three RA intervals (`ra_interval_secs`),
  counted from the daemon's start or the neighbor's last retained session
  event, and then yellow with hints: the peer may send no Router
  Advertisements (FRR `no bgp ipv6-auto-ra`), FRR without `v6only` may
  prefer an IPv4 /30 or /31 session, and with `router_advertisements = false`
  the peer cannot discover this router unless another router advertises on
  the link. A bound neighbor's session is checked as
  `peer.<learned>%<if>.*`, like any other peer.
- `interface_only.<if>.session` names a max-prefix or session-crash latch
  holding an unbound neighbor down; it stays down until a peer address is
  bound on the link and `rbgp neighbor <if> enable` clears it. It also names
  an operator disable or configured `admin_down` hold of an unbound neighbor,
  which is green. Like a latched peer, the latch is yellow and turns red once
  the last retained event on the interface is more than two minutes old. A
  max-prefix restart countdown is a timed hold instead: yellow with the time
  remaining, however long, unless a session-crash latch also holds the
  neighbor. The `interface_only.<if>.discovery` link-down detail says the
  session starts when the link comes up only when the daemon reports the
  neighbor as enabled; a reported hold, or an older daemon that reports no
  state, leaves that promise out.
- `interface_only.<if>.bmp` is yellow when the neighbor's session reports
  nothing to BMP (`NeighborState.bmp_identity_excluded`), or when its learned address was
  refused with `bmp_identity_conflict` because another BMP-monitored
  neighbor holds it. `interface_only.<if>.admission` is yellow when the
  address was refused with `shared_address_feature`. Either refusal replaces
  the discovery hints: an address was learned.
- `interface_only.<if>.multiple_routers` is yellow when
  `bgp_unnumbered_ra_conflicts_total` shows a second router on the link since
  the daemon started.
- `unnumbered.ra_socket` is yellow when a discovery socket failed to open
  since the daemon started (`bgp_unnumbered_ra_socket_open_failures_total`).

`rpki.invalid_route_policy` and `aspa.invalid_route_policy` are advisory compiled-policy
disposition proofs. Green requires a complete, nonempty response whose aggregate and every
applicable scope are enforced; it does not claim readiness/currentness, traffic, intent,
FIB state, or runtime enforcement. A scope is enforced when no path through its import
chain can accept an invalid route: a loop, a modification or an evaluation error ahead of
the check does not matter, but a term that may accept the route does, such as one for
authorized blackhole routes. ASPA-invalid validation is not applicable to iBGP
scopes, so those scopes report `NOT_APPLICABLE` and do not block green when an eBGP scope
enforces the deny. A response with only not-applicable scopes is yellow and says so,
rather than reporting that every scope denies ASPA-invalid routes. Missing or uncertain
evidence is yellow, including `UNIMPLEMENTED` from an older daemon, and these warnings
retain exit status 0.

Doctor uses retained session transitions to estimate time in state. For a
peer in Connect or Active, the time runs from the first attempt to connect,
not from the last retry. When
the history cannot establish when a peer entered its current state, doctor
reports an unknown duration instead of diagnosing a stuck session by age.
It ignores timestamps that predate the daemon's possible start according
to `GetHealth` uptime. If timestamps run backward in the returned history,
doctor uses none of that window for session ages or recent flap counts.
Administrative events still apply in the order the daemon recorded them.
A clock offset that leaves no such evidence can still distort estimates.

When the daemon reports `max_prefix_latched` with a restart countdown,
including `0ms`, doctor shows a yellow hold-down even if the session read
is stale. Without a reported admin state, doctor checks for a stale read
before using the countdown. An active outbound prefix-limit blocking episode is red as
`peer.<scoped-address>.outbound_prefix_limit.<family>`. The episode can
remain open briefly after withdrawals restore headroom. Check `rbgp neighbor
ADDRESS` again before changing the limit. Merely configured,
unlimited, and nonblocking family rows do not add checks. An open inbound
`max_prefix_action = "block"` episode is yellow as
`peer.<scoped-address>.inbound_prefix_limit.<family>.<stage>`: the session
stays Established while that peer's net-new prefixes are withheld.
Nonblocking inbound bounds add no checks. Link-local identities
retain their `%interface` scope in both check names and details.

`peer.<scoped-address>.inbound_prefix_bound` is yellow for an established
eBGP peer when a negotiated family has no effective inbound prefix bound after
peer-group inheritance. The aggregate `max_prefixes` covers every family.
Otherwise each family in `negotiated_session.families` needs its own bound:
`max_prefixes_ipv4_unicast` or `max_prefixes_received_ipv4_unicast` for IPv4 unicast,
`max_prefixes_ipv6_unicast` or `max_prefixes_received_ipv6_unicast` for IPv6 unicast, and
`max_prefixes_<family>` for the other families that have a per-family key.
For BGP-LS use `max_prefixes_linkstate` and for BGP-LS VPN use
`max_prefixes_linkstate_vpn`. In `block` mode you must leave the aggregate
unset, so use the per-family keys. The detail names
the peer and each unbounded family with the keys that would bound it. A bound
on one family does not satisfy the check for another. Static,
API-added, and accepted dynamic peers are checked. iBGP, route-reflector clients, down sessions, and stale snapshots
are excluded; the check also requires the daemon's global ASN and peer
configuration to be available. It and the EVPN check below skip a daemon older
than 0.79.0 that does not report limits by family. This advisory warning
retains exit status 0.

`peers.high_prefix_limits` is yellow when an inbound prefix limit is more than
ten times the count it is enforced against, so a large route leak could stay
under it. One check covers the daemon: its detail gives the number of such
limits and names the three with the highest ratio. See
[Prefix limits far above real use](#prefix-limits-far-above-real-use) for what
is left out. This advisory warning retains exit status 0.

`peer.<scoped-address>.evpn_prefix_bound` is yellow for an enabled iBGP
neighbor or route-reflector client whose configuration (or negotiated session)
includes `l2vpn_evpn` without an effective inbound EVPN prefix limit
(`max_prefixes_l2vpn_evpn`, direct or inherited from its peer group) or
aggregate `max_prefixes` (which counts EVPN routes alongside other families).
The check inspects neighbor configuration rather than requiring an Established
session with negotiated EVPN, so down or non-EVPN-negotiated peers with EVPN
configured still warn while administratively disabled peers
(`operator_disabled`, `config_admin_down`), eBGP non-clients (covered by
`inbound_prefix_bound`), peers without EVPN, and stale snapshots are excluded.
When setting a limit on a live peer, size it above the peer's current EVPN
route count: under the default `shutdown` action, reaching the limit or
hot-applying a per-family limit below current usage tears down the session.
Under `max_prefix_action = "block"`, set `max_prefixes_l2vpn_evpn` rather than
aggregate `max_prefixes` (config validation rejects combining `"block"` with
aggregate `max_prefixes`). This advisory warning retains exit status 0.

`peer.<scoped-address>.llgr_retention.<family>` is yellow for each family the
RIB holds in the RFC 9494 LLGR phase. The detail names the time until the
LLGR sweep; long retention is a configured outcome, so
the warning retains exit status 0. GR-phase families add no check.

`dynamic_neighbors.retained` lists each idle dynamic neighbor that keeps a
`dynamic_neighbor_limit` slot for graceful restart retention: its address,
accepted range, reason and deadlines. The reason is `its_routes` (rustbgpd
retains the neighbor's routes), `our_routes` (the neighbor, as our helper, may
retain ours) or `both`. Each deadline is shown as Unix seconds and the time
left, measured against the clock of the host running `rbgp`. Detail lists the
first 20 neighbors; the metric lists all of them. The check is green and
informational. At the limit a neighbor kept only for `our_routes` gives way to
a new address, but one whose routes rustbgpd retains does not. The check is
therefore yellow only when `bgp_dynamic_neighbor_slots_headroom` is 0,
`bgp_inbound_connections_dropped_total{reason="dynamic_limit"}` is nonzero, and every listed
neighbor has `its_routes`: the limit is full, no retained neighbor can give way,
and new dynamic peers have been refused since the daemon started. To make
room, raise `global.dynamic_neighbor_limit`, wait for the deadlines, or remove
the range. The check is absent when no neighbor is retained. The warning
retains exit status 0. Deadlines are converted to wall-clock time when the
daemon publishes them, so a later step of the daemon host's clock does not move
them. An `its_routes` deadline that has passed is shown as awaiting re-check,
and the neighbor still counts as unable to give way: the peer manager keeps
its slot until a retention check finds the routes gone, which can take longer
while the RIB does not answer. A passed `our_routes` deadline is not shown.

`peer.<scoped-address>.outbound_resync` and `rib.update_group_recovery` report
outbound resync and update-group recovery fallback; see
[Update-group recovery fallback](#update-group-recovery-fallback).

Doctor parses the effective-config document once and reads probe targets from
its documented key paths. With `global.listen_addresses`, a local check uses
every configured address, including when management uses a Unix socket; it
does not substitute loopback. With the default wildcard listeners, either
IPv4 or IPv6 loopback reaching the listener is sufficient, matching the
daemon's tolerance of an unavailable address family. Over a Unix socket,
doctor probes loopback only if it can verify that the daemon shares the CLI's
network namespace. A socket mounted from a container may cross that boundary.
Management over `localhost` or a loopback IP still probes local TCP endpoints;
a forwarded port can make those results misleading. Only a verified namespace
match lets doctor use the CLI's address list to explain a missing startup bind.

For a remote link-local management address, doctor keeps the interface
zone when probing the BGP listener. If `listen_port = 0` assigns different
ports to the two wildcard listeners, an IPv6 literal selects the IPv6
port. For a hostname, doctor reports the ambiguity and skips that probe.

From a remote CLI, listener connections are reachability observations; a
failure cannot distinguish a failed bind from routing or filtering. Explicit
daemon loopback addresses cannot be checked remotely. Run doctor on the
daemon host to verify these binds, including for `--pre-upgrade` diagnostics.
The `state_dir.*`, `config_dir.*` checks and the `crashes.recent` sweep read the daemon host's
disk, so a remote CLI skips them: human output prints one `skip` line, and the
JSON report and bundle manifest record `sections.crashes` as `skipped: remote
daemon`. Run doctor on the daemon host for those checks. For a verified
Unix-socket daemon, a relative `runtime_state_dir` resolves against the
daemon's working directory. A daemon under another root directory, such as a
container, gets the same `skip` treatment with "run doctor inside the daemon's
mount namespace"; doctor does not read through `/proc/<pid>/root` for these
checks.

A local panic report fails doctor (exit 2) even if doctor cannot read it or
it exceeds the bundle size limit. If doctor cannot inspect the crash directory
and detects no reports, it warns (exit 0 if nothing else fails). See
`sections.crashes` in the bundle manifest for the inventory result.

A peer held down after repeated session crashes fails doctor once a matching
hold is at least two minutes old. The hold can predate the replacement
session. A max-prefix hold with no armed restart counts from the session loss
that it caused. Without reliable timing evidence, doctor warns instead.

On Linux, local process limits and config freshness belong only to the peer
identified by the connected Unix-domain socket. Doctor checks the process start
time before using `/proc` evidence and refreshes identity on reconnect. Config
paths and freshness markers are read through that process's filesystem view. Other
`rustbgpd` instances on the host do not contribute these checks or limits files.
TCP connections and unavailable local identity leave process limits unavailable.
`daemon.rlimit.nofile.<pid>` fails when the soft limit is below 4,096.
A pass does not guarantee room for all peer sockets, reconnects and other
open files. See [deployment](../how-to/deployment.md) for service settings.

If doctor can read the local daemon's file table and finds no free slot
below the soft limit, `daemon.open_files.<pid>` fails. A Unix socket can
connect before the daemon accepts it. In this case doctor gives
`CheckLiveness` two seconds to reply. If the probe times out, doctor skips
the remaining RPCs and writes a bundle with local evidence. Free some
connections and run doctor again. Existing sessions can keep running
while the listeners back off and retry.

When effective config cannot be read, doctor uses the verified local peer's
config path; an unreachable Unix socket can still use the packaged default file
as local first-deploy input. TCP does not fall back to a CLI-host config file.

First-deploy checks (network probes are bounded to a 2s timeout; all are read-only):

| Check | What it probes | Red/yellow advice |
|-------|----------------|-------------------|
| `bgp.listener` | Daemon up: compare configured endpoints with the startup binds in `GetGlobal`, then probe TCP. In a verified shared network namespace, skip missing loopback addresses for wildcard listeners. The daemon counts the probe as a dropped unconfigured connection and logs it as a connection from this host, at info level and throttled. Older daemons report no binds: a successful connection only proves that something answers. Daemon down: test-bind each `[global].listen_addresses` entry on the listen port, or both `0.0.0.0` and `[::]` by default, then release the sockets | With the defaults, one working family is enough if the host lacks the other. A busy port, even on both families, or an unexplained missing startup bind on one family is yellow. No family usable for another reason is red. A missing explicit bind or failed local explicit-address probe is red. If the address was bound at startup, check the current listener, firewall and [kernel limits](../how-to/size-a-host.md#plan-for-simultaneous-connections-on-linux). Remote CLI reachability failures are yellow. On a test-bind, an unassigned explicit address is red, a busy explicit address is yellow, and ports below 1024 need `CAP_NET_BIND_SERVICE` |
| `rpki.vrp_table` | With configured caches and a reachable daemon, requires a nonzero complete IPv4 + IPv6 `bgp_rpki_vrps` snapshot and retained accepted complete End-of-Data readiness for every configured cache | yellow when the merged table is zero/missing/malformed/unavailable or a configured cache is not ready/missing from the readiness snapshot; this is retained readiness, not current RTR connectivity |
| `rpki.cache.<addr>.session` | With configured caches and a reachable daemon, the daemon's `ListCaches` row for each `[rpki] cache_servers` entry, matched by configured address (`<addr>`) | yellow when the RTR session is down (the detail says whether a contribution is still retained and its age, plus the row's `last_error` when present), when the cache has no inventory row, or when `ListCaches` fails, for example because the token cannot read RPKI cache state |
| `rpki.cache.<addr>.record_drop` | Per-cache loss warning from `bgp_rpki_cache_record_drop`, keyed by configured address | yellow while the count remains more than 2% below its pre-drop value |
| `rpki.cache.<addr>.record_disagreement` | Sum of `bgp_rpki_cache_records` across all three kinds per configured cache | yellow for a cache more than 10% below the largest retained total |
| `rpki.cache.<addr>.reachable_from_cli` | TCP connect from the `rbgp` process to each `[rpki] cache_servers` entry; host names are resolved by the `rbgp` process | yellow on failure because this is CLI-network-vantage evidence, not daemon-side connectivity; use `rpki.cache.<addr>.session` and `rpki.vrp_table` for the daemon's state |
| `evpn.es.<interface>.auto_esi` | With a reachable daemon, the `evpn_es_auto_esi_state` series at 1 for each `esi = "auto-lacp"` segment in the effective config | yellow when the segment is not ready, no readiness is reported yet, or the metrics snapshot is unavailable. With `reconverge_failed`, the previous ESI binding and its routes may still be active until a retry succeeds. For any other not-ready reason, such as `no_partner` or `down`, the segment originates nothing and is absent from `rbgp evpn es list` |
| `evpn.es.<interface>.core_isolation` | With `[evpn_core_isolation] enabled = true`, the `evpn_es_core_isolation_state` series at 1 for each bound segment in the effective config | yellow for `isolated`, `backstop_released`, `suppressed_no_peer` or `overridden`, when no state is reported yet, or when the metrics snapshot is unavailable; red for `action_failed`, `ownership_ambiguous` or `uplink_overlap`. Doctor reports `action_failed` and `ownership_ambiguous` even after you disable the table or remove the binding because a failed release can leave a link down. For `ownership_ambiguous`, doctor prints `rustbgpd --release-core-isolation --runtime-state-dir DIR` with the instance's directory. If it cannot read the effective config, it asks you to check the instance's `runtime_state_dir` instead. |
| `evpn.core_isolation.uplinks` | With `uplinks` configured, `evpn_core_isolated{signal="uplinks"}` at 1 while `signal="sessions"` reads 0 | yellow: every configured uplink lacks carrier while EVPN sessions are up, which points to a wrong `uplinks` list |
| `bmp.collector.<addr>.reachable_from_cli` | TCP connect from the `rbgp` process to each `[bmp] collectors` entry | yellow on failure because the daemon may have a different network vantage; inspect rustbgpd and collector logs for actual export state |
| `bmp.switch_pending` | With a reachable daemon whose metrics include `bmp_switch_pending`, whether an accepted live BMP collector change is still being applied | yellow while 1: the configuration was accepted and BGP continues, but collectors may still use earlier settings; wait for the gauge to clear before assuming the new configuration is live. Omitted on a daemon that predates the gauge; green at 0 |
| `mrt.retention` | Whether `[mrt]` lacks `max_files` in the effective config or local fallback described above, not the `--pre-upgrade` candidate | yellow: every periodic and on-demand dump is kept until removed externally; set `[mrt] max_files` (restart-required) or place `output_dir` on its own filesystem. This warning alone leaves exit status 0. |
| `gnmi_dialout.<name>.reachable_from_cli` | TCP connect from the `rbgp` process to each `[gnmi_dialout] targets` entry | yellow on failure because the daemon may have a different network vantage; inspect `gnmi_dialout_connected` and daemon logs for actual dial-out state |
| `state_dir.writable` / `state_dir.disk` | Local daemon only: `runtime_state_dir` against the daemon's startup rule (a directory, not a symlink, owned by the daemon user and not writable by group or others), owner read, write and search permission for a non-root daemon user, the same ancestor rule as the daemon (every existing parent must be owned by root or the daemon user and not writable by others, or by a group other than the daemon's, without the sticky bit; a group-writable parent is only yellow when the daemon's group is unknown), and free space (yellow < 1 GiB, red < 100 MiB). The daemon user is the verified Unix-socket peer's effective user; without one, doctor judges for the invoking user and says so. A trailing `/` or `/.` does not let a symlink through. Doctor checks the host's view of the path; systemd sandboxing such as `ProtectSystem=` and `ReadWritePaths=` can give the daemon a different view | yellow only when nothing exists at the path yet; red when the daemon refuses what is there (including a regular file or a dangling symlink), the path ends in `..`, the owner lacks read, write or search permission, or the directory is on a read-only filesystem; yellow when only the owner differs and no verified daemon shows who will run it. The commit-confirm journal and crash reports write there |
| `config_dir.writable` | Local daemon only, over its Unix socket: whether the daemon's user can write the directory of the config file (a symlink counts where it points), which every change by command needs, and whether that directory belongs to it and is not group- or world-writable, which `rbgp config apply --confirm-id` needs. Only the owner and mode bits are read, not ACLs | yellow, with a `chmod` command for the daemon's own directory and a `chown` command only for one named after the daemon; green with a note when it is mounted read-only for the daemon, because changing only the file is supported |
| `config_dir.disk` | Local daemon only when the config file's folder is on a different filesystem from `runtime_state_dir`: free space where the config file is stored (a symlink counts where it points), with the same yellow (< 1 GiB) and red (< 100 MiB) thresholds. Omitted when both folders share one filesystem, so `state_dir.disk` is the one free-space line for that filesystem | same free-space advice as `state_dir.disk`; saved config changes (config apply and persisted mutations) are written here |
| `credentials.<listener>.<field>`, `credentials.gnmi_dialout.targets[i].<field>` | For a Unix-socket daemon address, each configured gRPC `token_file`, `tls_cert_file`, `tls_key_file`, `tls_client_ca_file` and `tls_client_crl_file`, and each gNMI dial-out target's `tls_ca_file`, `tls_cert_file` and `tls_key_file`, judged by the daemon's [credential file rules](configuration.md#grpc-credential-file-permissions). A verified local daemon supplies its mount namespace and effective user and group; without one, only the mode is judged | red: the daemon refuses the file (not a regular file, larger than 4 MiB, or world-writable); yellow: a token or key readable beyond the daemon, or a file doctor could not inspect |
| `host.run_context` | systemd / container / unknown from pid-1 facts | tailors remediation lines (e.g. `LimitNOFILE=` vs container ulimits) |
| `daemon.config_freshness.<pid>` | whether the config file's mtime differs, at full filesystem resolution, from the daemon's last config-file marker (the mtime of the file the daemon last read or wrote); a whole-second marker from an older daemon, or process start when there is no marker, is compared by later second | yellow means on-disk changes may be pending; green does not prove effective runtime agreement, and two saves within one filesystem timestamp tick cannot be told apart |

Doctor takes probe targets from the effective config when available. With
an unreachable Unix socket, the fallback file is `/etc/rustbgpd/config.toml`.
Doctor also uses the local fallback for state-directory, config-disk and
credential checks, but never copies that file into the bundle.

### What doctor can and cannot see

Read `checks[]` in `rbgp -j doctor` or the format 2 bundle manifest.
Look up checks by `name`, not position. An `ok` line marked `history:`
reports an event, not a current outage. Compare successive readings or
the increase over the incident window. A restart can clear counters.
A yellow check does not make doctor exit 2.

| Check | Evidence and next step |
|---|---|
| `config.transaction` | Plain doctor warns while a change applies or awaits confirmation, on a failed rollback or ambiguous outcome, and when the last automatic rollback's deadline was within the last hour by the CLI clock. Run `rbgp config status`. A deadline is not proof of rollback. Verify the change before confirming it. `--pre-upgrade` uses the stricter `upgrade.transaction` check instead. |
| `config_history.writable`, `config_history.disk` | Over a verified local socket, check the existing `config-history` directory. Wrong owner, a non-directory, a read-only mount or exhausted space or inodes are red. A mode without owner read, such as `0300`, is red unless the daemon runs as root: the daemon can neither record changes nor correct the mode, so run `chmod 0700` on the directory. Any other mode than `0700` is yellow: the next write can correct it. `state_dir.disk` covers shared disk space. Inspect both mounts, including `df -i`. An apply can succeed even if history recording fails. |
| `config_history.current` | Compare `rbgp config history` with the accepted file's mtime from the local last-persist marker. An empty history or unreadable newest row is yellow. An older row alone is informational: identical loads can reuse a row. Check the daemon log for `failed to record applied config in the config history` before relying on rollback. |
| `policy.rpol_files[i]`, `policy.datasets.<name>` | On the daemon host, a missing or nonregular input is yellow. A file mtime more than a day either side of the full policy load or that dataset's last swap is informational. Only top-level files in the effective config with load timestamps are checked. |
| `daemon.clock` | A policy load timestamp more than five minutes ahead of the CLI clock is yellow. Compare `date -u` and the time service's offset on both machines. This cannot detect two clocks that agree but are wrong. |
| `rpki.cache.<addr>.near_expiry` | Yellow above 75% of the reported expire interval, even if TCP stays up. Check `rbgp rpki caches` and the validator's refresh logs. The interval can be from a newer transaction during resync. |
| `dynamic_neighbors.limit` | No slots free and at least one refusal since startup, without a retained idle neighbor. Check `rbgp dynamic-neighbor list` and look for the rejected address in the daemon log. With retained neighbors see `dynamic_neighbors.retained`. |
| `peer.<addr>.malformed.<disposition>` | Historical malformed UPDATEs. Check `bgp_update_malformed_causes_total` for the attribute and reason. Removing a peer can remove its counters. |
| `daemon.log_loss` | Lines lost since startup. Check free space at the destination and verify the reader drains output. Reconcile a known record at the remote sink: the count does not identify lost audit events or verify delivery. |
| `daemon.grpc.rpc.<result>`, `daemon.grpc.tls.<reason>` | Historical authentication and authorization refusals, selected write failures and failed TLS handshakes by reason. Compare caller errors and `grpc_authz` logs. A failed handshake precedes the RPC audit. |
| `injection.lease_expired.<owner>` | Expiries without a listed live replacement. A failed lease listing leaves the replacement unknown. `_other` combines owners. A live lease for the owner named `_other` clears only `literal:_other`. An expired lease can be empty. Compare the controller's intended keys with `ListInjectionLeases` and `ListLeasedKeys` for the current generation. |
| `peer.<addr>.flowspec_not_negotiated.<family>` | Yellow when an Established session did not negotiate a configured global FlowSpec family. Compare `rbgp neighbor ADDRESS` with the remote configuration. |
| `peer.<addr>.flowspec_export_policy.<family>` | Informational: export policy withheld sampled local rules. Selective export can be intentional. A lower advertised count triggers a sample of up to 100 selected global rules and one batch page of up to 1,000 dispositions for local keys. Only `withheld` with `export_policy` counts. No rule contents go in the report. |
| `reflection.non_clients` | With an explicit cluster ID and iBGP neighbors but no clients, check the yellow advisory against your inventory. With clients, two or more non-clients get an informational line listing up to ten. Check the role at both ends of an expected reflection path. |

If a route or service still looks wrong, check it from the affected system:

- **Scrape failed:** run `rbgp health` on the daemon host. From the scraper,
  run `curl -fsS --max-time 5 http://192.0.2.1:9179/metrics` with the actual
  target. A successful metrics RPC does not test the scrape path.
- **Policy did not change:** check the timer, the last job exit status and
  [render and activation receipts](../cookbook/ixp-manager-route-server.md#watch),
  including no-op activations. A stopped job and a refused render can leave
  the same files in place. For a rejected reload, use `rbgp config last-reload`
  and the daemon log for the file and line.
- **Renewal failed:** run `rbgp health` from the affected client with its
  usual HTTPS address, `--tls-ca`, `--tls-cert`, `--tls-key` and server name.
  Check the client's leaf dates with `openssl x509 -in client.pem -noout -dates`.
  The server's `tls_client_ca_file` authenticates clients. It need not sign
  the server certificate. Verify the server chain against the client's intended
  CA, not a replacement bundle supplied by an unverified server.
- **Mitigation missing:** compare the intended keys and actions with
  `rbgp flowspec advertised 192.0.2.11` and the router itself. For a complete
  check, page through the export dispositions for all intended keys. Equal
  counts, an empty sample and local commit do not prove installation.
- **Reflection or forwarding failed:** run
  `rbgp rib --prefix 203.0.113.0/24 advertised 10.0.0.12 --explain` on
  each reflector. `rr_non_client_to_non_client` identifies the role gate.
  Check next-hop resolution in the client's routing table and send a
  [traffic probe from that client](../cookbook/route-reflector.md#prepare-for-the-failure-of-an-exit).

<a id="pre-upgrade-checks"></a>
### Pre-upgrade checks (`--pre-upgrade CONFIG`)

`rbgp doctor --pre-upgrade CONFIG` adds three read-only checks against
`CONFIG`, the file the upgraded daemon will boot, under the same 0/1/2 exit
contract. Green means the separate samples passed, not that they all held
at once. Missing evidence for any of these three checks is red. Other
checks can warn instead. If doctor cannot inspect a credential file, verify
its permissions and test the authenticated connection before stopping.
Doctor takes no maintenance lock.
Doctor checks TOML syntax and RFC 8212 posture, not the target release's
full configuration schema. Run that release's `rustbgpd --check --strict CONFIG`
before stopping the current daemon.

Run the target release's `rustbgpd --check --strict CONFIG` before stopping.
Doctor reads TOML for the RFC 8212 settings. It can report a match even if
the target rejects a neighbor field or a port outside the valid range.
Conversely, an ordinary doctor failure, such as a peer stuck down after a
prefix-limit breach, makes `pre_upgrade.ok` false even when all three
`upgrade.*` checks pass.

| Check | Evidence | Red when |
|-------|----------|----------|
| `upgrade.transaction` | `GetConfigTransactionStatus`, the same RPC as `rbgp config status` | A confirmed transaction is applying (wait and recheck), awaiting confirmation (`rbgp config confirm <id>` or `rbgp config abort <id>` before the deadline), overdue (wait for rollback), rollback-failed (follow the daemon's advice or check `rbgp config status` if it gives none), or ambiguous (restart to boot-revert); the RPC is denied, unimplemented, or fails. The detail quotes the daemon's status text, which names the coordinator wait after ten minutes overdue. Green only for an empty "none" record or a terminal `confirmed` / `aborted` / `auto_reverted` outcome |
| `upgrade.settlement` | `bgp_runtime_config_settlement_active` from the metrics doctor already collects; the daemon emits it only while an owner is live or recovery-fenced | any series is `1` (wait for the transaction, neighbor or FIB change, or SIGHUP reload to settle; a `fence_reason` other than `none` means an exit-70 restart is coming); the metrics RPC failed, or a `bgp_runtime_config_settlement_active` line cannot be parsed ("malformed settlement metric") |
| `upgrade.posture` | `CONFIG` and the daemon's effective config, both resolved with the `config_epoch` omitted-versus-explicit rules | the effective epoch/posture pair differs (restarting on the file changes RFC 8212 behavior: keep it only with explicit policy on every eBGP direction, or restore the live tuple after the stop: `pin-legacy` writes `(1, false)`, `prepare-secure` writes `(2, true)`; other tuples require setting `config_epoch` and `[global] ebgp_requires_policy` explicitly. Repeat candidate `--check --strict` after any rewrite); doctor cannot read `CONFIG`, parse its TOML or resolve its posture; the effective config is unavailable |

In `--json`, the `pre_upgrade` object includes `candidate_config`, `ok`,
`observation_started_at_unix_seconds` and `observed_at_unix_seconds`. The
timestamps bound the checks that contribute to `ok`, including local
freshness and crash checks. The bundle manifest reports that window in
`sections.pre_upgrade`. The end time is not a second check of the
transaction status.

```
rustbgpd-doctor-<ts>/
├── manifest.json            # versions, redaction note, per-section collected/partial/unavailable/skipped/detected status, check results
├── config/effective.toml    # GetEffectiveConfig dump (resolved defaults, selected empty lists omitted, secrets <redacted>; 384 MiB max)
├── config/last-reload.json  # latest completed SIGHUP, if any: timing, counts and optional policy error coordinates
├── peers/bfd.json           # BFD state/diagnostic/strict, peer interface and multihop mode, plus remote-AdminDown bool or null when unknown
├── peers/dynamic-neighbors.json # configured acceptance ranges; descriptions scrubbed client-side
├── peers/neighbors.json     # per-peer state, counters, flap/slow-peer status
├── peers/events.json        # recent session + policy events (free text scrubbed)
├── peers/selection-deferral.json # sample of peers holding up restart convergence, when observed
├── logs/tail-1000.jsonl     # only with --log-file; see below
├── crashes/panic-*.toml     # panic reports swept from <runtime_state_dir>/crash/
└── system/                  # environment.json, health.json, global.json, metrics.prom, daemon rlimits, optional local.json
```

Use `manifest.json` to find the files collected. These optional format 2
files supplement the checks without changing the exit code:

- `config/last-reload.json`: compare the start and finish times (Unix
  milliseconds) with `peers/events.json`. Applied and unapplied totals count
  operations, not peers. One operation can replace a whole group. For a
  rejected `.rpol` file, `first_rpol_diagnostic` gives the first recognized
  compiler code, line and column. A null value does not rule out a load
  error. Run `rbgp config last-reload` locally for the path and message.
- `peers/selection-deferral.json`: up to 32 active peer/family waits from
  the neighbor inventory, with `truncated` set if more matched. Look for
  `awaiting_session`, `awaiting_eor` (End-of-RIB) or `awaiting_refresh`.
  A peer waiting for an update need not be the peer blocking selection.
  Check `sections.peers` before drawing conclusions from missing evidence.
- `system/local.json`: on Linux, when doctor can verify the Unix socket
  peer and read its `/proc/<pid>/net/netstat`, compare `TCPMD5Failure`,
  `TCPMD5NotFound`, `TCPMD5Unexpected` and `TCPMinTTLDrop` with the session
  checks. These are **network namespace totals**, not counts for this
  process, peer or incident. Missing counters are unknown. Compare two
  samples across a connection attempt in that namespace, and check both
  ends before changing authentication or TTL security.

These `manifest.json` fields are present even when the daemon is unreachable:

| Field | Meaning |
|---|---|
| `generated_at_unix_seconds` | Start of doctor collection on the CLI host, after the connection attempt, in whole seconds since the Unix epoch. A clock before the epoch yields `0`. This is not the time the archive was written. |
| `cli_version` | Package version compiled into the `rbgp` binary that wrote the bundle, independent of `daemon_version`. |
| `daemon_address` | Target supplied by `--addr` or `RUSTBGPD_ADDR`, or the CLI default `unix:///var/lib/rustbgpd/grpc.sock`; not evidence that the target answered. |
| `token_file_configured` | `true` if `--token-file` or `RUSTBGPD_TOKEN_FILE` supplied a path, `false` otherwise. Does not establish that the file was readable or the token accepted. |
`session_events` and `policy_events` are reported independently in the
manifest. A failed history RPC marks only its source `partial`; the bundle
keeps the successful peer, BFD, and other event-history evidence.
Dynamic-neighbor range inventory is likewise independent evidence. With no
active neighbor sessions, doctor distinguishes zero configured ranges from
configured ranges waiting for a future inbound connection. Zero-and-zero keeps
the existing yellow first-deploy warning; dormant configured ranges are
inventory evidence, not a health failure. Once any neighbor session is active,
no check mentions a range that nobody uses; compare
`peers/dynamic-neighbors.json` with `rbgp neighbor`. A range waits for inbound
TCP.
If the member also waits in passive mode, neither side starts the session.
If `ListDynamicNeighbors` fails, the
manifest records the inventory as `unavailable` and the check stays yellow
instead of fabricating a zero-range result.

A failed collection RPC is also a check, `collect.<source>`, naming the RPC and
the evidence the report lacks. `collect.global` (`GetGlobal`) and
`collect.neighbors` (`ListNeighbors`) are red: without them doctor cannot judge
the daemon's global state or its peers. `collect.metrics`,
`collect.effective_config`, `collect.bfd`, `collect.dynamic_neighbors`,
`collect.session_events`, `collect.policy_events`, `collect.transaction`,
`collect.config_history` and `collect.flowspec_export` are yellow. The successful
checks and the bundle are kept either way, and the JSON `ok` field agrees with
the exit code.

Exit codes: `0` no checks red (green and yellow warnings may be present), `1`
error (no bundle written, or its report could not be printed), `2` bundle
written but one or more checks are red, including a failed `GetGlobal` or
`ListNeighbors`. A down-daemon run produces a
bundle (system facts + crash reports) and the manifest records which
sections are missing.

Without `--output` the bundle is written to the first writable of: the
working directory, `runtime_state_dir`, the temp directory — so the
container image, whose working directory is not writable by its nonroot
user, still produces one. The final path is printed on the last line
(`bundle` in `--json`), unless `--pre-upgrade` is given, whose two-line summary
follows the path line. If the default name is taken, doctor tries `-1`,
`-2`, and so on before `.tar.gz`. If a directory fills up while writing the
bundle, it tries the next directory. `--output <FILE>` uses only that exact
path and overwrites an existing file.

For live inspection, `rbgp neighbor <address>` reports the effective protected
transport and an explicit TCP-AO health state. Direct dynamic-prefix sessions
derive TCP-AO identity from their validated accepted socket rather than a
per-neighbor key configuration. `unavailable` means TCP-AO protection is
expected but no socket inspection snapshot is available (the peer may be
disconnected, connecting, or socket inspection may have failed).
Persistent disagreement between `TCP_AO_INFO` and `TCP_AO_GET_KEYS` is also
`unavailable`: rustbgpd clears the whole snapshot instead of publishing an
inconsistent degraded value. `healthy` means the published live snapshot has
valid current/RNext keys mapped to a nonempty, internally consistent live MKT
inventory, neither active key is deprecated, and there are no authentication
error counters; `degraded` means a key-validity flag is missing, an active key
is deprecated, or at least one cumulative socket-lifetime error counter is
non-zero. When socket inspection succeeds, connected sessions
also show current/RNext KeyIDs,
packet verification counters, and redacted per-key peer/prefix, directional
IDs, algorithm, selection flags, rollover metadata, and counters. Key bytes,
lengths, hashes, and fingerprints are never returned. `TCP_AO_GET_KEYS` does
copy raw key bytes into a private temporary buffer; rustbgpd compares accepted
sockets against the complete configured keyring without logging the bytes and
zeroizes every temporary on success, error, retry, and unwind.
Longer-lived TCP-AO keys and TCP-MD5 passwords owned by the internal API,
peer-manager, and transport runtime are also redacted and each clone zeroizes
its allocation when replaced or dropped. The temporary Linux `tcp_md5sig`
record scrubs its key buffer and length after `setsockopt`. Parsed TOML,
configuration snapshots, protobuf messages, compiler-created copies, and
kernel-owned keys retain their own lifetimes and are not covered by that
guarantee.

The same neighbor view reports TCP-AO rotation `desired`, `applied`, and
`phase` values. `idle` means the peer has acknowledged the desired immutable
inventory; `add_only` is an in-progress successor install; and
`add_only_failed` includes a secret-free actionable error. `selecting` means an
installed successor is being assigned as local RNext; `awaiting_peer` means the
one-shot observation did not yet see the peer use that successor; and
`selection_failed` is a hard inventory/counter/commit failure. `deleting`
means an exact deprecated/unselected-MKT deletion generation is moving from the
listener through queued accepted children and every protected primary/pending
session; `delete_failed` retains that immutable generation and its secret-free
error. An identical SIGHUP retry is safe before mutation, after successful
exact-prior restoration, or when the listener already reached desired. Failed
restoration leaves a non-resumable intermediate inventory: a retry must first
re-prove the exact prior inventory or it is rejected before mutation, and a
daemon restart is required if the inventory remains partial or unprovable.
While awaiting,
`desired=N` and `applied=N-1`; a later SIGHUP must present the identical full
desired config and retries that same N. Selection never sets Linux Current,
or commits predecessor deprecation before every affected session shows a
generation-relative increase in the successor's verified-packet counter.
A change in that key's failed-verification count since selection began fails
the attempt. On a replacement socket opened with the pending selection,
the check includes the handshake and traffic before the next SIGHUP.
A session can finish rotation and still report `degraded`:
socket-wide counters include earlier failures and packets with missing or
unknown key IDs, which do not identify a failure of the successor.
Deletion removes only deprecated MKTs that are neither Current nor RNext and
preserves owner identity, survivor order, key definitions, and the selected
MKT. If listener mutation may have started, affected protected passive accepts
can reject until the same generation is retried or the daemon restarts. If any
changed session may have mutated, the complete changed cohort is discarded; an
incomplete reset aborts every affected session task. A child queued before a
successful listener deletion is repaired only when it exactly matches the
complete immediately previous owner-union inventory. Partial inventories and
older queued generations remain rejected.

The optional per-key `vrf_ifindex` is Linux's VRF L3-master key selector, not
an IPv6 link-local interface scope. rustbgpd currently installs VRF-unbound
TCP-AO MKTs (`TCP_AO_KEYF_IFINDEX` clear), so Linux may match them in any L3
master. Scoped link-local routing remains attached to the TCP socket. The
listener keys MKTs by peer address, so configuration refuses TCP-AO (and TCP
MD5) on a neighbor that shares its link-local address with another.

Counters and the key inventory are refreshed from the socket for each query;
inspect `last_error` for setup or connect failures.

What is never collected: the raw daemon config file (the config section is
the daemon's own secret-redacted effective dump — the same document as
`rbgp config effective`) and bearer-token material. Metrics, event free
text, peer descriptions, crash reports, and log lines are additionally
scrubbed for password/secret/token/bearer lines client-side.

Logs: the daemon logs to stdout (journald under systemd), as JSON or text
per `log_format`, so no log file is collected by default — the manifest
records that instead. If stdout is redirected to a file, pass it explicitly:

```bash
rbgp doctor --log-file /var/log/rustbgpd.jsonl
```

`rbgp doctor` collects up to 1,000 lines from the last 4 MiB of the file.
If the byte limit cuts the tail short, the manifest's `logs` section
reports how many lines fit.

Crash reports: a daemon panic writes a small TOML report (panic message,
source location, thread, version — never environment variables or argv)
to `<runtime_state_dir>/crash/panic-<ts>-<pid>-<n>.toml`. Each write keeps
that report and up to nine others with the highest filenames, even if the
clock went backward. A panic at the same source location as the report the daemon
wrote last writes no new report, so a recovered panic that repeats (an RTR
client restarting on every retry) cannot push older reports out; it is still
logged and counted every time. Each report is written to a temporary file and renamed into
place, so a report is either complete or absent. `rbgp doctor` checks the
10 newest reports and copies those no larger than 64 KiB into `crashes/`.
A report in a bug ticket usually pinpoints the crash without a core dump.

For a public issue, share reviewed excerpts from `manifest.json` and the
relevant files. `tar -tzf support.tar.gz` lists the members. The effective
configuration can include policy names, community values and prefix sets.
Check peer addresses, ASNs, owner labels, paths, events, panic messages
and optional logs for confidential text. Keyword scrubbing cannot recognize
arbitrary secrets. Keep the archive private if you cannot share all of it.

Doctor does not dump the route table. For a missing or changed unicast route,
compare `rbgp rib --prefix PREFIX --explain` with
`rbgp rib --prefix PREFIX advertised PEER --explain` and the receiving
router's view. Share the relevant decision and expected attributes after
redaction. For a reload, include the smallest relevant before/after edit.
For a stopped daemon, include the service manager's exit reason.

---

## Common operational tasks

### Check session status

`rbgp --json neighbor` reports each neighbor's uptime in seconds
(`uptime_seconds`). For the last reset reason, read the
[session event history](../cookbook/peer-flap-triage.md#2-read-the-session-event-history).

<!-- rbgp-cli-conformance -->
```bash
rbgp neighbor          # summary table (alias: rbgp summary)
rbgp neighbor --wide   # adds Source, MsgRcvd, MsgSent, Flaps, RRC, Slow, PfxRcd
rbgp summary --state not-established   # or --peer-group NAME
```

`--wide` adds a `Source` column before the classic vendor summary columns.
Static peers say `static`; dynamic peers name the canonical accepted prefix and
peer group captured at connection time, never a guess from the current
matcher. The remaining columns are total messages received/sent (all
types), flap count, an RR-client marker, and `PfxRcd`, which shows the received
prefix count when Established and `-` otherwise. Its
`Slow` column marks a slow-but-established peer with `!`. Long descriptions are
cut to 32 columns in the table; JSON keeps the full text. `--state` and
`--peer-group` filter the list before either output form. Display-only: JSON is
unaffected by `--wide` and may omit optional false healthy-state fields.
The same captured value appears as `Peer Source` in
`rbgp neighbor <address>` and as `Source` in the TUI peer detail.

Before treating flat message counters as a stalled session, check
`Negotiated Hold Time` in `rbgp neighbor <address>`. At zero, a quiet
session can stay Established without exchanging BGP messages.

A stale row, whose session did not answer in time or has just ended, still
reports the neighbor's lifetime flap, UPDATE, NOTIFICATION, OTC and policy
counters, including total messages received and sent. These totals do not
prove the session is still running. A retention-only row has no live session.

Neighbor detail includes an Effective Posture block for the resolved running
NEXT_HOP ownership, RFC 1997 interpretation, RFC 8097 Origin Validation State
acceptance, route-server control-community handling, and ORR vantage. This is
the quickest inheritance audit for both
static and accepted dynamic peers. During a rolling CLI upgrade,
`unknown (not exposed by daemon)` means the server predates this nested state;
it must not be interpreted as an explicitly disabled posture. JSON preserves
the distinction by omitting `effective_posture`. A retention-only row has no
configuration to resolve, so it shows
`none (retention-only row: no configuration)` instead.

`rbgp neighbor <address>` reports actor-authoritative negotiation state only
for the current Established session: negotiated hold time, remote router ID,
four-octet-AS result, mutual families, and usable peer Graceful Restart family
coverage. When GR coverage is usable it also shows the peer-advertised Restart
Time and the effective initial disconnected retention after
`gr_peer_restart_time_max`; the effective value is absent when the local GR
helper is disabled. It does not substitute configured families or timers.
The text output calls this direction `GR When Peer Restarts`: whether rustbgpd
keeps the peer's routes. `rbgp prepare-restart` lists the other one, whether the
peer keeps rustbgpd's routes. It also
[prepares that restart](#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors)
until 5 minutes have passed or you run it with `--cancel`.

Human output distinguishes `unknown (not exposed by daemon)` during a rolling
CLI upgrade, `unavailable (retention-only row: no session)` for a row that only
reports retained routes, `unknown (stale state)` after a timed-out actor query,
`unavailable (session not Established)`, `unsupported for negotiated
families`, `peer capable; disabled locally`, and active helper state. JSON and
gRPC expose the same distinction with optional `negotiation_available`, an
optional `negotiated_session` object, an optional nested `graceful_restart`
object, and optional `effective_retention_time_seconds`. That object covers the
ordinary phase only: it is absent for a peer that lists families just for
long-lived restart (RFC 9494), whose routes are still kept. Scalar presence is
meaningful: a negotiated hold or Restart Time of zero and
`four_octet_as = false` are explicit values, not missing data.

The startup banner and the `neighbors` field in `starting rustbgpd` count
every `[[neighbors]]` entry, including ports still waiting for discovery.
With no static neighbors, the banner shows the number of dynamic-neighbor
acceptance ranges. It says `dynamic-only` only if at least one range exists.

### Add a peer at runtime

```bash
rbgp neighbor 10.0.0.5 add --remote-asn 65005 --description "new-peer"
rbgp neighbor 203.0.113.2 add --remote-asn 65002 --role provider --strict-role
```

The peer is persisted to the config file automatically. `--role` enables RFC
9234 BGP Roles / OTC route-leak protection for static eBGP peers; the optional
`--strict-role` flag rejects peers that do not advertise a compatible Role.
`--remote-asn` also takes `external` (any AS except the local one) or
`internal` (the local AS), as `remote_asn` does in the configuration file;
`rbgp neighbor <addr>` then shows the mode with the session's AS beside it,
for example `external (session 65009)`.

An interface-only neighbor is selected by its interface name, as in
`rbgp neighbor swp1` or `rbgp neighbor swp1 delete`; the table lists it as
`swp1 (fe80::2)`, or `swp1 (-)` until its peer's address is learned. A selector
token must be 1 to 15 bytes, contain an ASCII letter and have no `/`, `:`, `%`
or whitespace. A token that is, or is one typo away from, a `neighbor`
command word (`list`, `show`, `delete`, `reset` and the other actions) is a
usage error rather than an interface name, so `rbgp neighbor lst` exits 64
without contacting the daemon.

### Remove a peer

Check the peer's effective settings, including those inherited from its
group. `rbgp neighbor … delete` cannot update the BGP listener. If the
peer uses `md5_password` or `ttl_security`, remove its entry from the
config file and [reload](reload-matrix.md#sighup-reload-routes). If it
uses `tcp_ao` or `tcp_mss`, with or without the others, remove the entry and
restart the daemon instead.

For a static peer without those settings:

```bash
rbgp neighbor 10.0.0.5 delete
```

The daemon sends Cease / Peer De-configured (6/3), closes the session and
removes the neighbor from the configuration. With RFC 8538 Notification
Graceful Restart, the peer receives Cease / Hard Reset (6/9) carrying 6/3,
so it does not keep rustbgpd's routes as stale. The sent NOTIFICATION event
and `bgp_notifications_sent_total` report the outer subcode: 9 with the
wrapper, 3 without it. The RIB drops the peer's routes, including any
retained from an earlier session loss.

The same applies when a reload or transaction removes a neighbor, including
an interface-only neighbor, or a static neighbor displaces a dynamic member.
Deleting a range alone leaves established members connected. A reload or
config transaction that fails after
removing peers has already sent them that Cease, so restoring them on
rollback is a full session flap, not a graceful-restart resume.

### Manage dynamic-neighbor ranges at runtime

```bash
rbgp dynamic-neighbor list
rbgp dynamic-neighbor add 10.0.0.0/24 --peer-group ix-members
rbgp dynamic-neighbor delete 10.0.0.0/24
```

Adds or removes `[[dynamic_neighbors]]` accept-prefix ranges without a
restart (`AddDynamicNeighbor` / `DeleteDynamicNeighbor`, tier `mutating`).
`add` checks the peer group, prefix, duplicates, peer modes, families and
route-flap dampening. It also refuses:

- a group with `tcp_mss`, `md5_password`, `ttl_security = true` or BFD enabled.
  Dynamic ranges do not inherit BFD. Set `bfd` on the range in the config file;
- a range overlapping a TCP-AO or MD5-protected range or containing a static
  TCP-AO neighbor;
- a range that would enable route reflection by deriving a cluster ID.

`delete` stops future accepts. Established peers stay up until they return to
Idle. To remove a range with BFD, MD5 or TTL security, edit the config file
and reload. Removing a TCP-AO range or one with `tcp_mss` requires a restart.

Omitting `--remote-asn` uses the accept-any
sentinel (`remote_asn = 0`);
once a peer is accepted, operational state surfaces the ASN learned from the
peer's OPEN. Changes persist to the TOML file (atomic write) before the RPC
returns and survive a restart.
The live mutation path is serialized with SIGHUP reload, so a reload cannot
drop an accepted-but-not-yet-persisted range.

When `rbgp neighbor` has no live neighbor rows, human output queries the
range inventory and distinguishes an unconfigured daemon from configured
ranges that have not accepted a peer yet. JSON compatibility is unchanged:
the same empty live-neighbor result is exactly `[]`, with no range lookup or
extra inventory fields; use `rbgp dynamic-neighbor list -j` for range JSON.

### Refresh inbound (re-evaluate import policy)

```bash
rbgp neighbor 10.0.0.2 refresh-in
```

Re-applies import policy to all routes from this peer without tearing down
the session.

> Note: as of v0.12.0, `update_runtime_policies` automatically issues a
> Route Refresh whenever a peer's effective import chain materially
> changes (via SIGHUP reload, gRPC `SetPolicy`, `SetPeerGroup`, or
> chain mutations). Operators only need this command after manual
> ad-hoc edits or to recover from a session-mid-restart at the time
> of the original reload. A dataset reload retries any outstanding import
> refresh for an affected peer before publishing the new data. A local
> acknowledgement means the session accepted the request, not that the
> peer has finished replaying routes.

### Refresh outbound (re-send a peer's Adj-RIB-Out)

```bash
rbgp neighbor 10.0.0.2 refresh-out
```

The outbound sibling of `refresh-in`: re-emits this one peer's current
exportable routes through the live export path
(`NeighborService.RefreshOutbound`) without tearing down or renegotiating
the session. Useful when a peer is suspected of having missed or dropped
advertisements and you want to reconverge it without a flap.

If the peer advertised Enhanced Route Refresh (RFC 7313, capability 70),
with or without basic Route Refresh (capability 2), the routes of each
negotiated address family go out between a Beginning-of-RIB-Refresh and an
End-of-RIB-Refresh marker, as if the peer had asked for them. At the second
marker the peer drops every route of the family that was not sent again, so
the command also removes a route that the peer should not have. A family is
sent only after its End-of-RIB. After a restart that can take until the
[restart window](configuration.md#planned-restart-window) ends. A family that
waits for the peer's first ORF or ROUTE-REFRESH message is left out. If the
peer asks for a family itself before the command's routes go out, it gets them
once. If that is the family's first table in this session, it goes out without
refresh markers and ends with End-of-RIB.

"Outbound refresh scheduled" means that the resend is queued, not that it is
finished. It can wait for a full writer, for End-of-RIB, for a paged resend,
or for a deferral such as a selection hold or missing admission proof. A new
session drops it: the peer then gets its whole table anyway. The count of
`bgp_messages_sent_total{type="route_refresh"}` for the peer rises by two for
each family that is sent. Each due family's table is built in one turn of the
RIB task, and all of one peer's due tables can go out in that same turn
unless a deferral or a full writer holds a family back; that turn takes
longer the more routes they have. To refresh many peers, run the command for
one peer at a time and let its count rise before the next.

Any other peer gets its routes again without markers. It keeps a route that
rustbgpd does not know it has. To remove one, reset the session.

While a large unicast resend runs in pages, a ROUTE-REFRESH request from
that peer waits for the resend to finish. This applies to a resend
after a graceful shutdown toggle, and to `refresh-out` for a peer without
Enhanced Route Refresh. As during a paged initial table, the
RIB can refuse `replay-out` even when the writer has room. Retry
`replay-out` after the resend. The peer does not have to repeat its
ROUTE-REFRESH.

### Replay outbound unicast with a completion boundary

```bash
rbgp neighbor 10.0.0.2 replay-out
```

This experimental operation schedules one Established peer's negotiated
IPv4/IPv6 unicast inventory through the live BGP export path and appends
terminal UPDATE EoRs, including for empty families. It requires an eligible
connected `rib_out_post` BMP collector. There is no all-peer or family-filter
form; serialize full-table use because replay sends an O(table) UPDATE burst
on the live session.

The session must negotiate only IPv4/IPv6 unicast families, with at least one
family, and its IP address must be unique among managed peers. A single scoped
IPv6 peer is supported; repeated link-local addresses on different interfaces
are refused. These prerequisites are checked before monitoring reset or replay
traffic, because the reset clears the entire cached peer inventory.

Eligible collectors have a `monitor` list that includes `rib_out_post` and
omits `rib_in_pre` and `rib_in_post` (for example `monitor = ["rib_out_post"]`;
the default `["rib_in_pre"]` is not eligible).
Before replay, each receives a monitoring-only Peer Down (reason 5) followed
by the current Peer Up, clearing its previous peer inventory. The BGP session
stays established. Mixed inbound/outbound collectors are excluded because
this operation cannot rebuild their inbound inventory.

If the RIB refuses in time, collectors still receive ordinary unicast EoRs
after the routes they cover. Once the RIB accepts a replay or the session
loses the answer, no collector receives ordinary initial-table or peer-refresh
unicast EoRs until the peer reconnects. Repeat the replay to get a completion
marker. The peer still receives its BGP EoRs.

The CLI reports scheduling only. Terminal BMP EoRs mark completion after the
session writer completes the replay and terminal wire EoRs; they do not prove
collector receipt or remote BGP processing. A peer or collector generation
change, writer failure, or timeout can leave a scheduled replay incomplete.
Treat missing terminal EoRs as incomplete evidence. Older daemons return
`UNIMPLEMENTED`; the CLI does not substitute `refresh-out`.

See the [RPC contract](api.md#replay-one-peers-unicast-routes-with-terminal-eors)
for refusal conditions and the five-second operation bound. This RPC is
outside the v1 contract; `refresh-out` retains its existing behavior.

### Explain an import decision (ADR-0073)

The task-oriented catalog of every explain surface — which question
maps to which command, plus the member-support workflow — is
[explain.md](../how-to/explain.md); the sections here carry the full semantics.

Answer "why didn't this prefix come in?" — or "what did the chain do to
it when it did?" — from the per-session import-decision cache:

```bash
rbgp policy explain --neighbor 10.0.0.2 --prefix 198.51.100.0/24 --direction import
rbgp policy explain --neighbor 10.0.0.2 --prefix 2001:db8::/32 --direction import --json
# Add-Path peer: omit --path-id to see all retained paths, or pin one:
rbgp policy explain --neighbor 10.0.0.2 --prefix 192.0.2.0/24 --direction import --path-id 3
```

Without `--path-id`, import explain returns cached decisions and remembered
evicted paths. Above 4096 matches the RPC fails with `RESOURCE_EXHAUSTED`
and the CLI suggests `--path-id`. After eviction history overflows, some
evicted IDs may be missing. If nothing matches, `evicted` with path ID 0
means the ID is unknown. Specify `--path-id` to query one exact key.

`--direction export` runs the
[export dry run](#explain-an-export-decision-why-diddidnt-route-x-go-to-peer-y)
under the same verb (identical to `rbgp rib --prefix <cidr> advertised <peer>
--explain` without RD, labeled, or source flags); it needs no
`[policy.explain]` configuration, but the peer must be registered for outbound
updates (a configured peer that is down or not yet registered returns
`NOT_FOUND`).

The CLI infers the family from the prefix. `ExplainImportPolicy` accepts
only IPv4 and IPv6 unicast and returns `INVALID_ARGUMENT` for other families.
Each result reports an outcome:

| Outcome | Meaning |
|---|---|
| `permit` / `deny` | The chain admitted / rejected the prefix; a `deny` is explainable even though it never reached the RIB. |
| `withdrawn` | Was permitted, then withdrawn by the peer (tombstone; policy context dropped). |
| `evicted` | The decision was evicted or the cache cannot rule out eviction. Once the session exceeds `min(4 × cache_size, 2,097,152)` remembered evicted keys, every unknown key answers `evicted` until reset. This does not prove the peer advertised the path. |
| `stale` | A decision exists but the peer's import policy has changed since; the historical decision is shown with its original generation. |
| `not_seen` | The enabled cache has no record of a decision or eviction for this prefix (or the requested path ID) on the current session. |
| `cache_disabled` | The session records no decisions (`[policy.explain] enabled = false`). The CLI renders this as an error with a config hint and exits nonzero — it is never folded into `not_seen`. |
| `no_session` | No live session with the requested neighbor, so there is no session-local cache to consult. The CLI renders this as an error and exits nonzero. |

A `permit` / `deny` result additionally carries a **statement trace** —
which statement inside the matched chain decided, per policy evaluated:

```
  permit
    decision: no policy rejected; chain default permit
    ...
    statements:
      [0] policy edge-import statement 1 permit  match: prefix 192.0.2.0/24  set: local_pref 100 -> 200
```

One row per policy the chain consulted (a deny ends the trace at the
denying policy — later policies were never evaluated). `default-action`
rows mean no statement in that policy matched and its default decided.
A permit from a nonempty chain has attribution `chain_default_permit`:
the CLI prints `decision: no policy rejected; chain default permit`. A permit
from an empty or absent chain has no attribution and prints as `policy:  inline`.
Matched conditions lead with stable labels (`prefix`, `community`,
`as_path`, `neighbor_set`, `rpki`, `local_pref`, …; `any` for an
unconditional statement) and scalar attribute edits (`local_pref`, `med`,
`next_hop`) render as `before -> after` against the route's pre-policy values;
community, large-community and extended-community edits render as `+ X` / `- X`
on the attribute, and AS prepends as `as_path prepend <asn> x<count>`.
Computed values include the expression and its result, for example
`local_pref 100 -> <expression> = 200`. When a TOML statement does not
match, the row lists each tried statement as
`statement <N>: <condition> does not match route <value>` — the first
failing condition with its configured and route values — before the
matched row or under `default-action`. Each policy shows up to 32 unmatched
statements in addition to any match. The rest appear as
`... N more statement(s) not shown`.
Long values are cut at 96 bytes on a UTF-8 boundary with a trailing `…`.
`.rpol` members list every tried term in `term_traces` instead. JSON
carries `unmatched_statements` and `unmatched_statements_omitted` on
each statement step (omitted when empty and zero). The trace is
re-derived on demand from the cached compact pre-policy context, so it
attaches only to current-generation `permit` / `deny` results — a
`stale` decision's chain no longer exists and a `withdrawn` tombstone
has dropped the context the re-derivation needs. `--json` carries
the same trace as a `statements` array per match.

This is a side-effect-free read: it does not touch the RIB or move any
policy counter. The cache is **diagnostic session state**, not durable
history — it resets on peer flap and daemon restart.

Text output ends with the session's eviction count and `cache_size`
(`cache: N decision(s) evicted since session reset (cache_size C)`). JSON
shows `cache_size` and `evictions_since_reset` as `null`, and gRPC leaves
them unset, when the daemon predates those fields or no enabled cache
answered the request. `bgp_import_explain_cache_evictions_total{peer}` counts the same
evictions. A rising count means new decisions are displacing old ones;
it does not tell you how many distinct keys the session still remembers.

Tuning (`[policy.explain]` in the config, diagnostic retention only —
never affects which routes are accepted). Both settings are **global**:
there is no per-peer or per-group override.

- `enabled` (default `false`) — **import explain is opt-in.** On a
  stock daemon the surface answers `cache_disabled` and the CLI errors
  with the config lines to add. Turn it on, reload, and let the session
  re-establish; the value is read when a session is built.
- `cache_size` (default `4096`) — capacity **per session**, a fabric /
  partial-table size. For reliable full-table explain, raise it toward
  the peer's expected retained-prefix count and budget the memory: the
  number applies to every session. The default cache measured about 370 B
  per entry including the index with four ASNs, four communities, one prefix
  per UPDATE and no policy edits. At the same capacity, community values
  alone can reach about 16.5 MB per session with 4,096-byte messages or
  268 MB with Extended Messages. One UPDATE shares a community and AS-path
  snapshot; only consecutive identical edits share a modification list.
  Eviction memory is about 19 B per evicted key (27–34 B with a nonzero
  Add-Path identifier), capped at `min(4 × cache_size, 2,097,152)` keys per
  session (about 310–550 KB at the default `cache_size = 4096`, up to about
  38–72 MB at the 2,097,152 ceiling). The index grows
  with entries. `cache_size` limits decisions, not bytes. Values above
  2,097,152 are rejected. Zero acts as one. See
  [`CONFIGURATION.md`](configuration.md#import-decision-explain-policyexplain).

### Answer a member's "why is my route filtered?"

The enumeration complement to `policy explain`: when a route-server
member calls asking why their prefix isn't in the RS — and neither of
you knows exactly which announcement is at fault — list everything of
theirs the import path rejected, tagged with the reason:

```bash
rbgp rib received 10.0.0.2 --rejected
rbgp rib received 10.0.0.2 --rejected --json   # Alice-LG-style tooling feed
```

Each row identifies the rejected prefix, Add-Path `path_id` and reason.
It also shows the AS path and any detail recorded at rejection. Policy rejects
include the wire next hop and RPKI/ASPA states at rejection time. Pre-policy
rejects omit validation states and show a next hop only in the cases below.
Missing Detail, Next Hop, RPKI and ASPA values appear as `-` in the table
and are omitted from `--json`.

| Reason | Meaning / detail field |
|---|---|
| `policy_reject` | The import chain denied it. Detail names the deciding `.rpol` `policy:term` or matched policy (up to 64 bytes; no name for anonymous policies). An invalid ASPA hop can add `aspa_not_provider customer=… provider=…`, bringing the limit to 128 bytes. Use `rbgp policy explain` on the prefix to see whether validation drove the deny. |
| `otc_route_leak` | Only-to-Customer ingress drop. Detail: `ingress_from_customer_rsclient`, `ingress_peer_mismatch`, or `ingress_rs_mismatch` (a route server sent OTC with another ASN). |
| `next_hop_ownership` | Strict-peer next-hop ownership gate, RFC 7948 §4.8 / ADR-0107 (detail: e.g. `foreign_next_hop`; the next-hop column shows the primary wire next hop even when the link-local companion failed the check). |
| `as_path_loop` | Our ASN in the received AS_PATH (RFC 4271 §9.1.2). |
| `rr_loop` | Reflection loop, RFC 4456 §8 (detail: `originator_id` or `cluster_list`). |
| `treat_as_withdraw` | A malformed attribute (including a bad OTC length) that forces withdrawal of the whole UPDATE under RFC 7606 leaves Detail empty. `aspa_first_as_mismatch` also withdraws the whole UPDATE: the first AS did not match the neighbor. Two RFC 4271 §6.3 checks reject only the affected paths: `local_next_hop` means the next hop is this router's own address; `multicast_destination` means the prefix is multicast. Both show the path's next hop (for `local_next_hop`, the local address itself, which can be the IPv6 link-local companion). |

Retention is per-session and self-maintaining: an identity that is
later **accepted** or **explicitly withdrawn** drops out (the listing
never claims a live route is filtered), and the store resets on session
flap. It is bounded per peer (`[policy.reject_retention] capacity`, default
1024, LRU on rejection recency). `evictions_since_reset = 0` means no entries
were lost to capacity, not that the list includes every denial. A positive
value makes the CLI warn that older rejects were lost. Absence means an older
daemon cannot answer, not zero.

A full received-prefix limit in `block` mode keeps new rejections out of the
list without counting an eviction. Check `rbgp neighbor <addr>` for
`blocking=inbound_prefix_limit_reached`. Max-prefix violations aren't policy
rejects: `shutdown` sends Cease/1, `block` withholds routes and `warning`
keeps accepting them.

`bgp_rejected_routes_retained{peer}` gauges the store per peer — a
sustained high value on a member session is the "their filters are
rejecting a lot" signal worth proactive outreach before the support
call. `bgp_rejected_route_retention_evictions_total{peer}` counts genuine LRU
displacements; warnings fire only on the first and power-of-two evictions per
session. `[policy.reject_retention] enabled = false` disables retention
entirely (the CLI then reports the disabled state, never an empty
answer); both knobs apply at each peer's next session.

### Enable / disable a peer

```bash
# Planned maintenance on a live eBGP peer with an alternate path: drain first
rbgp gshut --neighbor 10.0.0.2
# wait for traffic to shift away from 10.0.0.2, then disable:
rbgp neighbor 10.0.0.2 disable --reason "maintenance"

# Bring it back
rbgp gshut --neighbor 10.0.0.2 --clear
rbgp neighbor 10.0.0.2 enable
```

Disabling first can drop packets while downstream routers reconverge.
`rbgp gshut --neighbor` asks the peer to prefer alternate routes. Verify
that traffic has shifted before disabling the session. See
[RFC 8326 graceful-shutdown community](#rfc-8326-graceful-shutdown-community-planned-maintenance)
for emptying routes learned *from* the peer as well before taking its link or
router down.

On an idle peer, `enable` also clears the NOTIFICATION reconnect backoff,
so the next attempt starts immediately and any later failure streak
restarts from `connect_retry_time`. On a peer whose session is already
connecting or up, `enable` changes nothing. It sends no NOTIFICATION and
keeps the backoff streak, because RFC 4271 §8.2.2 ignores a start event
outside Idle. To restart a peer that is retrying in `Connect` or `Active`
right away, run `rbgp neighbor <addr> reset` and then `enable`.
These commands only affect local timers. After fixing an OPEN error,
check whether the other router is still waiting in Idle before retrying.

`disable` sends Cease / Administrative Shutdown with the optional reason as
its RFC 9003 shutdown communication, and the peer stays down until `enable`.
When the peer negotiated RFC 8538 Notification Graceful Restart, the
NOTIFICATION goes out as Cease / Hard Reset wrapping the Administrative
Shutdown and its communication (RFC 8538 §5.2), so neither side keeps the
other's routes as stale while the peer is down. When the writer accepts the
frame, the sent NOTIFICATION event and `bgp_notifications_sent_total` report
the outer subcode 9. Neither confirms that the peer received the frame.
A Cease / Out of Resources raised while the disable drains queued output is
wrapped the same way. Routes still retained from an earlier session loss are
purged when the disable finds the session Idle or reconnecting. A config
`admin_down`, the session-crash latch and the max-prefix latch disable the
same way; a max-prefix breach already sends its own Cease as a Hard Reset
under the N bit.

A session that is too busy to take the stop within 500 ms stays up until it
does. `disable` then exits 1 with `peer <addr> is disabled, but its session has
not taken the stop yet`. The peer is disabled, and the stop stays queued, so
repeating the command is not needed. Watch `rbgp neighbor <addr>` until its
state leaves `Established (Admin)`; `rbgp doctor` warns until then. An `enable`
in the meantime waits for the stop, so the session ends and then starts again.
If the enable times out too, the peer stays disabled. Deleting the neighbor
ends a session that never takes the stop.

### Reset a peer session

```bash
rbgp neighbor 10.0.0.2 reset
rbgp neighbor 10.0.0.2 reset --reason "maintenance window"
```

One-shot session bounce (`NeighborService.ResetNeighbor`): sends Cease /
Administrative Reset with the optional RFC 9003 shutdown communication,
and closes the TCP connection. Unlike `disable`, the peer stays enabled, so
there is no `enable` to remember afterwards. A static active-open peer retries
on its normal schedule. If an enabled static peer is already Idle, reset clears
any NOTIFICATION backoff and starts the connection immediately; it emits no
teardown event or session-down sample because no session exists. An accepted
dynamic peer is removed on Idle and must dial in again; its next connection
uses the current dynamic-range configuration. Unknown peers fail with
`NOT_FOUND` and disabled peers with `FAILED_PRECONDITION`. A reset never
leaves the peer's routes retained under graceful restart or LLGR. Peers that
negotiated RFC 8538 Notification Graceful Restart receive a Cease / Hard Reset
wrapping the Administrative Reset; if draining queued output before the close
raises Cease / Out of Resources instead, that is wrapped in the Hard Reset.
The sent event therefore reports the on-wire subcode 9 in that case rather
than the inner subcode. Routes still retained from an earlier session loss
are purged when the reset finds the session Idle or reconnecting. Only an
Established active-primary teardown increments
`bgp_session_down_total{reason="local_notification"}`.

### Trigger an MRT dump

```bash
rbgp mrt-dump
```

### Live dashboard

```bash
rbgp top          # default 2s poll
rbgp top -i 5     # 5s poll interval
```

Shows sessions, prefix counts, message rates, RPKI VRP counts, and
streaming route events in a terminal UI. `q` or Ctrl-C quits; SIGTERM,
SIGINT, and SIGHUP quit the same way and restore the terminal before the
process exits with status 0, and so does a terminal hangup such as a dropped
SSH session. `rbgp top` needs an interactive terminal on both stdin and stdout;
otherwise it exits 1 with `rbgp top needs an interactive terminal on stdin and
stdout` before connecting. The route-event subscription is
opened only while the events panel is visible (`e`).
The panel uses the lag-aware `WatchEvents` route stream, including exact missed
counts and policy-filter source/target/reason/Add-Path context. Admission and
stream errors are shown as a visible status and retried; there is no fallback
stream.
Global identity is retried
on each normal poll until the first successful fetch, then cached; the
Prometheus metrics scrape runs on a separate 60-second cadence. Before either
optional source succeeds, the status line reports `global unavailable` or
`RPKI unavailable` without marking the core connection disconnected. A failed
metrics scrape retains a known VRP count and labels it stale; a successful
scrape with no RPKI family clears the count. Stale health or neighbor data is
likewise labeled while the last-good snapshot remains on screen.
When the peer roster is empty, the dashboard fetches dynamic-neighbor range
inventory immediately and then every 60 seconds while it remains empty. It
distinguishes configured dormant ranges, a proven unconfigured daemon, an
initially unavailable inventory, and a retained stale count; failure of this
optional inventory does not mark the core connection disconnected.
Press `h` for keybindings.

From peer detail, `r` opens the on-demand route explorer. It shows one
point-in-time server page (100 routes) of one unicast table at a time:

- `v` cycles the table: **Best** (the global Loc-RIB, with the selected peer
  retained only as the export-explain target), **Received**, **Advertised**,
  and **Rejected** (the last three are scoped to the selected peer).
- `f` toggles IPv4 unicast / IPv6 unicast. Toggling drops a prefix filter
  from the other family.
- `/` opens the prefix editor for one exact prefix such as `203.0.113.0/24`.
  `Tab` toggles the longer-prefixes match inside the editor, `Enter` applies,
  `Esc` cancels without changing the active filter, and an empty submission
  clears it. A prefix that does not parse, or whose family does not match the
  selected family, is reported inline and sends no request.
- `Space`/`PgDn` and `PgUp` move the highlight one screen within the current
  server page; `n` and `p` follow the server's opaque page tokens to the next
  or previous server page.
- `Enter` evaluates the highlighted Best prefix with `ExplainAdvertisedRoute`;
  `e` opens the same editor, prefilled from any selected row, to explain a
  prefix for the selected peer, including one absent from Adj-RIB-Out. The
  result shows advertise or deny, ordered gates and reasons, policy
  attribution, and route modifications. `Enter` does nothing on Received,
  Advertised, or Rejected rows.
- `r` re-runs page 1 of the current table.

The title and status line expose the table, peer scope (or `global` for Best),
family, active filter, server page index, the table's current size when the
page was served (`table now`, the server `total_count`), and the page's
`page_version`.

Best, Received, and Advertised pass the family and prefix filter to the
daemon's `ListBestRoutes`, `ListReceivedRoutes`, and `ListAdvertisedRoutes`
RPCs. Rejected walks `ListRejectedRoutes` pages for one session, applies the
family and prefix filter client-side, and shows `page 1 of 1` with the
matched, retained, capacity, and eviction counts.

The explorer does not poll the RIB, walk pages automatically, or retry general
failures. Changing the table, family, filter, or peer, leaving the view, or
removal of the selected peer on a fresh snapshot cancels the in-flight request
and discards any late result for the previous scope; every such change
restarts at page 1 with an empty token stack. The explorer pages the live
table (the API's [`live_paging`](api.md#pagination)), so routes changing
between keypresses do not stop `n` or `p`: a row present throughout appears on
one page, a removed row stops appearing, and an added row appears only if it
sorts after the current page. Each page is a fresh read, not one snapshot, so
`table now` can change from page to page. A daemon that predates live paging
keeps the version fence: if it returns `ABORTED` for a stale token, the
explorer restarts at page 1 once and names it in the status line (`table
changed — refreshed at page 1`); a second `ABORTED` in the same scope is shown
as an error. All four listing RPCs and the export-explain request use the
existing bearer credentials and require `SensitiveRead` authorization.

The explorer covers unicast tables only. It does not offer EVPN, VPN,
labeled-unicast, or FlowSpec tables, community or origin-ASN query builders,
best-path comparison, source-candidate explanations, or streaming updates.
Use the CLI explain catalog for those broader questions.

### Watch live events

```bash
rbgp events watch
rbgp events watch --backfill 50
rbgp events watch --prefix 203.0.113.0/24 --type added,best_changed
rbgp events watch --category session --type established,lost
rbgp events watch --category session --type notification_sent,notification_received
rbgp events watch --category policy --type policy_changed
rbgp events watch --category dataplane --type dataplane_status_changed
rbgp events watch --category dataplane --type dataplane_route_failed --prefix 203.0.113.0/24
rbgp events watch --prefix 203.0.113.0/24 --type policy_filtered
rbgp events watch --category evpn --type evpn_added,evpn_withdrawn,evpn_best_changed
rbgp events watch --category bfd --type bfd_up,bfd_down,bfd_state_changed
rbgp events sessions --neighbor 10.0.0.2 --type established,lost --limit 20
rbgp events policy --neighbor 10.0.0.2 --type policy_changed --limit 20
rbgp events evpn --route-type 2 --rd 65000:100 --limit 20
```

`events watch` tails the unified `EventService.WatchEvents` stream. The
live stream carries route add / withdraw / best-change /
export-policy-filtered events plus structured session lifecycle events
(`state_changed`, `established`, `lost`,
`peer_enabled`, `peer_disabled`), metadata-only BGP NOTIFICATION
sent/received events (`notification_sent`, `notification_received`), opt-in
policy mutation summaries (`policy_changed`), EVPN route best-path events
(`evpn_added`, `evpn_withdrawn`, `evpn_best_changed`), and dataplane status-row
summary changes for the FIB / BLACKHOLE discard reconcilers
(`dataplane_status_changed`) plus live per-route ADR-0061 FIB outcomes
(`dataplane_route_installed`, `dataplane_route_withdrawn`,
`dataplane_route_failed`), and BFD session events (`bfd_up`, `bfd_down`,
`bfd_state_changed`). `events watch --family` accepts only IPv4 and IPv6
unicast. Prefix and family filters match route events and per-route FIB
dataplane events; use `--category session` with peer and type
filters when watching session events, `--category policy` to watch policy /
neighbor-set / peer-group / chain mutations accepted by the runtime, or
`--category evpn` when watching EVPN route changes. Use `--category bfd` for
BFD up/down/state-change events. Dataplane summary events are peerless and do
not match `--neighbor`, `--family`, or `--prefix`. FIB rejected counts reflect
surfaced status rows; sampled `route_limit_exceeded` rows are not a global
suppressed-route total. Policy-filtered route events are target-peer
scoped: `peer_address` remains the source route peer, `target_peer_address` is
the outbound peer whose export policy denied the route, and `--neighbor` matches
either side for route history and live route filtering. Policy events describe
runtime apply success;
config-file persistence is separate. Session state-change events use a bounded
observability channel separate from the lossless TCP collision-coordination
path, so a saturated watch stream can miss lifecycle events without blocking
BGP collision handling. If the client falls behind any bounded live source
stream (route, session, policy, dataplane summary or per-route, EVPN, or BFD),
`events watch` prints a `stream_lagged` warning with the missed count; treat
subsequent output as a live tail after a gap. Use `--backfill N`
to print recent matching route history before the live tail starts. Backfill
is route-history only; session, policy, EVPN, dataplane, and BFD events are not
backfilled from process-local history through the live stream command. Use
`rbgp rib fib` for the current route ownership snapshot after a reconnect.

Category/type values are ORed within each dimension and ANDed across them. The
CLI rejects impossible combinations locally before connecting.

Backfilled route events use the same output shape as live route events, but
the command still prints a history block followed by the live tail rather than
merging the two by wall-clock timestamp.
For recent route history without a live tail, use
`rbgp events --prefix <PREFIX>`. For recent session lifecycle history,
use `rbgp events sessions`; it reads the peer manager's bounded
process-local history and resets on daemon restart. The CLI returns 100
history entries by default; `rbgp events sessions --all` requests the full
bounded in-memory window (the API spells it `limit = 0`). `--limit 0` is a
usage error.
For recent runtime policy / neighbor-set / peer-group / chain mutation history,
use `rbgp events policy`; it reads a separate bounded 4096-event
process-local history from the peer manager. `--neighbor` matches only
peer-scoped policy events, so global policy and peer-group changes disappear
from an address-filtered query. `rbgp events policy --all` requests
the full bounded in-memory window.
For recent EVPN route history, use `rbgp events evpn`; it reads the RIB's
bounded 4096-event process-local EVPN route-event history. `--neighbor` matches
both the current and previous best-path peer, `--route-type` accepts route types
1 through 6, and `--rd` uses the same Route Distinguisher display format as
`rbgp evpn`.

### Pick the right observability surface

Use the narrowest surface for the question you are asking:

| Question | Command / RPC | Notes |
|----------|---------------|-------|
| "What is changing right now?" | `rbgp events watch` / `EventService.WatchEvents` | Default live route + session stream. Policy, EVPN, dataplane, and BFD streams are opt-in with `--category` or matching `--type`. No replay after reconnect. |
| "What just changed for this prefix?" | `rbgp events --prefix 203.0.113.0/24` / `ListRouteEvents` | Exact-prefix route history from the bounded in-memory RIB ring. |
| "Why did this prefix not reach a peer?" | `rbgp events watch --neighbor 10.0.0.2 --type policy_filtered --prefix 203.0.113.0/24` / `ListRouteEvents` | Export-policy denials where the peer is the denied outbound target. A denial that ended within seconds may be missing, so no event does not mean that the route was permitted. `rbgp rib --prefix P advertised PEER --explain` shows the decision now. |
| "Did FIB apply fail for this prefix?" | `rbgp events watch --category dataplane --type dataplane_route_failed --prefix 203.0.113.0/24` / `EventService.WatchEvents` | Live ADR-0061 route apply outcome. No replay after reconnect; use `rbgp rib fib` for current ownership. |
| "What policy changed recently?" | `rbgp events policy` / `ListPolicyEvents` | Recent policy / neighbor-set / peer-group / chain mutation summaries from the bounded peer-manager ring. |
| "What EVPN route changed recently?" | `rbgp events evpn --route-type 2 --rd 65000:100` / `ListEvpnEvents` | Recent EVPN route add / withdraw / best-change history from the bounded RIB ring. |
| "Are BFD sessions up?" | `rbgp bfd`, `rbgp bfd show 10.0.0.2` / `BfdService.GetBfdSessions` | Snapshot of configured single-hop and multihop BFD sessions, mode, strict flag, state, diagnostic, and presence-aware remote-AdminDown cause. `Down` plus remote AdminDown means the peer disabled BFD and RFC 5882 permits BGP; an absent cause from an older daemon is shown as unknown. `rbgp doctor` records the same bool/null in `peers/bfd.json`. |
| "Did BFD flap right now?" | `rbgp events watch --category bfd --type bfd_up,bfd_down,bfd_state_changed` / `EventService.WatchEvents` | Live BFD session events. No bounded BFD history API. |
| "What routes does the general FIB runtime own or reject?" | `rbgp rib fib` / `ListFibRoutes` | Snapshot of ADR-0061 configured-table route ownership. |
| "Which next hops are tracked, down, or resolved recursively?" | `rbgp nexthop [ADDR]`, `rbgp nexthop --unreachable` / `ListNextHops` | Reflector next-hop tracking rows (with `unreachable` state and example dependent prefixes for an exact address), or recursive-resolver rows for `[[fib_tables]]` using `resolve_via_table`. Tracking and FIB programming are mutually exclusive; with tracking off, output says `Next-hop tracking: disabled` and lists resolver entries. |
| "What BLACKHOLE discards are installed or rejected?" | `rbgp rib blackholes` / `ListBlackholeDiscards` | Snapshot of RFC 7999 discard programming. |
| "Are EVPN L2/L3 dataplane pieces ready?" | `rbgp evpn runtime`, `rbgp evpn instances`, `rbgp evpn nexthops`, `rbgp evpn vrfs` | Snapshot of the committed EVPN runtime generation, resolved EVPN config, and latest dataplane reports. |
| "Do I need alerting over time?" | Prometheus `/metrics` | Use counters/gauges for alerting; pair with CLI/RPC snapshots for row-level detail. |

Streams answer "what happened while I was connected." Snapshot RPCs answer
"what does the daemon currently believe or own." Bounded route, session,
policy, and EVPN history rings answer recent after-the-fact timeline questions.
Per-route/per-MAC dataplane histories remain roadmap items.

### Check health

```bash
rbgp health
```

### Check TCP-AO readiness

```bash
rbgp global
```

The `TCP-AO` row reports the local kernel capability probe for RFC 5925
TCP-AO support. `supported` means the daemon's internal socket primitive can
install keys on this host. `unsupported` / `probe_failed` means any configured
static-neighbor or direct dynamic-prefix `tcp_ao` keyring will fail closed
instead of falling back to unauthenticated sessions: listener failures abort
startup, while active-open failures reject that connect attempt and retry
later. SIGHUP can append non-preferred successor keys to unchanged static and
dynamic owner keyrings without changing Current/RNext. A later SIGHUP can
select the successor and observation-gate predecessor deprecation; a
still-later SIGHUP can delete deprecated MKTs that are neither Current nor
RNext. Editing or reordering existing keys, deleting a selected/non-deprecated
key, and protected-owner CRUD remain restart-required.

`rbgp neighbor <address>` reads TCP-AO KeyIDs and verification counters from
the live connected socket on every query. Inspection failure is reported as
`unavailable` without falling back to an older snapshot or disturbing the BGP
session. `degraded` means the key list is empty, Current or RNext lacks a
validity flag or matching key entry, or a key marked Current or RNext is
deprecated. Errors also trigger `degraded`: a verification failure on the
socket or any key, or a socket count above zero for missing keys, unsigned
packets requiring authentication, or dropped ICMP. Linux counts these errors
over the lifetime of the TCP connection.

The same neighbor view reports the RIB's effective live distribution mode,
rather than inferring it from configuration or update-group fallback labels.
Down peers show `unknown`. Paths-Limit rows are numeric AFI/SAFI ordered, and
their effective send value is explicitly `inactive`, `unlimited`, or finite.

### View received routes from a peer

```bash
rbgp rib received 10.0.0.2
rbgp rib received 10.0.0.2 --prefix 203.0.113.0/24
rbgp rib received 10.0.0.2 --origin-asn 64496 --limit 100
# next page: pass the token the previous page printed, with the same filters
rbgp rib received 10.0.0.2 --origin-asn 64496 --limit 100 --page-token '<token>'
rbgp rib received 10.0.0.2 --age
rbgp rib received 10.0.0.2 --count
```

With `rbgp rib received 10.0.0.2 --pre-policy`, human output streams the
routes kept before import policy as each page arrives. If a later page
fails, discard the rows already printed. Check the exit status and the
closing family summaries before relying on the list. `--json` waits until
the requested pages succeed before printing any routes.

### View best routes (Loc-RIB)

```bash
rbgp rib
rbgp rib --age
rbgp rib --count
```

`--count` (also on `rbgp rib advertised PEER --count`) applies the same
filters as the full view and renders only the total:
`Total matching routes: N` in human output, `{"total_count": N}` with
`--json`.

### Find the route covering an address or prefix

```bash
rbgp rib lookup 203.0.113.99
rbgp rib lookup 2001:db8::7
rbgp --json rib lookup 203.0.113.64/26
```

`rib lookup` asks the daemon for the global Loc-RIB longest-prefix match in one
atomic RPC. Bare IPv4 and IPv6 addresses become `/32` and `/128`; an explicit
CIDR keeps its mask. The response is the normal best-path explanation for the
matched prefix, including the winner, every alternative for that prefix, and
their comparison reasons, so the displayed prefix can be less specific than
the input. No covering route is a `not found` error. `not supported by this
daemon` means that daemon predates the outside-v1 `LookupBestPath` method; the
CLI does not hide that boundary by scanning a route listing.

Received and advertised route filters belong after the view and peer:

```bash
rbgp rib received PEER --prefix 203.0.113.0/24 --longer
rbgp rib received PEER --origin-asn 64496
rbgp rib received PEER --as-path-contains 64496
rbgp rib received PEER --rpki-state invalid --aspa-state unknown
rbgp rib advertised PEER --community 64496:100
rbgp rib advertised PEER --large-community 64496:1:100
```

The parent spelling (`rbgp rib --prefix CIDR received PEER`) remains accepted
for compatibility. On a continuously changing full table, use a selective
filter or `--limit 1..1000`. For best, received (post-policy) and advertised
unicast routes, a limited query reads one page. Continue with the same
filters and output mode. A page limits output, not the number of routes
examined. For example, a community filter alone scans the selected table
on every page. Add an exact prefix when you know it.

Human listings read live pages. The table can change between pages, even
though the CLI waits for the requested pages before printing the rows.
Use `--json` or `--json-lines` for a consistent view. A change that
invalidates the walk stops it with an error. For received routes from one
peer, unrelated churn at other peers need not interrupt the walk. Start
again without `--page-token` after an invalidation. JSON Lines streams
rows as they arrive; require a successful exit and an `end` record before
using them. With `--limit`, check `complete` for more pages.

During startup selection release, a limited unicast route page in text or JSON
can show the rows committed so far. Text names the releasing families after
the rows. JSON includes their canonical labels in `releasing_families`, even
when the page is empty. An empty list means that none of the requested families
was releasing. With an older daemon the text reports that release status is
unavailable and JSON omits the field. A page with `complete: true` can still
have a releasing family. Full listings, counts and JSON Lines wait for the
completed view. Readiness probes return the last complete all-family count until
all open family walks finish. The `bgp_rib_loc_prefixes` gauge for each
releasing unicast family retains its previous value until that walk finishes.

All filter dimensions are AND-composed. Repeated values within the standard-
or large-community dimension are OR-matched. RPKI states are `valid`,
`invalid`, and `not_found`; the last is the route's recorded uncovered-origin
verdict, not evidence about cache readiness. ASPA states are `valid`,
`invalid`, and `unknown`. `--as-path-contains` requires one canonical nonzero
decimal ASN and matches exact numeric membership in represented `AS_SEQUENCE`
or `AS_SET` segments. It does not evaluate a regex or policy. RFC 9774
rejection of newly received `AS_SET` and `AS_CONFED_SET` forms remains
unchanged; the inspection filter does not reopen them.

`--age` appends the time since the route was originally received into the RIB.
It also works on `rbgp rib advertised PEER --age`, where it remains the
original RIB receive age rather than the advertisement age. Unknown timestamps
render as `-`; future timestamps (for example, from CLI/daemon clock skew)
clamp to `00:00:00`. A remote CLI compares the daemon-supplied epoch timestamp
with the CLI host's clock. If the daemon clock is an hour behind the CLI,
even a new route can look an hour old. The default human table is unchanged. JSON always
returns the raw `received_at_epoch_seconds` value and is identical with or
without `--age`.

### View general FIB route status

```bash
rbgp rib fib
rbgp -j rib fib
rbgp rib fib --table edge --state rejected --reason route_limit_exceeded
rbgp rib fib --prefix 203.0.113.0/24 --neighbor 198.51.100.2
rbgp rib fib --limit 100
```

The daemon log has counts, not single routes: at INFO, except for small updates
([details](#key-log-messages)). For one line per installed, replaced, removed or
released route, start the daemon with
`RUST_LOG=info,rustbgpd::fib_runtime=debug`. With a large table this can exceed
the rate limit of journald, which then drops other daemon messages too. To
follow installs, replacements and removals without that, use
`rbgp events watch --category dataplane`. It has no event for a released route:
one that rustbgpd no longer owns because the kernel route is gone or was
changed by another program.

This reports only the ADR-0061 configured-table runtime, not the ordinary
Loc-RIB. Rows are `installed`, `rejected`, `failed`, or `unresolved`. The filters compose
with AND semantics. The `--prefix` filter is exact prefix+length matching, not
longest-prefix or containment matching. Use `--limit` and the returned
next-page token (`--page-token`) to page through large surfaced status snapshots. Pagination is
over rows visible to `ListFibRoutes`; it does not add suppressed-route counts
for sampled projection rejections (`route_limit_exceeded`, `peer_not_allowed`, `policy_denied`,
`next_hop_family_unsupported`, `link_local_next_hop_scope_missing`, and
`next_hop_unspecified`, capped at 128 example rows per table and reason;
`rbgp rib fib` prints a `Sampling:` line with the total whenever rows are
omitted). For the six filter reasons (`peer_not_allowed`, `policy_denied`,
`default_route_not_allowed`, `next_hop_family_unsupported`, `link_local_next_hop_scope_missing`, and
`next_hop_unspecified`), `bgp_fib_routes_rejected_total` counts every
rejection. For `route_limit_exceeded` it counts sampled rejections during
planning and each install refused for lack of space during the kernel update. When
routes change during a reconcile pass, sampled rejection rows or their sampling
totals can be missing for that pass and are corrected on the next pass.

- `installed` / `owned`: rustbgpd owns the row and the kernel table matches
  the current best route.
- `installed` / `restart_hold`: the row is from before a restart, and the table
  has accepted no best path for the prefix yet. rustbgpd withdraws it if none
  comes by the [end of replay](configuration.md#start-after-a-crash), or sooner
  if a current route needs its slot.
- `unresolved` with [recursive lookup](configuration.md#resolving-a-next-hop-through-another-table):
  `next_hop_lookup_pending` means the first answer is outstanding;
  `next_hop_no_route` means the selected table had no match, apart from routes
  that `[[fib_tables]]` installed itself. `next_hop_default_route` and
  `next_hop_non_unicast` identify a default or a non-forwarding route such as a
  blackhole or a local address. `next_hop_unusable` means there was no gateway
  or interface that rustbgpd can copy, as in a route with MPLS or another
  encapsulation; `next_hop_too_many_members` means more than 256
  distinct gateways. Check the BGP next hop shown here against `ip route
  show table TABLE`. After installation the row shows the kernel gateways.
- `unresolved` / `next_hop_unresolved`: Linux returned the family-specific
  route-level unreachable errno while applying a target made entirely of
  unscoped, same-family, non-link-local next hops, or `ENETDOWN` while applying
  a target containing a scoped IPv6 link-local next hop whose output interface
  is down (a deleted interface returning `ENODEV` stays `failed`). One
  uncovered ECMP member can therefore hold the whole route. The desired row is
  held without counting a rejection/failure; matching kernel route or link-up
  events and the 30-second periodic reconcile retry it.
  Withdrawal, target change, foreign-row appearance, or owned drift clears the
  stale hold.
- `rejected` / `foreign_route_exists`: a kernel row already exists at the
  same table / metric / prefix but is not owned by this daemon instance.
  This includes same-protocol rows that do not match the
  [ownership records](configuration.md#recovering-kernel-routes). In the `main`
  table a row at any metric counts. After the reason, the output names that row,
  for example `via 192.0.2.254 dev eth0 metric 100 proto dhcp`.
- `rejected` / `covers_neighbor_or_next_hop`: only in the
  [`main` table](configuration.md#install-into-the-main-table). The route is more
  specific than the host's own route to the address shown, a neighbor or next
  hop, and would take over that path.
- `rejected` / `preferred_source_missing`: the address shown is in
  [`preferred_sources`](configuration.md#preferred-source-address) but not on
  this host.
- `rejected` / `default_route_not_allowed`: a default route, or one of its `/1`
  halves, for the `main` table without `allow_default_route = true`.
- `rejected` / `owned_route_drifted`: rustbgpd had owned state for the row,
  but a live reconcile found that the kernel row no longer matched the recorded
  next hops or protocol. rustbgpd releases ownership and leaves the
  row in place; a later BGP withdraw will not delete the replacement.
  The metric of the table is reserved for rustbgpd. Let the other program use
  another one: Linux joins an IPv6 route that it appends at the same metric
  to ours.
- `rejected` / `next_hop_family_unsupported`: the configured table family and
  BGP next-hop family do not match.
- `rejected` / `next_hop_unspecified`: the route's next hop is `0.0.0.0` or
  `::`, which marks a route injected with next-hop self or a prefix in
  [`[[networks]]`](configuration.md#networks) without `next_hop`. It has no
  gateway to install.
- `rejected` / `policy_denied`: the table policy rejected the selected best route.
- `rejected` / `peer_not_allowed`: the route's source peer did not match the
  table's `allowed_neighbors` or `allowed_peer_groups` guardrail.
- `rejected` / `route_limit_exceeded`: check the [table limit](configuration.md#fib-route-limits)
  and outstanding withdrawals. A failed or unsafe delete still uses a slot,
  even when the current best paths would fit without it.
- `failed` / `dump_failed:*`, `install_failed:*`, `replace_failed:*`, or
  `remove_failed:*`: the runtime hit a RIB or kernel boundary error. Check
  `bgp_fib_kernel_failures_total` and daemon logs for the matching action.
- `failed` / `owned_state_persist_failed:*`: rustbgpd could not record the
  route in the [ownership records](configuration.md#kernel-route-records), so it
  held the install. Check `bgp_fib_owned_state_persist_failures_total` and
  free space or the mount state of the runtime state directory; the next
  reconcile retries once the write succeeds.

Check both families with your own table ID, protocol and metric:

```bash
ip -N -4 route show table 1000 proto 186 metric 200
ip -N -6 route show table 1000 proto 186 metric 200
```

An [ordinary stop](configuration.md#shutdown-and-table-retirement) can
leave routes behind. A [prepared stop](configuration.md#prepared-restart)
keeps them for replay. Neither the protocol nor a successful stop proves
which routes the daemon owns.

**Quick smoke check** — one-shot verification that the runtime is live and
programming the kernel (substitute the configured `table_id`):

```bash
rbgp rib fib                                  # per-route owned / rejected / failed state
ip route show table 1000                            # the configured table, straight from the kernel
curl -s localhost:9179/metrics | grep '^bgp_fib_'   # install / withdraw / reject / kernel-failure counters
```

### Manage FIB export tables at runtime (ADR-0061)

```bash
rbgp fib-table list
rbgp fib-table set edge --table-id 1000 --metric 200 \
    --families ipv4_unicast,ipv6_unicast --max-routes 50000
rbgp fib-table delete edge
```

`set` is create-or-replace by name and carries the full table definition (not
a patch). For custom protocols, [include `--protocol` on each set](configuration.md#changing-the-route-protocol).
For a next hop that another table resolves, include `--resolve-via-table` on
each set; omission disables it ([details](configuration.md#resolving-a-next-hop-through-another-table)).
Optional ECMP caps are `--maximum-paths`, `--maximum-paths-ebgp`,
and `--maximum-paths-ibgp`. Edits hot-apply through the running ADR-0061
reconciler and persist to the TOML config (atomic write). Changing `--table-id`
/ `--metric` for an existing name is a table-key move: the old kernel rows
withdraw and the new table back-fills. The mutating verbs require the reconciler to be running (at least
one `[[fib_tables]]` entry at startup, on Linux); otherwise they fail
`FAILED_PRECONDITION` — add the first table to the config and restart. See
[the FIB table reference](configuration.md#fib_tables) for the full lifecycle.

### Explain a best-path decision

```bash
# Global Loc-RIB view: best route + every losing candidate annotated with
# the decisive comparison reason and the compared values behind it
# (e.g. "local_pref 100 < 200"). The winner carries the step that beat
# the runner-up ("only_path" for a single-path prefix), and each loser
# is classified against the equal-cost multipath cut
# (eligible / relax_only / none). A prefix with no paths is NOT_FOUND.
# A "Validation:" line appears when paths differ in RPKI state or ASPA Invalid
# and selection ignores it because [rpki] rank_by_validation is off.
rbgp rib --prefix 203.0.113.0/24 --explain

# Peer-scoped view: same shape, but every candidate the named Add-Path peer
# would be sent gets a non-zero `advertised_path_id`: its outbound path ID,
# within the peer's effective Add-Path send_max. Filtered candidates (RFC 5291
# refresh gate, family mismatch, ORF prefix filter, split-horizon, iBGP /
# RFC 4456 RR suppression, RFC 1997, route-server control, LLGR, conditional
# advertisement, export policy reject, beyond send_max, RFC 9234 OTC egress,
# outbound prefix limit) stay at 0.
# `rbgp rib --prefix P advertised PEER --explain` shows the gate that
# stops a path.
rbgp rib --prefix 203.0.113.0/24 --explain --explain-peer 10.0.0.2

# VPNv4/VPNv6 (SAFI 128): one RD and inner prefix, same reason names and
# order as unicast (no configured_network, RPKI, or ASPA step). Stale and
# next-hop reasons (`next_hop_unreachable`, `stale_preference`,
# `llgr_stale_community`) apply when the RIB recorded them. JSON adds
# `route_distinguisher`. `--rd` cannot be combined with `--explain-peer`.
rbgp rib --prefix 10.1.0.0/24 --rd 65000:1 --explain

# RT-Constrain is a destination export gate, not a selection step. If a VPN
# path is missing toward a peer, inspect rt_membership on the export explain:
# `rbgp rib --prefix 10.1.0.0/24 advertised 10.0.0.2 --explain --rd 65000:1`
```

### Explain an export decision ("why did/didn't route X go to peer Y?")

```bash
# The full export gate ladder for one prefix toward one peer, in the
# exact order the live export path evaluates it. Each rung reports
# pass / STOP / n/a with detail; a STOP names the gate that held the
# route back.
rbgp rib --prefix 203.0.113.0/24 advertised 10.0.0.2 --explain

# Negotiated unicast Add-Path: select one exact Adj-RIB-In candidate.
# The inbound ID may be zero; the response reports its independent outbound path ID.
rbgp rib --prefix 203.0.113.0/24 advertised 10.0.0.2 --explain \
  --source-peer 198.51.100.7 --source-path-id 0

# VPNv4/VPNv6 (SAFI 128): explain the (RD, prefix) identity instead --
# the ladder additionally includes the RFC 4684 RT-Constrain
# membership gate.
rbgp rib --prefix 10.1.0.0/24 advertised 10.0.0.2 --explain --rd 65000:1

# Labeled unicast (SAFI 4, RFC 8277): explain the labeled export ladder
# for the prefix instead of the plain unicast one.
rbgp rib --prefix 10.1.0.0/24 advertised 10.0.0.2 --explain --labeled

# JSON for scripting
rbgp --json rib --prefix 203.0.113.0/24 advertised 10.0.0.2 --explain
```

The target peer must be registered for outbound updates. A configured peer
that is down or whose outbound registration is still pending fails with
`NOT_FOUND` (`not found: peer not registered for outbound updates`) rather
than returning a ladder.

For ordinary unicast export of the Loc-RIB best route, the checks run in
this order. `no_advertise`, `no_export` and `rs_control` appear only on STOP.
`best_route` (Loc-RIB best exists) -> `split_horizon` (not sent back to
its source) -> `rr_reflection` (iBGP split horizon / RFC 4456
client/cluster rules) -> `family` (peer negotiated the AFI/SAFI) ->
`llgr` (RFC 9494 stale-export restriction) -> `orf` (peer-pushed
RFC 5291 filter) -> `no_advertise` (RFC 1997 pre-policy) -> `no_export`
(RFC 1997 pre-policy) -> `rs_control` (RFC 7947 route-server control) ->
`conditional_advertisement` (ADR-0137 gate, last
before the export chain: `conditional_advertisement_suppressed` names
the definition, condition prefix, and state;
`conditional_advertisement_eval_error` names the failing
`advertise_policy` term; n/a when nothing is attached) ->
`export_policy` (per-chain verdict, labeled
`policy:term` for a denying `.rpol` term) -> `no_advertise` (policy-produced) ->
`rs_control_prepend` (if applied) -> `otc` (RFC 9234 egress check) ->
`next_hop` (if `ipv6_next_hop_fallback` applies) -> `adj_rib_out` (diff against the
advertised state: `staged_announce` = would send, `already_advertised`
= identical route already advertised, Adj-RIB-Out in sync). Every
`adj_rib_out` verdict describes local send-side state only: BGP has no
acceptance signal, so an `already_advertised` pass never means the peer
holds the route — a peer that treats the updates as withdrawn (RFC 7606)
stays Established with none of them. The VPN ladder
follows the live VPN staging order and adds `rt_membership`
(RFC 4684; `rt_membership_miss` when the route's Route Targets fall outside
the peer's advertised membership), as does the EVPN export ladder of `rbgp evpn explain`; the
labeled-unicast ladder follows the live labeled staging
order (`family` first, no `rt_membership`/`orf`). Neither ladder supports
Add-Path send for the requested VPN or labeled family. Use the advertised
route listing to see the paths instead. A family still held by
the initial-ORF gate (RFC 5291 section 6) stops at `orf_gate` before any
per-prefix work.

When an export policy chain was evaluated, the explanation also prints a
`Policy statements:` section with the same per-policy rows as import
explain, including tried TOML statements and the first failing condition
under a default-action fallthrough; JSON carries it as `statements`.
For `.rpol` export members, the statement trace lists at most 32
non-deciding tried terms plus the deciding term always; the rest are
counted in `term_traces_omitted` and rendered as `... N more term(s) not
shown`. Import explain keeps every tried `.rpol` term.

Truthfulness: the explanation is produced by a read-only dry run of
the *same staging body* live distribution executes -- including for
update-grouped peers, which are explained against their member's advertised view
with split horizon applied per member exactly like the emit-time
source-flip matrix. The response carries `update_group_id` when the
peer's export is group-staged. Explain queries never count toward
`bgp_policy_routes_total` or per-term policy hit counters.

After staging, the live commit path applies an exact-wire gate through an
immutable snapshot of the session encoder and its negotiated 4096/65535-byte
ceiling. A failed announcement never enters Adj-RIB-Out. If it had been
advertised before an attribute, next-hop, capability, or ceiling change made
it unexportable, that transition sends a withdrawal. For update groups the
shared staged table is unchanged; a sparse per-member overlay removes the
rejected identity from that peer's advertised query and BMP count, allowing a
classic-message peer and an Extended Message peer to remain grouped safely.
Later recompute or dirty resync retries the route, while a source withdrawal
clears the rejection without sending a duplicate withdrawal for a route that
was never advertised. Watch
`bgp_exact_export_rejections_total{peer,family,reason}` and the corresponding
warning log. Cease/8 still tears down the session if transport encounters an
impossible single-route message or a missing/mismatched encoder snapshot; that
is defense in depth, not the normal rejection path.

After the exact-wire gate, the unicast ladder applies the final
`outbound_prefix_limit` gate (ADR-0113). A net-new prefix withheld at capacity
returns Deny with `[STOP]`, code `outbound_prefix_limit_reached`, and detail
naming the family, configured limit, and admitted usage. Prefixes already
admitted to this peer can still be updated at the limit. For a grouped peer,
the advertised-state diff uses the same member admission filter as
`rbgp rib advertised <peer>`, rather than the shared group's full table.
This capacity gate covers IPv4/IPv6 unicast only.

Neighbor `last_error` and session notification history retain the bounded local
cause of that defense-in-depth teardown, outbound queue saturation, a RIB
admission stall past the session's local budget (`RIB admission stalled past
local budget`; see [ADR-0078](../adr/0078-inbound-rib-backpressure.md)), and
TCP reader/writer failures. These diagnostics deliberately exclude raw operating-
system errors, task panic payloads, routes, attributes, policy data, and
shutdown communication text. A locally sent Cease/8 retains the category while
its canonical BGP description and wire payload remain unchanged.

Every decoded inbound or attempted outbound BGP NOTIFICATION also emits one
structured record named `BGP NOTIFICATION`: at INFO, or at DEBUG while a quiet
connection has not reached Established. The record includes `peer`,
`direction`, the outer numeric `code` and `subcode`, and their human
`description`. A valid Hard Reset keeps outer Cease/9 while its description
identifies the decoded inner error. Valid RFC 9003 shutdown communication is an
optional `reason`; it is escaped to printable ASCII and capped at 512 bytes.
Malformed or absent communication is omitted, with malformed input retaining
its separate warning.

For an accepted ASPA-invalid route, `rbgp rib --prefix 203.0.113.0/24 --explain`
prints the customer and excluded provider below the winner or candidate.
The check uses the received path, which can differ from the path after import
policy. `no proven hop` means the current table and session context do not
identify a failing pair; a first-AS mismatch, for example, has no such pair.
JSON omits `best_aspa_invalid_hop` or `candidates[].aspa_invalid_hop` when
there is no pair.

An RFC 9107 ORR peer's explain ranks the per-vantage candidate set the
ORR export uses (with per-candidate cost output). When filtered or ignored
topology inputs are present, the stable
`orr_topology_input_diagnostics` reason is explicitly aggregate and
non-decisive; it does not replace the winner's decisive interior-cost reason.
`rbgp orr` always prints a `Topology inputs:` aggregate line; JSON and
`ListOrrStatus` expose the same five counters. Bound peers in the `Peers`
column and in `vantages[].peers` use the scoped label for link-local
neighbors (`fe80::1%eth0`). For negotiated IPv4/IPv6
unicast Add-Path send, `--source-peer` plus `--source-path-id` makes export
explain follow one exact Adj-RIB-In path through eligibility, policy, the
`add_path_send_max` cut and its outbound path ID, OTC/exact-wire checks, and
the Adj-RIB-Out diff at that path ID. The source flags are paired, require `--explain`, and conflict with
`--rd`/`--labeled`; an unknown source fails rather than falling back to the
winner. The returned outbound Path ID is independently assigned per RFC 7911:
rank 0 means the candidate was filtered, denied, or beyond `send_max`, while a
post-rank OTC/exact-wire denial retains its attempted rank. Use
`rbgp rib --prefix 203.0.113.0/24 --explain --explain-peer 10.0.0.2`
to see which candidates make the peer's whole ranked send view.

### Manage policies, peer groups, and neighbor sets

```bash
# Read
rbgp policy list
rbgp policy get import-from-transit
rbgp neighbor-set list
rbgp peer-group list

# Write — JSON file matches the proto message shape
rbgp policy set import-from-transit --from-file policy.json
rbgp neighbor-set set transit-peers --from-file ns.json
rbgp peer-group set transit --from-file pg.json

# Apply chains globally or per-neighbor
rbgp policy chain set-import --global import-from-transit
rbgp policy chain set-import import-from-transit --neighbor 10.0.0.2
rbgp policy chain show --neighbor 10.0.0.2

# Before changing an export chain, compare a candidate with the installed
# one over the live Loc-RIB (read-only)
rbgp policy compare edge.rpol --neighbor 10.0.0.2 --policy edge-out
rbgp policy compare edge.rpol --neighbor 10.0.0.2 --policy edge-out-v2 --replace edge-out

# Bind / unbind neighbors to a peer-group
rbgp peer-group attach 10.0.0.5 --group transit
rbgp peer-group detach 10.0.0.5
```

`rbgp policy compare` reports the routes the candidate would newly reject,
newly accept or send with different attributes. `--direction import` compares
an import chain, over routes kept from before import policy; see
[comparing a candidate with the installed export chain](rpol-language.md#comparing-a-candidate-with-the-installed-export-chain).

`--from-file` accepts JSON whose shape mirrors the proto message
(`PolicyDefinition` / `NeighborSetDefinition` / `PeerGroupDefinition`);
unknown fields are rejected at parse time. For `peer-group set`, MD5 presence
is `has_md5_password`, or a `md5_password` string, not the proto name. Empty
`chain set-{import,export}` is rejected — use the matching `clear-*`
subcommand to drop a chain.

A global chain change applies to every neighbor without its own chain and is
persisted. Select the scope with `--global` or `--neighbor`; omitting both is
a usage error (exit `64`) and changes nothing. When stdin and stdout are both
terminals, a global change names the endpoint and asks `[y/N]` first;
`-y`/`--yes` skips the prompt, and non-interactive runs never prompt. A
declined prompt exits `1` without changing anything.

### Graceful shutdown (daemon exit)

```bash
rbgp shutdown
```

`rbgp shutdown` and an unprepared SIGTERM try to write the graceful-restart
marker, send Cease / Administrative Shutdown to established neighbors and
exit. On a terminal, `rbgp shutdown` names the endpoint and asks `[y/N]`
first; `-y`/`--yes` skips the prompt. Non-interactive runs never prompt.

What a neighbor does with rustbgpd's routes during the restart depends on what
it negotiated. With RFC 8538 notification graceful restart, it keeps them as
stale. They go away if the session is not back within the advertised restart
time, plus the `llgr_stale_time` if both sides negotiated long-lived graceful
restart. A neighbor's own limits can be shorter. Once it is back, the neighbor replaces them as rustbgpd sends its routes
again and removes the rest at End-of-RIB, or when its own stale-route timer
ends. Every other neighbor removes them at once, even if it supports plain
graceful restart (RFC 4724), and `R=1` on the next start can't bring them
back. `rbgp neighbor <addr>` shows `Notification GR: true` for the neighbors
that keep the routes.

For a restart, [`rbgp prepare-restart`](#planned-restart-keeping-routes-at-plain-graceful-restart-neighbors)
lets neighbors with plain graceful restart keep the routes too. Move traffic
away from the neighbors that it lists as not keeping them, with
[`rbgp gshut`](#rfc-8326-graceful-shutdown-community-planned-maintenance) or a
drained route-server pair.

### Planned restart: keeping routes at plain graceful restart neighbors

```bash
rbgp prepare-restart && systemctl restart rustbgpd
```

Use it before an upgrade or rollback, with one exception. With
[`[[fib_tables]]`](configuration.md#fib_tables), do not prepare the stop before
going back to v0.90.4 or earlier. Follow
[Rollback with kernel route tables](../how-to/deployment.md#rollback-with-kernel-route-tables)
instead.

The five minutes are **time to signal the stop**, not time to get back
online. Read `Keeps routes` for each neighbor. Restore sessions within
the shortest applicable interval; a neighbor can drop routes sooner.
`rbgp shutdown` does not use the preparation.

A neighbor with plain graceful restart (RFC 4724) keeps rustbgpd's routes only
if the connection ends without a NOTIFICATION. `rbgp prepare-restart` prepares
the running daemon for that. For 5 minutes, the next SIGTERM or SIGINT
tries to send these neighbors the queued updates and close without a Cease.
Preparation does not cancel a session error. For example, if the session
cannot deliver a committed export and has raised Cease / Out of Resources,
it sends that notification instead. The command lists each neighbor, how
long it can keep the routes, and why:

| Reason | Keeps the routes | How the session closes |
|--------|------------------|------------------------|
| `graceful restart` | yes | without a NOTIFICATION |
| `notification graceful restart` | yes (RFC 8538) | Cease, as on every stop |
| `no graceful restart` | no | Cease |
| `routes installed in the kernel` | no | Cease: this daemon forwards for an address family of the session, and it cannot prove that forwarding survives the restart |
| `dynamic neighbor`, `interface-only neighbor` | no | Cease |
| `not established`, `the session did not answer` | no | Cease if the session is up at the stop |

The daemon forwards for:

- IPv4 or IPv6 unicast with that family in `[[fib_tables]]`, or both with
  `honor_blackhole` and `install_blackhole_discard`
- EVPN with its own `[[evpn_instances]]` or `[[evpn_ip_vrfs]]`
- VPNv4 and VPNv6 with `[[vrfs]]` for SRv6

One such family is enough for a Cease, which ends all families of the
session. Neighbors of a route reflector without these settings keep IPv4, IPv6,
VPN and EVPN routes. VPN and EVPN routes always keep the next hop that they came
with. If a policy makes the reflector the next hop for unicast, it forwards with
kernel routes of another program, which a stop of the daemon leaves in place.
The command and the stop both read the settings in effect at that
moment, so a reload in between counts. v0.90.4 and earlier send a Cease to
every plain graceful restart neighbor with EVPN and show `EVPN neighbor`.

A neighbor from a dynamic range shows `dynamic neighbor` after another reason
too, for example `notification graceful restart, dynamic neighbor`, and has
`"is_dynamic": true` with `--json`. The daemon can't connect to it, so the
session comes back only when the neighbor connects.

`notification graceful restart, routes installed in the kernel` (with `--json`,
`"kernel_routes": true`) means that the neighbor keeps the routes, but this
daemon forwards for them: it installs routes in the kernel or ends EVPN tunnels.
A [prepared stop](configuration.md#prepared-restart) can keep unicast FIB
routes, but they do not track changes while the daemon is down. Do not rely
on it for other forwarding state or the [first upgrade](../how-to/deployment.md#upgrade).
Move traffic away first. On a pure EVPN reflector, a neighbor that
negotiated RFC 8538 can keep routes without sending traffic through the
reflector. An interface-only neighbor with notification
graceful restart needs nothing special when the daemon does not forward for it:
it keeps the routes, and the daemon asks for its address again at the start. If
it also shows `routes installed in the kernel`, the warning above applies.

A daemon that predates these fields omits them: with `--json`, `is_dynamic` and
`kernel_routes` are `null`, and the text says that the daemon does not report
whether routes installed in the kernel go away at the stop.

The time shown is the longest to count on. It starts when the sessions close
and ends when they are up again, so the start of the daemon counts too. It is
rustbgpd's own `gr_restart_time` plus, when both sides negotiated long-lived
graceful restart, the shorter of `llgr_stale_time` and the stale time in the
neighbor's OPEN. FRR applies its own as the limit and sends 0 unless
`bgp long-lived-graceful-restart stale-time` is set. If the neighbor's
stale times differ by family, the shortest one counts, and a family that it
leaves out of its list counts as 0. A neighbor that lists no family, like BIRD
by default, only helps and names no limit. BIRD can also keep the routes longer
than the stale time that it lists. If the daemon isn't back in time, the
neighbors remove the routes. The output gives the shortest time in the list:

```text
After the stop, the daemon and its sessions must be back within 00:00:40 at most, or the first neighbor removes its routes.
A neighbor's own limits can be shorter, and it may not keep every address family.
```

If no neighbor in the list keeps routes, the output says that and what to do:

```text
No neighbor keeps routes through the stop: move the traffic away first, or check that the neighbors have the routes from another router or reflector.
```

A neighbor's own limit isn't in the OPEN, so rustbgpd can't know it. FRR removes the
routes after `bgp graceful-restart stalepath-time` (360 seconds by default) if
that ends before `gr_restart_time`, unless long-lived graceful restart follows.
SR Linux removes them after `graceful-restart stale-routes-time` (360 seconds by
default).
BIRD has `max graceful restart time` and `max long lived stale time`, without a
limit by default.

With `--json`, it is the smallest `keeps_routes_seconds` above 0. While the
daemon is stopped, the neighbors forward on routes that nobody updates, so don't
prepare a stop that isn't a restart: `systemctl stop` is a SIGTERM too. One of the daemon's last log
lines gives the time left for the neighbor with the shortest time in the list.

Allow time for the neighbor to accept a new connection and learn the routes
again. A neighbor that receives a Cease can delay its next connection attempt
or refuse yours, especially after repeated stops. Check the routes as well
as the session state before restarting again. If the session drops a second
time before End-of-RIB, plain Graceful Restart removes routes still stale
from the first drop. [Long-lived Graceful Restart](rfc-notes.md#rfc-9494-42--consecutive-restarts-with-llgr)
has a different rule. Check retention with the neighbors you deploy.

- Check retention for each negotiated family. A neighbor that keeps unicast
  routes may drop FlowSpec rules at once, as FRR 10.7.1 does, and its OPEN
  doesn't tell. In a lab with one client session for IPv4, VPNv4 and EVPN,
  FRR 10.7.1 and GoBGP 4.13.0 kept all three in their BGP tables while the
  reflector was down for 20 seconds. The EVPN routes were Types 2, 3 and 5.
  If a neighbor retains a FlowSpec rule that you withdraw
  while the daemon is down, it can keep the old rule until End-of-RIB or
  the end of the restart window.
- Routes and rules injected over the API are gone after the restart until their
  controller adds them again. Announce your own prefixes with
  [`[[networks]]`](configuration.md#networks), which the daemon sends
  before End-of-RIB. The neighbors keep them only until the daemon's
  End-of-RIB. To hold that back for the controller, set
  [`gr_eor_grace_time` and `gr_eor_replay_owners`](configuration.md#planned-restart-end-of-rib-grace-window).
- Run it again to start a new 5 minutes. If that is refused or fails, the
  earlier preparation has ended too. `rbgp prepare-restart --cancel` ends it.
  It is kept in memory only, so the next start doesn't know it. If a
  preparation has run out, a stop by SIGTERM or SIGINT logs a WARN and sends
  every neighbor the Cease.
- It is refused (`FAILED_PRECONDITION`) while the last start isn't finished:
  neighbors would remove the routes that aren't back yet.
- It is refused too while the daemon can't write its restart marker: the state
  directory is full, read-only or not writable, or its disk doesn't answer
  within 5 seconds. Without the marker the stop would send every neighbor a
  Cease. For this check the daemon writes `gr-restart-check.toml` and removes
  it; an existing `gr-restart.toml` stays as it is, and no start reads the
  check file. `--cancel` needs no disk. The disk can still fill up before the
  stop.
- `rbgp shutdown` always sends the Cease, prepared or not. So does a stop after
  a failed component.
- The daemon waits for pending configuration work to settle and attempts
  any configured warm checkpoint before writing the restart marker. It
  renews the marker just before closing sessions. If a service manager
  kills the daemon before the first write, the next start is cold unless
  a [valid marker from an earlier stop](configuration.md#planned-restart-window)
  remains. If the initial write with a checkpoint
  generation fails, it retries without the generation. A marker visible
  despite a directory sync error still counts. If the daemon cannot confirm
  a visible marker at either step, it logs a warning and sends every
  neighbor a Cease. Look for `prepared restart: the restart marker was not
  written` to distinguish that outcome from a successful fallback.
- The daemon decides again at the stop, for the sessions that are up then.
- A neighbor that doesn't take the queued updates or close its side within the
  usual closing time (half a second) is closed anyway, with a WARN. It may keep
  routes that changed last until the daemon is back. Without the WARN, all
  updates were handed to the kernel and the neighbor closed its side; the
  daemon can't see whether the neighbor processed them.
- A neighbor that restarted shortly before, so that its OPEN still has the
  Restart State bit, isn't held until every source is back. It can lose the
  routes of a source that returns later.
- With BFD, the daemon sends AdminDown after the BGP sessions are closed, three
  times, so that the neighbor doesn't take the silence for a failed path.
- Finish a pending confirmed commit first. The next start goes back to the
  configuration before it.
- To make neighbors drop the kept routes early, start the daemon, wait until
  the sessions are established, and stop it without preparing.
- The running daemon needs this command, so the first upgrade from a version
  without it is an ordinary restart.

### Restart one of two FlowSpec controllers

For two iBGP controllers advertising the same API-injected rule, check the
match and actions on **both** controllers and count the paths on the
receiving router. For example, on each controller run:

```bash
rbgp flowspec
rbgp flowspec advertised 192.0.2.11
```

An [advertised rule](api.md#list-flowspec-routes) is a local record.
Confirm that the receiver negotiated the family and accepted both copies.
Do not rely on `gshut` to move an iBGP rule: the receiver can keep selecting
the tagged copy.

To take one controller out of service, withdraw its copy and wait for the
receiver to show the same rule and action via the other controller. For
example, for an unleased IPv4 rule matching TCP destination port 443:

```bash
rbgp flowspec delete -a ipv4_flowspec --match dest=203.0.113.0/24 \
  --match 'proto==6' --match 'dst-port==443'
```

For a brief restart, follow the `prepare-restart` procedure above. Replay
the intended rules after startup and verify two copies again before
touching the other controller. After a crash, check whether a retained
copy is stale. Two paths in a routing table do not prove enforcement.

### RFC 8326 graceful-shutdown community (planned maintenance)

Distinct from the daemon-shutdown RPC above. RFC 8326 lets you drain
traffic ahead of a planned EBGP session shutdown by tagging outbound
paths with the well-known `GRACEFUL_SHUTDOWN` community
(`65535:0` / `0xFFFF_0000`). A rustbgpd receiver that honors the community
sets `LOCAL_PREF` to `0` on accepted eBGP routes carrying it. The draining
route can still win: unicast selection compares staleness, and with `[rpki]
rank_by_validation` RPKI and ASPA validation, before `LOCAL_PREF`, and another
path at zero can lose on AS path length. Verify that traffic has moved before you close the session.

**Initiator (the side going down for maintenance):**

```bash
# Start the drain on one peer
rbgp gshut --neighbor 10.0.0.2

# Or drain every peer at once
rbgp gshut --all

# Check the receiver's best paths and traffic counters before maintenance.

# Clear the community when maintenance ends
rbgp gshut --neighbor 10.0.0.2 --clear
rbgp gshut --all --clear
```

An all-peers change asks `[y/N]` first when stdin and stdout are both
terminals; `-y`/`--yes` skips it. `rbgp gshut` without `--all` or
`--neighbor` is a usage error (exit `64`) and changes nothing.

`rbgp gshut --neighbor <peer>` tags only outbound routes advertised *to*
`<peer>`. To empty traffic in the reverse direction (routes learned *from*
`<peer>`) before taking its link or router offline, have `<peer>` send
`GRACEFUL_SHUTDOWN` (`65535:0`) and set `honor_graceful_shutdown = true`
locally, or temporarily lower `local_pref` in your import policy for
`<peer>`. Wait for traffic in both
directions to shift before running `rbgp neighbor <peer> disable`.

The toggle is **operator-runtime state**, not config — it lives on
the `ManagedPeer` desired-state record, mirrors to the live session,
and survives session flaps mid-maintenance. The toggle does NOT
persist across daemon restart by design (RFC 8326 is a maintenance-
window action, not a steady state).

If route selection is on hold when you set or clear `gshut`, the daemon
refreshes the affected routes with the current setting when the hold ends.
Wait for traffic to shift before taking the session down.

`--all` and `--all --clear` also reach neighbors that are between sessions,
so one that comes back during the maintenance window follows the latest
all-peers toggle:

- a configured interface-only neighbor with no bound endpoint, including one
  that has never bound, through the intent it keeps for its next endpoint;
  deleting the neighbor drops it;
- a dynamic neighbor whose last session went down with an operator intent
  still pending (graceful shutdown, an unfired route refresh or export
  change), through its dead-letter entry. That table holds at most
  `dynamic_neighbor_limit` entries and evicts the oldest when full. If you
  later configure a static neighbor at that address, removing it drops the
  entry when the removal commits. A rolled-back deletion or a successful
  replacement at the same address keeps the entry. If a transaction adds
  a narrower range, a member accepted through it does not inherit the wider
  range's saved requests. After rollback, the first matching connection
  through the restored range gets any requests still saved for it. A dynamic
  neighbor without an entry, including an evicted one, is
  accepted as a new peer with no graceful-shutdown intent; re-run
  `rbgp gshut --all` after it reconnects.

The command returns once every live session has accepted the toggle. A session
that times out keeps its setting and is reported as a failure; run the command
again to apply it now, otherwise the neighbor gets it when its session is set
up again. The re-emission of routes already in `AdjRibOut`, which puts the
change on the wire without waiting for an unrelated RIB event, follows in the
background. The refresher waits for the RIB to accept each request before
submitting the next. It waits for up to eight replays at once. After five
seconds it logs the peer and frees that wait slot without canceling the
replay. A reload or
`SetPeerGroup` that changes `remove_private_as` or `local_ipv6_nexthop` queues
its peers' re-emission on the same queue once each session accepts the new
value. Each time that queue empties the daemon logs `forced outbound refreshes
accepted` with `refreshed` (accepted), `skipped` (peers not Established) and `failed`
counts; a failed refresh also logs a warning naming the peer. Receiver-side
verification is still required to prove delivery.

`rbgp neighbor <peer>` always reports the local desired state as
`GShut Advertise Intent: true|false|unknown`; `unknown` means the CLI is
connected to an older daemon that does not expose this field. This is only the
local send intent — it does not prove that a route was re-advertised, received,
or converged downstream.

**Receiver (the side honoring others' GShut):**

Set in `[global]`:

```toml
[global]
honor_graceful_shutdown = true
```

When enabled, an implicit chain-tail rule fires on every EBGP peer's
import chain — see `docs/reference/configuration.md` for the exact semantics.
iBGP peers are exempt because `LOCAL_PREF` is preserved within an AS.

**Verifying the drain is working:**

The community is attached on the wire by the per-peer transport layer
**after** the RIB-side advertised view is computed, so
`rbgp rib advertised` does NOT show the GShut community on the
initiator side — the RIB doesn't know about the toggle. The
authoritative checks are:

<!-- rbgp-cli-conformance -->
```bash
# Receiver-side: routes from a draining peer that honor the community
# show explicit local_pref_attr = 0 in the RIB. Other import rules can
# also set zero. Check the community and the selected path as well.
rbgp --json rib received <draining-peer> | jq '.[] | {prefix, local_pref_attr, communities}'

# Initiator-side: confirm the local desired advertisement state.
rbgp --json neighbor <receiving-peer> | jq -e '.graceful_shutdown_advertise_intent == true'

# Or verify on the *receiving* peer's BGP table — the canonical
# observation. On FRR:
vtysh -c 'show ip bgp <prefix> json' \
    | jq '.paths[].community'

# (In a maintenance scenario you usually have control of both ends, so
# the receiver-side check is what matters for correctness.)
```

Interop is validated in M35 (`tests/interop/m35-graceful-shutdown-frr.clab.yml`)
against FRR 10.7.1 — both legs (FRR → rustbgpd inbound honor +
rustbgpd → FRR outbound advertise + clear) end-to-end.

### Explain best-path selection

```bash
rbgp rib --prefix 10.0.0.0/24 --explain
```

Shows all candidates for a prefix with the decisive comparison reason
for each non-winner (e.g., `higher_local_pref`, `shorter_as_path`)
plus the compared values behind it (e.g., `local_pref 100 < 200`),
the step that selected the winner over the runner-up, and whether each
loser would survive the equal-cost multipath cut.

### Looking glass (Birdwatcher-shaped REST subset)

For status, peer, accepted-route, filtered-route, and noexport views in
external looking glass frontends, run the external
`examples/birdwatcher-adapter` binary. It serves the Birdwatcher-shaped
endpoints (`/status`, `/protocols/bgp` with real per-neighbor filtered
counts, `/routes/protocol/{id}`, `/routes/peer/{peer}`,
`/routes/filtered/{id}`, `/routes/noexport/{id}`) from the daemon's gRPC
API. The filtered view surfaces the `PolicyService.ListRejectedRoutes`
reject-retention store with a synthesized reject-reason large community
per route; the noexport view diffs Loc-RIB best against the peer's
Adj-RIB-Out and names each suppression's export gate via
`RibService.ExplainAdvertisedRoute`, with its own synthesized
noexport-reason community (mapping tables and Alice-LG config in the
adapter's README).

### EVPN Route Reflector + Bidirectional VTEP

rustbgpd has two operational EVPN modes that share the same `l2vpn_evpn`
session machinery:

- **RR mode (Phase 1):** empty `[[evpn_instances]]`. The daemon
  reflects EVPN Types 1–6 between iBGP-speaking VTEPs, including RFC 9251
  Type 6 SMET relay. It owns no kernel state and runs no DF election. External VTEPs (FRR on
  SONiC, commercial NOS) handle local origination + forwarding.
- **Bidirectional VTEP mode (Phase 2 — Gates 7a / 7b / 7b+1):**
  populated `[[evpn_instances]]`. The daemon **programs the kernel
  bridge FDB** from received Type 2 routes (downward, ADR-0054) AND
  **originates Type 2 from kernel-learned local MACs plus one Type 3
  IMET per configured L2VNI** (upward, ADR-0055). Linux-only. Gate
  7b+1 ships in v0.15.0.

> **Phase-2 status:** Gates 7a/7b/7b+1/7b+2/7c have shipped the
> bidirectional L2VNI VTEP loop: declarative instances, downward FDB
> reconciliation, local MAC and MAC+IP origination, Type 3 IMET,
> SVI MAC origination, sticky MAC config, and sub-second mobility
> wakeups. Gate 8/8b adds alpha multi-homing execution: DF election,
> Type 1/4 origination, production-default BUM suppression with opt-out
> config, ESI-aware Type 2 origination, aliasing projection, and
> receive-side mass-withdraw filtering. **Gate 9** ships symmetric Interface-less IRB
> end-to-end in v0.18.0 (RFC 9136 §4.4.1 / ADR-0058):
> `[[evpn_ip_vrfs]]` config schema + `[[evpn_instances]].ip_vrf`
> binding, `IpVrfStatus` readiness probe, Linux VRF / L3VXLAN
> netlink dumps, per-IP-VRF kernel-route observation with
> conservative classifier, Type 5 origination via
> `RibUpdate::InjectEvpn` gated on readiness, remote import + L3
> FIB programming through a transactional `L3OwnedState` model,
> `RTNLGRP_IPV4/IPV6_ROUTE` multicast for sub-second withdraw,
> `ListIpVrfs`/`GetIpVrf` gRPC + `rbgp evpn vrfs` CLI,
> M39 hosted kernel-dataplane CI. **ADR-0059** (v0.19.0)
> adds receive-path aliasing-ECMP via FDB nexthop groups
> (slices 1-4, M40 FRR-validated); **slice 3.5 hardening**
> (PRs #91 / #92 / #93) added the `apply_aliasing_ecmp`
> per-instance off-switch, periodic `RTM_GETNEXTHOP` drift
> recovery, and homogeneous IPv6 alias members. Production-default
> multi-homing enforcement, auto-derived RTs, partial ADR-0063 live
> EVPN runtime mutation, receive-side RFC 9135 overlay-index recursion,
> native GW-IP + ESI overlay-index Type 5 origination, controller Gateway
> Address Type 5 injection, single-homed VLAN-aware bundle members (non-zero
> Ethernet Tag) and managed netdevs have since shipped.
> Still ahead: remaining ADR-0063 shapes, Linux softswitch local-bias
> split-horizon, multihomed VLAN-aware bundle members, locally assigned VNIs,
> Type 5 routes with a non-zero Ethernet Tag, service-provider EVPN breadth,
> and deeper cross-vendor/scale validation. See
> [`evpn-enablement.md`](../project/evpn-enablement.md) for the gate ladder,
> [`evpn-alpha-soak.md`](../how-to/evpn-alpha-soak.md) for the residual
> alpha-confidence checklist, and
> [`evpn-vtep-troubleshooting.md`](../how-to/evpn-vtep-troubleshooting.md) for
> the operator runbook.

#### Per-neighbor knob

```toml
[[neighbors]]
address = "10.0.1.1"
remote_asn = 65000
families = ["l2vpn_evpn"]
route_reflector_client = true
```

Set `route_reflector_client = true` on every VTEP peer; the daemon's
own `cluster_id` (under `[global]`) drives the RFC 4456 ORIGINATOR_ID
+ CLUSTER_LIST stamping.

#### Inspect the EVPN RIB

```bash
rbgp evpn                             # all EVPN routes
rbgp evpn --route-type 2              # MAC/IP only
rbgp evpn --route-type 6              # SMET relay routes
rbgp evpn --rd 65000:100              # filter by RD
rbgp evpn --neighbor 10.0.1.1         # filter by source peer
rbgp evpn diagnose                    # alpha VTEP summary
rbgp evpn runtime                     # committed EVPN generation / mutation state
rbgp evpn clear-duplicate-mac --vni 100 --mac aa:bb:cc:dd:ee:ff
```

`tunnel_type=8` in the output indicates the RFC 8365 VXLAN
encapsulation extended community is present.

For an exact Type 6 route, use its literal source/group wildcard or IP and
originator address. Quote the wildcard for the shell:

```bash
rbgp evpn explain smet --rd 65000:100 --source '*' --group 239.1.2.3 \
  --originator-ip 2001:db8::1 --advertised-to 10.0.1.2
```

Type 6 supports relay and inspection only. It does not originate SMET routes,
run an IGMP/MLD proxy, or program multicast forwarding. The
[M113 controlled raw-peer proof](../artifacts/interop/m113-smet-20261001T180815Z/README.md) checks reflection,
withdrawal, and error recovery with an independent TShark decoder. Vendor
interoperability remains unproven; see the
[SMET boundary](rfc-notes.md#type-6-smet-reflection).

#### Inspect the dataplane (ADR-0059 FDB nexthop groups)

```bash
rbgp evpn nexthops                    # owned FDB-NHG groups / members / MAC refs
rbgp evpn nexthops --json             # JSON for scripting
```

This is the rustbgpd-owned view of ADR-0059 aliasing-ECMP state —
distinct from the RIB above. Compare its `group-id`, member
`nh_id`s, and `mac-refs` against `ip nexthop show` / `bridge fdb
show` when debugging multi-homed Type 2 forwarding. The top-line
header reports `orphan-nexthops`, `pending-deletes`,
`drift-recovery-disabled`, `l3-orphan-nexthops`, and `l3-pending-deletes`
so the periodic drift-recovery latch and the L2 and L3 (all-active
Type 5) allocator GC backlog are visible without log scraping.
Pending deletes include new nexthop IDs whose creation the kernel did not
confirm. An unanswered add or delete does not free an ID for reuse.

#### Inject a route from a controller

```bash
rbgp evpn add-mac-ip --rd 65000:100 \
  --mac 02:00:00:aa:bb:cc --ip 10.0.0.5 \
  --label 100 --next-hop 10.0.0.2 \
  --rt 65000:100

rbgp evpn delete-mac-ip --rd 65000:100 \
  --mac 02:00:00:aa:bb:cc --ip 10.0.0.5

rbgp evpn add-ip-prefix --rd 65000:5000 \
  --prefix 10.50.0.0/24 --label 5000 \
  --next-hop 192.0.2.10 --router-mac 02:00:00:00:50:00 \
  --rt 65000:5000

rbgp evpn delete-ip-prefix --rd 65000:5000 \
  --prefix 10.50.0.0/24
```

Two complementary origination paths exist:

1. **gRPC injection (Phase 1, Gate 6):** `InjectionService.AddEvpnRoute` /
   `DeleteEvpnRoute` (the `rbgp evpn add-mac-ip / add-imet /
   add-ip-prefix / delete-*` commands above). The controller decides
   what to originate; rustbgpd reflects + distributes. Type 2
   (MAC/IP), Type 3 (IMET), and Type 5 (IP Prefix) are exposed.
   Type 5 injection uses ESI=0 and Ethernet Tag ID=0. Omitting
   `--gateway` keeps the Interface-less Gateway IP=0 form; supplying
   `--gateway` injects a non-zero overlay-index Gateway Address.
   `--router-mac` is required for the default VXLAN encapsulation path
   and should be omitted when `--no-vxlan-encap` is set. Non-zero ESI
   overlay-index injection and Type 1/4 multi-homing route injection
   are not exposed. Native Type 1/4 origination is driven by
   `[[ethernet_segments]]`.
2. **Kernel-driven origination (Phase 2, Gate 7b+1):** with
   `[[evpn_instances]]` populated, the daemon subscribes to
   `RTNLGRP_NEIGH` (enum group id 3) and emits Type 2 routes for
   MACs the kernel learns on non-VXLAN bridge ports, plus one
   Type 3 IMET per L2VNI at startup. RFC 7432 §15.1 mobility
   sequencing is automatic. Withdraws fire on FDB age-out / `bridge
   fdb del` and on coordinated shutdown.

Ownership between the two paths: while the daemon originates a route at a key,
`AddEvpnRoute` and `DeleteEvpnRoute` return `FAILED_PRECONDITION` and change
nothing. If the daemon later originates a route at a key that a client added
earlier via the API, the daemon's route replaces the API route and logs a
warning naming the route. When the daemon later withdraws its route, the
replaced API route does not come back; the client must add it again. Note one
limit: the daemon treats an API-injected route carrying a different next hop
like a route from a remote device, so while that route exists the daemon may
not advertise that MAC itself.

#### Common operational signals

- **EVPN routes counted toward `max_prefixes`.** A peer flooding EVPN
  Type 2 routes will trip the same Cease/MAX_PREFIXES that a peer
  flooding unicast prefixes would. The cap is the union of unicast
  unique prefixes, FlowSpec rules, EVPN keys, BGP-LS objects, VPN routes,
  labeled-unicast routes and RT-Constrain memberships.
- **GR / LLGR stale handling is implemented for EVPN.** When negotiated
  for the family, restart handling marks retained EVPN routes stale.
  Ordinary GR-stale routes keep their normal best-path rank, including
  Type 2 sticky selection; LLGR-stale routes and routes carrying
  `LLGR_STALE` are least preferred (RFC 4724 §4.2 / RFC 9494 §§4.3–4.4).
  Unit and integration tests plus CI qualification M122 (GoBGP 4.13.0, EVPN
  Types 1–5 RR GR/EoR/LLGR) cover the transitions; the
  [live FRR VTEP restart evidence](../interop.md#p15--evpn-route-reflector-validation-depth)
  remains pending.
- **Late-joining peer.** A VTEP that connects to a converged RR
  receives the existing EVPN routes in its initial dump before the
  EoR marker. (This was not always the case — see commit history for
  the regression test.)
- **MAC mobility selection.** Local MAC moves increment the advertised
  MAC Mobility sequence, saturating at `u32::MAX`. Remote routes never
  raise it: a route from another segment with a higher sequence, or with
  an equal sequence from a lower PE IP, makes the originator withdraw its
  own Type 2 (RFC 7432 §15). The originator advertises the MAC again when
  that contender is gone, or bumps above it when the kernel learns the MAC
  on another local port. A sticky MAC never withdraws. Same-segment peer
  synchronization can adopt a higher sequence without incrementing it.
  EVPN selection also considers the least-preferred stale tier (LLGR-stale
  or received `LLGR_STALE`; ordinary GR-stale keeps normal rank), sticky
  status, and the remaining tie-breaks; a higher sequence alone does not
  guarantee a path change.
- **Sticky MAC conflict.** `EVPN sticky MAC conflict` warns when a locally
  learned MAC and a fresh remote sticky Type 2 overlap in the same VNI,
  in either order and regardless of IP bindings. Advertisements do not
  change. The originator logs at most one conflict per second; `suppressed`
  counts other conflicts since the previous warning. The check reads best
  paths, so two static claims under one identical route key can hide the
  remote one.

For the full enablement story, gate ladder, and known limitations,
see [docs/project/evpn-enablement.md](../project/evpn-enablement.md). For a step-by-step
operator checklist, see
[docs/how-to/evpn-vtep-troubleshooting.md](../how-to/evpn-vtep-troubleshooting.md).

#### Troubleshooting kernel-driven origination (Gate 7b+1)

- **Local MAC learned in kernel, but Type 2 not on the wire.** Check
  in order: (a) `[[evpn_instances]]` is populated and the bridge
  named there exists with a single VXLAN port (probe reports
  `Ready` only when ADR-0054 §4's five-point check passes); (b) the
  MAC was learned on a **non-VXLAN** bridge port — the classifier
  intentionally drops VXLAN-port ifindexes (those are remote-MAC
  echoes); (c) `RUST_LOG=rustbgpd_evpn_linux=debug` shows the
  classifier hit (cache miss → `bridge_port_to_vni` doesn't yet
  contain the slave ifindex; the supervisor's periodic dump should
  populate it within 5 s); (d) the BGP session reached Established
  before the originator emitted the Inject — pre-Established
  Injects do reach the AdjRibOut and ride the initial dump after the
  session reaches Established.
- **Type 3 IMET not visible on a peer.** IMET is emitted at startup
  for every configured `EvpnInstance` regardless of dataplane
  Ready/NotReady. If FRR's `show bgp l2vpn evpn route type
  multicast` doesn't show it, check that the peer reached
  Established and that the L2VPN/EVPN family was negotiated
  (`families = ["l2vpn_evpn"]`).
- **Type 2 / Type 3 not withdrawn cleanly on shutdown.** The
  shutdown order is: (1) drain originator's outstanding Withdraws;
  (2) withdraw IMET keys; (3) `PeerManagerCommand::Shutdown`. If
  peers see stale routes after a clean exit, check the structured
  log for the `draining EVPN originator` / `withdrawing EVPN Type 3
  IMET routes` lines firing **before** any peer-session-shutdown
  log lines.
- **`rtnetlink multicast subscription failed; corresponding upward
  feed will be silent`** with `group_name="RTNLGRP_NEIGH"` in the
  startup log: local-MAC observations will be silent. The same message
  with `RTNLGRP_IPV4_ROUTE`, `RTNLGRP_IPV6_ROUTE`, or `RTNLGRP_LINK`
  silences that route or link-event feed instead. The daemon lacks
  `CAP_NET_ADMIN`. Downward FDB programming also needs the
  capability; if the dataplane reconciler is working but the
  originator is silent, the cap is partially granted (rare). Check
  `getcap` on the binary.
