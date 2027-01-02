# rustbgpctl (rbgp)

Installs as `rbgp` — a thin gRPC wrapper over the daemon's management
surface with human-readable and JSON output modes.

Part of [rustbgpd](https://github.com/lance0/rustbgpd).

## Exit codes

`rbgp summary` exits `1` if it cannot reach the daemon. **`rbgp config diff`
and `rbgp diff` use `2` for errors**, including connection failures, because
`1` means the comparison succeeded and found differences. `rbgp doctor`
exits `2` if it writes a bundle with a red daemon check.

| Command | Exit codes |
|---|---|
| Any command | `64` usage error: unknown flag or subcommand, missing or malformed argument, conflicting flags; reported before connecting |
| Commands not listed below | `0` success / `1` any other error, including a declined confirmation |
| `diff advertised`, `diff snapshots` | `0` no differences / `1` differences / `2` input not comparable, or error |
| `diff snapshot from-mrt`, `from-bmp`, `from-bgp` | `0` snapshot emitted on stdout / `2` input refused, or error |
| `config diff CANDIDATE` | `0` no changes / `1` changes / `2` error |
| `config diff --history N` | the same, and `3` rollback rejected by the daemon |
| `config plan` | `0` no changes / `1` error / `2` changes / `3` rejected by the daemon |
| `config apply`, `config rollback` | `0` committed, or nothing to change / `1` error / `3` rejected by the daemon |
| `config confirm` | `0` confirmed / `1` error (unknown handle, connection or daemon failure) |
| `config abort` | `0` aborted and rolled back / `1` error (unknown handle, connection or daemon failure) |
| `config check` | `0` valid / `1` invalid, or warnings with `--strict` (the sibling `rustbgpd --check` status) |
| `config import` | `0` clean / `1` error / `2` written with warnings or skips / `3` refused, no translatable BGP structure |
| `reload` | `0` complete / `1` error or timeout / `2` partly applied / `3` rejected or failed |
| `doctor` | `0` no red check (warnings allowed) / `1` error (no bundle written, or its report could not be printed) / `2` bundle written, a check is red |
| `policy check` | `0` clean / `1` error or compile diagnostics / `2` failing test, or no tests under `--fail-on-empty` / `3` coverage too low / `4` denied lint |
| `policy test` | `0` ran / `1` error or compile diagnostics |
| `policy compare` | `0` ran / `1` error or compile diagnostics |
| `policy fmt` | `0` clean or formatted / `1` needs formatting (`--check`) or error |

Some arguments are checked only after parsing, such as an address in `bfd show`
or a combination of `rib` filters. Those errors use the command's error code,
`1` or `2`, not `64`.

For commands that support `--json`, stdout carries the command's result
document, or nothing when the request fails before a result exists. Error
messages are plain text on stderr. There is no common JSON error object.
A nonzero exit can still carry a complete result, for example a diff with
changes, a rejected plan, a red doctor check, or a policy compile error.
`policy explain --direction import` returns a document and exits `1` for
`cache_disabled` or `no_session`. Check the exit code as well as the
document: `policy check` can report `ok: true` and still exit `3` or `4`.

Partial output is not a result document. `--json-lines` writes route records as
pages arrive and ends with an `end` record; a later failure omits that record,
exits 1, and leaves the earlier rows on stdout. Human `rib received PEER
--pre-policy` likewise streams rows as pages arrive, then exits 1 with a
warning on stderr if a later page fails. Discard partial output when the exit
code is nonzero; use `--json` where the command waits for all pages. Event and
watch streams with `--json` are one JSON object per line, not a result
document. A closed stdout, as in `rbgp rib | head`, ends the command with its
error code and no message; `doctor` still saves its bundle and prints the path
on stderr.

`rbgp shutdown`, a global policy-chain change, and an all-peers `rbgp gshut`
change every session at once. When stdin and stdout are both terminals, they
name the target endpoint and scope and ask `[y/N]` first; any answer other than
`y` or `yes` aborts with exit code `1` and changes nothing. `-y`/`--yes` skips
the prompt. Non-interactive runs, such as scripts and pipelines, never prompt.
The policy-chain and `gshut` commands require an explicit scope: `--global`
(policy chains) or `--all` (`gshut`) for the daemon-wide scope, or `--neighbor`
for one peer. Omitting both is a usage error (exit code `64`) and nothing is
sent to the daemon. `rbgp shutdown` is always daemon-wide and takes no scope
flag.

## Connection and authentication

The default endpoint is `unix:///var/lib/rustbgpd/grpc.sock`. Use `-s`/`--addr`
or `RUSTBGPD_ADDR` for another Unix socket, plaintext `http://host:port`, or
`https://host:port`. HTTPS requires an explicit PEM CA bundle; the CLI does
not load system trust roots or provide an insecure verification bypass.

```bash
rbgp -s https://router.example:50051 \
  --tls-ca ca.pem --tls-cert operator.pem --tls-key operator.key health
# Connect by IP while verifying the certificate's DNS name:
rbgp -s https://192.0.2.1:50051 --tls-server-name router.example \
  --tls-ca ca.pem --tls-cert operator.pem --tls-key operator.key neighbor
```

For a link-local server, include the client interface in the address:
`-s 'https://[fe80::1%eth0]:50051'`. By default, `rbgp` checks the certificate
against `fe80::1`. Use `--tls-server-name` if the certificate names the server
by DNS instead.

The matching environment variables are `RUSTBGPD_TLS_CA`, `RUSTBGPD_TLS_CERT`,
`RUSTBGPD_TLS_KEY`, and `RUSTBGPD_TLS_SERVER_NAME`. HTTPS is the native mTLS
client mode, so the CA, client certificate and client key are required. The
client negotiates TLS 1.3 only and offers the `X25519MLKEM768` hybrid
key-exchange group, then P-384. TLS
options are rejected for Unix sockets and plaintext TCP before files are read
or a connection is attempted. The daemon's `[security.grpc.roles]` map must
authorize the client certificate's principal.

`--token-file`/`RUSTBGPD_TOKEN_FILE` remains independent and can accompany TLS
when the endpoint also requires a bearer token. Doctor reports TLS and the
supplied credential kinds; the daemon's `grpc_authz` logs remain authoritative
for the resolved principal and role. Trust, certificate-name, client-certificate
and application authorization failures are different: a certificate trusted
by the TLS listener can still be denied by the role map.

When the connection attempt ends in a TLS error, `rbgp` has sent no request, and
repeating the command does not help until the cause is corrected. An `http://`
endpoint that names a TLS port gives no TLS error: `rbgp` reports a lost
connection, and the daemon logs `rejected gRPC mTLS handshake`.

## Commands

Root help groups commands by task: Inspect, Routes, Policy, Configuration,
Diagnostics, and Reference. `rbgp man` uses the same groups in its command
index. Existing command paths and aliases are unchanged; use
`rbgp <command> --help` for each command's flags and subcommands.

`rbgp --help`, `rbgp neighbor --help`, and `rbgp rib --help` include examples
for common inspection tasks. The same examples appear in `rbgp man`.

Named configuration objects use `list` and `get` for inspection, `set` for
full-definition creation or replacement, and `delete` for removal. `add`
creates a resource or injects a route; it does not promise replacement of an
existing definition. Existing bare commands such as `rbgp neighbor` and
`rbgp rib` keep their inspection defaults. EVPN mutation names such as
`add-mac-ip` retain their existing syntax.

### Runtime Snapshot

```bash
rbgp global       # ASN, router ID, listen port, TCP-AO support
rbgp nexthop [ADDR] [--unreachable] # tracked and recursive next-hop state
rbgp health       # core-actor readiness and operational counts
rbgp health --liveness # authenticated gRPC responsiveness only
rbgp doctor       # triage checks + redacted support bundle (tar.gz)
rbgp doctor --pre-upgrade config.toml # add read-only pre-upgrade checks for the config the upgraded daemon boots
rbgp metrics      # Prometheus metrics snapshot
rbgp top          # live terminal dashboard
```

Lightweight one-shot reads have a 30-second deadline for the complete RPC
response, including its body, on TCP and Unix sockets. Each automatically
fetched RIB page gets its own deadline. Config status, history and last-reload
use the same limit. Timeout errors name the RPC and its budget.

If a later page fails, human and ordinary JSON listings of best, accepted
or advertised unicast routes print no routes. `--json-lines` keeps the rows
already printed but omits the end record. Human `rib received PEER --pre-policy`
also streams rows and warns on stderr if the listing ends early with an error.
Check the exit code before using the output.
An unbounded human `rib`, `rib received`, or `rib advertised` listing prints a
hint on stderr when a page reports more than 100,000 matching routes. Use
`--json-lines` to stream routes as pages arrive or `--limit 1000` to fetch one page.

The CLI does not retry failed unicast listing pages. FlowSpec listings can
restart after a rule change. Doctor retries `GetHealth` once on `UNAVAILABLE`
unless the daemon reports a shutdown or recovery fence. A healthy retry
still leaves a warning.

Doctor keeps successfully collected evidence when a read times out and marks
the affected bundle section incomplete. Its effective-config export has a
separate 30-minute-and-30-second allowance for the server's supported large
configuration operation and response transfer. This is a per-call limit, not
a 30-second limit on the whole doctor command. `rbgp config effective` uses
the same allowance. For `--pre-upgrade`, the timestamps bracket separate
observations. A passing result does not prevent a new transaction.

On Linux, if doctor sees that the daemon behind the Unix socket has no free
file descriptors, it reports that failure before collecting RPC data. If
`CheckLiveness` times out after two seconds, doctor skips the remaining RPCs
and saves the local evidence.

`rbgp --json doctor` prints one object with `bundle`, `ok`, `checks[]` (`name`,
`status`, `detail`) and `sections`; `--pre-upgrade` adds `pre_upgrade`. A closed
stdout does not stop the bundle: `rbgp doctor | head` still writes it, prints
its path on stderr and exits 1.

Runtime-only mutations wait up to 11 minutes: neighbor session controls,
`prepare-restart`, `gshut`, route injection, EVPN runtime controls and
`shutdown`. Peer-manager mutation waits have a 10-minute daemon-side bound.
Route injection (unicast, EVPN and FlowSpec) waits directly on the RIB without
a daemon-side bound, so its 11-minute limit bounds only the client's wait.
Changes the daemon persists to its configuration wait up to 31 minutes:
neighbors, dynamic-neighbor ranges, policies, neighbor sets, chains, peer groups
and FIB tables. On expiry the command exits 1 with an outcome-unknown error that
says what to check. The daemon may still apply the change, so the CLI never
retries it.

`reload` sends SIGHUP to the daemon behind the local Unix socket through a
pidfd (it needs permission to signal that process) and polls
`GetLastSighupReload` every 500 ms until a reload that started after its
signal has settled. A signal that lands during another reload is served by one
follow-up reload, which counts. If the daemon behind the socket exits or
restarts while it waits, it exits 1 with the outcome unknown. `--timeout` (600
seconds by default) bounds the whole command, connection setup included, and
exits 1 on expiry, saying whether SIGHUP was sent; if it was, the reload may
still be running, so read `rbgp config last-reload` before sending another.

If the reload changes the socket's bearer token, the old token can pass the
first read but fail on the next poll. The error says `SIGHUP was sent` and
the command exits 1. Read `rbgp config last-reload` with the new token.
Using the new token before the daemon loads it fails before the signal.

`mrt-dump` waits up to 31 minutes and also exits 1 on expiry, but its
outcome differs. Disconnecting requests cancellation of an unfinished dump,
including one still encoding or writing. The daemon waits for active blocking
work to stop and discards the temporary file before publication. A file already
published is preserved. Check the `[mrt] output_dir` directory for a new file
before triggering another. `--json` prints `{"file_path":"..."}`.

Each config-transaction RPC waits up to 31 minutes, just past the daemon's
30-minute operation bound: `config diff`, `plan`, `apply`, `confirm`, `abort`
and `rollback`, streamed or unary. `apply` without `--plan-token` makes two
such calls, a plan and then the apply. An expired `apply`, `confirm`, `abort`
or `rollback` exits 1 with an outcome-unknown error: the transaction may still
commit or roll back, so check `rbgp config history` or `rbgp config status`
before acting again. The commit-confirm window is a daemon-side auto-revert
timer, not a client wait.

In `rbgp --json config status`, a `confirmation` whose `status` is `pending`
with `timeout_seconds` and `deadline_unix_seconds` both zero means the daemon
is still applying the change. Wait until the apply finishes and both values
become nonzero, then verify the change and confirm within the window. The
confirmation ID alone does not mean the change took effect.

Advertised diff's aggregate deadline, TUI refresh limits and live watches
retain their existing behavior.

In `rbgp top`, select a peer and open its detail, then press `r` to open the
on-demand route explorer. `v` cycles the global unicast Best table and the
peer's Received, Advertised, and Rejected tables, `f` toggles IPv4/IPv6
unicast, `/` sets an exact prefix filter (with a longer-prefixes toggle), and
`n`/`p` follow server pages while `Space`/`PgDn` move within one. `Enter` on a
Best row, or `e` with a typed or selected prefix, runs the existing export
explanation for that prefix and peer. The view is on demand; it does not
continuously poll the RIB.

### Config Transactions

```bash
rbgp config check config.toml    # offline; runs rustbgpd --check next to rbgp
rbgp config check --strict config.toml   # warnings exit 1
rbgp config plan config.toml
```

`rbgp config check FILE` runs the `rustbgpd` binary beside `rbgp` with
`--check FILE`; it does not contact the daemon or search `PATH`. `--strict`
passes `--strict`, so configuration warnings exit 1. Output and exit status
belong to that validator. `--json` has no effect and warns on stderr.

To roll back automatically if you lose access, **do not run a plain apply
first**. Review the plan. If it exits `2` (committable), append
`--confirm-id deploy-123 --confirm-timeout 120` to the printed `next:`
command. Keep its required runtime snapshot token and any plan token.
For JSON, save the plan and review it before applying. Without `--plan-token`,
the CLI plans the file again and can commit edits made since your review.

```bash
rc=0
plan=$(rbgp --json config plan config.toml) || rc=$?
printf '%s\n' "$plan"
[ "$rc" -eq 2 ] || exit "$rc"
```

After review, use both tokens from that plan in the same shell:

```bash
RUNTIME_SNAPSHOT_TOKEN=$(jq -er '.runtime_snapshot_token | strings | select(length > 0)' <<<"$plan") || exit 1
PLAN_TOKEN=$(jq -er '.plan_token | strings | select(length > 0)' <<<"$plan") || exit 1
rbgp config apply config.toml --expected-runtime-snapshot-token "$RUNTIME_SNAPSHOT_TOKEN" \
  --plan-token "$PLAN_TOKEN" \
  --confirm-id deploy-123 --confirm-timeout 120
rbgp config status
```

After commit, verify the change. Choose **one** before the deadline:

- **Keep** the change and cancel automatic rollback: `rbgp config confirm deploy-123`.
- **Undo** the change now: `rbgp config abort deploy-123`.

If you do neither, the daemon attempts rollback after 120 seconds, even
if you disconnect. The human prompt repeats your connection options.
A pending status with zero timeout and deadline means apply is still running.

To [undo an earlier commit](../../docs/reference/operations.md#the-transactional-quartet-check-compare-commit-confirmed-rollback),
start with `rbgp config history`. **Row 1 is not a guaranteed undo.**

```bash
rbgp config diff config.toml   # exits 0 no changes / 1 changes / 2 error, like diff(1)
rbgp config effective                       # dump running post-defaults config (redacted TOML; -j for JSON; bounded to 384 MiB)
rbgp config last-reload                     # latest SIGHUP outcome, effect receipt and convergence (applied/converging/converged)
rbgp reload [--timeout 600]                 # SIGHUP the local daemon, wait for that reload; exit 0 complete / 2 known_partial / 3 rejected or failed

# Translate a BIRD 2/3 / FRR / GoBGP config (local, no daemon; policy is
# never translated — skipped constructs are reported with line numbers
# for hand-translation to .rpol). Exit codes: 0 clean, 1 error,
# 2 translated with warnings/skips, 3 refused.
# The report goes to stderr; with --json (requires --out) it is one JSON
# object on stdout, and exit codes 1 and 3 leave stdout empty.
rbgp config import <source> [--format bird|frr|gobgp] [--out <path>]
```

### Peers and BFD

The `neighbor add` line shows common options; `rbgp neighbor <addr> add --help` lists them all. The `--local-asn-mode` values are defined in [Local ASN override](../../docs/reference/configuration.md#local-asn-override-local_asn-and-local_asn_mode). `neighbor add` also accepts `--allow-own-as N` (0 through 10), `--as-override` or `--no-as-override`, `--remote-port PORT` (1 through 65535), `--passive` or `--no-passive`, and `--connect-retry-time SECONDS` (1 through 300). Omitted values inherit the peer group or the default; the `--no-*` forms turn off inherited booleans. `--as-override` conflicts with `--no-as-override`, and `--passive` conflicts with `--no-passive`. `neighbor add` and `neighbor delete` persist by rewriting the config canonically (comments and layout are lost; mode becomes `0600`), and their `next:` hint repeats connection options by file path only (never a token or key value). Adding an eBGP neighbor whose effective policy is missing prints a warning when RFC 8212 is enforced.

```bash
rbgp neighbor
rbgp neighbor --wide                        # add Source/MsgRcvd/MsgSent/Flaps/RRC/Slow/PfxRcd columns
rbgp summary                                # alias for neighbor list
rbgp summary --state not-established        # also established, idle, connect, active, open-sent, open-confirm; conflicts with an address
rbgp summary --peer-group <name>            # only members of this peer group; conflicts with an address
rbgp neighbor <addr>
rbgp neighbor <addr> --compare <NEIGHBOR>   # compare live update-group membership
rbgp neighbor <addr> add --remote-asn <asn> [--peer-group <name>] [--families <list>] [--route-server-client|--no-route-server-client] [--per-client-best|--no-per-client-best] [--role <role>] [--strict-role|--no-strict-role] [--no-add-path] [--local-address <ip>] [--local-asn <asn> [--local-asn-mode replace|keep-global|prepend-both]]
rbgp neighbor <addr> enable
rbgp neighbor <addr> disable --reason "maintenance"
rbgp neighbor <addr> reset [--reason "maintenance"]   # Cease/Administrative Reset; static peers retry, dynamic peers reconnect inbound
rbgp neighbor <addr> refresh-in             # re-apply import policy via inbound route refresh
rbgp neighbor <addr> refresh-out            # re-send this peer's current exportable outbound routes
rbgp neighbor <addr> replay-out             # explicit unicast replay; scheduling acknowledgement only
rbgp neighbor <addr> delete
rbgp neighbor prefix-limits                 # compare inbound prefix limits with current counts; suggest values
rbgp neighbor prefix-limits --clients-yml   # the suggestions as arouteserver clients.yml entries
rbgp neighbor swp1 delete                   # <addr> may name an unnumbered peer by its interface

rbgp dynamic-neighbor list
rbgp dynamic-neighbor add 10.0.0.0/24 --peer-group ix-members
rbgp dynamic-neighbor delete 10.0.0.0/24

rbgp peer-group list                       # manage [[peer_groups]] entries
rbgp peer-group set <name> --from-file group.json   # full definition; see below
rbgp peer-group delete <name>               # remove the group; fails if absent or still referenced
rbgp peer-group attach <addr> --group <name>   # bind a neighbor to a group
rbgp peer-group detach <addr>                  # unbind
rbgp neighbor-set list                     # manage [[neighbor_sets]] used by policy
rbgp neighbor-set get <name>                # show configured addresses, remote ASNs and peer groups, not live members
rbgp neighbor-set delete <name>             # remove the set; fails if absent or still referenced by policy
rbgp neighbor-set set <name> --from-file set.json

rbgp bfd
rbgp bfd show <addr>
rbgp rpki validate 192.0.2.0/24 64496       # complete verdict + bounded covering VRPs
rbgp rpki list                               # paged effective VRP table
rbgp rpki list 192.0.2.0/24 --below --origin-asn 64496
rbgp rpki aspa 64496                     # merged providers, presence and truncation
rbgp rpki verify-path --role peer --neighbor-asn 64496 "64496 64497"
rbgp rpki caches                             # configured caches + accepted RTR epochs
rbgp bmp                                     # configured BMP collectors + connection state
```

`rbgp peer-group set NAME --from-file FILE` replaces the named group with the
complete JSON definition in `FILE`; use the original definition file, not the
output of `rbgp --json peer-group get NAME`. That view is not an editable
export: it contains `name` and inline policy counts
(`inline_import_policy_count`, `inline_export_policy_count`), not the
statements. `peer-group set` rejects those unknown keys; stripping them and
writing the rest would replace the inline policies with empty lists. A
complete definition file looks like this:

```json
{
  "families": ["ipv4_unicast", "ipv6_unicast"],
  "required_families": ["ipv4_unicast"],
  "hold_time": 90,
  "max_prefix_restart_seconds": 300,
  "route_server_client": true,
  "import_policy": [
    {
      "action": "permit",
      "prefix": "198.51.100.0/24",
      "ge": 24,
      "le": 24
    }
  ]
}
```

In `rpki caches`, `Address` is the configured cache address, either a
numeric `IP:port` in canonical form or a host name and port as written. For a host-name cache
whose latest connection attempt failed, the human output prints an indented
`Last error: ...` line under that cache's row. JSON adds `last_error` to each
cache row (`null` when there is no failure or the daemon predates the field);
`--json-version 1` wraps the `rpki caches` object as `rbgp-json/1.9`, like the
other `rpki` actions; plain `--json` prints the object without an envelope.

`Expire(s)` is the lifetime of the retained data, not the
time left. It starts at the configured interval. A nonzero Expire in End
of Data replaces it. Both are capped at two days and by `max_expire_interval`
if set. The data expires when `Age(s)` reaches that
interval. JSON has it as `effective_expire_seconds`, `null` from an older daemon.

In `bmp`, `Address` is the configured collector socket address in canonical
form, the same value as the `collector` label on the BMP metrics. `State` is
`connected` while the daemon has an established BMP connection and
`disconnected` otherwise. Below a disconnected collector, a `Last error: ...`
line says why the last attempt failed or the last connection ended. In JSON
this is `last_error`. It is `null` while connected, before any failure, and
when the daemon ended the connection, for example to send its tables again.
`--json` prints `{"collectors":[{"address":"...","connected":true,"last_error":null}]}`.
`bmp` is unversioned JSON and `--json-version` is rejected. A daemon that
predates `BmpService.ListCollectors` returns `UNIMPLEMENTED`.

In `nexthop`, each row is one origin for one address: a tracker row has no
`table_id` and counts observed candidate paths across unicast and VPN; a
recursive-resolver row has its table id and counts dependent projected routes
for that table. Tracking and FIB programming are mutually exclusive.
`--unreachable` returns only
entries in state `unreachable`. When next-hop tracking is off the human output
prints `Next-hop tracking: disabled (recursive resolver entries still listed)`
and still lists resolver entries. With an exact address, up to eight dependent
prefixes print below each row. `--json` prints `tracking_enabled` and `entries`,
with `table_id` and `metric` as `null` when absent; it follows every page.
`nexthop` is unversioned JSON and `--json-version` is rejected. A daemon that
predates `RibService.ListNextHops` returns `UNIMPLEMENTED`.

When the RIB takes more than two seconds or is unavailable, `neighbor`
(alias `summary`) and peer detail still show managed sessions. `Tx Pfx` shows
`?`. Check stderr even for an empty list: a warning means dynamic neighbors
known only through retained routes may be missing.

In JSON, read `prefixes_sent` only when `rib_status` is `available`. A zero then
means zero. For `timeout`, `unavailable` or `unbound` (interface without a peer
address), the count is `null`. `prefixes_received` comes from the session.
See [Partial neighbor listing](../../docs/reference/api.md#partial-neighbor-listing).

`prefixes_received` counts every family, but `prefixes_sent` (`Tx Pfx`) only
IPv4 and IPv6 unicast. Peer detail has `prefixes_sent_by_family`, and prints a
`Sent by Family` line once another family has routes. For a session with
route target constraint, it prints `Route Target Memberships`
(`rtc_memberships_received`): at 0 the neighbor is sent no VPN or EVPN route.

Neighbor addresses accept IPv4, IPv6, and scoped link-local IPv6 such as
`fe80::1%eth0` or `fe80::1%7`. Omit the address to list neighbors; `list` is
not a neighbor subcommand.

Experimental `replay-out` targets one Established peer that negotiates only
IPv4/IPv6 unicast, with a unique IP address among managed peers. It requires a
connected BMP collector whose `monitor` list includes `rib_out_post` and omits
`rib_in_pre` (for example `monitor = ["rib_out_post"]`; the default
`["rib_in_pre"]` is not eligible). Its response confirms scheduling only. See the
[replay contract](../../docs/reference/api.md#replay-one-peers-unicast-routes-with-terminal-eors)
for monitoring reset behavior, completion evidence, and the five-second bound.

`rpki aspa` returns up to 256 sorted effective providers with explicit `found`,
`complete`, and `omitted` fields in JSON. AS 0 appears only as a sole provider.
`rpki verify-path`
requires the **local receiving role** (`none`, `provider`, `customer`, `peer`,
`route_server`, or `route_server_client`; `rs` and `rs-client`
are accepted aliases) and an explicit nonzero neighbor ASN. Only
`route_server_client` skips the first-AS check; `customer` selects downstream verification.
The literal path accepts nonzero decimal ASNs and `{ASN ASN}` sets, at most
4096 ASNs and 65536 input bytes. Empty quoted paths and AS_SETs produce an
`invalid` verdict; malformed braces, AS0, and missing context are usage errors.
All three verdicts (`valid`, `invalid`, `unknown`) exit successfully; this is a
diagnostic, not a policy acceptance check. JSON includes `validation` and a
nullable `invalid_hop` customer/provider pair. Both commands need an authoritative
ASPA snapshot and use the normal 30-second unary read deadline. See the
[API contract](../../docs/reference/api.md#aspa-provider-and-path-diagnostics).

`rpki validate` requires the daemon's first authoritative VRP snapshot. Before
that snapshot it fails with `UNAVAILABLE`, or with `FAILED_PRECONDITION` if no
cache is configured; an authoritative empty snapshot returns `not_found`. JSON
reports the canonical prefix, origin ASN, typed validation, `complete`, exact
`omitted`, and up to 256 effective covering VRPs. AS0 VRPs remain visible but
never authorize the queried route.

`rpki list [PREFIX] [--below] [--origin-asn N]` walks every page of the current
effective VRP table and prints rows ordered IPv4 before IPv6, then prefix
address, prefix length, origin ASN, and max length. Without a filter it lists
the whole table; `PREFIX` selects VRPs covering it, and `--below` selects
equals or more specifics. `--origin-asn` accepts AS0 as a real filter value.
Text prints a `Prefix` / `MaxLength` / `Origin ASN` table (or `VRPs: none`);
`--json` prints `{"vrps":[{"prefix":"CIDR","max_length":N,"origin_asn":N}]}`.
It needs the daemon's authoritative VRP table and reports the missing snapshot
instead of an empty list. If the table changes during the walk the daemon
returns `ABORTED`, and the CLI reports that the table changed and says to start
again.

`dynamic-neighbor add` requires its peer group to exist first. The
[Quickstart operating example](../../docs/tutorials/quickstart.md#5-operate) creates the
passwordless `ix-members` group from ordinary JSON before adding the range.

`neighbor add` preserves omission for peer-group inheritance. Positive and
`--no-*` forms create explicit boolean overrides; any Add-Path option emits the
complete atomic block, while `--no-add-path` explicitly disables it. The CLI
sends only the presence-aware `intent` carrier and never retries with legacy
semantics; a daemon predating v0.65 rejects the RPC because it does not read
that field.

#### Neighbor detail and comparison JSON

`rbgp --json neighbor ADDR` (`neighbor-detail-v2`) always includes these top-level fields. The six counters count BGP messages, not prefixes. They survive session replacement and reconfiguration; deleting the neighbor or restarting the daemon clears them. A retention-only row reports zero, not the former session's totals.

| Field | Meaning |
|---|---|
| `messages_received`, `messages_sent` | Totals across OPEN, KEEPALIVE, UPDATE, NOTIFICATION and ROUTE-REFRESH. Sent counts writer queue admissions or, for periodic KEEPALIVEs, write attempts; it does not confirm delivery. |
| `updates_received`, `updates_sent` | UPDATEs, including End-of-RIB. Receive counts decoded UPDATEs in Established, before import policy; an UPDATE received earlier counts toward `messages_received` only. Send counts writer queue admissions. |
| `notifications_received`, `notifications_sent` | Decoded incoming NOTIFICATIONs and outgoing NOTIFICATIONs admitted to the writer, across all codes and subcodes. |
| `distribution_mode` | The API's `effective_distribution_mode` for live unicast selection. In precedence order: `add_path`, `per_client_best`, `orr` (resolved vantage), `single_best`. `unknown` means no active outbound registration, no RIB observation, or an unspecified or unrecognized API value. |
| `role_negotiated` | True when the peer's OPEN supplied a compatible RFC 9234 role for the configured local role. This can already be true in OpenConfirm. False also covers a stale or missing session observation. |

`negotiated_session` is omitted without an Established-session snapshot. Within it an absent optional scalar means the daemon did not report it; false and zero are explicit values.

| Field in `negotiated_session` | Meaning |
|---|---|
| `hold_time_seconds` | Smaller of the two OPEN hold times, in seconds; zero disables the hold timer and periodic KEEPALIVEs. |
| `remote_router_id` | BGP Identifier from the peer's OPEN, in dotted-decimal notation; not its transport address. |
| `local_address`, `keepalive_interval_seconds` | Local transport address and keepalive send interval of the Established session. Omitted for another session state and by older daemons. |
| `peer_route_refresh`, `peer_enhanced_route_refresh`, `peer_extended_message` | Independent booleans: the peer advertised Route Refresh, Enhanced Route Refresh or Extended Message respectively in its OPEN. |
| `outbound_max_message_bytes` | Send-side BGP message ceiling in bytes: 65535 if the peer advertised Extended Message, otherwise 4096. Not the receive limit. |
| `graceful_restart.peer_families` | Peer-listed ordinary GR families that were negotiated and that rustbgpd can retain, in numeric AFI/SAFI order using configuration labels. With no such family the whole `graceful_restart` object is omitted, even for an LLGR-capable peer. |
| `graceful_restart.peer_restart_time_seconds` | Restart Time from the peer's GR capability, in seconds, including zero; before any local retention cap. Reported even if the local helper is disabled. |

`selection_deferral` is omitted when the RIB returns no family rows. During a planned restart each `selection_deferral[]` row describes one family, not a timer private to this neighbor.

| Field | Meaning |
|---|---|
| `waiter_state` | This peer's state in the frozen roster: `not_in_roster`, `awaiting_session` (not connected or connected but not yet classified), `awaiting_eor`, `awaiting_refresh` (collision recovery), `satisfied` or `excluded`. A released row retains its last state. |
| `blocking_waiters` | Number of peers still blocking this family: connected but not classified, waiting for End-of-RIB, or waiting for refresh completion. A still-disconnected roster member does not count. Zero is explicit, including after release. |
| `remaining_millis` | Whole milliseconds to the startup deadline on an armed gate. JSON omits the API's zero, including on dormant or released gates and when less than a millisecond remains. |
| `release_reason` | Omitted until release. `all_eor` means normal completion, `collision_refresh` completion by collision refresh, `all_excluded` no satisfied waiter, and `timer` an armed gate reached its deadline. |

`rbgp --json neighbor ADDR --compare OTHER` (`neighbor-update-group-comparison-v1`) returns a comparison instead of peer detail. A missing comparison or unavailable RIB produces an error, not two `unknown` memberships.

| Field | Meaning |
|---|---|
| `primary_neighbor`, `comparison_neighbor` | The CLI echoes `ADDR` and `OTHER`, respectively, in their supplied spelling. These are not addresses returned or normalized by the API. |
| `primary_membership`, `comparison_membership` | Live outbound membership of the corresponding peer. `grouped` means it uses shared staging (no group ID); a private path reports `policy_peer_context`, `add_path_send`, `per_client_best`, `orr_vantage`, `orf_installed`, `conditional_advertisement`, `sole_neighbor` or `slow_peer`. `unknown` means no live membership or an unspecified or unrecognized API value. Two `grouped` values alone do not imply a shared group; read `verdict`. |
| `verdict` | Comparison outcome: `shared`, `separate`, `private`, or `unknown`. |
| `differences` | Labels of the membership inputs that differ (`export_policy`, `session_kind`, `route_reflector_client`, `local_role`, `rfc1997_mode`, `negotiated_families`, `llgr_families`, `per_client_best`, or `unknown`). Omitted when the list is empty. |

### Routes, Policy, and Dataplane

```bash
rbgp rib
rbgp rib --age                              # append original receive age
rbgp rib --count                            # best-route count only
rbgp rib lookup 203.0.113.99                # global Loc-RIB longest-prefix match
rbgp --json rib lookup 2001:db8::7/128      # same best-path explanation as JSON
rbgp rib received <addr>
rbgp rib received <addr> --prefix 203.0.113.0/24
rbgp rib received <addr> --origin-asn 64496 --limit 100
rbgp rib received <addr> --origin-asn 64496 --limit 100 --page-token '<token>'
rbgp rib received <addr> --rpki-state invalid --aspa-state unknown
rbgp rib received <addr> --as-path-contains 64496
rbgp rib received <addr> --age
rbgp rib received <addr> --count
rbgp rib received <addr> --rejected         # retained rejected routes with reject reasons
rbgp rib received <addr> --pre-policy       # retained input before import policy (needs retain_pre_policy)
rbgp rib recv <addr>                        # alias
rbgp rib advertised <addr>
rbgp rib advertised <addr> --prefix 203.0.113.0/24 --longer
rbgp rib advertised <addr> --age
rbgp rib advertised <addr> --count
rbgp rib sent <addr>                        # alias
rbgp rib --prefix <prefix> --explain
rbgp rib --prefix <prefix> --explain --explain-peer <peer>   # scope the explain to one peer's Add-Path send view
rbgp rib --prefix <cidr> --rd <rd> --explain   # VPNv4/VPNv6 best path for one RD and prefix
rbgp rib blackholes
rbgp rib fib
rbgp rib fib --limit 500 [--page-token <token>]   # one bounded page
rbgp rib bgpls    # selected BGP-LS routes (RFC 9552), walking every bounded page
rbgp rib vpn      # VPNv4/VPNv6 routes (RFC 4364/4659, SAFI 128), walking every bounded page
rbgp rib labeled  # labeled-unicast routes (RFC 8277, SAFI 4), walking every bounded page
rbgp rib rtc      # best RT-Constrain routes (RFC 4684, SAFI 132), walking every bounded page
rbgp vrf          # configured SRv6 VPN-edge VRFs and their status
rbgp rib add <prefix> --next-hop <ip> [--origin <igp|egp|incomplete>] [--local-pref <n>] [--med <n>] [--as-path "<asn> <asn>..."] [--communities <c1,c2,...>] [--large-communities <c1,c2,...>] [--path-id <n>]   # --origin also accepts 0/1/2
rbgp rib delete <prefix> [--path-id <n>] [--allow-missing] [--owner <name> | --override-owner]   # a leased (ADR-0141) route needs its owner, or the override
rbgp diff snapshot from-bgp <session.tsv> --neighbor <client> --family vpnv4 --generation 7   # also vpnv6 and evpn (types 1–5); capture both OPENs through End-of-RIB
rbgp diff snapshots <incumbent.ndjson> <rustbgpd.ndjson> [--family vpnv4]   # offline comparison, including RR attributes; exit 0/1/2
rbgp diff advertised --against <snapshot.ndjson>   # compare live Adj-RIB-Out against an incumbent NDJSON snapshot (read-only; own 0/1/2 exit contract)
rbgp diff snapshot from-mrt <file> --view adj-rib-out-capture --neighbor <addr> --neighbor-asn <asn>   # offline: produce an rbgp-ribsnap/2 snapshot from an incumbent MRT dump (see docs/how-to/ribdiff.md; from-bmp for BMP captures)

rbgp policy list
rbgp policy get <name>
rbgp policy set <name> --from-file policy.json
rbgp policy delete <name>
rbgp policy chain show [--neighbor <addr>]
rbgp policy chain set-import (--global | --neighbor <addr>) [--yes] <names...>
rbgp policy chain set-export (--global | --neighbor <addr>) [--yes] <names...>
rbgp policy chain clear-import (--global | --neighbor <addr>) [--yes]
rbgp policy chain clear-export (--global | --neighbor <addr>) [--yes]
rbgp policy explain --neighbor <addr> --prefix <cidr> --direction import|export [--path-id <n>]
rbgp policy check <file.rpol>                          # parse, typecheck, and run in-language tests in-process (no daemon)
rbgp policy check <file.rpol> --coverage-matched-min 100 # require every source term to match a test route; --coverage-min gates evaluated terms separately
rbgp policy check <file.rpol> --fail-on-empty --deny-lints=unreachable-term # CI gate: fail without tests or on a shadowed term
rbgp policy fmt <file.rpol>... [--check]               # canonical .rpol formatter (in-place; --check for CI; - = stdin)
rbgp policy test <file.rpol> --policy <name> --direction import|export [--neighbor <addr>]   # dry-run over the live RIB
rbgp policy compare <file.rpol> --neighbor <addr> --policy <name> [--replace <member>] [--direction import]   # changes vs the installed chain
rbgp policy stats --direction import|export|both [--neighbor <addr> | --allow-partial] [--all]  # live per-term hit counters
rbgp policy counters --direction both                     # alias
rbgp policy conditional-advertisements                  # conditional advertisement state (alias: conditional)

rbgp flowspec
rbgp flowspec received 192.0.2.1 -a ipv4_flowspec
rbgp flowspec advertised 192.0.2.1 -a ipv4_flowspec
rbgp flowspec add -a ipv4_flowspec --match "dest=192.0.2.0/24 port==80" --action drop
rbgp flowspec add -a ipv4_flowspec --match "dest=192.0.2.0/24" --match "port>=1024 & <=65535" --action drop
rbgp flowspec add -a ipv4_flowspec --match "proto==6 tcp-flags=0x0012/any" --action drop
rbgp flowspec delete -a ipv4_flowspec --match "dest=192.0.2.0/24 port==80" [--allow-missing] [--owner <name> | --override-owner]
rbgp flowspec delete -a ipv4_flowspec --match "dest=192.0.2.0/24" --match "port==80, ==443"
rbgp fib-table list
rbgp fib-table set edge --table-id 1000 --metric 200 --protocol 201 --families ipv4_unicast,ipv6_unicast
```

Use `rbgp fib-table set ... --policy NAME` to select a decision-only `.rpol`
policy. Each set replaces the table, so repeat `--policy` to keep the filter.
Upgrade the daemon first: an older daemon can ignore the field and install
unfiltered routes before the CLI reports the mismatch.

`--protocol` sets the Linux route protocol number, 5 through 255 except 197
(reserved for SRv6). Repeat it on every `set` or the table reverts to 186 (BGP).

`--resolve-via-table TABLE` enables recursive next-hop resolution through that
Linux table (1 through 254 or 256 through 4294967295; omit to disable).
`--preferred-source ADDR` sets the `src` address on installed routes; repeat
or comma-separate at most one IPv4 and one IPv6 address.

Use `--table-id 254` for the Linux `main` table. It needs `--max-routes` and
`--allowed-neighbor` or `--allowed-peer-group`, and `--allow-default-route` if
BGP may set the default route. Read
[Install into the main table](../../docs/reference/configuration.md#install-into-the-main-table)
first.

In `fib-table list --json`, `families: []` means both unicast families and an
empty `allowed_*` list means every peer or group. `resolve_via_table` is `null`
when recursive next-hop resolution is disabled. Each table row also carries
`lookup_rule`, keyed by unicast family with `present`, `none` or `unknown`.
An older daemon gives `unknown` without a warning. In text output, `none`
comes with an example `ip rule` command.
Check rule priority and selectors before adding it.

`diff snapshot from-bgp` requires `--neighbor` and `--family` (`vpnv4`,
`vpnv6` or `evpn`). `--generation` sets the capture round stamped into the
snapshot (default 1); snapshots compared with `diff snapshots` must carry the
same generation. `diff snapshots --family` requires both inputs to cover that
family, even when both tables are empty.

`drop` means `rate=0`. To rate-limit a rule instead, repeat the add with
the same family and match components and replace `--action drop` with
`--action rate=1000` (bytes per second). To undo that change, repeat the
original add. Only `redirect` may repeat within a rule. For both sampling
and terminal behavior, use `--action sample,terminal`. Listings can also show
`redirect-to-ip=<addr>` and `copy-to-ip=<addr>`, which `--action` does not
accept.

For `tcp-flags` and `fragment`, `/any` tests whether at least one masked bit
is set. `tcp-flags=0x0012/any` matches SYN or ACK, including both. `/match`
or no suffix requires both. `!` negates the test: `tcp-flags=!0x0012/any`
matches neither. Older daemons reject `/any` and list any-bit masks without
a suffix. Don't replay those bare masks as input: they would require all bits.

Quote a listed match containing spaces, for example `--match "port>=1024 & <=65535"`,
and repeat the flag for several components, in the listed order. Three cases
don't paste back: the text omits nonzero IPv6 prefix offsets, `--match` rejects
an `unknown=...` component, and the API rejects always-false numeric comparisons
such as `?6` on input.

`rbgp --json flowspec` includes `extended_communities` as
[extended-community strings](#extended-communities-in-json) in response order,
including duplicates and values without a curated action. The field is an empty array when the route has none; `actions` retains
its formatted summaries. In plain JSON and `--json-version 1`, `components`
retains its legacy formatted component summaries; `component_details`
preserves each component's API type, prefix, value, and offset, including zero
offsets and unknown types. Under `--json-version 2` (`rbgp-json/2.1`),
`components` is omitted and `component_details` is the only component
representation.

VPN FlowSpec uses `--family l3vpn_ipv4_flowspec` or
`--family l3vpn_ipv6_flowspec`. Adds require `--rd` and at least one
`--route-target`; repeat `--route-target` for multiple import targets.
Deletes take the same family, RD and match components. RTs are attributes,
so an RT-only add replaces the existing rule; a different RD creates a
different rule that must be retired separately.
The CLI rejects an RD or typed route targets with any non-VPN family before
sending a mutation RPC, including when connected to an older daemon.

```bash
rbgp flowspec add -a l3vpn_ipv4_flowspec --rd 64500:40 --route-target 64500:777 --match "dest=192.0.2.0/24 port==80" --action drop
rbgp flowspec add -a l3vpn_ipv6_flowspec --rd 64500:40 --route-target 64500:777 --match "dest=2001:db8::/48 port==80" --action drop
rbgp flowspec received 0.0.0.0 -a l3vpn_ipv6_flowspec
rbgp flowspec advertised 192.0.2.1 -a l3vpn_ipv6_flowspec
rbgp flowspec delete -a l3vpn_ipv6_flowspec --rd 64500:40 --match "dest=2001:db8::/48 port==80"
```

Without a family filter, listings contain only the two global SAFI-133
families. VPN rows include nonempty `rd` and `route_targets` in JSON and
text; JSON also retains raw RT communities. The scoped API and CLI remain
outside v1. VPN is origination only: remote VPN announcements are decoded
and discarded. Enable each family on the peer as in the
[controller configuration](../../examples/vpn-flowspec-controller/config.toml),
and use the [API capability probe](../../docs/reference/api.md#vpn-flowspec-controller-api)
before mutation. Local acceptance and advertised rows do not prove router
installation or enforcement.

`rbgp flowspec received PEER` inspects retained candidates from one peer,
including infeasible and nonselected rules. JSON rows wrap the ordinary
`route` object with `path_id`, `selected`, `validation`, `reason`, and
`pending`. While revalidation is pending, `validation` and `reason` describe
the last completed result; a candidate with no completed result reports
`validation: "pending"`. This command requires a daemon that acknowledges the
received view and does not fall back to selected routes on older servers.
Ordinary `rbgp flowspec` and its JSON shape remain the selected-route view.
Rules retained under Graceful Restart or Long-Lived Graceful Restart show the
`S` (GR stale) or `L` (LLGR stale) marker in human output and include `"stale":
true` or `"llgr_stale": true` in JSON when set (under `route` in `rbgp flowspec
received --json`, omitted when fresh).

`rbgp flowspec advertised PEER` shows the committed post-export-policy rules
toward one destination peer. Each row's `peer_address` is the source peer,
and export denials omit rows. The command rejects a server that does not
acknowledge the advertised view rather than show its selected routes.

For large accepted unicast listings, use `rbgp --json-lines rib`,
`rbgp --json-lines rib received 192.0.2.1`, or
`rbgp --json-lines rib advertised 192.0.2.1`. Routes are written as each
page arrives, retaining only one response page. Existing `--json` arrays
and `--json --limit` envelopes keep their shapes and print nothing if
fetching a later page fails.

The JSON-lines format starts with a header, contains one nested `route`
record per path (including Add-Path identities), and ends with counts:

```json
{"type":"header","format":"rbgp-rib","format_version":"1.2","view":"best"}
{"type":"route","route":{"prefix":"203.0.113.0/24","path_id":7}}
{"type":"end","returned_count":1,"total_count":42,"complete":false,"next_page_token":"<opaque>"}
```

The route above is abbreviated; real records use the same curated fields
as ordinary route JSON. This is a daemon RIB view, not a wire-complete
`rbgp-ribsnap/2` export. `format_version` is independent of daemon and
protobuf versions: additive optional fields increment the minor version;
incompatible field types, meaning, or removal require a major version.
Consumers must ignore unknown fields within a supported major version.
Version 1.3 identifies the optional `route.next_hop_unreachable` boolean
on received and best rows when `[global.next_hop_tracking]` is enabled.
Streams without this field retain the 1.2 header.
Version 1.2 identifies the optional `route.lease` object on owned routes.
Some 1.1 streams already include it. It carries `owner`, `remaining_ms`
and `generation` (decimal-string `incarnation` and numeric `sequence`);
`remaining_ms` and `generation` can be null.
Version 1.1 adds `next_page_token` to the `end` record; version 1.0
streams have no such field.

An `end` record means the requested walk succeeded. With `--limit`,
`complete: false` means more matching routes exist; `total_count` counts
all matching routes and `returned_count` counts emitted route records.
`next_page_token` is the opaque token for the next page, and is empty
when the walk is complete. Pass it back with `--page-token` and the same
`--limit` and filters to continue. A token is not a durable checkpoint:
once the route table has changed, the daemon can reject the continuation.
The command then fails like any other failed continuation (below); start
again from the first page, without a token.
An empty successful view emits a header and an end with zero counts.
A failed continuation or timeout exits 1 without an end record: previously
emitted routes do not constitute a completed result. The CLI does not
restart the walk or retry stale tokens. A closed pipe exits 1 quietly and
stops fetching. Check both process status and the end record before
accepting a complete result.

JSON-lines supports the existing accepted-unicast filters, `--limit`, and
`--page-token`.
It cannot be combined with `--json`, `--count`, `--explain`, `--age`,
`--rejected`, `--pre-policy`, other RIB families, or `--pager always`.

Complete human `rib`, `rib received`, and `rib advertised` unicast listings
use `--pager auto` by default: a pager starts only when stdout is a terminal,
the terminal height is known, and the complete rendered table plus any
`--limit` footer is taller than the terminal. `--pager never` always writes
directly. `--pager always` requires a terminal and one of those three human
listings; JSON and all other commands are rejected before connecting.

The pager command is the first non-empty value of `RBGP_PAGER`, then `PAGER`,
split on ASCII whitespace without a shell. With neither set, auto mode uses
`less -FRX` and always mode uses `less -RX`, allowing long lines to wrap.
Custom pager arguments are unchanged; set `RBGP_PAGER='less -FRSX'` to opt
back into horizontal scrolling. If auto mode cannot find the
pager executable, it writes the same rendered bytes directly; other pager
startup failures and unsuccessful exits are errors.

`rib received <addr> --rejected` reads a bounded per-peer retention buffer, not
a guaranteed complete history of rejected routes. If the session resets during
a paged listing, run the command again to read the new session. Plain-text output reports
incomplete or unknown completeness with these warnings (using three evictions
as a concrete nonzero example):

```text
WARNING: 3 older rejected route(s) were evicted since session reset; this listing may be incomplete
WARNING: rejected-route eviction count is unavailable from this daemon; listing completeness is unknown
```

These warnings go to stdout, after the table. `--json` prints
`retention_enabled`, `capacity`, `evictions_since_reset` and `rejected_routes[]`;
its rows write communities as the route views do. The view takes no family,
prefix, attribute or `--limit` filter.

`rib received <addr> --pre-policy` lists the IPv4 and IPv6 unicast routes a
neighbor's session keeps from before import policy, with `accepted` or
`rejected` for each. It accepts `--family` and `--limit`. Human output prints
each page as it arrives. If a later page fails, the command exits 1 and warns
on stderr that the listing is incomplete. Discard the rows and run it again.
`--json` prints nothing on a page failure. On success, check the closing
summary, or `families[]` and `truncated` in JSON, for retention gaps, a missing
End-of-RIB or more rows beyond the limit. For a gap, it names the command or
wait that completes the listing. See
[the API reference](../../docs/reference/api.md#list-a-peers-pre-policy-routes).

JSON output exposes `evictions_since_reset`: zero means no eviction has occurred
since the session reset, while a nonzero value means the listing may be
incomplete. A `null` value means the daemon did not report completeness; it is
compatibility evidence from an older or otherwise unreporting daemon, not the
normal output from a current server.

`policy explain` and `policy stats` require `--direction`; neither has a
default. Without `--neighbor`, `policy stats` text output omits chains with no
route evaluations and term rows with no hits, then prints one `Not shown:` line
with the counts; `--all` shows them. JSON always carries the full response.
`policy stats --allow-partial` applies only to fleet `import`/`both`
reads (it conflicts with `--neighbor`, and the daemon rejects it with
`--direction export`): rows from sessions that exit during the read are
dropped and their addresses listed in `incomplete_peer_addresses`, scoped
(`fe80::1%eth0`) for a link-local neighbor.
Without it, such a request fails whole. `policy explain --direction import` requires the daemon's
import-decision cache, which is opt-in: set `[policy.explain] enabled = true` in the daemon config. On a
stock daemon the command exits nonzero with that hint. `--direction export`
is the `rib --prefix <cidr> advertised <addr> --explain` dry run under the
same verb; it needs no configuration and does not take `--path-id` (use the
`rib advertised --explain --source-peer/--source-path-id` flags for Add-Path
source selection).

With `--json`, an import explanation without an answer (`cache_disabled` or
`no_session`) prints its document and exits 1. `not_seen` is an answer and exits
0; with a `null` `evictions_since_reset`, from an older daemon, it can also mean
that the decision was evicted.

`--count` applies the same family, prefix, longer-prefix, origin-ASN, exact
AS-path membership, standard-community, large-community, RPKI-verdict, and
ASPA-verdict filters as the corresponding best, received, or advertised route
listing. It makes exactly one request and transfers at most one route row,
rendering `Total matching routes: N` or `{"total_count":N}` with `--json`. A
filtered count still scans the matching backend view to compute the exact
total; `--count` bounds response transfer, not server-side query work. It
cannot be combined with the rejected-route, pre-policy, or explain views.

`rib lookup <IP|CIDR>` performs one atomic longest-prefix-match query against
the global IPv4/IPv6 Loc-RIB. A bare address is queried as `/32` or `/128`; a
CIDR keeps its supplied mask. The returned prefix can therefore be less
specific than the input. Human and JSON output use the same best-route explain
shape as `rib --prefix CIDR --explain`, including the winner, alternatives,
and comparison reasons. No covering route returns `not found`; a daemon that
predates `LookupBestPath` returns `not supported by this daemon`. The CLI does
not fall back to downloading or scanning the route table.

The accepted-route filters can be placed after `received PEER` or
`advertised PEER`, where their `--help` pages list them. The parent form
(`rbgp rib --prefix CIDR received PEER`) is also accepted.
Filter dimensions compose with AND semantics. Repeated standard-community
values are OR-matched with one another, as are repeated large-community
values; a route must still satisfy every other requested dimension.
`--rpki-state` accepts `valid`, `invalid`, or `not_found`; `not_found` is a
recorded per-route verdict, not a validator-readiness signal. `--aspa-state`
accepts `valid`, `invalid`, or `unknown`. `--as-path-contains ASN` compares an
exact nonzero numeric ASN against the represented `AS_SEQUENCE` and `AS_SET`
members. It does not run policy or a regular expression. RFC 9774 rejection of
newly received `AS_SET` and `AS_CONFED_SET` forms remains unchanged; this
inspection filter only sees path forms already represented in the RIB.

`--limit N` returns one page, with `N` from 1 through the server's 1000-row
page cap. Human output says whether it is showing the first N of the exact
matching total and prints `Next page token: <token>` when more routes match.
JSON uses
`{"routes": [...], "returned_count": N, "total_count": T, "complete": false, "next_page_token": "<token>", "releasing_families": []}`;
the token is empty when `complete` is true. `releasing_families` lists the
families whose startup selection is still being published; an older daemon does
not report it. Pass the token back with `--page-token <token>` and the same view,
`--limit` and filters for the next page. A token from human output does not
continue a `--json` or `--json-lines` walk, nor the reverse. `--page-token`
requires `--limit` (the JSON-lines `end` record carries `next_page_token`).

Human output walks the live table (the API's `live_paging`): routes changing
during the walk do not stop it. A row present for the whole walk is printed
once, a row removed mid-walk stops appearing, and a row added mid-walk appears
only if it sorts after the rows already read. `--json` and `--json-lines` keep
the fenced walk. For `rib received PEER`, the fence covers that peer's
routes and relevant startup selection changes. Changes to another peer's
routes alone do not invalidate the walk. Best and advertised listings use
table-wide fences. If a change invalidates the walk (`ABORTED`), the command
exits 1. Start again without `--page-token`, using `--limit` or a narrower
filter. A token from a live walk cannot continue a fenced walk or vice versa. Against
a daemon that predates live paging, human output is fenced too.

Unicast JSON route rows expose `aggregator` as `{"asn":65551,"router_id":"192.0.2.9"}`
when AGGREGATOR is present, and `atomic_aggregate: true` only when
ATOMIC_AGGREGATE is present. Best-route and candidate rows in best-path
explanations use the same projection. Rows remain separate for each Add-Path
path identifier, even when their prefixes match.

The projection combines API `prefix` and `prefix_length` into a CIDR `prefix`.
JSON `med` comes from optional API `med_attr`: absent is `null`, and explicit
zero is `0`. `local_pref`
is the effective value, while optional `local_pref_attr` records attribute
presence. This is an API route view, not a complete copy of wire attributes.

With `[global.next_hop_tracking]`, received and best unicast rows, VPN
best and received rows, and best-path explain route rows include
`next_hop_unreachable` as `true` when the next hop is known down and
`false` when it is neutral (reachable, unknown or untracked). When tracking
is disabled, older daemons and advertised or pre-policy rows omit the field.
Human route tables append `(unreachable)` to the next hop for those down
rows; neutral and omitted states stay unchanged.

In JSON route rows, `validation_state` is the route's recorded RPKI
origin-validation verdict, not an indicator that `[rpki]` is enabled.
`not_found` means no covering VRP was present when that route was evaluated. A
daemon with no `[rpki]` sources therefore reports `not_found` for every route;
with configured and ready sources, the same value is a real uncovered-route
verdict. Use `rbgp rpki caches` or `rbgp doctor` for validator readiness—the
route field alone cannot prove it.

`rbgp flowspec`, `flowspec received` and `flowspec advertised` request
1,000 rows per page and print the listing only after the last page arrives.
On `ABORTED`, the CLI discards all pages and starts again at page one, up
to three walks in total. A busy table can cost nearly three full reads.
A third `ABORTED` or any other page error ends the command without printing
rules. Older daemons can return the whole listing in one response.

The CLI can decode up to 64 MiB **per response**, not per walk, for unicast,
FlowSpec, EVPN, VPN, labeled, RTC, BGP-LS, topology, pre-policy and rejected
routes. The same limit applies to policy and neighbor catalogs, peer groups,
BFD sessions, restart reports, FIB tables, config diffs and plan or apply
receipts, `rib blackholes`, `rib fib` without `--limit`, `nexthop` and `orr`.
`config history` and `config last-reload` keep the 4 MiB default.
`config effective` allows 384 MiB of TOML plus 6 bytes of protobuf framing.
If a reply exceeds its limit, a change may already have taken effect. Check
the result before retrying. If the daemon refuses an oversized request, it
has made no change.
Full metrics snapshots use the same 64 MiB decode ceiling in `metrics`,
`doctor`, `top`, and `evpn diagnose`. Doctor includes the complete snapshot
in its diagnostic bundle and marks the system section partial if the metrics
RPC fails, including when the snapshot exceeds that ceiling.

`rib fib --limit N [--page-token T]` returns one bounded page.
A `received`/`advertised` view, `--limit`, `--page-token`, `--prefix`
(`vpn`, `labeled`), `--rd` (`vpn`), `--route-target` or `--origin-as` (`rtc`)
prints one bounded `List*RibRoutes` page with its total and continuation
token.

Without one of them, `rib vpn|labeled|rtc` and base `rbgp evpn` print the
whole best table, as `rib bgpls` does. They walk every page of
`ListVpnRibRoutes`, `ListLabeledRibRoutes`, `ListRtcRibRoutes` or
`ListBestEvpnRoutes`, 1000 rows per request, and print one listing: a plain
JSON array with `--json`. `--family` and `--neighbor`, and `--route-type` and
`--rd` on `evpn`, go out with every page. The walk reads the live table, not a
snapshot: routes changing during the walk do not stop it. No command calls a deprecated
whole-table RPC, so the daemon must serve the bounded ones; an older daemon
answers `not supported by this daemon`.

When comparing JSON with the [API fields](../../docs/reference/api.md),
use `peer_address` for the source peer. `rib vpn` calls the printable RD
`route_distinguisher` and its eight bytes `route_distinguisher_bytes` (hex).
`rib bgpls` uses `route_distinguisher` for the hex bytes instead, and
`descriptor` for the hex encoding of `raw_descriptor`.

These listings print rows in the daemon's ascending key order:

| Command | Row order |
| --- | --- |
| `rib vpn` | Route Distinguisher (its 8 raw bytes, so RD type first), then prefix (IPv4 before IPv6, then address, then length), then source neighbor and path ID |
| `rib labeled` | Prefix (IPv4 before IPv6, then address, then length), then source neighbor and path ID |
| `rib rtc` | Origin AS, then Route Target (its 8 raw bytes), then prefix length, then source neighbor and path ID; the default membership comes first |
| `evpn` | Route type (within Type 1, per-ES before per-EVI), then Route Distinguisher, then the type's remaining key fields, then source neighbor |

Earlier releases printed the daemon's hash-table order, which no release
promised and which changed with the table. The row set, each row's fields and
the JSON shape are unchanged; a script that depended on the old order must
sort the rows itself.

Because the walk reads the live table, a row present for the whole walk is
printed once, a row removed mid-walk stops appearing, and a row added mid-walk
appears only if it sorts after the rows already read. A daemon that predates
live family pages answers `ABORTED` when the table changes between two pages;
the command then exits 1, prints no rows and does not retry. Each page scans
the table, so a plain listing costs about one scan per 1000 rows.

`evpn diagnose` reads its Type 2 and Type 3 route counts from the
`total_count` of one single-row `ListBestEvpnRoutes` page per type. It follows
no continuation, so a changing table does not abort it.

`--age` appends an `Age` column to the human best, received, or advertised
route table. It is the age of the original RIB receive event, including in the
advertised view; it is not the age of the advertisement. Unknown timestamps
render as `-`, and future timestamps clamp to `00:00:00`. Because the daemon
supplies an epoch timestamp and the CLI reads its local clock, running the CLI
on another host can expose clock skew. `--age` cannot be combined with
`--count`, rejected-route or pre-policy output, or either explain view. JSON
is unchanged by the flag and always includes the raw
`received_at_epoch_seconds` field.

### Policy check as a CI and editor gate

`rbgp policy check FILE` runs offline. If several of its [exit codes](#exit-codes)
apply, the lowest nonzero one wins. Code 1 includes compile diagnostics, an
unreadable file, and a failed output write. Code 2 includes a file without any
`test` block under `--fail-on-empty`.

Every check computes the static lints. Their stable names are `unused-set`,
`unused-dataset`, `unused-fn`, `unreachable-term`, `unreachable-branch`,
`unreferenced-policy` and `optional-field-negation`
(see "Coverage and lints" in the
[language reference](../../docs/reference/rpol-language.md)). A lint is a
warning and never changes the exit code unless selected:
`--deny-lints=unreachable-term,unused-set` denies the named lints, and bare
`--deny-lints` denies all of them. The value must be attached with `=`.
`unreferenced-policy` cannot see daemon config chains, so denying it suits
files whose policies are all referenced by tests. Text output prints each
denied lint to stderr as `FILE:LINE:COLUMN: error[LINT]: MESSAGE`; warnings
appear in `-j` output and in the `--coverage` report. `--fail-on-empty`
counts tests in the file and every module it imports.

`-j` prints one `rbgp-policy-check/2.0` document on stdout (an unreadable file
prints none). Consumers should check `format` and the major version and ignore
unknown fields; additive fields increment the minor version. Version 2.0
removed the `diagnostics` string array; read the compile errors from
`findings`. With `--list-deps`, `-j` instead prints
`{"file":"...","modules":[{"path":"...","sha256":"...","imports":[...]}]}` and
runs no tests or coverage.

| Key | Type | Meaning |
|-----|------|---------|
| `format`, `format_version` | string | `"rbgp-policy-check"`, `"2.0"` |
| `file` | string | The path as given |
| `ok` | boolean | Compiles and the tests pass (false under `--fail-on-empty` with no tests); coverage thresholds and denied lints do not change it |
| `findings` | array of object | Located compile errors and lints, described below |
| `tests_total`, `tests_passed` | number | Test counts |
| `failures` | array of object | `name` and `message` of each failing test |
| `coverage` | object | Present only under `--coverage` or a coverage threshold; tested terms with `else if` chains or nested `if` add a `branches` array of `{name, evaluated, matched}` entries (omitted for flat `if` terms and `for`-loop bodies). In `-j` output, an `untested` policy without parameters includes zero-count branches for chain terms, while an `untested` policy with parameters and an `apply-only` policy omit `branches` because branch names depend on call arguments; text output still lists `untested` policies as never referenced |

Each finding has `severity` (`error` fails the check, `warning` does not),
`code` (a compiler-stage code or a lint name), `message`, and its location: `file`
(the resolved path of the module that contains it, which may be an imported
file), 1-based `line` and `column`, and an exclusive `end_line` and
`end_column`. Columns count Unicode characters. A compile error adds its primary
`label`, its `notes` (such as a did-you-mean suggestion), and `related`
secondary locations, each with the same location keys plus `label`. Lints
have a null `label` and empty `notes` and `related`. A lint is located at the
definition name or expression it flags.

Compiler-stage codes are stable values of the existing `code` field:

| Code | Meaning |
|------|---------|
| `lex-error` | An invalid source token |
| `parse-error` | Invalid syntax or a malformed literal |
| `resolve-error` | Import/module resolution, source-graph bounds, or an unavailable external binding |
| `typecheck-error` | Names, field/operator types, call graphs, or static evaluation bounds |
| `lower-error` | Executable policy lowering, including the composed-chain node budget |

Older releases used `compile-error` for every compile finding. Consumers
should use `severity: "error"` to select all errors and the stage code only
when filtering a particular compiler stage. The stage codes changed no other
JSON key, and the exit precedence is unchanged.

### Bounded family route pages

The family RIB commands also expose bounded peer views and filtered pages:

```bash
rbgp rib vpn received 192.0.2.1 --rd 65000:100 --prefix 10.0.0.0/24 --limit 100
rbgp rib vpn --prefix 10.0.0.0/16 --longer -a vpnv4 --limit 100
rbgp rib labeled advertised 192.0.2.2 -a labeled-v4 --limit 100
rbgp rib rtc received 192.0.2.1 --route-target RT:65000:100 --limit 100
rbgp evpn best --mac 00:11:22:33:44:55 --esi 00:01:02:03:04:05:06:07:08:09 --vni 100
```

Pages default to 100 rows, accept `--page-token` and cap `--limit` at 1000.
Restart with an empty token after a table-change error. JSON pages include
view, neighbor, routes, total count, next token and version; existing unpaged
commands keep their arrays. `page_version.epoch` is a decimal string, which keeps
all 64 bits exact; `page_version.generation` is a number. Received rows are
retained accepted post-policy input; advertised rows are local export state and
keep their source peer.
Human VPN, labeled, RTC and BGP-LS listings show the same leading `S` (GR
stale) or `L` (LLGR stale) marker column as unicast when any row is stale;
fresh tables are unchanged. JSON rows include `"stale": true` or
`"llgr_stale": true` when set.
VPN and labeled `--prefix` filters use a canonical CIDR, match exactly by
default, and include more specific routes with `--longer`. On best views,
`--neighbor` filters the winning route's source; received and advertised views
take their source or destination neighbor as a positional argument.
To check a peer's RT subscriptions, use `rbgp rib rtc received PEER` and
follow the continuation tokens. `rib rtc --neighbor PEER` omits subscriptions
for which another peer won best path.
These additions stay outside the current v1 inventory. See the
[API reference](../../docs/reference/api.md#bounded-vpn-labeled-rtc-bgp-ls-and-evpn-best-pages)
for filter semantics and errors.

### SRv6 VRF status

`rbgp vrf` is an alpha, read-only Linux view of the configured `[[vrfs]]`
entries and any table awaiting startup cleanup. It uses `VrfService.ListVrfs`
(a sensitive read) and supports `--json --json-version 1`.
When no VRF is configured and no table awaits cleanup, human output prints
`No VRFs configured` and JSON prints `[]`.

Human output prints one line per VRF: `name=`, `table-id=`, `rd=`, `device=`,
optional `locator=`, `functions=`, `sid-behavior=`, `export-route-targets=`
and `import-route-targets=`, then `sids=[...]`, `ready=`, optional `reason=`,
`announced-routes=`, `imported-routes=`, `installed-routes=`,
`waiting-routes=`, `rejected-routes=`, and nonempty
`waiting-reasons=reason:count,...` and `rejected-reasons=reason:count,...`.
A table removed from the file but still being cleaned up after a restart
appears with its table ID and a reason starting with `startup cleanup pending:`.

JSON prints an array of objects with the same fields in snake_case: `name`,
`table_id`, `rd`, `device`, `export_route_targets`, `import_route_targets`,
`locator`, `functions`, `sid_behavior`, `sids`, `ready`, `reason`,
`announced_routes`, `imported_routes`, `installed_routes`, `waiting_routes`,
`rejected_routes`, `waiting_reasons` and `rejected_reasons`. `ready` means the
daemon verified the Linux devices, table binding and SID routes and reconciled
a prefix snapshot; a VRF with zero routes can be ready. `announced_routes`
counts local routes submitted to the RIB, not peer receipt.
`waiting_reasons` keys name why a selected route waits (`local_route`,
`sid_unreachable`, `sid_check_pending`, `sid_hidden_by_vrf`,
`source_unavailable`, `vrf_unavailable`, `kernel_error`,
`receipt_unavailable`). `rejected_reasons` keys name matching routes with an
unusable SID or endpoint behavior, such as `missing_prefix_sid`,
`unsupported_behavior` or `local_sid`. See the
[SRv6 VPN edge guide](../../docs/how-to/srv6-vpn-edge.md#check-readiness-and-recovery).

### EVPN

```bash
rbgp evpn
rbgp evpn received <addr> --route-type 2 --rd 65000:100 --mac 00:11:22:33:44:55 --vni 100
rbgp evpn advertised <addr> --limit 100 --page-token '<token>'

rbgp evpn explain mac-ip --rd 65000:100 --mac aa:bb:cc:dd:ee:ff --advertised-to 192.0.2.2
rbgp evpn explain ip-prefix --rd 65000:100 --prefix 198.51.100.0/24 --received-from 192.0.2.1
rbgp evpn runtime
rbgp evpn instances
rbgp evpn nexthops
rbgp evpn vrfs
rbgp evpn diagnose
rbgp evpn es list [<esi>]                        # Ethernet Segments joined with drain/DF/FDB-NHG state (ADR-0084)
rbgp evpn es drain <esi>                         # drain an ES before access-circuit maintenance
rbgp evpn es undrain <esi>                       # undrain an ES
rbgp evpn managed-netdevs                        # rustbgpd-managed netdev ownership/status (ADR-0091)
rbgp evpn duplicate-mac-quarantines              # list active duplicate-MAC local-origin quarantines
rbgp evpn clear-duplicate-mac --vni <n> --mac <addr>   # clear a duplicate-MAC local-origin quarantine
rbgp evpn add-mac-ip ...
rbgp evpn add-imet ...
rbgp evpn add-ip-prefix ...
rbgp evpn delete-mac-ip ...
rbgp evpn delete-imet ...
rbgp evpn delete-ip-prefix ...
```

The peer `received` and `advertised` views return one page (100 rows by default,
maximum 1000) with a total and an opaque continuation token. Pass that token
with the same peer and filters for the next page. The walk follows the live
table. If an older daemon returns `ABORTED`, restart without a token.
JSON returns `view`, `neighbor`, `routes`,
`total_count`, `next_page_token`, and `page_version`.
`page_version` is `null` when an older daemon omits it.
Best and peer pages accept the same `--mac`, `--esi`, and `--vni` filters.
Peer queries require the daemon to acknowledge these filters and fail before
printing rows or counts if an older daemon ignores them. Unfiltered peer
queries retain their existing behavior.
Their `--rd` accepts structured text or `0x` plus 16 raw hex digits, allowing
an exact RD type to be selected when its display text is ambiguous.

Received rows are accepted post-policy Adj-RIB-In; absence does not prove the
peer never sent a route. Advertised rows are committed Adj-RIB-Out for the
destination neighbor; each row's `peer_address` remains its source. Older
daemons report that the new views are unsupported. Plain `rbgp evpn` retains
its existing best-route listing.

Best, received, advertised, and exact-explain JSON route rows include
`communities` as strings (`65000:100`, `NO_EXPORT`) and `extended_communities`
as [extended-community strings](#extended-communities-in-json), preserving
route-target and other extended community values. Both fields are empty arrays
when the route has none. Routes retained under Graceful Restart or Long-Lived
Graceful Restart display `S` (GR stale) or `L` (LLGR stale) markers in human
output (aligned when any row in the table is stale, leaving fresh tables
unchanged) and include `"stale": true` or `"llgr_stale": true` in JSON when set.

`evpn explain` selects one exact `mac-ip`, `imet`, `es`, `ip-prefix`,
`ead-per-es`, `ead-per-evi`, or `smet` key. Type 6 `smet` takes `--source`,
`--group` (an exact IP or `*`; a wildcard group requires a wildcard source),
`--originator-ip`, and an optional `--ethernet-tag`. Omit Type 2 `--ip` for MAC-only;
Type 3/4 require `--originator-ip`, and Type 1/4 require `--esi`.
Per-ES fixes the Ethernet Tag at MAX_ET; per-EVI requires a non-MAX_ET tag.
Type 5 accepts nonzero tags and requires a canonical CIDR prefix.

The response separates installed best from fresh selection, an optional
retained accepted source (`--received-from`), and current export gates from
committed local Adj-RIB-Out (`--advertised-to`). Missing source state does
not explain an import rejection. Deferred selection and dirty outbound state
remain visible; committed export is not proof of remote receipt or installation.
Older daemons fail explicitly when the explain RPC is unavailable.

For an IMET route, `--argument-rd` and `--argument-esi` together select one
exact EAD-per-ES companion for alpha SRv6 Argument inspection. The companion
uses MAX_ET and a nonzero ESI; its RD may differ from the IMET RD:

```bash
rbgp evpn explain imet --rd 65000:100 --originator-ip 192.0.2.3 \
  --argument-rd 65000:200 --argument-esi 00:11:22:33:44:55:66:77:88:99 \
  --received-from 192.0.2.1
```

Choose at most one peer option for this inspection. Both routes come from
the same snapshot scope: accepted source with `--received-from`, committed
local Adj-RIB-Out with `--advertised-to`, or installed Loc-RIB with neither.
The result records the companion key and route, scope, status and detail.
`composed` and `loc_func_only` include a candidate SID; `conflict`,
`unavailable` and `ambiguous` do not. `loc_func_only` is the LOC:FUNC fallback
with zero Argument bits. A requested-pair Argument-length conflict is not
a route-selection verdict.

`association=caller_selected` means the caller chose the pair. Retained
metadata does not establish the original egress identity; choose the
applicable same-egress Ethernet Segment route yourself. The result does not
assert forwarding, remote receipt or installation. The pair request leaves
raw SID and per-route Function views unchanged. For IMET transposition, those
views support 24 Function bits with ingress replication (`0x06`) and 20
high-order Function bits with SRv6 P2MP (`0x0d`). Without the two argument
options, text and JSON keep their existing shape. An older daemon that ignores
the pair request fails explicitly instead of returning a partial explanation.


### Events and Control

```bash
rbgp events --limit 500    # recent route events (default 100; there is no -l short form)
rbgp events --all          # the full retained route-event window
rbgp events watch
rbgp events watch --backfill 50
rbgp events watch --category bfd --type bfd_up,bfd_down,bfd_state_changed
rbgp events sessions --neighbor 192.0.2.1
rbgp events policy
rbgp events evpn
rbgp watch              # legacy route-update stream

rbgp topology nodes|links   # RFC 9107 ORR topology graph from BGP-LS, walking every bounded page
rbgp orr                # RFC 9107 ORR per-vantage status
rbgp gshut (--all | --neighbor <addr>) [--clear] [--yes]   # RFC 8326 graceful-shutdown toggle
rbgp mrt-dump
rbgp shutdown [--reason <text>] [--yes]
rbgp prepare-restart [--cancel]   # arm (or cancel) the next signal stop; check each neighbor's retention time
rbgp completions bash
rbgp man                # man page (roff) on stdout: rbgp man | man -l -
```

`rbgp --json prepare-restart` reports `is_dynamic` and `kernel_routes`
per peer (`null` for an older daemon). This output is unversioned.

`rbgp orr` lists each vantage's bound peers in the `Peers` column, and in
`vantages[].peers` with `--json`, using the scoped neighbor label
(`fe80::1%eth0`) for a link-local neighbor and the bare address otherwise.

With `--json`, `events`, its history subcommands, `events watch` and `watch`
print one object per line, and nothing when there is no event. `events` and `watch`
name route events `added`, `withdrawn`, `best_changed` and `policy_filtered`;
`events watch` prefixes these names with `route_`.

`events watch` is one-shot: it ends with the stream and does not replay events
missed while disconnected. A collector that needs to resynchronize after a
reconnect restarts the watch first, then re-reads current state and reconciles
the overlap; reading state before the watch starts loses changes in between.
Wait for `events watch` to write `watching` to stderr before reading state.
It prints that line once, even with `--json`, when the `WatchEvents` response
headers confirm subscription, before any backfill. Only events go to stdout.
gNMI `Subscribe` does both in order, sending a full snapshot before changes.

Human event lines print timestamps as RFC 3339 UTC, the format `config history`
uses. JSON event records carry `timestamp`, decimal Unix seconds as a string,
and the same instant as the number `timestamp_unix_seconds`; both are the
event's millisecond API time rounded down to whole seconds, and
`timestamp_unix_seconds` is `null` for a time before the Unix epoch. Session
events report `old_state` and `new_state` in the FSM's snake_case vocabulary
(`idle`, `connect`, `active`, `open_sent`, `open_confirm`, `established`),
while `rbgp neighbor` reports `state` in display form (`Idle`, `Connect`,
`Active`, `OpenSent`, `OpenConfirm`, `Established`, or `Stale`). Both are
existing fields and keep their spelling; a consumer joining the two maps one
vocabulary to the other rather than comparing strings directly.
A neighbor the daemon holds down keeps `state` `Idle` and adds `admin_state`
(`operator_disabled`, `config_admin_down`, `max_prefix_latched` or
`session_crash_latched`; `enabled` otherwise). Human output shows it as
`Idle (Admin)`, `Idle (PfxCt)` for a max-prefix latch or `Idle (Crash)` for a
session-crash latch, and the detail view adds `Admin State` and labels the
retained error `Error Before Disable` outside a latch, since disabling a
session does not replace it.
`remote_asn` is a number only when `remote_asn_mode` is `numeric`; for
`external` or `internal` it is 0, and the ASN the peer actually sent is
`negotiated_session.remote_asn`. Read `remote_asn_mode` before `remote_asn`.

RPC-backed JSON views use exhaustive generated-message fixtures and complete
serialized expectations. A new protobuf field requires an explicit projection
decision; losing an existing JSON field fails its output assertion. The coverage
inventory is:

| Views | Projection checks |
| --- | --- |
| Global, health, BFD, RPKI validation, listing and caches | Curated status fields, unknown enum values, presence and bounded-result metadata |
| VRF status | Kernel identity, readiness and reason, route counts and per-reason count maps |
| Neighbor list, detail and update-group comparison | Configured and effective state, negotiated session, authentication, capacity, dynamic provenance and comparison reasons |
| Peer groups, neighbor sets, dynamic ranges and FIB tables | Definitions and list summaries, explicit false/zero, absent optional values and runtime availability |
| Policy list, detail, chains, test, statistics and import explain | Nested statements/modifications, counters, decisions, scoped peer identity and conditional omissions |
| RIB route families, pages, FIB views, rejected routes and explanations | Route payloads, page metadata, source identity, decisions and sampling metadata |
| FlowSpec | Complete component details, curated actions and extended communities, including unknown values and duplicate ordering |
| Topology and ORR | Complete node, link, vantage and input-diagnostic records |
| EVPN routes, pages, explanations and runtime views | Route selectors, nested export decisions, instances, netdevs, nexthops, Ethernet Segments, VRFs and mutation receipts |
| Configuration plan, apply, status, confirm, abort, history, rollback and last reload | Nested diffs, update-group impact, confirmation and history eligibility; the latest SIGHUP receipt preserves timing, outcome, route, closed failure fields, bounded applied/unapplied effects and pending restart-required fields; effective config preserves the TOML document, including unknown keys |

Standard communities are strings in every view: the well-known name, such as
`NO_EXPORT` or `BLACKHOLE`, or `ASN:value`. Large communities are
`global:data1:data2` strings.

#### Extended communities in JSON

Every `rbgp` JSON output prints RFC 4360 extended communities as strings, never
as JSON numbers: most values exceed 2^53, which JavaScript, Go generic decoding
and jq before 1.7 cannot represent exactly. They all use one lossless form:
unicast, BGP-LS, EVPN, FlowSpec, VPN and labeled-unicast route rows, `rbgp-rib`
records, policy and advertised-route explain modifications, `watch` events,
`rbgp-ribdiff/1` reports and `rbgp-ribsnap/2` and `/3` snapshots. The daemon formats
VPN and labeled-unicast rows itself, in the same form, and the gRPC entries
carry the same strings.

The lossless form:

| Value | String |
| --- | --- |
| RFC 8097 origin validation | `OV_VALID`, `OV_NOT_FOUND`, `OV_INVALID` |
| Transitive route target or route origin, two-octet AS (type `0x00`) | `RT:65001:4000000000`, `RO:65001:10` |
| Transitive route target or route origin, four-octet AS above 65535 (type `0x02`) | `RT:4200000000:9` |
| Transitive route target or route origin, IPv4 address (type `0x01`) | `RT:192.0.2.1:100` |
| Anything else, including encapsulation, EVPN, link bandwidth and unknown types | `0x` and the 8 wire octets as 16 lowercase hex digits, such as `0x030c000000000008` (VXLAN encapsulation) |

The short `RT:`/`RO:` text is the one a policy `set` of the same text encodes,
so it parses back to the same value. A route target the short text would not
reproduce exactly, such as a four-octet-AS encoding of an ASN up to 65535 or a
non-transitive type, prints in hex. Apart from the VPN and labeled-unicast
entries, the gRPC API keeps raw `uint64` values. VPN FlowSpec `route_targets`
are a separate field with their own grammar, which writes a four-octet-AS
route target with a small ASN as `0.65000:777`.

These are curated views, not protobuf JSON. List summaries intentionally count
or select detail fields. Neighbor detail reports configured `role`, effective
capacity and per-family Paths-Limit state; it does not separately expose raw
`local_role`, `max_prefixes`, `remove_private_as`, `paths_limit_receive_max` or
Birdwatcher's `rejected_routes_retained`. Peer-group detail counts inline
policies, omits the raw Paths-Limit preference and never prints `md5_password`;
`has_md5_password` is the presence indicator. Global status omits the API's
policy-load timestamp, which remains available through the API and metrics, and
`bound_listeners`, which the API and the `rbgp doctor` bundle report;
health reports the running daemon's `daemon_version` (`null` when the daemon
reports none). Explain views preserve their existing outer identity and
outcome-dependent null/omitted fields. Rejected
routes retain formatted prefix identity without a separate `afi_safi` key.

Most mutations print `{"ok":true,"action":"...","target":"..."}`. Some add
fields: route and FlowSpec changes `outcome`, `refresh-out` and `replay-out`
`scheduled`, `gshut` `enabled`, and `peer-group attach` `peer_group`. FlowSpec and
EVPN route changes leave `target` empty. `evpn es drain`, `evpn
clear-duplicate-mac` and `fib-table set` or `delete` print their own object.
Fields named `*_unix_ns` are numbers above 2^53, which some JSON readers round.
Effective-config TOML, derived diagnostic counts, and existing
local/streaming/named formats have their own checks rather than a claim of one
JSON key per protobuf field.
Doctor remains a separate redacted support-bundle format: its version-2 manifest,
section availability, daemon provenance, diagnostic report, and secret redaction
are checked by its bundle tests. Its selected support snapshots and derived
checks do not promise complete RPC responses; validation-policy posture is
classified by its diagnostic tests rather than emitted as a policy document.
Actual-process tests compare plain and versioned documents without changing
arrays, envelopes, streams, exit status or failed-request output behavior.
This coverage does not widen the [stable surface](../../docs/reference/stability.md)
or the EVPN and Linux dataplane support boundaries.

Use `rbgp -j --json-version 2 neighbor` for a versioned neighbor document:
`{"format":"rbgp-json","format_version":"2.1","data":...}`. This covers
`summary` and neighbor actions too. Version 1 is refused on these commands
because `prefixes_sent` now accepts `null`. Use `--json-version 2` for
`flowspec` listings too: it reports `rbgp-json/2.1` and omits the legacy
`components` field; `--json-version 1` remains available at 1.9 and keeps
`components`. Other supported commands still use `--json-version 1` and report
version 1.9. In either version, `data` contains the plain `-j` result,
including empty arrays and bounded-list metadata, except that FlowSpec version
2 omits `components`.
The version describes the CLI JSON representation, not the daemon version.
Version 1.1 adds inbound `path_id` to advertised-explain ORR candidates, so
multiple paths from the same peer and next hop remain distinguishable.
Version 1.2 adds `daemon_version`, the running daemon's version, to `health`.
Version 1.3 adds `admin_state` to `neighbor` rows and detail, so a neighbor the
daemon holds down reads as disabled, with its owner, instead of plain `Idle`.
Version 1.4 adds `last_error_unix_ms`, when `last_error` was recorded, to `neighbor`
rows and detail; it is omitted when unknown.
Version 1.5 adds `record.pending_restart_required_fields` to `reload` and
`config last-reload`. It lists the fields the recorded SIGHUP found pending a
daemon restart.
Version 1.6 adds the attribution and retention fields introduced since 1.5:
`principal` to `config history` entries (`null` for a row that predates
principal recording, `""` for a local or automatic change, otherwise the
resolved name); `stale` and `llgr_stale` to EVPN and FlowSpec route rows
(FlowSpec `received` nests them under `route`), omitted when fresh; and
`trace_superseded_by_dataset` to `policy explain --direction import` match
rows when a dataset change superseded the trace; and
`notification_graceful_restart` to `neighbor`'s negotiated session object,
reporting whether both sides advertised RFC 8538 notification support.
Version 1.7 adds `best_aspa_invalid_hop` and `candidates[].aspa_invalid_hop` to
the best-path explanations of `rib --explain` and `rib lookup`. They name the
customer and the excluded provider when the current ASPA table proves the
failing hop of an accepted route, and are omitted otherwise.
Version 1.8 adds `samples_truncated` to `policy test` and `policy compare`,
reporting whether the samples stopped at the size limit. `policy compare` also
gains `direction`, `path_id` on each route sample, and
`families_without_end_of_rib`, which is omitted when empty. The new
`rib received PEER --pre-policy` document is part of version 1.8 too.
Version 1.9 adds these fields:

- `local_address`, `local_asn`, `local_asn_mode`, `allow_own_as`, `as_override`,
  `remote_port`, `passive` and `connect_retry_time` on `peer-group` detail
  when set.
- `protocol` on each table in `fib-table` and each route in `rib fib`.
  The CLI reports `186` (BGP) when an older daemon omits the Linux route
  protocol number. `resolve_via_table` on each table in `fib-table` is `null`
  when recursive next-hop resolution is disabled; an older daemon omits the
  protobuf field and the CLI reports `null`.
- `lookup_rule` on each `fib-table list` row, keyed by unicast family with
  `present`, `none` or `unknown`.
- `fib_tables_error` on `health`, when nonempty: why no route in `[[fib_tables]]`
  can be installed. It is omitted otherwise.
- `vrf` returns the array of status objects described in
  [SRv6 VRF status](#srv6-vrf-status), and `rpki list` returns
  `{"vrps":[{"prefix":"192.0.2.0/24","max_length":24,"origin_asn":64496}]}`.
- `enabled` on `gshut`, `peer_group` on `peer-group attach`, and
  `effective_expire_seconds` on the `accepted` data of `rpki caches` (`null`
  when an older daemon does not report the lifetime).
- `next_hop_unreachable` on received and best routes and best-path
  explanations, when `[global.next_hop_tracking]` is enabled.
- `failure_detail` on `reload` and `config last-reload`: why the config file
  did not load, `null` otherwise.
- `route_distinguisher` on a VPN `rib --explain` document (plain `-j` and
  version 1), empty/absent for unicast.
- `rank_by_validation` on the best-path explanations of `rib --explain` and
  `rib lookup`. `false` means selection ignores RPKI and ASPA state. Older
  daemons always ranked by validation and omit the key.
- `add_path_send_max` (omitted at zero), `statements` (omitted when empty)
  and `prefix_admission` on `rib advertised --explain` and
  `policy explain --direction export`. The last key is present only when
  the daemon reports a prefix-wide stop. Older daemons omit it.
- On import and export policy explanations, statement traces omit
  `unmatched_statements` when empty and the counts
  `unmatched_statements_omitted` and `term_traces_omitted` when zero.

Before the 1.0 freeze, some values also changed in place, in
plain `-j` and in version 1. `page_version.epoch` of `rib vpn`, `rib labeled`,
`rib rtc` and `evpn best`, and `communities` of `rib received PEER --rejected`,
are strings instead of numbers. `rib vpn`, `rib labeled` and `rib rtc` print
well-known communities by name.
Version 2.0 omits `components` from `flowspec` rows (selected, received, and
advertised), leaving `component_details`, and lets `neighbor` and `summary`
report `rib_status` with a nullable `prefixes_sent`.
Version 2.1 adds `prefixes_sent_by_family` and `rtc_memberships_received` to
`neighbor PEER`. `prefixes_sent_by_family` lists `family` and `count` for each
family with routes sent; `prefixes_sent` stays the unicast sum. The list is
omitted when nothing is sent, when the RIB observation is unavailable, or when
an older daemon does not supply family counts. `rtc_memberships_received`
counts received route target memberships. It is absent without negotiated
RTC or on older daemons. Neighbor list and detail also
carry the effective configured or inherited `local_address`, `local_asn` and
`local_asn_mode` when set, omitted otherwise; detail adds `allow_own_as`,
`as_override`, `remote_port`, `passive` and `connect_retry_time`, showing the
effective value and omitting a default (0, false, 179, false, 5) that the
neighbor does not set itself.

Consumers should check the format and major version and ignore unknown fields.
Additive fields increment the minor version; removing or renaming fields, changing
their types, or reusing their meaning requires a new major version. Existing
optional fields remain optional, and neither object key order nor whitespace is
part of the contract. The envelope does not promise that the daemon supports a
feature, widen an alpha feature's operational support, or add fields absent from
the existing curated projection. RPC failures produce no document; see
[Exit codes](#exit-codes) for the nonzero codes that come with one.

Version 1 supports `global`, `bfd`, `rpki`, `rib`, `topology`, `orr`,
`flowspec`, `evpn`, `vrf`, `health`, `reload`, `shutdown`, `gshut`,
`neighbor-set`, `peer-group`, `dynamic-neighbor`, and `fib-table`, including
their actions. It also supports `config` except `check`/`diff`/`import`, and
`policy` except `check`/`fmt`.
Version 2 supports `neighbor`, `summary`, and `flowspec`, including their
actions and views. Other commands reject `--json-version` before connection or
side effects.
`--json-lines`, events/watch streams, diff/snapshot formats, doctor bundles and
local conversion tools retain their separate contracts.

Most data-oriented commands support `--json` for machine-parseable output.
Commands with fixed formats, such as `metrics`, `completions`, `config check`,
`policy fmt`, `man`, `top`, and the `diff snapshot` conversions, keep their
command-specific output and warn on stderr that `--json` has no effect.
`--no-color` (or `NO_COLOR=1` or `TERM=dumb`) disables colored text output
where color is used, and colors auto-disable when output is piped to a non-TTY.

## Familiar command map

| FRR / BIRD mental model | `rbgp` command |
|-------------------------|----------------|
| Show a neighbor summary (`show bgp summary`) | `rbgp summary` or `rbgp neighbor` |
| Show the routing table (`show route`) | `rbgp rib` |
| Monitor or watch route updates | `rbgp watch` |
| Show recent events or follow live events | `rbgp events` or `rbgp events watch` |
| Enable a neighbor | `rbgp neighbor <peer> enable` |
| Disable a neighbor | `rbgp neighbor <peer> disable --reason maintenance` |
| Received routes | `rbgp rib received <peer>` or `rbgp rib recv <peer>` |
| Advertised routes | `rbgp rib advertised <peer>` or `rbgp rib sent <peer>` |
| Count matching best/received/advertised routes | add `--count` to the corresponding command |
| Longest-prefix match for an address or CIDR | `rbgp rib lookup <IP\|CIDR>` |
| Explain best path | `rbgp rib --prefix <cidr> --explain` (add `--rd <rd>` for VPNv4/VPNv6) |
| Explain export policy / gates | `rbgp rib --prefix <cidr> advertised <peer> --explain` |
| Explain import policy | `rbgp policy explain --neighbor <peer> --prefix <cidr> --direction import` |
| Policy hit counters | `rbgp policy stats --direction both` or `rbgp policy counters --direction both` |
| Conditional advertisement state | `rbgp policy conditional-advertisements` |
| Route-server clients | `rbgp summary`, then `rbgp neighbor <peer>` for distribution mode |
| Bounce one session (`clear bgp <peer>`, `bgpctl neighbor <peer> clear`) | `rbgp neighbor <peer> reset [--reason <text>]` |
| Support bundle + triage checks | `rbgp doctor --output ./support.tar.gz` |

Confirmed config transaction handles must be non-empty, at most 128
characters, and contain no control characters. `--confirm-timeout` requires
`--confirm-id`; the daemon default is 600 seconds and the maximum is 86400.

## License

MIT OR Apache-2.0
