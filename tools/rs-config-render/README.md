# rs-config-render

Render rustbgpd route-server configuration from [arouteserver]
`template-context` output
([ADR-0110](../../docs/adr/0110-irr-peeringdb-filtering-pipeline.md)).

arouteserver already does the industry's IRR/PeeringDB/RPKI ingest —
bgpq4 against IRRd mirrors with failover, PeeringDB max-prefix and
as-set lookup, RPKI ROAs as route objects, per-source caching. Its
`template-context` command dumps that fully-resolved data model as
YAML. This tool consumes the dump and emits rustbgpd configuration, so
an IXP keeps its existing `general.yml`/`clients.yml` workflow and
adds exactly one render step:

```console
$ arouteserver template-context --output /var/lib/rs/context.yml
$ rs-config-render --context /var/lib/rs/context.yml \
    --out-dir /var/lib/rs/candidate --rtr-cache 127.0.0.1:3323
$ rustbgpd --check --strict /var/lib/rs/candidate/config.toml
```

Rendered output passes `--strict` — every member session carries an
explicit import chain and the declared transparent export chain (RFC 7947
permit-all, plus `ebgp_requires_policy` so deleting it fails closed) — so
the refresh loop can gate on warnings, not just on rejection.

As in IXP Manager mode, `--out-dir` must be absent or an empty, non-symlink
mode-0700 directory; it is created mode 0700 and every generated file mode
0600, because `config.toml` can carry member MD5 keys. Anything else exits 8
before writing. Remove the previous candidate before each render.

[arouteserver]: https://github.com/pierky/arouteserver

## IXP Manager v7.4/v7.5 manual candidate

The GPL-2.0-only Foil exporter under
[`integrations/ixp-manager`](../../integrations/ixp-manager/gpl-2.0-only/README.md)
runs inside IXP Manager v7.4 or v7.5 and emits the versioned JSON boundary. Fetch that JSON
separately with authenticated `curl` into a mode-0600 file; the renderer does
not fetch URLs or handle API keys.

The supported render command is:

```console
umask 077
sudo -u rustbgpd /usr/bin/rs-config-render \
  --input-format ixp-manager-v2 \
  --context /var/lib/rustbgpd/ixp-manager/router.json \
  --out-dir /var/lib/rustbgpd/ixp-manager/candidate \
  --router-handle rs1-ipv4 \
  --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --max-prefix-restart-seconds 300 \
  --check-with /usr/bin/rustbgpd
```

The input must be a regular, non-symlink mode-0600 file. Its
`ixp_manager.version` must name IXP Manager 7.4 or 7.5 with a canonical decimal
patch number (no leading zero, at most 20 digits, no larger than
`18446744073709551615`), such as `7.5.0` or `7.5.65536`; prereleases, signs,
and other minor releases are refused. The output directory
must be absent or an empty, non-symlink mode-0700 directory; generated
configuration and policy files are mode 0600. Keep the input, candidate, and
activation-state parent owned by the `rustbgpd` service identity shown here.
IXP Manager mode always runs the selected binary first as `rustbgpd --version`
and then as `rustbgpd --check --strict <candidate>/config.toml`. Child output is
suppressed so authentication values cannot escape through diagnostics.

`render-receipt.json` is written last and only after the strict check passes.
It records the source identity and hash, generated-file hashes and counts,
refusal status, checked rustbgpd version, router handle, and exact runtime-state
directory without copying secrets. The generated config fixes the gRPC UDS at
`<runtime-state-dir>/grpc.sock`. A
candidate without that receipt is incomplete and must not be deployed.

Each v1/v2 candidate includes `birdwatcher-protocol-aliases.conf`, ordered by
numeric VLAN-interface ID with lines such as
`pb_0003_as42=10.1.0.36@master4`. The file is mode 0600 and participates in the
same generated-file hashes and immutable activation generation as
`config.toml`; at most 4096 aliases are accepted. Configure the adapter with
`--protocol-alias-file <runtime-state-dir>/activation/current/birdwatcher-protocol-aliases.conf`
and send it `SIGHUP` after successful activation. The renderer and activation
helper deliberately do not discover or signal adapter processes.

Each client with IRR filtering enabled also has deterministic, sorted dataset
artifacts: `datasets/client-<id>-origins.list` for origin enforcement and
`datasets/client-<id>-prefixes.list` for prefix enforcement.
The generated policy declares only those external datasets and `config.toml`
binds them with safe paths relative to the candidate root. IRR members
therefore stay out of `.rpol` source while the receipt hashes the dataset files
alongside every other candidate artifact.

With `router.rpki` on, the client's `reject-irrdb-prefix-filtered` term rejects
only a route that is outside the client's prefix dataset **and** not RPKI-valid.
IXP Manager v7.4's BIRD templates accept an RPKI-valid route after the origin-AS
check and before the IRRDB prefix filter, so a member that maintains ROAs but no
IRR route object for a prefix is accepted on both servers. The origin-AS term
still runs first, and shared hygiene still rejects RPKI-invalid routes. Before
the RTR cache delivers its first End of Data, every route reads `not-found`, so
routes without a route object are rejected until then; the table update
refreshes sessions whose import policy reads RPKI state. Without `router.rpki`
the prefix term is unconditional, as upstream.

The [IXP Manager cookbook](../../docs/cookbook/ixp-manager-route-server.md#what-the-candidate-looks-like)
lists the other import rules: AS_PATH length and private ASNs, blackhole
requests, and more specifics.

Accepted routes carry IXP Manager v7.4's informational large communities,
added by `info-*` terms just before `accept-authorized`: `RS:1000:1` for an
RPKI-valid route, `RS:1000:2` for RPKI not-found, `RS:1000:3` when the router
has RPKI off, `RS:1001:1` for an IRRDB-valid prefix and `RS:1001:2` for a member
with IRR filtering disabled, where `RS` is the router ASN. As upstream, an
RPKI-valid route is accepted before the IRRDB prefix check, so it carries
`RS:1000:1` and no `RS:1001:*` tag. IXP Manager's looking-glass route view
shows these values as badges such as RPKI VALID and IRRDB VALID. The generated
client tests pin them with `expect ... with large-community`. The export scrub
removes them toward members, as IXP Manager's `f_export_as*` filter deletes
`(RS, *, *)`. Rejected routes do
not carry IXP Manager's filtered-route informational tags (`RS:1001:1000`,
`RS:1001:1001`, `RS:1001:1002`); the Birdwatcher adapter reports their
`RS:1101:*` reason instead. The divergence is deliberate; the
[IXP Manager cookbook](../../docs/cookbook/ixp-manager-route-server.md#the-boundary)
gives the reason.

`ixp-manager-v2` preserves ordered UI-filter rows. Advertise AS_IS is a no-op;
deny and prepend actions add the exact IXP Manager route-server control large
community and matching rules accumulate after hygiene and IRR checks. Receive
PREPEND with a peer uses its literal ASN and an exact first-AS guard; global
PREPEND uses the typed route's first path ASN. An optional received-prefix guard
is exact, and PREPEND continues; receive AS_IS or deny terminates in order.
Reachable overlapping PREPEND is compiled into disjoint explicit/other first-AS
and exact-prefix cells. Counts accumulate in original order; 255 succeeds, 256
refuses, and more than 4096 compiled cells are refused without truncation.
Every v1 global export chain and v2 per-client receive override ends with
`ixp-manager-own-as-export-scrub`, which removes concrete large communities
under the router ASN while preserving communities owned by other administrators.
Malformed peers, noncanonical or wrong-family prefixes, malformed order/actions,
more than 256 rows per client, or more than 4096 rows total are refused before a
receipt. The older `ixp-manager-v1`
boundary remains available for legacy captures and still refuses active UI
filters; lifecycle fetches require v2.

For v2, the exporter resolves IXP Manager v7.4's pinned 15-ASN default
no-transit policy after exclusions and labels it
`IXP_MANAGER_EFFECTIVE_DEFAULT`. An explicit override keeps the existing
`IXP_NO_TRANSIT_ASNS_OVERRIDE` source, replaces the default, ignores exclusions,
and may be empty. Lists must be sorted, unique, and nonzero. The legacy empty
`IXP_MANAGER_IMPLICIT_DEFAULT` token remains refused, and the new token is
refused under v1, so old/new exporter-renderer version skew fails closed.

After reviewing a complete candidate, install `config.toml`, `policy/`, and
`datasets/` together using the existing coordinated-file procedure, then
SIGHUP rustbgpd. A failed export, refusal, render, or check leaves the running
daemon untouched. This render mode does not fetch or call IXP Manager
update/release callbacks. During migration, publish the complete candidate tree
atomically; remove stale, unreferenced legacy files only after the new
generation has activated successfully.

### Atomic local activation

After review, activate a complete private candidate with an exact executable
and literal arguments (never a shell command):

```console
sudo -u rustbgpd /usr/bin/rs-config-render activate \
  --router-handle rs1-ipv4 \
  --candidate /var/lib/rustbgpd/ixp-manager/candidate \
  --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --state-dir /var/lib/rustbgpd/rs1-ipv4/activation \
  --host-state-dir /var/lib/rustbgpd/ixp-manager-host \
  --check-with /usr/bin/rustbgpd --rbgp /usr/bin/rbgp \
  --rbgp-addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock \
  --activation-command /usr/bin/sudo \
  --activation-arg=-n --activation-arg /usr/bin/systemctl \
  --activation-arg reload-or-restart --activation-arg rustbgpd@rs1-ipv4
```

The service must read
`/var/lib/rustbgpd/rs1-ipv4/activation/current/config.toml`. The runtime path
basename must equal the router handle, and the activation path must be exactly
`<runtime-state-dir>/activation`. The state path
must be absolute, pre-created as a non-symlink mode-0700 directory, and owned by
the `rustbgpd` account. Keep the candidate and state exclusively writable by
that identity; do not run another publisher or reloader concurrently. Use
`--initial` only when no current generation and no reachable daemon exist.
Normalized comparison TOML is capped at 4,194,299 bytes so its encoded request,
including five bytes of protobuf overhead, remains within 4 MiB.

The helper rechecks a private immutable generation, atomically renames the
relative `current` symlink, runs one synchronous executable, and requires both
`rbgp health` and `rbgp config diff` to settle. Equal content is a no-op. Exit 7
means the candidate was not applied: the command could not start, or it ran and
the daemon rejected that reload without runtime effect. The helper then restores
the prior link without a second activation and verifies the unchanged prior
runtime. A rejection counts only on the daemon's own evidence: `rbgp metrics`,
read before the command and again after `current` is restored, shows the same
daemon process (`process_start_time_seconds`) recorded exactly one SIGHUP
outcome, `bgp_sighup_reload_outcomes_total{outcome="rejected_no_effect"}`,
with `bgp_sighup_signals_coalesced_total` unchanged, and no runtime-config
settlement is in progress (`bgp_runtime_config_settlement_active` absent). (The daemon also records that
outcome when its generation route restored the prior generation after a later
failure, so a replaced member session may have reset once.) Otherwise, once the
command starts, a nonzero exit, timeout, or unsettled runtime leaves `current`
on the candidate and returns exit 5 for explicit operator recovery. If the
rejection cannot be re-proven after `current` is restored, `current` stays on
the previous generation and the exit is still 5. The operator procedure for
exit 5 is the
[activation manual-recovery runbook](../../docs/cookbook/activation-manual-recovery.md).

Authorize the `rustbgpd` account in sudoers for only the exact per-handle
`/usr/bin/systemctl reload-or-restart rustbgpd@rs1-ipv4` command. A second
handle uses its own runtime/activation/UDS and service instance but the same
host-state directory, which serializes lifecycle ownership across the host.
The private `activation-receipt.json` is written last; generations are retained for
operator inspection. Exit 0 means activated or no-op, 2 refusal, 7 a candidate
that was not applied with the prior runtime proven, and 5 means recovery or receipt durability is
unproven (the full table is under [Exit codes](#exit-codes)). A receipt may
therefore be absent or stale after exit 5. The helper does not deploy services,
retry indefinitely, or call IXP Manager, and the activation path never removes a
generation; retention is the separate, operator-run
[`prune`](#pruning-retained-generations) command. These examples use
package paths. If you installed the release archive, `rs-config-render`,
`rustbgpd`, and `rbgp` are in `/usr/local/bin`; use that directory for those
binaries instead of `/usr/bin`, leaving `/usr/bin/sudo` and
`/usr/bin/systemctl` as system paths.

### Authenticated IXP Manager lifecycle

`ixp-manager-lifecycle run` wraps the pinned IXP Manager v7.4/v7.5 router API around
the same renderer and atomic activation path. It acquires the upstream router
lock, fetches the real Foil JSON over HTTPS, renders and strictly checks a fresh
private candidate, activates it, then delivers `updated` or
`release-update-lock` as appropriate:

```console
sudo -u rustbgpd /usr/bin/rs-config-render ixp-manager-lifecycle run \
  --ixp-origin https://ixp.example.net \
  --router-handle rs1-ipv4 \
  --api-key-file /var/lib/rustbgpd/ixp-manager/api-key \
  --candidate-dir /var/lib/rustbgpd/ixp-manager/candidate-1 \
  --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --state-dir /var/lib/rustbgpd/rs1-ipv4/activation \
  --host-state-dir /var/lib/rustbgpd/ixp-manager-host \
  --max-prefix-restart-seconds 300 \
  --check-with /usr/bin/rustbgpd --rbgp /usr/bin/rbgp \
  --rbgp-addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock \
  --activation-command /usr/bin/sudo \
  --activation-arg=-n --activation-arg /usr/bin/systemctl \
  --activation-arg reload-or-restart --activation-arg rustbgpd@rs1-ipv4
```

Supply a new absent or empty mode-0700 candidate directory outside the
activation state directory (with no `..` components) for each run. The
absolute runtime, activation, and shared host-state directories must already
exist at mode 0700 and remain owned by
the `rustbgpd` identity. Use an absolute path to a regular mode-0600 API-key
file of at most 4 KiB, with no symlink or additional hard links. Replace the
file between runs. A running command keeps the key it read at startup,
including for lock release. The value appears only in the
`X-IXP-Manager-API-Key` request header: it is not accepted in argv or the
environment and is not retained in the lifecycle journal, render receipt,
capture, output, or diagnostics.

HTTPS with platform trust roots is mandatory. Redirects and environment
proxies are disabled. `--allow-http-loopback` exists only for a numeric
loopback test origin; hostname HTTP, `localhost`, URL credentials, query
strings, fragments, and path-prefixed origins are refused. Requests use a
bounded 1–300 second deadline, 32 KiB response-header ceiling, 64 KiB control
body ceiling, and 4 MiB configuration ceiling.

Lifecycle intent is written and synced before every upstream request. Exit 0
means `updated` was delivered. Exit 2 means no lock was acquired or a definite
pre-activation refusal was released. Exit 7 means the candidate was not applied
(the activation command never started, or the daemon rejected the reload without
runtime effect), exact prior runtime was proven, and release was delivered. Exit 5
does not issue a callback because lock acquisition or an activation effect is
uncertain. Exit 6 leaves one durable `updated` or release callback pending.

Every activation or lifecycle command also takes one advisory lock in the
shared host-state directory. A synced owner fence remains after process death,
ambiguous lock acquisition, activation recovery, or a pending callback. A new
run returns exit 5 while any fence exists; only `resume` with the exact same
handle, runtime, activation, host-state, and UDS binding may continue. A proven
terminal journal cleanup is synced before that matching fence is removed.

Retry only the pending callback with the same identity:

```console
sudo -u rustbgpd /usr/bin/rs-config-render ixp-manager-lifecycle resume \
  --ixp-origin https://ixp.example.net --router-handle rs1-ipv4 \
  --api-key-file /var/lib/rustbgpd/ixp-manager/api-key \
  --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --state-dir /var/lib/rustbgpd/rs1-ipv4/activation \
  --host-state-dir /var/lib/rustbgpd/ixp-manager-host \
  --rbgp-addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock
```

Callback delivery is at-least-once because IXP Manager supplies no lease
or idempotency token. `resume` never refetches, rerenders, or activates. It has
no automatic action for exit 5; inspect retained activation/lifecycle state and
the live daemon before explicitly resolving the upstream router lock, following
the [activation manual-recovery runbook](../../docs/cookbook/activation-manual-recovery.md).

In the v1 lifecycle journal, `candidate_generation_sha256` identifies the
verified files. A generation reused after a change in input formatting keeps
its original render receipt. Only older journals rely on `candidate_sha256`,
the render receipt hash, to find the generation. Finish recovery before
switching to an older renderer that cannot read the new field.

`ixp_manager_version` records the supported version from the fetched export,
even if rendering fails. Before that, including after an ambiguous lock
request or a failed fetch, the journal uses `7.4.0` for compatibility. That
value does not identify the server.

### Pruning retained generations

Every distinct activated candidate becomes an immutable, content-addressed
directory under `<state-dir>/generations/`; an identical re-render is a no-op
and adds nothing. Nothing in the activation or lifecycle path ever removes one,
because after an exit 5 those directories are the only forensics. Retention is
a separate, opt-in command that defaults to a dry run:

```console
sudo -u rustbgpd /usr/bin/rs-config-render prune --keep 10 \
  --router-handle rs1-ipv4 \
  --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --state-dir /var/lib/rustbgpd/rs1-ipv4/activation \
  --host-state-dir /var/lib/rustbgpd/ixp-manager-host \
  --rbgp-addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock
```

The retention rule, evaluated under the activation state lock:

- the `current` target is kept (`current`);
- the last `activation-receipt.json`'s candidate (`receipt`) and
  `previous_generation` (`predecessor`) are kept, so the generation a
  rollback restored from and the one it rolled back are both retained;
- a generation named by a pending lifecycle journal is kept (`journal`);
- the `--keep N` most recently published generations are kept (`keep-N`);
  `--keep 0` keeps only the referenced ones;
- everything else is removed — by `--apply` only.

`prune` **refuses outright (exit 2) while any host fence exists** (checked under
the host lock every fence write happens under, and the lock is held until the
last removal, so no fence can appear mid-prune; a held lock refuses as busy), and
while the activation receipt cannot be parsed, the `current` generation fails
verification, or the lifecycle journal is unreadable, not private, or belongs to
another handle or host. Resolve damaged state files with the [manual-recovery
runbook](../../docs/cookbook/activation-manual-recovery.md#damaged-state-files)
first. Output is
exact and stable: one `keep <digest> <reasons>` line per retained generation,
newest first, one `remove <digest>` line per removal, then a summary. Without
`--apply` nothing is removed and the `remove` lines are exactly what `--apply`
would remove; a second `--apply` removes nothing. Each removal renames the
generation to a staging name (`.<digest>.<pid>.<nanos>`) first, so a removal
that fails midway leaves a staging leftover, never a torn generation under its
content-addressed name; it exits 8 and names the generation on stderr, and the
next `--apply` sweeps the leftover once the directory is fixed.

A cron-safe pattern runs the dry run on the same schedule as the lifecycle and
applies only from a reviewed ticket, or applies unconditionally with a generous
`--keep` — a refusal under a fence is the intended outcome, not an error to
suppress:

```sh
# cron, as the rustbgpd identity, after the lifecycle run
/usr/bin/rs-config-render prune --keep 48 --apply \
  --router-handle rs1-ipv4 --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --state-dir /var/lib/rustbgpd/rs1-ipv4/activation \
  --host-state-dir /var/lib/rustbgpd/ixp-manager-host \
  --rbgp-addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock \
  || [ $? -eq 2 ]   # 2 = fenced or busy: leave it, the operator has work to do
```

Sizing: a generation is the rendered candidate copied verbatim — `config.toml`,
the shared hygiene policy, one client `.rpol` per member plus the dataset files
required by its enabled IRR checks, the protocol-alias map, and the receipt.
Dataset bytes scale with the actual IRR roster. Use `du` on
representative retained generations when selecting `--keep`; pruning bounds
generation count, not bytes.

### Inspecting activation and lifecycle state

`status` reads the three durable artifacts that define an exit 5 — the host
fence, the lifecycle journal, and the generation tree with its `current` link —
plus the advisory activation receipt, and prints one `key: value` line per
field in a fixed order. It takes the same binding flags as `activate` and
changes nothing; with `--rbgp` it first runs `rbgp health` and only for a
healthy daemon stages and runs `rbgp config diff` against the `current`
generation:

```console
sudo -u rustbgpd /usr/bin/rs-config-render status \
  --router-handle rs1-ipv4 \
  --runtime-state-dir /var/lib/rustbgpd/rs1-ipv4 \
  --state-dir /var/lib/rustbgpd/rs1-ipv4/activation \
  --host-state-dir /var/lib/rustbgpd/ixp-manager-host \
  --rbgp-addr unix:///var/lib/rustbgpd/rs1-ipv4/grpc.sock \
  --rbgp /usr/bin/rbgp
```

| Key | Values |
|---|---|
| `fence` | `absent`, `present` (this binding's; automation may not resume), `foreign` (another handle's), `unreadable` |
| `journal` | `absent`, `present`, `unreadable` |
| `phase`, `callback`, `callback_attempts`, `activation_outcome`, `error_class` | the journal's own values; `none`/`0` without a journal |
| `lock` | the upstream update lock as the journal proves it: `none` (no journal), `released` (a delivered callback cleared the owed lock), `retained`, `unknown` (the lock request itself was ambiguous) |
| `current` | the `current` target, `none`, or `invalid (<reason>)` |
| `candidate` | the verified generation the journal names; without a journal, `current` when the receipt describes it; `none` when the journal proves no candidate was rendered; else `unknown` |
| `current_is_candidate` | `yes`, `no`, `unknown` |
| `advisory_receipt` | `matches-current` (its `candidate_sha256` is the `current` target), `stale`, `absent`, `unreadable`; the receipt is advisory and may be absent or stale after an exit 5 |
| `advisory_receipt_status`, `advisory_receipt_previous_generation` | the receipt's values or `none` |
| `daemon` | `not-probed` (no `--rbgp`), `healthy`, `unhealthy`, `unreachable`, `invalid` |
| `runtime_equals_current` | `yes` only when a healthy daemon's `config diff` exits 0; `no` only when it exits 1 (changes present); `unknown` when not probed, no valid `current` exists, health is unhealthy/unreachable/invalid, comparison staging fails, or `config diff` cannot start, times out, exits 2 (error), or returns any other status |

Exit 0 whenever the state could be read — manual recovery is a report, not an
error — and 1 only when the state directory is unreadable. `status` takes no
lock and writes nothing durable; the comparison file it hands to `rbgp config
diff` is created and removed inside the state directory. The
[manual-recovery runbook](../../docs/cookbook/activation-manual-recovery.md)
reads its output field by field.

### Recovering from exit 5

The `recover` verbs are the runbook's steps 2–5 as commands. Each takes the
binding flags `status` takes, plans first and prints one `recover <verb>:
<step>` line per step, performs nothing without `--apply` (with it, the lines
are exactly the steps that completed), and refuses (exit 2, nothing changed)
unless this binding's fence stands and the lifecycle journal, if any, is in
manual recovery rather than resumable. A journal owes the upstream lock, so a
journal-holding recovery also needs `--ixp-origin` and `--api-key-file` (the
connection `resume` takes); a plain `activate` exit 5 needs neither.

| Verb | Does | Refuses when |
|---|---|---|
| `keep-current --rbgp <PATH> [--force]` | probes health and, only when healthy, runs `config diff` against `current`; then writes the receipt as `kept`, delivers `updated` only when `current` matches the journal's verified candidate (`current_is_candidate: yes`), otherwise `release-update-lock`, and removes journal and fence | the comparison is `Different` or `Unknown` (unless `--force`); the lock was already released; the journal names a candidate generation that is missing, altered, or mislabeled under the wrong digest |
| `rollback --rbgp <PATH> --activation-command … [--activation-arg …] [--settle-seconds N] [--to generations/<digest>]` | re-points `current` at the previous generation and runs the activation command through the same publish-activate-settle path as a first activation, writes the receipt as `rolled_back`, delivers `release-update-lock`, removes journal and fence | the previous generation is unknown (receipt absent or stale) and `--to` is not given; the target is `current` or not a verified published generation whose content matches its `<digest>` directory name; the journal records no activation outcome and `current` is not its candidate (nothing was activated), or an interrupted activation's candidate cannot be verified; the lock was already released; under `--apply`, the target was provably not applied (the activation command did not start, or the daemon rejected its reload without runtime effect), after which `current` is restored and nothing else changed |
| `release-lock --kept\|--rolled-back` | delivers that one callback and marks the journal `lock_released`; retryable | there is no journal |
| `clear` | removes journal and fence | a journal exists whose callback no verb delivered |

Callback intent is journaled before the request, exactly as the lifecycle does
it. A step that does not complete under `--apply` — a callback not delivered, a
rollback that does not settle — exits 5 with fence and journal retained and a
message naming the retry (`recover release-lock --kept`, `status`); exit 5 keeps
its single table meaning, "a human is needed". A rollback whose reload the
daemon rejects without runtime effect is not one of those: the same metrics
proof `activate` uses, repeated after `current` is re-pointed back, shows the
verb changed nothing, so it exits 2. The
[manual-recovery runbook](../../docs/cookbook/activation-manual-recovery.md)
shows each verb's exact output and keeps the hand procedures as an appendix.

Release tarballs (`rustbgpd-linux-amd64.tar.gz`,
`rustbgpd-linux-arm64.tar.gz`, `rustbgpd-linux-amd64-musl.tar.gz`, and
`rustbgpd-linux-arm64-musl.tar.gz` on the [releases
page](https://github.com/lance0/rustbgpd/releases)) ship
`rs-config-render` and `birdwatcher-adapter` alongside `rustbgpd` and `rbgp`;
from source, `cargo build --release -p rs-config-render`.

The end-to-end operator walkthrough — arouteserver through the
Alice-LG looking glass — is
[`docs/cookbook/ixp-filter-pipeline.md`](../../docs/cookbook/ixp-filter-pipeline.md).

## Input formats

Supported arouteserver versions are 1.23.2 and 1.24.0 through 1.27.0. Each
was run against the M90 lab site with its published image, and its default
context renders the same configuration. Earlier versions are untested. What
the renderer does with the options those releases added:

| Option | Since | Rendered as |
|---|---|---|
| `filtering.allow_as_set` | 1.24 | `False` (the default) is what the daemon always does: a route with an AS_SET in its AS_PATH is treated as withdrawn. `True` is refused, general or per client |
| `filtering.rpki_aspa_verification` | 1.25 | enabled with `cfg.rpki_aspas.source: rtr`, `aspa_supported_by_target` not false, and `--rtr-cache` renders import rejection/tagging and export filtering; JSON or unset source, explicit `aspa_supported_by_target: false`, and a per-client `enabled: true` with the general switch off are refused; see [ASPA verification](#aspa-verification) |
| `communities.rpki_aspa_verification_valid`, `_unknown`, `_invalid` | 1.25 | scrubbed on entry always; added as state tags on import while ASPA verification is enabled and stripped on export |
| `communities.rpki_aspa_verification_not_performed` | 1.25 | refused when configured |
| `communities.reject_cause_map` entry `16` | 1.25 | refused when configured and a client uses `tag_and_reject`; an effective `tag_and_reject` with enabled ASPA import rejection is also refused because cause 16 is not translated |
| `blackhole_filtering.client_community` | 1.27 | rendered in each client's blackhole export policy; see [Client RTBH community](#client-rtbh-community) |

The renderer auto-detects and ingests both on-disk forms of
`template-context` output:

- **The sectioned report** — what `arouteserver template-context`
  actually emits (pinned against 1.23.2 and 1.27.0): one section per context key,
  each a heading line plus a dash underline followed by a YAML
  fragment. Ingestion normalizes the report's quirks into the internal
  model: the `*_whois_db_records` section names, `irrdb_info` as a
  list of hash-keyed bundles, and per-client `as_set_bundle_ids` as a
  YAML `!!set`. Overlapping bundles (arouteserver resolves both a
  client's AS-SET and its bare origin-ASN object) dedupe in the union.
- **A single YAML document** with the context's top-level keys — the
  form the test fixtures use and the shape the fingerprint below pins.

Both forms of the same site render identical output — proven per
commit against a checked-in real dump
([`tests/interop/m90-differential/context-sectioned.yml`](../../tests/interop/m90-differential/context-sectioned.yml)),
and against a live run of the pinned arouteserver image by
[`tests/interop/m90-differential/prove-context-ingestion.sh`](../../tests/interop/m90-differential/prove-context-ingestion.sh).

## What it emits

| File | Contents |
|---|---|
| `config.toml` | RS globals, RPKI cache servers, one `[[neighbors]]` per client: transparent `route_server_client` session, `role = "route_server"` (plus `strict_role = true` when the client's effective `roles.strict_mode` is on), `md5_password` from the client's `password`, strict next-hop ownership, an explicit `rs_control_communities` (on only when the site configures exactly the daemon's control matrix, see below), both unicast families on an RFC 8950 session, per-family max-prefix ceilings and OpenBGPD-style timed restart, per-client import policy chain, `per_client_best` (or Add-Path when the context enables it); plus `ebgp_requires_policy = true` and explicit transparent or blackhole-aware export chains |
| `policy/rs-hygiene.rpol` | Shared import hygiene: scrub every configured `*_validated_*` tag (`route_validated_via_white_list`, `prefix_validated_via_rpki_roas`, `prefix_validated_via_arin_whois_db_dump`, `prefix_validated_via_registrobr_whois_db_dump`) whether or not the renderer sets it, and every configured internal `rpki_bgp_origin_validation_valid`/`unknown`/`invalid`, `rpki_aspa_verification_valid`/`unknown`/`invalid`, or `reject_cause_map_*` community and every `custom_communities` entry (the renderer sets only the ASPA state tags when ASPA verification is enabled); reject invalid/private/reserved ASNs in the path, transit-free ASNs (only when `transit_free.action` is `reject`; a null or absent action disables the filter, as in arouteserver) and never-via-route-servers ASNs, AS_PATH length cap, IPv6 prefixes outside `2000::/3`, bogon and black-list prefixes, prefix-length windows, and RPKI origin validation. RPKI-invalid routes are rejected when `rpki_bgp_origin_validation.reject_invalid` is true (the default). With `reject_invalid: false` they are accepted and kept in the Adj-RIB-In, visible to `rbgp rib received` and the explain surfaces, and ordinary RPKI-invalid routes are never announced: the file then also defines `rs-rpki-invalid-export`, which leads every client's export chain, ahead of site hooks and blackhole policy, and rejects them. The exception is an authorized blackhole request (accepted by client import and tagged BLACKHOLE, in a family with an active blackhole policy): as in arouteserver and per [RFC 7999 §3.3](https://www.rfc-editor.org/rfc/rfc7999.html#section-3.3), it is not origin-validated and follows each client's blackhole export policy, including `announce_to_client`. No RFC 8097 validation-state tag is added, because route-server-client export would pass it to every member |
| `policy/client-<id>.rpol` | Dataset declarations for the client's IRR prefix/origin filters, an RPKI-valid accept term bound to the origin dataset when `irrdb.use_rpki_roas_as_route_objects` is enabled, ASPA state-tag and invalid-rejection terms when ASPA verification is enabled, one ordered accept term per `white_list_route` entry (optionally bound to `route.origin-as`, tagged when the site configures `route_validated_via_white_list` and `tag_as_set`), one accept term (`route.origin-as in … && route.prefix in …`), and an unconditional reject tail |
| `datasets/client-<id>-origins.list` | Sorted, deduplicated origin ASNs (IRR members plus `white_list_asn`), one canonical entry per line |
| `datasets/client-<id>-prefixes.list` | Sorted, deduplicated ordinary IRR prefix members plus `white_list_pref` entries, one canonical entry per line |
| `datasets/client-<id>-blackhole-cover.list` | Present only for an active blackhole family; the same-family IRR cover with its effective lower bound and forced `le 32`/`le 128` |
| `render-receipt.json` | Render timestamp, context fingerprint, per-client set cardinalities and white-listed route count, max-prefix ceilings and restart seconds, warnings |

Generated client `.rpol` files carry fixed synthetic, data-independent dataset
overrides in their in-language tests. `rbgp policy check` therefore validates
policy structure without reading operator files or copying live IRR members
back into policy source.

The hygiene policy leads every client's import chain. It has no AS_SET
term because no received AS_SET route reaches import policy: the daemon
treats an UPDATE whose AS_PATH or AS4_PATH carries an AS_SET or
AS_CONFED_SET as withdrawn when it decodes it (RFC 9774), so per-client
origin enforcement never sees an AS_SET-terminated aggregate. Such a route
gets no policy decision and no reject-cause community (arouteserver
has no AS_SET reject reason either). arouteserver 1.24 and later render the
same behavior for BIRD 2.0.8 and later by default (`allow_as_set: False` becomes
`allow as sets off`, which withdraws the route at decode); 1.23.2 left it to
the BIRD release's own default. `rbgp rib received <member> --rejected`
lists it with reason `treat_as_withdraw`, and it is counted in
`bgp_update_malformed_causes_total{reason="as_set_prohibited"}`.

## The refresh loop

Run as root on the packaged daemon host with `STATE` set to a private
working directory. Grant the service ownership of the mode `0600` files
as you copy them, then wait for the reload result:

```bash
#!/bin/sh -e
# cron: refresh member filters (arouteserver caches govern data staleness)
arouteserver template-context --output "${STATE:?}/context.yml"
rm -rf "${STATE:?}/candidate"        # the output directory must be absent or empty
rs-config-render --context "$STATE/context.yml" \
    --out-dir "$STATE/candidate" --rtr-cache 127.0.0.1:3323
rustbgpd --check --strict "$STATE/candidate/config.toml"
# Sync only renderer outputs: deletes stale ones, keeps operator files.
rsync -a --delete --chown=rustbgpd:rustbgpd \
    --include='/config.toml' --include='/render-receipt.json' \
    --include='/birdwatcher-reject-communities.json' \
    --include='/policy/***' --include='/datasets/***' --exclude='*' \
    "$STATE/candidate/" /etc/rustbgpd/
rbgp reload
```

Any step failing before the swap (arouteserver exit, render refusal/abort,
`--check --strict` rejection or warning) installs nothing and leaves the
previous configuration running untouched. After the swap, changed IRR data
and a member joining or leaving (its `[[neighbors]]` entry plus its two
datasets) apply on that SIGHUP as one runtime generation; unchanged members
keep their sessions. This holds for a member carrying an MD5 session password
and for a GTSM fleet. Changing the password or GTSM setting of a member
that stays, together with dataset changes, is rejected before any effect. A candidate that fails to load at SIGHUP is rejected
before any effect, and a failure part-way restores the prior member set,
policies, and datasets and rejects the reload. In both cases the daemon keeps
running the previous configuration while the rejected candidate stays in
`/etc/rustbgpd/`, and the next refresh signals it again. The preview command,
the one rendered knob outside the generation, and the recovery details are in
the [cookbook](../../docs/cookbook/ixp-filter-pipeline.md#3-validate-swap-reload).
Alert on the age of `render-receipt.json` — a pipeline
stuck for more than a couple of refresh intervals should page, not rot.

## Exit codes

One table for every subcommand (`render`, `--input-format ixp-manager-*`,
`activate`, `ixp-manager-lifecycle run|resume`, `prune`, `status`, `recover`): each code has exactly one
meaning, so a cron or systemd wrapper can branch on the code alone without
knowing which subcommand ran. The mapping is asserted by
`tests/exit_codes.rs` against this table and its mirror in
`docs/how-to/deployment.md`.

| Exit | Meaning |
|---|---|
| 0 | **success** — rendered, candidate validated, activated or no-op, or `updated` delivered |
| 1 | **invalid input** — the context or IXP Manager document is unreadable, unparseable, or carries an unknown field, or a site-local file is unreadable (also the generic failure when the final stdout line cannot be written) |
| 2 | **refused** — an unsupported knob, an invalid option combination, an unmet precondition (including an unavailable strict checker), no upstream lock acquired, or a definite pre-activation refusal released; nothing is published or activated and no generation, receipt, or journal is left behind (the lifecycle folds a strict-check rejection into this code and leaves that candidate, receipt-less, in its candidate directory for inspection) |
| 3 | **aborted** — a generated set is empty or under the plausibility floor (arouteserver mode) |
| 4 | **shape drift** — the context's top-level structure drifted from the pinned fingerprint; pass `--allow-shape-drift` to proceed (arouteserver mode) |
| 5 | **manual recovery** — a human is needed: the activation effect is uncertain (`current` stays on the candidate, or on the previous generation when a no-effect rejection could not be re-proven after restoring it) or a `recover --apply` step did not complete (`current` is wherever that step left it — on the rollback target after a rollback that did not settle); retained state and any upstream lock are kept and no callback is issued; inspect with `status` before acting |
| 6 | **callback pending** — one durable `updated` or release callback is undelivered; run `ixp-manager-lifecycle resume` |
| 7 | **rolled back** — the candidate was not applied: the activation command never started, or the daemon rejected its reload without runtime effect; the prior generation is restored and proven and the lock is released; retrying is safe |
| 8 | **output unusable** — the candidate directory is not an absent or empty private directory (IXP Manager mode), could not be created or written (arouteserver mode), or a `prune --apply` removal failed |
| 9 | **strict check failed** — `rustbgpd --check --strict` ran and rejected the rendered IXP Manager candidate (the only path to this code); its files stay in the candidate directory without a receipt |

Codes 1–4 and 8–9 leave the previous configuration running untouched
(fail-stale); 5 and 6 need an operator; 7 is safe to retry. `prune` uses 0, 2
(fenced, busy, or unreadable forensic state — nothing removed), and 8. `status`
uses 0 (any readable state, manual recovery included), 1 (unreadable state
directory), and 2 (invalid binding). The `recover` verbs use 0, 2 (no fence for
this binding, resumable or unreadable state, an unmet gate, or a rollback target
provably not applied — nothing changed), and 5 (an `--apply` step did not complete; fence and journal retained, the
message names the retry).

Refused knobs: RTT-based communities and `rtt_thresholds` (ARouteServer
expands policy at build time from each client's `rtt` value, which its
`rtt_getter_path` program can populate; the renderer does not consume or
expand that input; permanent), configured
`communities.rpki_bgp_origin_validation_not_performed` or
`communities.rpki_aspa_verification_not_performed` tagging (the renderer
cannot reproduce its tagging and inbound anti-spoof scrubbing), `next_hop.policy` other
than `strict`
(`same-as` needs the deferred fleet-inventory mode), `reject_policy`
`tag` (it accepts invalid routes into the master table), `prepend_rs_as`,
 `perform_graceful_shutdown`,
 `filtering.allow_as_set: True`,
 an enabled `filtering.rpki_aspa_verification` when
 `cfg.rpki_aspas.source` is JSON or unset, when `aspa_supported_by_target` is
 explicitly false, or when no `--rtr-cache` is given,
 a per-client `rpki_aspa_verification.enabled: true` while the general switch
 is off (the BIRD template ignores it),
 an effective `reject_policy: tag_and_reject` while ASPA import rejection is
 enabled for that client (reject cause 16 is not translated), and
 `rfc1997_wellknown_communities.policy: rfc1997` (the rendered sessions pass
 a member's [NO_EXPORT, NO_EXPORT_SUBCONFED and NO_ADVERTISE](../../docs/reference/rfc-notes.md#rfc-1997--well-known-community-export-coverage)
 through to the other members, as the default `pass` does),
 a nonzero `graceful_shutdown.local_pref` while graceful shutdown is enabled
 (the daemon always applies LOCAL_PREF 0),
 any configured entry of `communities` the renderer does not know,
 per-client `black_list_pref` (dropping a black list would fail open),
 per-client `attach_custom_communities` (the attached communities are not
 rendered),
 an `ext` form or a malformed value of any community shared hygiene scrubs
 (the `*_validated_*` tags, `rpki_bgp_origin_validation_valid`/`unknown`/`invalid`,
 `rpki_aspa_verification_valid`/`unknown`/`invalid`,
 `reject_cause_map_*`, and `custom_communities` entries),
 enabled `irrdb.use_arin_bulk_whois_data` or `irrdb.use_registrobr_bulk_whois_data`
 (registry whois-dump prefixes are not rendered; dropping them would reject
 routes arouteserver accepts),
 disabling both IRR enforcement knobs on any client, and the per-client
 overrides listed below. `shutdown` emits the positive family ceilings;
`restart` additionally requires a positive `restart_after` in minutes, checked
while converting to `u32` seconds. `block` and `warning` emit the ceilings plus
`max_prefix_action = "block"` (net-new prefixes beyond the bound are withheld
while the session stays Established) or `"warning"` (one warning per crossing,
nothing torn down); `restart_after` is ignored for them, as ARouteServer does.
An absent action or zero family limits emit neither ceilings, a restart timer,
nor an action. The effective
`max_prefix.count_rejected_routes` selects the counting model: `true`
(ARouteServer 1.23.2's default) emits the pre-policy
`max_prefixes_received_ipv4_unicast`/`_ipv6_unicast` bounds, which count every unicast prefix
the member announces whether or not import policy accepts it; `false` emits
the accepted-route `max_prefixes_ipv4_unicast`/`_ipv6_unicast` bounds. The render receipt
carries the limit under the emitted key and `null` under the other.

An effective `reject_policy: tag_and_reject` instead emits ordered origin- and
prefix-reject terms plus `birdwatcher-reject-communities.json`. The startup
artifact contains only effective tag-and-reject peer addresses and configured
standard/large dynamic and cause-map values; absent families stay absent. The
adapter validates it strictly, refuses files over 1 MiB or 4096 unique peers,
and never silently downgrades an invalid artifact. Extended communities
remain refused because the retained route lacks authoritative data to
reproduce them. `rejected_route_announced_by` is refused under every
`reject_policy`: the retained route lacks the announcer data, and rpol cannot
scrub its `dyn_val` range as arouteserver does on receipt.

Control communities are rendered by fidelity, not by translation: the
daemon enforces a fixed RFC 7947 §2.3.2 / RFC 8195 matrix (`0:PEER`,
`RS:PEER`, `0:RS`, `RS:{0,1,101,102,103}:PEER`, `RS:10x:0`; see the
[route-server cookbook](../../docs/cookbook/route-server.md#member-set-control-communities)),
so every rendered session states `rs_control_communities` explicitly.
A site with none of `do_not_announce_to_peer`, `announce_to_peer`,
`do_not_announce_to_any`, or `prepend_{once,twice,thrice}_to_{peer,any}`
configured renders the knob off (fully transparent sessions, the daemon
default would be on). A site with any of them configured must configure all
nine exactly as the daemon enforces them — `std` `0:peer_as`, `rs_as:peer_as`,
`0:rs_as` (the latter two only when `rs_as` fits 16 bits), `lrg`
`rs_as:0:peer_as`, `rs_as:1:peer_as`, `rs_as:0:0`, `rs_as:10x:peer_as`,
`rs_as:10x:0`, no `ext` forms — and the knob renders on; any other value,
or a matrix key left unset while another is configured, is refused naming
the key and both values, because the daemon would act on a community the
site never declared (or not act on one it did). `add_noexport_to_*` and
`add_noadvertise_to_*` have no daemon action and are refused when
configured.

With `irrdb.allow_longer_prefixes: True`, every more specific route below a
registered prefix is accepted, up to the maximum length in `ipv4_pref_len` or
`ipv6_pref_len`. With the default `False`, a route must equal a registered
prefix.

For `white_list_pref`, distinguish the site file from the resolved context.
ARouteServer can turn a bare site prefix into a subtree by supplying
`max_length` in the resolved entry. When writing a context directly, include
the upper bound for a subtree. Without bounds, the entry matches only the
prefix itself unless `allow_longer_prefixes` is on.

IRR white lists render rather than refuse: `white_list_pref` and
`white_list_asn` are extra members of the client's prefix and origin
datasets (arouteserver folds them into a synthetic bundle too; the union
dedupes), and each `white_list_route` entry becomes an accept term ahead
of the IRR origin/prefix terms, bound to `route.origin-as` when the entry
carries `asn` and limited to the session's family. Shared hygiene still
runs first, so a white list never bypasses bogon, black-list, length, or
path checks. When the site configures `route_validated_via_white_list`
(standard and/or large forms) and `irrdb.tag_as_set` is on, the accept
term adds the tag. The hygiene policy scrubs every configured `*_validated_*`
tag on entry, whether or not `tag_as_set` is on or the feature that sets it is
enabled, as arouteserver's `scrub_communities_in()` does, so members cannot
pre-tag their own routes or pass a lookalike tag through to other clients. An
`ext` form or a malformed value of any of these tags is refused.
The renderer refuses configured `origin_present_in_as_set`,
`origin_not_present_in_as_set`, `prefix_present_in_as_set`, and
`prefix_not_present_in_as_set` result communities even when `tag_as_set` is
off because the daemon cannot preserve those result tags.
[`tests/interop/m106-rs-white-list-control-differential/`](../../tests/interop/m106-rs-white-list-control-differential/README.md)
proves both surfaces against arouteserver-rendered BIRD.

`irrdb.use_rpki_roas_as_route_objects` renders rather than refuses. arouteserver
does not merge ROAs into the prefix list: its templates consult the ROA table
while evaluating each route, and accept a route whose origin is in the
client's AS-SET when a valid ROA covers it, route object or not. When the flag
is enabled, each client policy gets
`term accept-rpki-roa-as-route-object { if route.origin-as in client-<id>-origins && route.rpki == valid { accept } }`
after the blackhole terms and, as in arouteserver, ahead of the white list and
IRR enforcement. With `tag_as_set` on and `prefix_validated_via_rpki_roas`
configured (standard and/or large), the term adds that tag. Shared hygiene
scrubs a configured tag on entry either way. The daemon reads ROAs only over
RTR, so the flag emits `[rpki]` and requires `--rtr-cache` even with origin
validation disabled; the context's `rpki_roas` source settings are not used. The flag also requires
`irrdb.enforce_origin_in_as_set`, because the acceptance is bound to the origin
dataset. Before the cache's first End of Data every route reads `not-found`,
so the ROA exception cannot accept a route yet. Such a route is rejected only
when `irrdb.enforce_prefix_in_as_set` is on and no other accept term covers it;
with prefix enforcement off there is no prefix term to fail, so an authorized
origin is still accepted and the generated self-check for that case expects
`accept`. The table update refreshes sessions whose import policy reads RPKI
state. A blackhole request still needs the IRR blackhole cover, since the
blackhole terms run first.

The whole `cfg` section and every `clients` entry are parsed strictly: an
unknown key at any level the renderer reads fails the render with exit 1 naming
the key, so an option a later arouteserver adds is not dropped. Settings that
only say where arouteserver fetches its data are accepted and not looked into,
because the context already holds the result: `cfg.rpki_roas`,
`filtering.never_via_route_servers`, the `peering_db` maps under `max_prefix`,
and a client's `as_sets`; `cfg.rpki_aspas` is parsed for its `source`, and its
JSON-only fetch settings are ignored when the source is RTR (JSON is refused
while verification is enabled). Extra keys on an `irrdb_info` bundle are
ignored too; arouteserver puts only labels there.

ARouteServer resolves every client option over the general one before the
dump, so per-client values are read client-first:

- `password` renders as the neighbor's `md5_password`. The generated
  `config.toml` then carries the key, so the output is written private
  (see above); keep the context file private too.
- `roles.strict_mode` (client, else general) renders `strict_role = true`: an
  OPEN without a Role capability is refused. `roles.local_role` other than `rs`
  is refused. `roles.enabled: false`, ARouteServer's default, is a deliberate
  divergence: every rendered session still advertises the route-server Role
  and applies RFC 9234 OTC handling, where arouteserver-rendered BIRD
  advertises no Role.
- `irrdb.enforce_origin_in_as_set` and `irrdb.enforce_prefix_in_as_set`
  render per client: a client that disables one loses that dataset and its
  accept-term conjunct. The blackhole and ROA requirements above apply to each
  client's effective values.
- `ipv4_pref_len`, `ipv6_pref_len`, `reject_invalid_as_in_as_path`, and (while
  origin validation is enabled) `rpki_bgp_origin_validation.reject_invalid`
  are enforced by the shared hygiene policy, so a client value that differs
  from the general one is refused with exit 2 naming the client and key.
- While ASPA verification is enabled, `rpki_aspa_verification.reject_invalid`
  is resolved per client (default `true`): `true` rejects ASPA-invalid routes
  on import, `false` keeps them and adds any configured state tags. The
  per-client `rpki_aspa_verification.enabled` is ignored as in BIRD's template;
  setting it true while the general switch is off is refused. Effective
  `reject_policy: tag_and_reject` with ASPA import rejection enabled is refused
  because arouteserver assigns reject cause 16, which the rendered policy does
  not emit; set `reject_invalid` false or use `reject_policy: reject`.
- `graceful_shutdown.enabled: false` on a client is refused while the general
  switch is on: the daemon honors GRACEFUL_SHUTDOWN for every session.
- `prepend_rs_as: true`, `custom_options` (daemon-specific configuration
  lines), and, while control communities render on, `16bit_mapped_asn` are
  refused: the daemon has no mapped-ASN form of the standard control
  communities, so a member's `0:<mapped>` request would be ignored.
- `passive: false` warns (the daemon both listens and connects).
  `max_as_path_len` and `rpki_bgp_origin_validation.enabled` on a client are
  ignored, as ARouteServer's own BIRD template reads only the general values.

The M106 differential covers the password and strict-role rows against
arouteserver-rendered BIRD.

### ASPA verification

`filtering.rpki_aspa_verification.enabled: True` is rendered when
`cfg.rpki_aspas.source` is `rtr`, `aspa_supported_by_target` is not explicitly
false, and at least one `--rtr-cache` is given. The
daemon verifies upstream ASPA from RTR version 2 (the rendered sessions are
route-server-client sessions with `role = "route_server"`, so routes whose
local role is not `customer` use the upstream check); the emitted `[rpki]`
cache servers are the same ones used for origin validation and ROA route
objects, and are also written when only ASPA verification is enabled.

On import, the per-client effective `rpki_aspa_verification.reject_invalid`
defaults to `true`. When true, the client policy rejects ASPA-invalid routes
with `term reject-aspa-invalid` after the IRR rejection terms, matching
arouteserver's cause precedence; when false, it accepts them so the master
table and looking glass can see them. Effective `reject_policy:
tag_and_reject` with this import rejection enabled is refused because
arouteserver assigns reject cause 16, which the rendered policy does not emit.
Configured
`communities.rpki_aspa_verification_valid`, `_unknown`, and `_invalid` (standard
or large form) are added on receipt by `term tag-aspa-<state>` regardless of
`reject_invalid`; shared hygiene still scrubs member-sent copies.

If any client rejects ASPA-invalid routes on import, the renderer sets
`local_revalidation = true` under `[rpki]`. This avoids requesting a full
replay from each affected member on every ASPA change. The setting is global:
it also covers origin validation and costs memory for pre-policy input.
Changing it requires a restart. See the [retention limits and Route Refresh
fallbacks](../../docs/reference/configuration.md#rpki).

As in arouteserver, every client's export chain also filters ASPA-invalid
routes, even when `reject_invalid` is false: `rs-aspa-export` follows
`rs-rpki-invalid-export` (when present) and precedes site hooks and the
transparent or blackhole base policy. It strips configured ASPA state tags
before announcements, rejects `route.aspa == invalid` for ordinary routes, and
exempts authorized `BLACKHOLE` requests only in the family with an active
blackhole policy (RFC 7999 §3.3; arouteserver does not ASPA-validate
blackhole requests).

`cfg.rpki_aspas.source: json` (arouteserver's default) is refused because the
daemon has no file-based ASPA input, and an unset source is treated the same
way. `communities.rpki_aspa_verification_not_performed` stays refused: neither
disabled-mode nor blackhole-request not-performed tagging is rendered. Local
arouteserver hooks such as `announce_aspa_invalid_to_client` are outside the
context and are not reproduced; the default non-announcement behavior is
rendered. `communities.reject_cause_map` entry `16` stays refused. The
top-level `aspa_supported_by_target` key is honored only when explicitly
false: BIRD enables ASPA verification only when it and the general switch are
both true; an absent key (as in sectioned reports) keeps the general switch
in control.

### Blackhole requests

Blackhole policies support `propagate-unchanged` and
`rewrite-next-hop`. Active-family marked routes must have an IRR-authorized
origin and fall under a separately widened IRR covering set; this bypasses
ordinary maximum-length and RPKI rejection only after shared AS-path, bogon,
and blacklist hygiene.

A client with `enforce_prefix_in_as_set: False` can announce ordinary routes
outside its registered prefixes, but its blackhole requests must still fall
under one of them. ARouteServer's BIRD filters are less strict: from that client
they accept a request for any address that the bogon and black lists allow. If
the client has no registered prefix in the session's family, all its blackhole
requests are rejected, and the render warns about it.

Export policy normalizes standard, large, and extended
local markers to `BLACKHOLE`, scrubs only those configured local markers,
honors client-over-general `announce_to_client`, optionally adds `NO_EXPORT`,
adds the client's own RTBH community,
and applies the family-specific rewrite. The emitted global setting is
`honor_blackhole = false`; the renderer never relies on its implicit
`NO_ADVERTISE` behavior. A request that a client sent with `NO_ADVERTISE` is
announced like any other, with that community; `announce_to_client: False`
stops all blackhole requests to a client. Unknown policies, malformed markers,
and missing or wrong-family rewrite addresses refuse before output.

### Client RTBH community

With an active blackhole policy, arouteserver 1.27 adds a client's own
remote-blackholing community (`client_community.std` and `lrg`) to the
blackhole routes it announces to that client. The values come from
`clients.yml` or, by default, from PeeringDB; the context carries the result.
The renderer adds them in that client's blackhole export policy, after it
removes the site's own markers. `action: add` keeps `BLACKHOLE`;
`action: replace` removes it, unless the client's own community is
`65535:666`. Nothing is added for a client with `announce_to_client: False` or
no community of its own.

A malformed value is refused. So is `65535:65282` (NO_ADVERTISE), because the
daemon does not announce a route that export policy gives that community; the
client would get no blackhole routes. So is one in the route server's control
range (`0:*`, `rs_as:*`, `rs_as:{0,1,101,102,103}:*`) while control
communities render on: the daemon removes that range after export policy, so
the client would never receive the community. In each case configure another
value for that client, or set its `client_community.peering_db` to `False` if
the value came from PeeringDB.

The renderer also refuses effective nonzero multihop. An effective
`rfc8950: true` on an IPv6 session renders the uniform-fleet shape only:
the session carries both unicast families (`families = ["ipv4_unicast",
"ipv6_unicast"]`, so the daemon negotiates the extended next hop) and
`next_hop_ownership = "strict_peer"` accepts an IPv4 route only with that
session's own IPv6 address as its next hop. Here and on ordinary IPv6
sessions, a link-local address beside the member's global next hop is
dropped, not rejected. The shape is refused when any
IPv4-session client exists in the same context — a mixed fleet needs the
next-hop translation [ADR-0128](../../docs/adr/0128-route-server-next-hop-translation.md)
keeps demand-gated — or when `blackhole_filtering.policy_ipv4` is active,
because the IPv4 blackhole terms are bound to IPv4 sessions.
[`tests/interop/m107-rs-rfc8950-uniform-fleet/`](../../tests/interop/m107-rs-rfc8950-uniform-fleet/README.md)
proves the rendered shape on an IPv6-only peering LAN: strict_peer accepts the
RFC 8950 next hop, rejects a foreign one, and transparent export keeps the
originator's IPv6 next hop.

An empty per-client prefix or origin set aborts the whole render: an
empty set under the default-reject tail is fail-closed for that client,
and an empty upstream IRR answer almost always means broken data, not a
member that deregistered everything. Raise the floor with
`--min-prefixes`/`--min-origins` to also catch implausible shrinkage.

The context shape is not a semver-stable API. The renderer fingerprints
the top-level structure — document keys for the single-document form,
section names for the sectioned report — and refuses on drift, naming
the added and missing entries; `--allow-shape-drift` proceeds after
review. The supported shapes are pinned in `EXPECTED_TOP_LEVEL_KEYS`
and `EXPECTED_SECTION_NAMES` (`src/lib.rs`), plus the `rpki_aspas` entries
arouteserver 1.25 added (`ASPA_TOP_LEVEL_KEYS` and `ASPA_SECTION_NAMES`).

## Options

```text
--context <PATH>       template-context output (YAML; JSON parses too)
--out-dir <DIR>        output directory: absent or an empty mode-0700
                       directory; files are written mode 0600
--rtr-cache <ADDR>     RTR cache host:port, repeatable; required when the
                       context enables RPKI origin validation or RTR-sourced
                       ASPA verification (the context carries no cache address)
--min-prefixes <N>     per-client prefix-set plausibility floor (default 1)
--min-origins <N>      per-client origin-set plausibility floor (default 1)
--allow-shape-drift    proceed despite a fingerprint mismatch
--extra-rpol <PATH>    exact site-local policy bytes; repeatable
--merge-toml <PATH>    one strict site-local hook file (requires --extra-rpol)
```

## Local customization

The renderer owns the whole output directory — do not hand-edit generated
files. Supply one or more site policies together with exactly one merge file:

```console
rs-config-render --context context.yml --out-dir candidate \
  --extra-rpol site-global.rpol --extra-rpol site-peer.rpol \
  --merge-toml site-hooks.toml --rtr-cache 127.0.0.1:3323
```

```toml
[policy]
import_chain = ["site-global-in"]
export_chain = ["site-global-out"]

[[neighbors]]
address = "192.0.2.11"
import_policy_chain = ["site-peer-in"]
export_policy_chain = ["site-peer-out"]
```

This is intentionally not arbitrary TOML. Only those hook keys are accepted,
every hook must name a supplied policy, each final direction chain is unique,
and every policy must be used. Imports, datasets, parameters, generated-name
collisions, next-hop changes, AS prepends, community removals or variables,
configured BLACKHOLE-marker synthesis, and adding configured ASPA state
communities are refused. The renderer validates and compiles the
whole bundle in memory before touching the output directory, emits exact source
bytes as `policy/site-local-NNN.rpol`, and attests source/emitted/config hashes
and requested/final chains under `site_local` in the receipt. Import order is
hygiene, global hook, neighbor hook, client deny; export order is
`rs-rpki-invalid-export` (when present), `rs-aspa-export` (when present),
global hook, neighbor hook, then transparent or BLACKHOLE base. A site hook
therefore cannot announce an ordinary RPKI-invalid or ASPA-invalid route.
