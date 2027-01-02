# IXP filter pipeline: arouteserver → rs-config-render → rustbgpd → Alice-LG

> **Document class: CURRENT.**

Build an IXP filter pipeline around rustbgpd.

The toolchain an IXP already runs — [arouteserver] for
IRR/PeeringDB/RPKI member-filter generation, a looking glass for
member support — end to end on rustbgpd. You keep your existing
`general.yml` / `clients.yml` and the arouteserver refresh cadence;
rustbgpd replaces only the daemon, via one render step
([`tools/rs-config-render/`](../../tools/rs-config-render/README.md),
[ADR-0110](../adr/0110-irr-peeringdb-filtering-pipeline.md)).

This is the **ARouteServer-driven** provisioning mode. With no external
member source, hand-write the [IXP route server](route-server.md) instead;
with IXP Manager v7.4 or v7.5 as the member database, use the
[IXP Manager route server](ixp-manager-route-server.md) — the three-way
fork is in the [cookbook index](README.md#ixp-provisioning-three-modes).

The pipeline:

```text
general.yml + clients.yml
        │  arouteserver template-context     (IRR/PeeringDB/RPKI ingest)
        ▼
context.yml
        │  rs-config-render                  (fail-stale rendering)
        ▼
config.toml + policy/*.rpol + datasets/*.list + render-receipt.json
        │  rustbgpd --check --strict         (full config validation)
        ▼
swap + SIGHUP                                (one runtime generation)
        │
        ▼
verify: rbgp summary, rib, policy stats  +  Alice-LG via the birdwatcher adapter
```

This recipe assumes the [route-server cookbook](route-server.md)
shapes: transparent `route_server_client` sessions, RFC 9234
`route_server` role, per-client best-path. Migration mapping from an existing
BIRD/OpenBGPD deployment—including the manual OpenBGPD advertised-view
boundary—is in [route-server-migration.md](route-server-migration.md).

## 1. Generate the resolved member data

arouteserver's `template-context` command dumps its fully resolved
data model — bgpq4-expanded IRR prefix/origin sets, PeeringDB
max-prefix ceilings, RPKI knobs — as YAML, using your existing site
files and caches:

```bash
arouteserver template-context --output /var/lib/rs/context.yml
```

Install and configure arouteserver itself per its
[documentation][arouteserver] (`arouteserver setup`, then your
`general.yml` / `clients.yml`).

rustbgpd implements ARouteServer's shutdown, OpenBGPD-style timed-restart,
`block`, and `warning` actions. ARouteServer's BIRD target
restarts immediately and ignores `restart_after`; this is not BIRD timed parity.
`block` renders `max_prefix_action = "block"` (net-new prefixes beyond the
bound are withheld while the session stays Established) and `warning` renders
`max_prefix_action = "warning"` (one warning per crossing, no teardown).
Configure the model explicitly:

```yaml
cfg:
  filtering:
    max_prefix:
      action: restart
      restart_after: 15 # ARouteServer minutes; rendered as 900 seconds
      count_rejected_routes: false
```

An absent effective action disables max-prefix enforcement even when
ARouteServer leaves resolved limit values in the context; a zero family
limit is likewise treated as unset, and a restart timer is emitted only with a
positive family limit. `count_rejected_routes` selects the counting model:
ARouteServer defaults it to `true`, which renders the pre-policy
`max_prefixes_received_ipv4_unicast`/`_ipv6_unicast` bounds (every unicast prefix the member
announces counts, accepted or rejected); `false` renders the accepted-route
`max_prefixes_ipv4_unicast`/`_ipv6_unicast` bounds.

PeeringDB numbers can be far above what a member sends.
[`rbgp neighbor prefix-limits --clients-yml`](../reference/operations.md#prefix-limits-far-above-real-use)
prints lower limits, based on current counts, as `clients.yml` entries to merge.

The command's output format is arouteserver's, not ours: 1.23.2 and 1.24.0 through 1.27.0, the [supported versions](../../tools/rs-config-render/README.md#input-formats),
emit a *sectioned report* (per-key heading plus a YAML fragment). The
renderer auto-detects and ingests that form directly, alongside the
single-document YAML equivalent its fixtures use — no conversion step.
This exact pipeline runs for real against the pinned official
arouteserver image in
[`tests/interop/m90-differential/prove-context-ingestion.sh`](../../tests/interop/m90-differential/prove-context-ingestion.sh),
which asserts both input forms render identical configuration.

## 2. Render rustbgpd configuration

```bash
rs-config-render --context /var/lib/rs/context.yml \
    --out-dir /var/lib/rs/candidate --rtr-cache 127.0.0.1:3323
```

The renderer requires ARouteServer's `strict` next-hop policy and sets
`next_hop_ownership = "strict_peer"`: a member may announce only its own
session address as the next hop. IPv6 members such as BIRD and FRR usually
add a link-local address; rustbgpd checks and keeps the global one. During
the shadow trial, `rbgp rib received <member> --rejected` lists routes with
another next hop (`foreign_next_hop`). A site-local policy cannot override
[next-hop ownership](../reference/configuration.md#next_hop-ownership-enforcement-next_hop_ownership-adr-0107).

The renderer writes `config.toml` (one `[[neighbors]]` per client with
per-family max-prefix ceilings and a per-client import chain),
`policy/rs-hygiene.rpol` (the shared hygiene chain: bogons, IPv6 outside
`2000::/3`, transit-free, path-length cap, RPKI origin validation; an AS_SET
announcement never reaches it, because the daemon treats it as withdrawn
at decode),
`policy/client-<id>.rpol` (the client's IRR-derived prefix/origin
tests and dataset bindings), `datasets/client-<id>-origins.list` and
`datasets/client-<id>-prefixes.list` (the generated IRR membership, plus a
blackhole-cover dataset when configured), `birdwatcher-reject-communities.json`
(when any client uses `reject_policy: tag_and_reject`; the looking-glass
adapter's reject-cause map), and `render-receipt.json`
(fingerprint, cardinalities,
warnings). `--rtr-cache` is required whenever the context enables
RPKI origin validation, `irrdb.use_rpki_roas_as_route_objects`, or
RTR-sourced ASPA verification — the context carries no cache address. Enabled
ASPA verification renders import rejection/state tags and the `rs-aspa-export`
export policy; JSON-sourced ASPA and not-performed tagging remain refused. The
renderer ships in the release tarball alongside `rustbgpd` and `rbgp`
([install](../how-to/deployment.md#install)); from a checkout, build it with
`cargo build --release -p rs-config-render`.

The renderer is deliberately fail-stale, never fail-open: a refused
knob (exit 2), an implausibly empty IRR set (exit 3), or context-shape
drift (exit 4) aborts the whole render and leaves the previous
configuration running. The full refused-knob table and failure policy
are in the [renderer README](../../tools/rs-config-render/README.md).

Shared hygiene scrubs every configured arouteserver `*_validated_*` tag
(white list, RPKI ROAs, ARIN and registro.br whois dumps) from received
routes, whether or not the site tags routes with it, as arouteserver's
`scrub_communities_in()` does. A member therefore cannot pass a lookalike
validation tag through to other clients. The same scrub covers the rest of
upstream's inbound list that has a fixed value: the internal
`rpki_bgp_origin_validation_valid`/`unknown`/`invalid`,
`rpki_aspa_verification_valid`/`unknown`/`invalid`, and
`reject_cause_map_*` communities and every `custom_communities` entry. The
renderer sets none of the RPKI origin, reject-cause-map, or custom communities,
so those scrubs only remove member-sent copies; when ASPA verification is
enabled it adds the configured ASPA state tags on import, and `rs-aspa-export`
strips them on export.
An `ext` form or a malformed value is refused, and so is a client's
`attach_custom_communities`, which the renderer does not reproduce.
`rejected_route_announced_by`, the other internal community with a `dyn_val`
range, is refused whenever it is configured.

One internal community is not scrubbed: `reject_cause`. Upstream removes
its whole `dyn_val` range, and rpol has no removal pattern for that form, so
a member-sent value in the `reject_cause` range reaches other clients
unchanged. rustbgpd does not act on it: a rejected route is retained with a
structured reason rather than tagged. For `tag_and_reject` clients, the
Birdwatcher adapter replaces wire copies of the reject communities when it
displays a filtered route.

### Try it from this repository

The renderer's checked-in test fixture is a three-client context whose
third client deliberately carries an empty IRR prefix set, so a render
demonstrates the fail-closed abort:

```console
$ cargo run -q -p rs-config-render -- \
    --context tools/rs-config-render/tests/fixtures/context-small.yml \
    --out-dir /tmp/rs-out --rtr-cache 127.0.0.1:3323
rs-config-render: render aborted — implausible generated sets:
  - client AS51325_1 (AS51325): 0 IRR prefix(es) resolved, floor is 1 — an empty or shrunken set means the upstream IRR answer is broken, not that the client deregistered everything
no output written; the last good configuration stays live (fail-stale)
```

What a *successful* render of the same context (minus the broken
client) emits is checked in verbatim as the golden outputs —
[`tools/rs-config-render/tests/golden/`](../../tools/rs-config-render/tests/golden/):
`config.toml`, `rs-hygiene.rpol`, two `client-*.rpol` files, and each
client's origin and prefix dataset files. The test maps the flat checked-in
fixture names to their rendered `policy/` and `datasets/` paths. The
generated policies carry in-language `test` blocks derived from the
site's own data, runnable offline:

```console
$ rbgp policy check tools/rs-config-render/tests/golden/rs-hygiene.rpol
tools/rs-config-render/tests/golden/rs-hygiene.rpol: 9 passed, 0 failed
```

## 3. Validate, swap, reload

Run this refresh as root on the packaged daemon host with `STATE` set to
a private working directory. The renderer writes mode `0600` files. Without
`--chown`, a root-run copy leaves the service unable to read them.
`rbgp reload` waits for the outcome; `systemctl reload` only sends SIGHUP.

```bash
#!/bin/sh -e
# cron: refresh member filters (arouteserver caches govern data staleness)
arouteserver template-context --output "${STATE:?}/context.yml"
# The output directory must be absent or an empty mode-0700 directory: the
# rendered config.toml can carry member MD5 keys, so files are mode 0600.
rm -rf "${STATE:?}/candidate"
rs-config-render --context "$STATE/context.yml" \
    --out-dir "$STATE/candidate" --rtr-cache 127.0.0.1:3323
# --strict: warnings fail the gate, so a refresh never swaps in a config
# the daemon had something to say about. Rendered output is clean.
rustbgpd --check --strict "$STATE/candidate/config.toml"
# The generated rpol resolves dataset paths relative to this tree. Install the
# config, policy, and datasets together; never update only one directory.
# One rsync, filtered to the renderer's own outputs: it deletes a stale
# policy, dataset or looking-glass artifact the new render no longer emits
# (including the whole datasets/ tree when no client has one), and leaves
# token files, TLS keys and other operator files in /etc/rustbgpd alone.
rsync -a --delete --chown=rustbgpd:rustbgpd \
    --include='/config.toml' --include='/render-receipt.json' \
    --include='/birdwatcher-reject-communities.json' \
    --include='/policy/***' --include='/datasets/***' --exclude='*' \
    "$STATE/candidate/" /etc/rustbgpd/
rbgp reload
```

The filter names everything the renderer can emit: `config.toml`,
`render-receipt.json`, the `policy/` and `datasets/` trees, and
`birdwatcher-reject-communities.json`, which exists only while a client uses
`reject_policy: tag_and_reject`. `datasets/` exists only while a client has an
origin, prefix or blackhole-cover dataset. A file the render omits is deleted
from `/etc/rustbgpd`, so nothing stale survives, and every file outside the
filter is kept. The `policy/` and `datasets/` directories must hold only
renderer output, because `--delete` removes anything else in them; keep gRPC
token files, TLS material and other operator files outside those two trees.
The looking-glass adapter reads its reject-communities file only at startup,
so restart it after a render that changes that file.

Before the first cutover — or any time you want to see what a refresh
will change — compare the candidate with the running daemon:

```bash
rbgp config diff "$STATE/candidate/config.toml"
```

`rbgp config diff` is `operator_only`, so a read-only monitoring credential
is refused; use the local Unix socket or an operator credential.

A joining member is listed under `Neighbors:` as `+ <address> (AS <asn>)`
and a leaving one as `-`; changed neighbor fields are annotated hot-applied /
session reset / restart required. The output ends with the route the reload
will take:

```text
Reload-applied changes:

  Neighbors:
    + 192.0.2.33 (AS 4242)

  Policy:
    ~ rpol_files / rpol_roots / rpol_max_graph_bytes / require_passing_tests / .rpol graph
    ~ policy dataset bindings / paths

SIGHUP reload route: generation (one owned runtime generation; a late failure restores the prior generation)

rpol file: "/var/lib/rs/candidate/policy/client-as4242-1.rpol"
dataset "client-as4242-1-origins" ("/var/lib/rs/candidate/datasets/client-as4242-1-origins.list"): 4 added, 0 removed
dataset "client-as4242-1-prefixes" ("/var/lib/rs/candidate/datasets/client-as4242-1-prefixes.list"): 132 added, 0 removed
token, certificate and key files: not compared
Plan: 1 to add · no session resets expected
```

Read the `dataset` lines to see how many entries each member gained or
lost. The counts compare compiled entries, so duplicate lines, comments
and reordering do not count. `--json` lists them in `policy_files.datasets`.

Exit code `1` means changes are present, `0` none, and `2` an error
(unreadable candidate or dataset/policy file, invalid config, or
connection/daemon failure). A mistyped flag or missing argument exits `64`,
so it is never read as changes.

The rendered configuration names its `.rpol` and dataset files relative to
its own directory. `rbgp config diff` resolves those paths from the candidate
file's directory before sending the TOML, and the daemon then reads the files
itself, so run it on the route-server host where the daemon can read the
candidate tree; a missing or unreadable file, or an invalid policy or dataset
file, fails the diff with exit `2`. For a root-only `STATE`, stage a private
copy of the candidate for the service account under a directory it can
traverse (not under `/root`). Point `rbgp config diff` at that copy. Do not
make member keys public. Because the candidate sits in a different directory
from the installed copy, the diff still reports the `.rpol` and dataset
binding/path lines as changed on every run.

For one member, preview whether the candidate IRR lists would reject routes
that member currently has admitted before the reload:

```bash
rbgp policy test "$STATE/candidate/policy/client-as4242-1.rpol" \
    --policy client-as4242-1 --direction import --neighbor 192.0.2.11 \
    --dataset client-as4242-1-origins="$STATE/candidate/datasets/client-as4242-1-origins.list" \
    --dataset client-as4242-1-prefixes="$STATE/candidate/datasets/client-as4242-1-prefixes.list" \
    --show-rejected 20
```

The `rejected` total counts candidate rejections among retained post-policy
routes. This example requests up to 20 samples. `--show-rejected` accepts
0 through 1000 and defaults to 0 (no list). This is a read-only, single-policy
view for one member. See the [dry-run scope](../reference/rpol-language.md#live-rib-policy-dry-runs)
before using it to judge a refresh.

For an IRR-only refresh, `rbgp config diff` names the prefix or origin lists
that differ from the ones in use and exits `1`, even with unchanged TOML
and paths. The separate candidate directory can also cause exit `1` for
path changes alone. Those changes do not produce `dataset` count lines.
Reload on every successful rendered refresh, as above.

Without a reachable daemon, `rustbgpd --diff` prints the configuration report
offline. It reads `/etc/rustbgpd/config.toml` as the current side and
resolves each file's paths from that file's location. It cannot compare
against the live datasets, so it prints the
`datasets: contents not compared (N declared); a reload re-reads them` notice.

```bash
rustbgpd --diff "$STATE/candidate/config.toml"
```

A rendered refresh — changed IRR data, a member joining or leaving with its
`[[neighbors]]` entry and its two datasets, or both — takes the generation
route. SIGHUP applies it as one runtime generation: unchanged members keep
their sessions, and a failure part-way restores the prior member set,
policies, and datasets and rejects the reload (a restore that cannot be proven
[fences the daemon](../how-to/settlement-watchdog.md) instead). A candidate
whose TOML, policy, or dataset files fail to load at SIGHUP is rejected before
any effect. Either way the daemon keeps serving its previous configuration
while the candidate stays installed on disk, and the next refresh signals it
again. Member joins and leaves take the same route when the member has an MD5
session password, and in fleets that render GTSM (`ttl_security = true`) for
every member. The daemon installs the joining member's listener MD5 key or
GTSM selector before it adds the session, and withdraws a leaving member's
entry only after the session is gone. If the reload fails, the prior entries
return. Changing the password or GTSM setting of a member that stays, in the
same refresh as dataset changes, is rejected before any effect: apply that
edit in its own reload. One rendered knob is refused when mixed with a
generation: `honor_graceful_shutdown` (from `graceful_shutdown.enabled`): a
refresh that flips it together with member or IRR-data changes is rejected
before any effect, so make that site change when nothing else changes, or
restart. The [SIGHUP reload
routes](../reference/reload-matrix.md#sighup-reload-routes) table lists every
combination. Routes that members announced earlier meet the new import rules
[a little later](#when-new-rules-reach-existing-routes).

Rendered `[rpki]` changes need a daemon restart. They come from enabling RPKI
or ASPA for the site, from changing `--rtr-cache`, and from the first member
that rejects ASPA-invalid routes, which adds `local_revalidation = true`.
SIGHUP applies the rest of the refresh, keeps the running `[rpki]` values and
lists them as pending in `rbgp config last-reload`. See
[`[rpki]` in the reload matrix](../reference/reload-matrix.md#rpki-bmp-mrt).
Turning on `local_revalidation` also raises memory use, because the daemon
retains the input it re-checks.

Run the loop at the cadence your IRR data actually changes —
arouteserver deployments typically refresh every 6–24 hours, and the
renderer adds no reason to differ. The arouteserver cache TTLs govern
data staleness; the refresh script above only re-renders what those
caches resolve.

`rs-config-render` distinguishes its failure classes by exit code so
the cron wrapper can alert on *why* the loop is stuck, not just that
it is:

| Exit | Meaning | Operator action |
|------|---------|-----------------|
| `0` | Rendered; receipt written | none |
| `1` | Invalid input — the context or IXP Manager document is unreadable, unparseable, or carries an unknown field, or a site-local file is unreadable (also the generic failure when the final stdout line cannot be written) | confirm the file named by `--context` (and any site-local file) exists and is readable, then inspect the `template-context` output |
| `2` | Refused — unsupported context knobs (listed on stderr) | remove the knob or wait for renderer support; repeats every run until the site config changes |
| `3` | Implausible data — empty/collapsed member sets | usually an upstream IRR/PeeringDB outage; the previous config stays live by design |
| `4` | Context shape mismatch — arouteserver output changed | pin the arouteserver version or update the renderer |
| `8` | Output unusable — the output directory could not be created or written | fix the path, ownership, or free space; the previous config stays live |

This table covers the render step. Codes `5`, `6` and `7` come from
`activate` and `ixp-manager-lifecycle` runs, and `9` from IXP Manager strict
checking; the full table is in the
[`rs-config-render` README](../../tools/rs-config-render/README.md#exit-codes).

Exit `3` is the fail-stale case the pipeline exists for: a transient
upstream outage must never strip a member's filters, so nothing is
emitted and the daemon keeps serving the last good generation.

The rendered config does not set `prometheus_addr`. Check `rbgp metrics`
over the local socket before relying on the
[dashboard and alerts](../how-to/grafana.md). They need a scrape target;
the generated config alone does not serve `/metrics`. Do not rely on a
hand edit to `config.toml` surviving the next refresh.

Alert on the age of `render-receipt.json` — a pipeline stuck for more
than a couple of refresh intervals should page. The matching
daemon-side signal is `bgp_policy_generation_loaded_timestamp_seconds`
("Policy artifact freshness" in [operations.md](../reference/operations.md)),
which deliberately stays frozen when a reload is rejected — file
mtimes can lie about what the daemon actually accepted.

### When new rules reach existing routes

New export rules apply to the stored routes during the reload. New import rules
apply to a route only when the member sends it again, which the daemon requests
with a Route Refresh as part of the reload. A finished reload means that the
request was accepted, not that every member has answered. Until a member has
answered, usually within seconds:

- a route that the new lists reject is still announced to the other members,
  under the new export rules;
- a route that the new lists allow for the first time is still missing.

If a connected member has not negotiated Route Refresh, a reload that changes
its import rules [is refused](../reference/operations.md#configuration-reload-sighup).

## 4. Verify member sessions and filters

Check the [member's first-AS and policy settings](route-server.md#verify)
and inspect its own table. An Established session does not prove that
the member accepted the server's transparent paths.

```bash
rbgp summary                          # members Established
rbgp rib received 198.51.100.2        # a member's accepted routes
rbgp policy stats --direction import  # hygiene/client terms firing
rbgp policy explain --neighbor 198.51.100.2 --prefix 203.0.113.0/24 --direction import
```

`rbgp policy stats --direction import` omits zero-hit chains and terms by
default; pass `--all` to show them. The last command needs
`[policy.explain] enabled = true` — import explain is opt-in, since the
decision cache is per session and its cost multiplies by member count.
Without it the query exits nonzero (`cache_disabled` in `--json`) and
explains how to enable it, reload, and reset the neighbor.

## 5. Member support: the filtered-route view

The daemon retains each member's rejected routes with canonical
reason tokens — the "which of my routes are you filtering, and why"
answer, queryable without knowing a prefix in advance:

```bash
rbgp rib received 198.51.100.2 --rejected
```

When comparing this view against BIRD's `show route filtered` on the same
ARouteServer data, expect two differences that do not change which routes
are accepted:

- **Reject reason on multi-violation routes:** `rs-hygiene` checks prefix
  length and RPKI origin validation ahead of the per-client IRR policy,
  whereas ARouteServer's BIRD template checks IRR ahead of its
  blackhole, RPKI, and prefix-length branch. A route that violates both
  rules is rejected by both daemons, but rustbgpd reports
  `rs-hygiene:reject-v4-len-outside-window`,
  `rs-hygiene:reject-v6-len-outside-window`, or
  `rs-hygiene:reject-rpki-invalid` where BIRD tags the IRR cause: `9` for an
  origin AS or `12` for a prefix that is not in the client's AS-SETs.
- **Retention cap and `AS_SET`:** `[policy.reject_retention]` keeps up to
  1,024 rejected routes per peer by default and reports any overflow in
  `evictions_since_reset`; raise `capacity` if a large member
  triggers bulk rejections (for example, a `never_via_route_servers`
  match). Routes withdrawn at decode for carrying an `AS_SET` (RFC 9774)
  also appear here as `treat_as_withdraw`, whereas BIRD counts them as
  import withdraws rather than filtered routes.

The [route-server cookbook](route-server.md#member-support-the-filtered-route-view)
covers this view, its retention knobs, and the follow-up explain
workflow; the full explain surface catalog is in
[explain.md](../how-to/explain.md).

<a id="6-looking-glass-alice-lg-via-the-birdwatcher-adapter"></a>
## 6. Alice-LG via the birdwatcher adapter

Alice-LG uses the external
[`examples/birdwatcher-adapter`](../../examples/birdwatcher-adapter/README.md)
sidecar, which serves a Birdwatcher-shaped REST subset from the daemon's gRPC
API —
status, peers, a member's accepted routes, the filtered-route view
above, and a noexport view (routes withheld from a member, each named
by the export gate that stopped it, tagged `64496:65521:<id>`). By
default the filtered view uses the adapter's own reason IDs
(`64496:65520:<id>`). For example, both an IRR prefix rejection and
an RPKI-invalid policy rejection get ID `1` (denied by import policy).
Use the adapter README's Alice-LG labels for this mode, not the labels
from an ARouteServer site.

```bash
cargo run --release -p birdwatcher-adapter -- \
    --grpc-addr unix:///var/lib/rustbgpd/grpc.sock \
    --listen 0.0.0.0:8080
```

For a site using `tag_and_reject`, pass
`--arouteserver-reject-communities-file /etc/rustbgpd/birdwatcher-reject-communities.json`
at startup to use the site's namespaces and labels instead. Restart the
adapter when the file changes. Check `/routes/filtered/<member-ip>`:
an ordinary IRR prefix rejection can carry causes `0` and `12`, while
hygiene rejections whose BIRD cause depends on filter order or
transit-free vs. never-via-RS classification — including RPKI-invalid,
prefix-length, and never-via-route-servers rejections — get only the
generic `0`, not BIRD's `13`, `14`, or `15`.
Check `reject_reason_detail` and `rpki_validation` or use
`rbgp rib received <member-ip> --rejected` for the decision.

The generated socket grants the adapter the `operator` role;
the adapter README shows a dedicated token-authenticated `observer` listener
for least privilege. The filtered view reads rejected-route retention
(`[policy.reject_retention]`), which is on by default; keep it enabled. The noexport
view is served from the export-explain surface (best-routes-minus-
advertised, one export-ladder dry run per suppressed prefix). Honest
boundary: this is a maintained single-table unicast subset — a few
Birdwatcher fields are served as sentinels (the adapter README lists
every gap).

The pinned compatibility gate exercises this wiring through Alice-LG 6.2.0:
four live neighbor IDs, seven accepted routes, empty filtered arrays, and the
labeled `192.0.2.0/24` split-horizon noexport route. A pinned MANRS consumer
then traverses Alice's received routes and finds one deliberate synthetic ROA
mismatch. After freezing that baseline, the gate runtime-adds a fifth live
member, atomically reloads the adapter alias, and restarts Alice to clear its
caches. The four original peers and seven routes remain unchanged; the fifth
peer has an empty accepted view and exactly one filtered `198.18.0.0/24` with
`64496:65520:4`, joined through `/config.reject_reasons` to `Receiver AS
appears in AS_PATH`. That is a backend/API proof, not a rendered-browser,
MANRS certification, rustbgpd RPKI-enforcement, or route-server-policy-
conformance claim.

[arouteserver]: https://github.com/pierky/arouteserver
