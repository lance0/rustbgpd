# irrreload — IRR-scale reload-receipt matrix

Reload stall + completion under live sessions with a realistic multi-MB
IRR-generated member policy. The full-shape comparison covers rustbgpd's
SIGHUP parse-then-swap path versus BIRD 3.3.x and OpenBGPD 9.x. The streamed
gRPC transactional path runs the same canonical shape as a separate two-root
receipt; its rows never enter the cross-daemon comparison. That transaction
campaign is complete: the published receipt is
[`docs/perf/irr-transactional-apply-2026-08.md`](../../../docs/perf/irr-transactional-apply-2026-08.md).
The full cross-daemon comparison campaign (four fresh roots, A/B/B/A,
plus the standalone grouped control) is also complete: the published
receipt is
[`docs/perf/irr-reload-comparison-2026-08.md`](../../../docs/perf/irr-reload-comparison-2026-08.md).
The announcement-overlap sensitivity campaign (eight fresh roots, four
per overlap point at `OVERLAP_FRACTION` 0.1 and 0.5) is complete as
well: the published receipt is
[`docs/perf/irr-reload-realistic-mix-2026-08.md`](../../../docs/perf/irr-reload-realistic-mix-2026-08.md).
The ADR-0126 acceptance campaign — the same overlap cells rerun with
the per-client-best fleet grouped after the classifier flip — is also
complete: the published receipt is
[`docs/perf/irr-reload-grouped-per-client-best-2026-08.md`](../../../docs/perf/irr-reload-grouped-per-client-best-2026-08.md).

This directory is the campaign runner and protocol. The instrument is the
existing `bench/scale/reloadstall` harness — real BGP stub
sessions over loopback TCP, receiver-side timestamps, generation-marker
completion tracking — driven by `bench/scale/reloadstall/gen-irr-scenario.py`,
which can emit every native representation from one seeded dataset.

## Comparator generations

The runner defaults to the frozen `historical` comparator generation: BIRD
3.3.1 at `bird:3.3.1` and OpenBGPD 9.1 at
`openbgpd/openbgpd:9.1`. Set `COMPETITOR_GENERATION=current` for the explicit
refresh pair:

- BIRD 3.3.3 at `bird:v3.3.3-m101`, built from the checksum-pinned
  `tests/interop/Dockerfile.bird-v332` with the
  [current comparator build args](../../../docs/interop.md#pinned-bird-3-images-m43-and-m101);
- OpenBGPD 9.3 at
  `openbgpd/openbgpd@sha256:8f4b44f25796beaecb72ab7f099a3914961ac444a9de094ffca6a4614e741412`.

The pair is closed and cannot be independently overridden. Each artifact root
records both requested references and their resolved image IDs. The runner
re-inspects selected references before each cell and again before writing
`COMPLETED`, so retagging or replacing either local image fails the root. The
protocol never resumes an artifact root: an interrupted attempt remains intact
and the fresh replacement resolves and records both identities again.

`gen-irr-scenario.py` accepts the same optional `historical` / `current`
selector. Only the first two version/image header comments differ; all policy,
dataset, and remaining operational config bytes are identical. The manifest is
semantically identical except for the main config's resulting byte count.

## What is being reloaded

The IXP operation this models is the routine IRR filter refresh: the daily
regeneration of every member's prefix filters from IRR/PeeringDB data,
pushed into the running route server while sessions stay up. Between the two
policy generations:

- a parameterized fraction of members (default 10%) get ~1% of their filter
  list's padding prefixes replaced — content-real, output-neutral (announced
  prefixes are never touched), forcing a real recompile of multi-thousand-
  entry prefix sets;
- the export marker community swaps (`65400:1000` ⇄ `65400:2000`), forcing
  the full re-advertisement the harness timestamps for completion — the same
  mechanics as `docs/perf/ixp-matrix-2026-07.md` S2.

Current `rs-config-render` output keeps the hygiene and 320 client RPOL files
as independent config units. Each client unit declares one ASN dataset and one
prefix dataset. The policy units and ASN datasets are invariant; generation
A/B changes only selected prefix dataset files plus the small marker unit.
The harness stages content-different dataset files with temp-copy + atomic
rename before the native SIGHUP timestamp. An older renderer with no dataset
bindings retains the historical four-file inline/concatenated layout.

At seed 61, the partial candidate changes exactly 36 prefix datasets and zero
ASN datasets. A separate full-change control is admitted only as a standalone
rustbgpd SIGHUP campaign:

```sh
DATASET_REFRESH_FULL_CHANGE=1 CHANGED_FRACTION=1.0 \
  ARTIFACTS_DIR=/tmp/irrreload-dataset-full \
  bench/scale/irrreload/run-irr-reload.sh rustbgpd-sighup
```

All other canonical full-shape and evidence gates remain in force. Every
successful dataset-mode cell retains `dataset-refresh-summary.csv`, bound to
the four reload triggers. Partial rows require `hashed=640`, `parsed=36`,
`exact_reused=604`, `changed=36`, and `eligible=refreshed=36`; full rows require
`hashed=640`, `parsed=320`, `exact_reused=320`, `changed=320`, and
`eligible=refreshed=320`. Both require zero source rebinds, dataset/refresh
failures, skipped sessions, and parse errors, with all 320 sessions up.

## Shape (a harness parameter, stated exactly)

| Parameter | Smoke (`SMOKE=1`) | Full cross-daemon | Full transaction |
|---|---|---|---|
| Members (`N_MEMBERS`) | 10 | 320 | 320 |
| Announced base table (`TOTAL_PREFIXES`) | 100 | 183,040 (572/member) | 183,040 (572/member) |
| Per-member IRR filter list (`MIN_LIST`–`MAX_LIST`) | 100 | log-uniform 1,000–40,000 | log-uniform 1,000–40,000 |
| Per-member change probability (`CHANGED_FRACTION`) | 10% | 10% | 10% |
| Announcement overlap (`OVERLAP_FRACTION`) | 0 | 0 (canonical) / >0 (LAN-892) | 0 |
| Seed (`SEED`) | 61 | 61 | 61 |
| Reload cycles per cell (`RELOADS`) | 1 | 4 | 4 |

Dataset generation is fully deterministic from the shape + seed and is
identical across cells at the same shape (the generator never consults the
cell when building the dataset). The manifest carries a canonical
`dataset_sha256`; the full campaign rejects a cell whose digest differs.
`CHANGED_FRACTION` is a Bernoulli probability, not an exact cohort size: seed
61 changes 36/320 IRR filter lists at the full shape. Separately, the global A/B export marker changes output
for all observers, so `peers_changed=320` and the first-generation timing
percentiles cover 320 observers in the full receipt—not only the 36 members
whose input lists changed.
The multi-MB configs are **not** committed; they reproduce from the generator
and pinned inputs. Padding prefixes are /24s from
30.0.0.0–99.255.255.0 (disjoint from the announced table, the churn range,
and the bogon list).

## Announcement overlap (LAN-892)

The canonical scenario announces disjoint per-member slices: the Loc-RIB is
the sum of the per-peer Adj-RIB-Ins and no prefix ever has two candidate
paths, so `per_client_best` and the grouped control are behaviorally
identical by construction. `OVERLAP_FRACTION=F` (default 0) makes the
comparison real: `round(F x TOTAL_PREFIXES)` base prefixes, drawn uniformly
under a seed-derived RNG stream, each gain exactly ONE second announcing
member (drawn uniformly from the other members). The second announcer's
stub announces the prefix, its IRR filter lists admit it in both
generations, and the allocation is recorded in the scenario manifest
(`overlap_fraction`, `overlap_pairs`) and in the `overlap.tsv` runtime file
the harness consumes. `F=0` reproduces the historical generator output
byte-for-byte (no new files or manifest keys; the seed-61 canonical dataset
digest is unchanged and pinned in
`tests/reloadstall_scenario_emitted_check.rs`).

## Authoritative discriminator campaign

The measurement-only `full-rustbgpd-sighup` campaign is a single-cell
`rustbgpd-sighup` run, never a cross-daemon table. Its frozen shape is 320
members, 183,040 prefixes, list range 1,000–40,000, four reloads, changed
fraction 0.1, seed 61, and overlap 0. Run two fresh roots sequentially under
the quiet-host lock; never overlap their heavy work:

```sh
candidate=$(git rev-parse HEAD)
SMOKE= SKIP_PREFLIGHT= CONFIRM_NO_MAIN_PUSHES=1 MEASUREMENT_CANDIDATE_SHA="$candidate" N_MEMBERS=320 TOTAL_PREFIXES=183040 RELOADS=4 CHANGED_FRACTION=0.1 SEED=61 OVERLAP_FRACTION=0 MIN_LIST=1000 MAX_LIST=40000 ARTIFACTS_DIR=/tmp/authoritative-discriminator-A bench/scale/irrreload/run-irr-reload.sh rustbgpd-sighup
SMOKE= SKIP_PREFLIGHT= CONFIRM_NO_MAIN_PUSHES=1 MEASUREMENT_CANDIDATE_SHA="$candidate" N_MEMBERS=320 TOTAL_PREFIXES=183040 RELOADS=4 CHANGED_FRACTION=0.1 SEED=61 OVERLAP_FRACTION=0 MIN_LIST=1000 MAX_LIST=40000 ARTIFACTS_DIR=/tmp/authoritative-discriminator-B bench/scale/irrreload/run-irr-reload.sh rustbgpd-sighup
```

Each reload binds exactly one outer reload-generation timing record to one
terminal authoritative-transition discriminator record. Phase sums close
exactly; counters describe work already performed and introduce no telemetry
surface or extra production scans. Two-root causal attribution requires the
same phase direction to explain at least 70% of the reload-1-to-later delta in
both roots; later reloads must exceed reload 1 by at least 20% in both roots.
No threshold licenses a production correction without a separate review.

Model limits, stated plainly: every overlapped prefix has exactly two
announcers (real route servers see heavier tails), the second announcer is
uniform over members (real overlap concentrates in large transit/CDN
members), and both paths are equal-preference single-hop routes decided by
daemon tie-break.

**Topology proof under overlap.** The pre-reload topology gate computes its
expectations from the manifest allocation instead of assuming disjointness:
Loc-RIB stays exactly `TOTAL_PREFIXES` (one best route per prefix);
per-peer Adj-RIB-In must equal that member's announced count (slice +
second-announcer extras), which also pins the ACHIEVED overlap fraction
against the manifest (sum of Adj-RIB-Ins = total + overlapped count); in
`per_client_best` mode each member's Adj-RIB-Out must include the
runner-up path for every overlapped prefix it announces (only exclusively
announced prefixes stay suppressed — this is the mode's differentiator and
is asserted exactly); in grouped mode the winning announcer per overlapped
prefix is a daemon tie-break, so each member's Adj-RIB-Out is bounded by
its announced/exclusive counts and the global suppression must total
exactly one best announcer per prefix. The F=0 case reproduces the
historical exact assertions verbatim.

**Received-view delta.** The receipt's headline observable for LAN-892 is
the count of (member, prefix) pairs where per-client-best delivered a
runner-up path that grouped mode suppressed. It is computed observer-side:
after the final measured reload, with stub sessions still live, the harness
dumps each observer's final-generation received view (base prefixes seen
with the generation marker, BEFORE own-announcement exclusion) to
`received-view.tsv` (`RELOADSTALL_RECEIVED_VIEW_FILE`), retained in each
rustbgpd cell's retained evidence. `verify-receipt.py received-view-delta`
(and the four-root `campaigns` verifier, per A/B repeat) compares the
private and grouped cells' views over the same scenario: grouped
deliveries must be a pointwise subset of per-client-best deliveries, every
delta pair must be an overlapped prefix observed at one of its announcers,
and the total must equal the manifest allocation exactly (one suppressed
best-path announcer per overlapped prefix). Any deviation — mismatched
scenarios, tampered views, a runner-up that never reached the wire — makes
the verifier red. No daemon-side gauge is used for this number; the
Adj-RIB-Out gauges above corroborate it from the daemon side.

**Choosing F.** Public evidence on how much of a route server's table is
announced by 2+ members is thin. The one published point estimate we found
is preliminary and single-IXP: an ACM SIGCOMM 2025 poster crawling Alice
Looking Glass snapshots at 16 major IXPs reports that at one of the largest
European IXPs roughly 50% of prefixes have alternative paths (Alhamwy,
Khoulani, Hohlfeld, "POSTER: Crawling Alice Looking Glasses at IXPs to
Quantify BGP Route Diversity", ACM SIGCOMM 2025 Posters and Demos,
doi:10.1145/3744969.3748457). The path-hiding mechanism this dimension
exercises is documented in Richter et al., "Peering at Peerings: On the
Role of IXP Route Servers" (IMC 2014), which describes route servers
suppressing alternative paths under a single shared RIB. Because the 50%
figure is a poster-stage measurement of one IXP (and counts prefixes with
one or more alternatives, where this model generates exactly one), we do
not bless a single value: LAN-892 campaigns should run a sensitivity pair —
`OVERLAP_FRACTION=0.1` (conservative low-diversity bound) and
`OVERLAP_FRACTION=0.5` (the published large-IXP point estimate). The F>0
campaigns are the LAN-892 receipt's shape; F=0 remains the canonical
cross-daemon comparison shape.

```bash
# LAN-892 overlap campaign (quiet host only), one sensitivity point:
OVERLAP_FRACTION=0.5 ARTIFACTS_DIR=/tmp/irrreload-ov50-comparison-A bench/scale/irrreload/run-irr-reload.sh
OVERLAP_FRACTION=0.5 ARTIFACTS_DIR=/tmp/irrreload-ov50-grouped-A bench/scale/irrreload/run-irr-reload.sh rustbgpd-sighup-grouped-control
OVERLAP_FRACTION=0.5 ARTIFACTS_DIR=/tmp/irrreload-ov50-grouped-B bench/scale/irrreload/run-irr-reload.sh rustbgpd-sighup-grouped-control
OVERLAP_FRACTION=0.5 ARTIFACTS_DIR=/tmp/irrreload-ov50-comparison-B bench/scale/irrreload/run-irr-reload.sh

python3 bench/scale/irrreload/verify-receipt.py campaigns \
  --output-dir /tmp/irrreload-ov50-verified \
  /tmp/irrreload-ov50-comparison-A /tmp/irrreload-ov50-grouped-A \
  /tmp/irrreload-ov50-grouped-B /tmp/irrreload-ov50-comparison-B
# The generated summary carries received_view_delta; standalone form:
python3 bench/scale/irrreload/verify-receipt.py received-view-delta \
  --private-cell /tmp/irrreload-ov50-comparison-A/rustbgpd-sighup \
  --grouped-cell /tmp/irrreload-ov50-grouped-A/rustbgpd-sighup-grouped-control
```

## BMP Loc-RIB dump buffer receipt

`run-bmp-buffer-receipt.sh` reuses the canonical 320-member, 183,040-route,
seed-61 dataset (3,218,965 filter entries) with one BMP v3 RFC 9069 Loc-RIB collector.
It connects before 16-prefix/125 ms churn; two fresh daemons must match outcome class.

The sink accepts one TCP generation, caps each RFC 7854 frame at 1 MiB, caps
the total capture at 1 GiB, and has a 600-second deadline. It verifies the
exact Loc-RIB peer/table/capability identity, rejects base duplicates and
withdrawals, limits churn to the harness roster, and checks ordered IPv4/IPv6
unicast-plus-VPN EoRs. Churn can come between the rows of the dump. The manifest pins endpoint, version, and `loc_rib` view.
Complete requires every base prefix once, four EoRs, post-EoR churn, and a
scrape while the sole socket remains open. Overflow requires earlier EOF,
high-watermark 8,193, exactly 8,193 `live_buffer_full` drops, depth zero, and no
other drop. Both require one replay. This locates the 8,192-row boundary, not
general collector capacity or throughput.

The full run requires clean `origin/main`, quiet-host mutexes, and unused ports:

```bash
CONFIRM_NO_MAIN_PUSHES=1 ARTIFACTS_DIR=/tmp/bmp-buffer-receipt \
  bench/scale/irrreload/run-bmp-buffer-receipt.sh
```

Each successful root retains the exact per-run commit receipt, manifest, raw
logs, metrics, and sink summary plus an exact `COMPLETED=pass` marker. The
verifier recomputes the claim directly from those files.

`tests/bmp_buffer_receipt_check.rs` runs corrupt-fixture parser, inventory/order, metrics, and repeat proofs; full fleet remains a quiet-host receipt.

## Cells and reload mechanisms

| Cell | Policy representation | Reload mechanism |
|---|---|---|
| `rustbgpd-sighup` | independent hygiene/client `.rpol` units plus per-client ASN/prefix datasets rendered by `tools/rs-config-render` from a synthetic `arouteserver template-context` document | copy marker, atomically stage changed datasets, `SIGHUP` |
| `rustbgpd-sighup-grouped-control` | the same RPOL units, datasets, and canonical input, with `per_client_best = false` (since the ADR-0126 classifier flip both rustbgpd cells form one 320-member update group; this control isolates the path-hiding/runner-up-lane term) | copy marker, atomically stage changed datasets, `SIGHUP`; standalone diagnostic control only |
| `rustbgpd-txn` | same dataset as inline `[policy.definitions]` chain-engine statements in a full candidate config TOML | copy candidate; streamed JSON Plan; explicit streamed Apply with the returned single-use plan token, snapshot token, and commit-confirm; assert pending v3 state, then confirm (`txn-apply.sh`) |
| `bird` | per-member prefix-set `define`s + import filters in the swapped include file | copy include, `birdc configure` |
| `openbgpd` | per-member `prefix-set`s + `source-as`/`prefix-set` allow rules in the swapped include file | copy include, `bgpctl reload` |

## Measurement definitions (precommitted)

All receiver-side, identical to the IXP matrix instrument; one row per
reload cycle per cell in `rows.csv` (the harness's `reloadstall_csv`
record):

- **Reload stall** — per-observer maximum inter-UPDATE gap in the 120 s
  window after the reload trigger (`*_maxgap_{p50,p95,max}_ms`), against
  the quiet control-window baseline. Wire-observable: timestamps are taken
  in the stubs after full wire framing + decode. The trigger timestamp is
  taken immediately before invoking the reload mechanism, so
  `birdc`/`bgpctl`/`rbgp` cells include their control-channel round-trip
  (SIGHUP has none; the txn cell's plan+apply round-trips are deliberately
  inside the window — they are that path's reload cost).
- **Completion** — time until an observer holds every expected unique
  non-self base-table prefix re-advertised with the new generation marker
  community (`completion_{p50,p95,max}_s`); duplicates never advance the
  window; churn prefixes are excluded by prefix range.
- **First generation output** —
  `changed_first_generation_update_{p50,p95,max}_ms` measures reload trigger
  to the first non-self base prefix carrying the expected generation marker.
  Unmarked output, stale markers, churn space, duplicates, and the observer's
  excluded own slice cannot start this clock.
- **RSS during reload** — `rss_before_mib`/`rss_after_mib` sampled from
  `/proc/<pid>` around each reload for the bare rustbgpd cells, plus the
  full process-tree 5 s-cadence sampler (`bench/scale/matrix/rss-sampler.sh`)
  for every cell (`rss.csv`; the only RSS instrument for the container
  cells). The bare rustbgpd SIGHUP cells also keep the daemon's `VmHWM` and
  `VmRSS` at cell end (`vmhwm`): a 5 s sample can miss a reload transient
  that lasts well under a second, while `VmHWM` cannot.

New IRR cells also retain cgroup v2 peaks through measured harness completion,
before the transaction cell's abort/rollback lifecycle probes. Native cells
require their own systemd user scope with `MemorySwapMax=0`; the launched PID
must identify the exact daemon executable and keep its starttime through the
final acknowledgement and memory capture. `cgroup-memory` records
`memory.peak`, `memory.current`, `memory.swap.max` and actual `memory.swap.peak`.
Competitor cells read `memory.peak` and `memory.swap.peak` from the container
cgroup into `container-memory` at the same harness boundary, before teardown;
this also charges `docker exec` reload clients. `memory-window` names this
boundary explicitly. The headline summary labels these as `irr_daemon_cg_peak`
and `irr_container_cg_peak` and accepts a peak only with actual zero-swap
evidence. An unavailable container readout contributes no peak; an unavailable
native scope fails the new cell. Historical receipts without these files
retain their original timing/RSS contracts and still verify. New root provenance
uses schema 3 and requires these regular readouts and their window for every
selected cell. Memory evidence for a cell outside the selected roster, or any
memory evidence in a schema-2 root (which predates these readouts), is rejected.

Cross-daemon RSS comparisons use only the outer sampler, never the row-level
VmRSS fields (which are zero for container cells). For each reload, the
precommitted control statistic is the median `total_rss_kib` sample whose
integer epoch is in `[floor(trigger)-CONTROL_SECS, floor(trigger))`; the reload
statistic is the maximum sample in
`[floor(trigger), ceil(trigger+completion_max_s)]`. The trigger comes from the
logged `wall_us` and completion from that reload's emitted row. A missing
sample in either window invalidates the RSS comparison. The sampler sums RSS
across a process tree, so shared mappings can be double-counted; it prefers
`smaps_rollup` for readable processes and can fall back to VmRSS for
root-owned container processes. Close absolute differences are therefore not
treated as exact allocator comparisons.

**Startup and readiness windows** (harness parameters, not
measurements — none of them is timed into any reported number; they
only bound how long the harness waits before declaring a cell broken):

- **Daemon-start readiness**: the runner polls at 1 s cadence until
  the cell's daemon holds a listener on the BGP port; rustbgpd cells
  also require a successful `http://127.0.0.1:9179/readyz` after
  initial peer registration, while BIRD and OpenBGPD remain
  listener-only (containers: also until `docker inspect` reports a
  nonzero daemon PID, retried — a single immediate inspect can race a
  slow start and record pid=0), with a hard ceiling of `START_TIMEOUT`
  (default **600 s**). A multi-MB IRR policy parse legitimately takes
  far longer than a small-config boot; the poll returns as soon as the
  daemon is ready, so a generous ceiling costs nothing on fast starts.
- **Stub connect**: each stub retries its TCP connect at 500 ms
  cadence for up to **120 s** (`CONNECT_WINDOW` in the reloadstall
  harness) before failing the cell — refused connects while the daemon
  is still absorbing a large config, or during accept-backlog spikes
  under the 64-stub establishment waves, are retries, not failures.
- **Convergence / reload-completion stall watchdogs**: base-table
  convergence and each reload's completion tracker allow up to
  **600 s** (`FIRST_OUTPUT_WINDOW`) for the first observed
  announcement of their phase — ingesting 183k routes through
  IRR-scale per-peer import chains, or re-parsing a multi-MB policy on
  SIGHUP, computes for minutes before anything reaches the wire — then
  abort after **120 s** (`STALL_WINDOW`) with no further observer
  progress. Completion and stall *measurements* are timestamp-based
  and unaffected by watchdog size.

**Acceptance / abort criteria** (a cycle emits no row, the cell fails):
any stub session down at reload validation, missing generation-marker
evidence, any daemon UPDATE that fails to decode, a nonzero reload-command
exit, daemon process-tree RSS > 100 GiB (cell aborted), or cell timeout
(`CELL_TIMEOUT`). `ARTIFACTS_DIR` must not exist when the runner starts. A
failed or interrupted root is preserved for inspection; reruns always choose a
fresh directory and never resume, repair, or overwrite prior evidence.

The root schema-3 `provenance.json` is a compact context record: exact commit and tree,
the clean-worktree result, selected workload knobs, container image IDs, and
plain tool/platform versions. Its exact `binaries` map binds the rustbgpd,
reloadstall, rbgp, and rs-config-render bytes used by the campaign; the runner
rechecks those bytes and the selected comparator image IDs before every cell
and before `COMPLETED`. Schema-2 roots retain the same context contract without
requiring cgroup readouts. Older schema-1 roots lack binary-byte identity and are
not accepted by the current verifier. Every cell retains its generator `manifest.json`,
raw rows, RSS samples, daemon and harness logs, process identity, and semantic
summaries. The common canonical dataset digest remains explicit at the root.

The full transaction cell retains only compact lifecycle evidence, never plan
or runtime token contents and never the multi-MiB candidate or v3 raw snapshot.
Each of its four measured B/A/B/A reloads proves a streamed committable Plan,
explicit use of that Plan's UUID-v4 single-use token, pending commit-confirm,
the canonical config-adjacent v3 locator plus fixed owner-only raw/metadata
files, full locator→metadata→raw path/digest/device/inode linkage, raw size in
`(10 MiB, 384 MiB]`, legacy-journal absence, and confirmed terminal cleanup.
Schema-2 and schema-3 transaction evidence record the authority's informational
pre-apply deadline separately from the Apply/Status deadline that starts after
commit, and requires the former to predate the latter. The authority deadline
need not remain unexpired when a slow Apply returns: boot recovery is
unconditional. Schema-1 transaction evidence conflated those clocks and is
rejected rather than migrated.
After the final measurement boundary and before daemon teardown,
`txn-lifecycle.sh` applies the opposite B generation twice: explicit abort and
ten-second confirmation timeout must report `aborted` and `auto_reverted`,
remove all v3 authority, and restore the exact A disk and effective-runtime
hashes. Expiry of the advertised public deadline starts rollback; terminal
rollback completion has a separate 600-second ceiling measured from that
deadline. A final streamed Plan of A must be tokenless `NOOP`.

Current schema-3 transaction evidence binds the API's metadata-only,
rollback-ineligible history entries to canonical owner-only v3 or v5 history
rows. A row is v3 when it records no principal and v5 when it carries one; the
verifier requires the `principal` field exactly on v5 rows (a string, empty for
a local or automatic write, at most 4096 bytes) and accepts its absence or JSON
null only on v3 rows. Each row is at most 64 KiB and records the accepted
normalized TOML size and hash, inline source hash, and redacted summary without
retaining a config payload. The verifier requires one boot row, one new row for
each measured apply, no additional row on confirmation, and one row for each
abort/timeout apply and restore: nine rows total. Apply and restore rows must
match the accepted config on disk. The boot row must match that independently
persisted normalized A identity, since boot does not rewrite the operator file.
No obsolete
oversize-history warnings may occur.
Historical schema-2 receipts remain verifiable with their original empty-history
and nine `SkippedOversize` warning contract; historical measurements are unchanged.
Offline verification requires the exact clean commit/tree record, canonical
full-workload knobs, matching repeat environments, and the semantic evidence
for each reported claim. It does not claim artifact authenticity.

The RSS sampler is a required instrument: early/nonzero sampler exit or an
empty/malformed `rss.csv` fails the cell. The runner reaps the sampler after
the daemon exits and preserves all artifacts on failure.

For the two rustbgpd cells, the runner opts into the reloadstall harness's
`RELOADSTALL_PRE_CHURN_EVIDENCE_DIR` boundary. After base convergence and
before starting churn, the harness publishes `ready` and waits at most 60
seconds for a regular `ack`; absent means the historical harness path is
unchanged. The runner retries transiently unsettled evidence for at most 50
seconds, and atomically publishes `ack` only after accepting three production
Prometheus scrapes at least one second apart. Invalid evidence is never
acknowledged, so the cell fails closed with the boundary and attempt retained.

Every cell also opts into `RELOADSTALL_EVIDENCE_DIR`. After the final measured
rows are emitted, the harness keeps its stub sessions live and publishes
`ready`. Before atomically publishing `ack`, the runner verifies that the
daemon PID/start identity still matches the cell and records `process.tsv`.
The retained final `ready`/`ack` pair therefore binds process identity to the
measurement end rather than to a post-exit state with the stubs already gone.
Missing or mismatched evidence is never acknowledged and fails the cell.

At the full shape, the scrapes must show no Add-Path config, all 320 sessions
established, empty outbound queues, Loc-RIB exactly 183,040, exact per-peer Adj-RIB-In and
Adj-RIB-Out family rosters/counts, and a stable exact update-group topology.
Since the ADR-0126 classifier flip, both rustbgpd cells must form exactly one
320-member update group with zero fallback peers and one shared nonnegative
group ID. The comparison cell requires 320 `per_client_best` peers and a
runner-up lane (`bgp_update_group_runner_up_entries`) exactly equal to the
manifest's overlapped-pair count (ADR-0126 Decision 3); the grouped control
requires no `per_client_best` peers and an empty lane. The last accepted scrape
must precede the harness's first wire-measurement trigger. The retained
`ready`, `ack`, timestamps, config, and raw scrapes are all in the cell's
retained raw evidence and are independently re-parsed by the four-root verifier.

**Cross-daemon run count and order**: four fresh artifact roots in fixed A/B/B/A order:
comparison A, grouped-control A, grouped-control B, comparison B. Each cell
gets a fresh daemon PID/start identity. This counterbalances host drift around
the diagnostic control without putting the control in the competitor table.
`verify-receipt.py campaigns` rejects reordered roots, reused process
identities, source/dataset/shape mismatches, non-quiet cells, invalid semantic evidence, or
grouped rows in `comparison.csv`; it writes grouped rows only to
`grouped-control.csv`. The repeats are not statistically independent trials.

**Transaction run count and order**: two fresh full-shape roots in strict A/B
order. `verify-receipt.py transactions` requires the same clean commit,
dataset, shape, workload context, and platform, non-overlapping roots, and
distinct daemon PID/start identities. It independently checks all four cycles,
abort/timeout restoration, history-warning sequence, exact file roster,
quiet-host evidence and the absence of retained token contents.

**Host-quiet preconditions** (every full measured mode enforces): clean `HEAD`
exactly at `origin/main`, the canonical shape/seed, no `SKIP_PREFLIGHT`, a
passing `tests/soak/preflight.sh`, and exclusive ownership of the shared host
lock. Before every cell, two retained 1-minute-load samples at least 30 seconds
apart must both be below 2.0, ports 1790 and 9179 must be free, the artifact
filesystem must have at least 40 GiB available, and `pswpin`/`pswpout` must not
move between samples; cells retain their daemon PID/start identity.
Successful roots receive `COMPLETED` only after every requested cell passes its
semantic gates. `SMOKE=1` skips the quiet gates because it is not a measurement.

## Comparability protocol

Mirrors the IXP matrix fairness notes (`docs/perf/ixp-matrix-2026-07.md`):

- **One harness, one instrument** for the three full-shape cells; same addressing, same
  churn, same completion semantics.
- **Same dataset, native idiom per daemon.** Every cell filters the same
  member/prefix dataset with the same semantic core — per-member
  (origin-AS ∈ member origin set) ∧ (prefix ∈ member filter list), plus a
  shared hygiene preamble (AS_PATH length cap 32, bogon reject:
  10.0.0.0/8, 192.168.0.0/16 — 172.16.0.0/12 deliberately excluded because
  the harness churn blocks live there) and the generation-marker export
  tag — expressed in each daemon's native form.
- **Each daemon reloaded by its operator-documented mechanism** at its
  documented route-server configuration (BIRD `rs client` + threads knob;
  OpenBGPD `transparent-as` + `nexthop qualify via default`; rustbgpd
  `route_server_client` + `per_client_best`).

Documented asymmetries (the honesty notes for the eventual receipt):

- **Reload-semantic asymmetry.** SIGHUP + `.rpol` swap re-parses only the
  policy files; `birdc configure` and `bgpctl reload` re-parse the entire
  config; the rustbgpd transactional path parses + diffs + classifies a
  full candidate config and round-trips plan/apply over gRPC. These are
  each path's documented reload operation — not the same amount of work.
- **The two rustbgpd cells use different policy engines.** The
  transaction seam rejects out-of-band `.rpol` content changes by design
  (`docs/reference/reload-matrix.md`), so the txn cell carries the dataset as inline
  chain-engine definitions while the SIGHUP cell uses the production
  `.rpol` route-server representation. Cross-daemon comparisons should use
  the SIGHUP cell; the txn cell answers "what does the transactional seam
  cost for the same semantic change", not engine-vs-engine.
- **The txn cell is streamed and separate.** Plan and Apply send bounded chunks
  and accept a candidate up to 384 MiB, so `rustbgpd-txn` alone now selects the
  canonical 320-member shape. The runner rejects a measured candidate at or
  below the 10 MiB history boundary or above the streaming ceiling before
  starting measurements. The 10-member transaction remains smoke-only. Its
  rows and artifact roots never enter the cross-daemon table.
- **Hygiene depth differs slightly.** The rustbgpd SIGHUP cell carries the
  full rendered `rs-hygiene`;
  the chain engine and the BIRD/OpenBGPD cells carry the shared core
  (path-length + bogons) only. All hygiene is generation-static and
  constant-size, so it does not contribute to the reload delta being
  measured.
- **Bench plumbing edits on the rendered config.** The SIGHUP cell's
  `config.toml` is rs-config-render output with asserted, session-level
  patches for the loopback contract (listen port, runtime/UDS paths,
  `next_hop_ownership` dropped because the stubs use the synthetic
  10.9.x.y NEXT_HOP; BIRD gets `next hop keep` + glue routes and OpenBGPD
  `nexthop qualify via default` for the same reason; max-prefix ceilings
  disabled in the context). Rendered policy files are never edited.
- **Padding realism ceiling**: filter-list padding entries are all /24s;
  real IRR lists mix lengths. Constant across daemons and generations.
- **Path-hiding control is not another competitor.** The comparison's
  rustbgpd config explicitly uses `--path-hiding true --admit-churn true`.
  The standalone grouped control uses `false/true`. BIRD and OpenBGPD retain
  the same canonical dataset and churn admission, but path hiding is recorded
  as non-applicable in their manifests. Grouped-control rows diagnose the
  update-group fanout seam and never enter comparison or recommendation text.

## Running

```bash
# Smoke (pipeline proof, any host, ~minutes):
SMOKE=1 bench/scale/irrreload/run-irr-reload.sh

# Full campaign (quiet host only), exact A/B/B/A order and fresh roots:
ARTIFACTS_DIR=/tmp/irrreload-comparison-A bench/scale/irrreload/run-irr-reload.sh
ARTIFACTS_DIR=/tmp/irrreload-grouped-A bench/scale/irrreload/run-irr-reload.sh rustbgpd-sighup-grouped-control
ARTIFACTS_DIR=/tmp/irrreload-grouped-B bench/scale/irrreload/run-irr-reload.sh rustbgpd-sighup-grouped-control
ARTIFACTS_DIR=/tmp/irrreload-comparison-B bench/scale/irrreload/run-irr-reload.sh

python3 bench/scale/irrreload/verify-receipt.py campaigns \
  --output-dir /tmp/irrreload-verified \
  /tmp/irrreload-comparison-A /tmp/irrreload-grouped-A \
  /tmp/irrreload-grouped-B /tmp/irrreload-comparison-B

# Current comparator refresh: use this same setting for all four fresh roots.
export COMPETITOR_GENERATION=current
ARTIFACTS_DIR=/tmp/irrreload-current-comparison-A \
  bench/scale/irrreload/run-irr-reload.sh

# Separate full-shape transaction receipt, repeated into fresh roots:
ARTIFACTS_DIR=/tmp/irrreload-txn-runA bench/scale/irrreload/run-irr-reload.sh rustbgpd-txn
ARTIFACTS_DIR=/tmp/irrreload-txn-runB bench/scale/irrreload/run-irr-reload.sh rustbgpd-txn

python3 bench/scale/irrreload/verify-receipt.py transactions \
  --output-dir /tmp/irrreload-txn-verified \
  /tmp/irrreload-txn-runA /tmp/irrreload-txn-runB
```

The runner builds what it needs (`rustbgpd`, `rbgp`, `rs-config-render`,
the harness), generates each cell's scenario under `/tmp/irr-<cell>` (short
paths: the gRPC UDS must fit `SUN_LEN`), runs one cell at a time, tears
down containers/daemons, and appends one row per reload to
`$ARTIFACTS_DIR/rows.csv`. At the full default, exit code 0 requires the
three comparable cells to pass and produce exactly `RELOADS` rows apiece.
Container images: `bird:3.3.1`
(built from `tests/interop/Dockerfile.bird3`) and `openbgpd/openbgpd:9.1`.
