# Benchmark tooling

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

This directory contains local tooling for repeatable performance checks.

**Development tooling only.** The `evpn-load` crate is a default workspace
member: `cargo build` builds `evpn-tester`, `evpn-monitor`, and `evpn-rr-soak`.
The four `bench/scale` crates are workspace members excluded from the default
build; select them with `--workspace` or `-p <package>`.

Keep that split: `evpn-load` provides the shared peer helpers and dev load tools,
while the four scale crates are opt-in measurement programs. Removing
`evpn-load` from `default-members` would make plain `cargo build` omit its three
binaries and plain `cargo test` omit its package tests; callers relying on those
defaults would need `-p rustbgpd-evpn-load` or `--workspace`. Workspace CI and
the Docker build already select `--workspace`.

Release binary tarballs and the default runtime container image exclude these
tools. The `dev` image target used by the interop/soak labs includes
`evpn-tester` and `evpn-monitor`; it does not copy `evpn-rr-soak`.

## Harness index

Commands below run from the repository root. Follow each linked README or script
header for arguments and prerequisites. **CI** describes the checks in
[the CI workflow](../.github/workflows/ci.yml), not a performance qualification.
An offline test or a reduced smoke does not replace a measured run.

| Harness | Measures and launch | Quick check | CI coverage |
| --- | --- | --- | --- |
| [commands-at-size](commands-at-size/run.py) | CLI and read RPC cost, route delay, page coverage and optional mutations on a disposable loopback daemon; `python3 bench/commands-at-size/run.py` | Six peers by default; `--only 'walk\|snapshot'` selects page and subscription checks | Manual |
| [evpn-load](evpn-load/README.md) | EVPN peer generators and Type 2 fanout over real sessions; `python3 bench/evpn-load/fanout.py` | Fanout: `--receivers 2 --routes 40 --churn-seconds 2` in the documented container | Crate built/tested through `--workspace` and `test_fanout.py`; no `fanout.py` run |
| [netns-calibration](netns-calibration/README.md) | Pinned-kernel VM boundary and raw neighbour-event timing; `bench/netns-calibration/run-vm.sh` | `bash bench/tests/test-netns-calibration-vm.sh`; `raw_bridge_skew.py --plan PROFILE` previews a campaign | Offline parser/runner tests and shell checks; no VM boot |
| [rrharness](scale/rrharness/README.md) | RIB-manager flood, churn, late join and recovery CPU/memory; `just bench-rrharness MODE ...` or `just bench-compare-rrharness BASE HEAD` | Small `flood 4 100 2 OUTPUT` shape; `recovery-memory` supports `--correctness-only` | Crate built/tested; comparator/control checks; no timed campaign |
| [rrtransport](scale/rrtransport/README.md) | Real-transport RR correctness and 1,000-peer × 100,000-route receipt; `just bench-rrtransport OUTPUT`. Outbound-credit cells (exhaustion, unaffected peer, paused-reader memory, lag probes, bytes per row): `run-credit-cells.sh`, `credit_bars.py` | `just bench-rrtransport-smoke`; runner `--real-smoke OUTPUT`; credit cells `--reduced` | Crate built/tested, both real-TCP smokes and receipt tests, reduced credit-exhaustion runs and analyzer self-tests; no scale run |
| [reloadstall](scale/reloadstall/README.md) | Route-server reload stalls, membership, failover and mass-dirty recovery; `target/scale/reloadstall` and the directory's cell runners | Scenario/settlement tests; recovery runner `--correctness-only`; converged-rejoin `DRY_RUN=1` or `SMOKE=1` | Crate built/tested and scenario/settlement checks; recovery qualifications require manual workflow dispatch |
| [enhanced-route-refresh](scale/enhanced-route-refresh/README.md) | RFC 7313 inventory and memory; `just bench-enhanced-route-refresh` (package `enhanced-route-refresh-receipt`) | Package tests and `test_validate_phase.py`; no reduced live receipt mode | Crate built/tested and phase tests; no full receipt |
| [matrix](scale/matrix/run-matrix.sh) | Same-host rustbgpd, BIRD and OpenBGPD reload comparison; `just bench-ixp-matrix [cells]`. Rerun kit for other hosts, with GoBGP: `just bench-ixp-rerun OUTPUT` | Shell/provenance tests; `just bench-ixp-rerun --smoke OUTPUT` | Shell and provenance checks; no live matrix |
| [irrreload](scale/irrreload/README.md) | IRR-policy reload matrix, memory attribution and BMP dump/live-buffer boundary; `just bench-irr-reload [cells]`, `run-memory-attribution.sh`, `run-bmp-buffer-receipt.sh` | Reload `SMOKE=1`; reload/BMP `DRY_RUN_PROTOCOL=1` | Renderer/scenario contracts and reload verifier tests; no full campaign or BMP receipt |
| [headline](scale/headline/run-campaign.sh) | Multi-arm matrix, IRR and RR1000 campaigns; `just bench-headline OUTPUT LABEL=REF ...` | `DRY_RUN=1` prints schedule; `SMOKE=1` reduces shapes | Python tests and shell checks; no live campaign |
| [route-server-1000](scale/route-server-1000/README.md) | Fixed 1,000-peer route-server receipt; `just bench-route-server-1000` | `bash bench/tests/test-route-server-1000-receipt.sh`; no reduced live mode | Mocked runner/receipt tests and shell checks; no full receipt |
| [rpki-cell](scale/rpki-cell/run-rpki-cell.sh) | Reloadstall initial convergence with a static StayRTR VRP table; `just bench-rpki-cell OUTPUT BASE HEAD` with `DAEMON_CPUS` and `RTR_CPUS` | `rpki_cell.py check PEERS PREFIXES VRPS`; runner `SMOKE=1` | Fixture/extractor tests and shell checks; no RTR campaign |
| [rebaseline](scale/rebaseline/README.md) | CPU-phase and live-heap attribution for pinned receipts; `classify_cpu.py`, `classify_dhat.py`, `parse_rrharness.py` | Fixture tests in this directory | Classifier/parser tests and retained-input replay; no new profile collection |
| [evpn-qualification](scale/evpn-qualification/README.md) | Owned/private daemon memory and recovery comparison; `qualify.py prepare/build`, then `run.sh [--recovery] CAMPAIGN` | Append `--correctness-only` to either runner entry point | Python/wire tests and shell checks, plus a `cargo check --locked` of its derived daemon/driver targets (`rustbgpd` with `rustbgpd-rib/bench-internals`, `evpn-rr-soak`, `rbgp`) on harness PRs and main pushes; PRs are limited to harness paths, main catches daemon/driver drift; no live cells |
| [evpn-terminal-debt](scale/evpn-terminal-debt/README.md) | Admitted refresh marker debt and parent/candidate cost; `terminal.py` or `compare.py prepare/build`, then `run.sh [--compare] CAMPAIGN` | Append `--correctness-only` to either runner entry point | Python tests, source-patch anchors with `QUALIFICATION_SOURCE`, shell checks, plus a `cargo check --locked` of its derived daemon/driver targets (`rustbgpd` with `rustbgpd-transport/bench-internals`, `evpn-rr-soak`) on harness PRs and main pushes; PRs are limited to harness paths, main catches daemon/driver drift; no live cells |

## Shared run rules

- Build the four scale crates with `CARGO_INCREMENTAL=0 cargo build --locked
  --profile scale -p PACKAGE`; use `rrharness`, `rrtransport`, `reloadstall`, or
  `enhanced-route-refresh-receipt`. Their binaries go to `target/scale`.
  Build the daemon, CLI and EVPN load binaries with the profile specified by
  their runner, usually `--release`; substituting the scale profile changes
  their code generation.
- Take the [shared host lock](../tests/soak/host-lock.sh) for measurements and
  keep the host quiet for the whole run. Drivers with a lock manage it themselves;
  wrap bare tools that lack one. Check for competing builds before a long Cargo
  run, and preserve failed or disturbed runs. A pre-cell quiet check alone does
  not detect a competitor that starts and finishes inside the cell.
- Fix the cells and bars before measuring. For a new parent-relative timing
  qualification, build distinct parent/candidate binaries and run A/A, ABBA,
  then confirmation; timing ratios remain directional
  (`max(1.02, A/A + 0.01)`, second parent mean over first parent mean).
  For a new parent-relative peak or settled memory qualification, freeze the
  direction-independent A/A spread limit
  `max(1.02, larger A/A mean / smaller A/A mean + 0.01)` before dispatch and
  fail only when both ABBA and confirmation (`candidate mean / parent mean`)
  exceed that limit; byte counts, memory ceilings, credit bounds, and
  zero-swap safeguards remain strict. Apply this memory rule prospectively;
  follow a retained receipt's pinned protocol when replaying it, and keep
  earlier campaign verdicts, comparators, raw operands, and frozen limits as
  history (a driver's default repetition count need not implement that
  schedule).
- `PASS` means the declared checks passed for that shape; `FAIL` means valid
  evidence missed a bar; `INVALID` means the instrument, provenance or host
  conditions cannot support a verdict. Consult the harness for its exact bars
  and exit codes. Descriptive tools such as `rpki-cell` report medians without
  a regression threshold; successful extraction alone is not a performance pass.
- Keep generated campaign directories and raw results outside Git. Preserve
  existing historical receipts; publish only reviewed evidence through the
  [receipt convention](../docs/perf/README.md#writing-a-receipt).

## Loose scripts

- **Timing and query comparisons:** `compare-criterion.sh`,
  `compare-route-paging.sh`, and `scale/compare-rrharness.sh`; use the
  recipes below.
  `scale/compare-cold-join-churn.sh` runs the cold-join churn cells; see
  [its recipe](scale/rrharness/README.md#cold-join-with-churn).
- **Memory and recovery:** `compare-rib-memory.sh`,
  `scale/compare-recovery-memory.sh`, and its `recovery_memory.py` classifier.
  The recovery driver's `--check-controls` compiles against its fixed controls.
- **Kernel and MRT experiments:** `run-fib-kernel-dump.py` compares global and
  table-filtered IPv4 netlink dumps in an isolated namespace;
  `run-mrt-attribute-scratch-campaign.py` runs its frozen MRT scratch A/B.
- **Receipt verification:** `verify-mrt-growth-campaign.py` and
  `verify-mrt-attribute-scratch-campaign.py`
  check existing results; `tests/` contains their guard and fixture tests.
- **Shared support:** `scale/host-quiet.sh`, `scale/provenance.sh`, and
  `scale/cgroup-memory.sh` supply admission, source and memory checks.
  `smoke-benches.sh` runs the Cargo bench bodies without collecting timings
  (`just gate-contract`).

## Recipes

The measuring drivers in the table below have a `just` recipe with a
`bench-` prefix. `just bench-list` prints every Cargo bench target, each
driver with its recipe, and the drivers that have no recipe and run directly;
`scripts/check_bench_inventory.py` fails when a driver is in neither list.
The recipes pass arguments
and environment knobs through unchanged. The drivers keep their own host
lock, quiet gates, provenance, and thresholds, and a lock or quiet-gate exit
75 reaches the caller unchanged. No `gate*` recipe calls a `bench-*` recipe.

| Recipe | Runs |
|---|---|
| `just bench <package> <target> [args]` | One Cargo bench target, features from its manifest, pinned to `RUSTBGPD_BENCH_CORE` under the host lock |
| `just bench-compare <package> <target> <base> <head> [flags]` | `compare-criterion.sh` with `--attempts 4`, `--core $RUSTBGPD_BENCH_CORE`, and `--require-performance` as overridable defaults |
| `just bench-rib-memory [quick\|full]` | The `memory_profile_high_n` structural profile of this tree, under the host lock |
| `just bench-compare-rib-memory <base> <head> [flags]` | `compare-rib-memory.sh` |
| `just bench-compare-route-paging <base> <head> [flags]` | `compare-route-paging.sh` |
| `just bench-rrharness <mode> [args]` | One `rrharness` run, pinned to `RUSTBGPD_BENCH_CORE` under the host lock |
| `just bench-compare-rrharness <base> <head> [flags]` | `scale/compare-rrharness.sh` |
| `just bench-rrtransport-smoke` | The `rrtransport smoke` correctness check (no measurement) |
| `just bench-rrtransport <output>` | `scale/rrtransport/run-receipt.sh` |
| `just bench-ixp-matrix [cells]` | `scale/matrix/run-matrix.sh`, after building the daemon and `reloadstall` |
| `just bench-ixp-rerun [--smoke] <out-dir>` | `scale/matrix/rerun.sh`: preflight, pinned competitor builds and the whole matrix with GoBGP added ([guide](../docs/how-to/rerun-ixp-matrix.md)) |
| `just bench-policy-stats <run-dir>` | `scale/reloadstall/policy_stats_cell.sh`, after the same builds, under the host lock |
| `just bench-route-server-1000` | `scale/route-server-1000/run-receipt.sh` |
| `just bench-enhanced-route-refresh` | `scale/enhanced-route-refresh/run-receipt.sh` |
| `just bench-irr-reload [cells]` | `scale/irrreload/run-irr-reload.sh` (`SMOKE=1` for its pipeline check) |
| `just bench-rpki-cell <out-dir> <base> <head>` | `scale/rpki-cell/run-rpki-cell.sh`: the reloadstall convergence cell, base against head, with a StayRTR-served VRP table (`DAEMON_CPUS` and `RTR_CPUS` required) |
| `just bench-converged-rejoin <out-dir> <base> <head>` | `scale/reloadstall/run-converged-rejoin.sh`: the GR-helper converged-rejoin flapstorm, base against head at a low and a high K (`DAEMON_CPUS` and `ENGINE_CPUS` required; `SMOKE=1` and `DRY_RUN=1` supported) |
| `just bench-headline <out-dir> <label>=<ref>...` | `scale/headline/run-campaign.sh`: the headline matrix, IRR, and RR1000 cells across several arms, in rotated order |
| `just bench-headline-summary <dir> [--out DIR]` | `scale/headline/summarize.py`: re-extraction of a campaign or receipt bundle, no measurement |

`RUSTBGPD_BENCH_CORE` has no default: receipts have pinned cores 2, 5, 8, 15,
and 63, and the right core depends on the host. `bench` and `bench-rrharness`
refuse to start without it, and `bench-compare` refuses unless it or `--core`
is given; `--no-taskset` remains the mechanics-only escape. The route-paging
and rrharness A/B drivers keep their own `--core` default when it is unset.

## Recovery memory and mass-dirty receipts

The recovery qualifications have no `just` recipe and run directly; see each
driver's header. `scale/compare-recovery-memory.sh` (checked by
`scale/recovery_memory.py`) produces the memory receipt and the component
capture scans, and `scale/reloadstall/run-recovery-mass-dirty.sh` runs the
actual-daemon mass-dirty and dataset-reload qualifications. The hosted runs
are `workflow_dispatch` runs of `ci.yml` with `recovery_memory_receipt` set and
`recovery_receipt_mode` selecting the qualification. See
[Writing a receipt](../docs/perf/README.md#writing-a-receipt).

## Pinned-kernel netns calibration

`netns-calibration/` is the offline-verifiable QEMU/KVM boundary for
timing-sensitive Linux netlink receipts that need exact kernel and iproute2
identities. It uses closed, dated Ubuntu 22.04/24.04 cloud-image tuples, never
mistakes a Docker container for a kernel matrix, and ships no production code.
See [`netns-calibration/README.md`](netns-calibration/README.md).

## evpn-load

`evpn-load/` is the EVPN scale load generator — a deliberately minimal
iBGP tester (`evpn-tester`) + convergence monitor (`evpn-monitor`) for
RR benchmarking and the soak gates. It is not a BGP implementation and
not an operator tool; see the crate docs in `evpn-load/src/lib.rs` for
scope.

The [EVPN qualification runner](scale/evpn-qualification/README.md) compares
owned and private output for initial-load memory, policy regroup and recovery
over real sessions. Its results do not authorize production ownership.
The [EVPN terminal-debt harness](scale/evpn-terminal-debt/README.md) measures
marker debt after a refresh feed is admitted, and compares the cost of two
product trees on its timed overlap cell.

The tester validates the workload before listening for BGP. `--batch` must
be non-zero, and an enabled churn phase requires both a non-zero `--count`
and `--churn-rate`. A zero count remains useful for a session-only peer, and
`--rate 0` retains its historical meaning of unlimited initial injection.
`--hold-time 0` disables both the hold timer and periodic keepalives; non-zero
values must be at least 3 seconds so the hold/3 keepalive cadence is valid. The
VNI must fit its 24-bit wire field, and MAC/IP workloads are limited to the
16,777,216 unique synthetic MAC addresses. EAD-per-EVI workloads do not have
that MAC-space limit. The largest initial advertisement and active-churn
withdrawal chunks are encoded before bind and rejected if they exceed the
standard 4096-byte BGP message limit.

Both injection and churn pacing use a cumulative route-event budget rather
than rounding to whole batches per second. Each chunk waits for its cumulative
budget before it is sent, and the effective chunk size is capped by the rate so
a low configured rate cannot escape as an initial batch burst. Churn counts
each withdrawal and re-advertisement as one event, so `--churn-rate 1000` means
1000 total route events per second regardless of `--batch` and partial chunks
at the end of the route set. A pair scheduled after the churn-duration deadline
is not emitted. The M32b/M33 route-type, count, rate, batch, and churn arguments
are otherwise unchanged.

## Criterion compare

`compare-criterion.sh` runs the same Criterion bench target at two git refs,
with both runs pinned to one CPU core through `taskset`. It writes a Markdown
summary, command logs, environment metadata, and raw Criterion artifacts under
`target/bench-compare/`. Use `--features LIST` when the selected benchmark is
feature-gated; the same Cargo feature set is applied to both refs.

For `rustbgpd-rib/rib_ops`, both sides are built with fixed function alignment
(`-C llvm-args=-align-all-functions=6`) and with symbols kept for verification;
`metadata.txt` records `aligned_functions=1`, `bench_strip=none`, and both
benchmark binary SHA-256 hashes. This removes linker placement as a cause of
small-cell shifts. `--relink-control` compares `--base` against a relinked copy
of itself instead of `--head`: fixed alignment is disabled for that control,
a padding shim is added to the detached copy, and the symbol addresses of the
measured `rib_ops` functions must move by a non-zero offset that is not a
multiple of 64. If no function moves or every offset is a multiple of 64, the
script stops with an error before timing. The padding shim uses x86 padding
instruction bytes and is supported only on x86_64; other architectures stop
with a clear error. The control is an A/A layout check: a delta between its two
sides means the cell depends on where the linker puts code. `--build-only`
performs the applicable builds and symbol checks and stops without timing; it
takes no exclusive host lock, so it can run directly or under `hostlock run`
without blocking other jobs. `bench/check-symbol-shift.py` implements the symbol
table checks;
`bench/tests/test-check-symbol-shift.py` covers shifted, unshifted, 64-byte
aligned and missing-symbol fixtures (run by
`bench/tests/test-compare-criterion-harness.sh`).

Retained fanout comparisons additionally use `--fanout-gate-out PATH`. That
mode rejects any missing or unexpected fanout row, requires the exact pinned
two-attempt transport matrix on a performance-governor CPU, applies every
acceptance threshold, and writes only a sanitized receipt that records SHA-256
hashes of its Criterion inputs and pin. Generic
metadata, logs, absolute paths, and Criterion reports are local diagnostics and
must not be published.

`route_paging` is a manager-level custom harness for the long-running
complete-traversal shape. One harness process runs exactly one scope/route/page
cell and reports one CSV row plus per-page synchronous handler-boundary
p50/p99/max. Those page timings include oneshot setup/retrieval around the
direct handler call: they are a conservative proxy for manager-task occupancy,
not an observation of actor scheduling or end-to-end gRPC latency. Unlike
Criterion, the harness does not multiply the 400k route/page-size 100
repeated-scan baseline by a minimum sample count.

Use the paired driver for retained comparisons. The invocation below
records how the retained route-paging receipt was produced; it is not a
runnable recipe today. The `--base` pin is a reachable `main` ancestor, but
the `--head` pin was that comparison's PR branch tip, which squash-merged
under a different commit ID — no clone can resolve it, and the driver
enforces both pins exactly, so it refuses to run. Reproducing the shape
means re-pinning both commits to objects reachable in the checkout.

```bash
bench/compare-route-paging.sh \
  --base 63159c20617ac6ebdecb3c3dd76eef5b01d452dd \
  --head fbb3789881eb1549354ebb5ecf6869b3ed49573d \
  --routes 100000,400000 \
  --page-sizes 100,1000 \
  --repetitions 4 \
  --core 5
```

The driver requires the exact full commit IDs shown above, creates detached
worktrees for them, and overlays the invoking checkout's benchmark plus
bench-support source byte-for-byte into both. It records and verifies their
combined SHA-256, runs every traversal in a fresh process, and alternates
baseline-first/optimized-first order for paired repetitions. The harness
validates row totals, strict cursor order, page bounds, complete traversal, and
a deterministic ordered-route-key checksum. Each fresh process also records
seed-ingest time, a 1,000-route withdraw/reannounce control, and resident bytes
after setup. Both write controls drive the production `RoutesReceived`
dispatcher and bounded chunk drain on each ref before outbound peers are
registered, so the candidate pays its real index and continuation-invalidation
cost without transport fanout contaminating the timed value. Zero, malformed,
non-finite, or internally inconsistent measurements fail closed. The
grouped fixture is intentionally distinct from the best control: two RR-client
members share a group while every sixteenth route is sourced by the queried
member and removed by member-specific split horizon. The driver rejects any
baseline/optimized row, page-count, checksum, or churn-fixture disagreement and
any grouped fixture that collapses back to the best control. Every requested
400k grouped shape must deliver at least 10x median complete-traversal speedup;
other complete traversals may regress at most 3%, and handler-boundary p99 may
not regress. Paired medians must also stay below the default 10% seed-ingest
and 10% churn regressions; resident growth must satisfy both the 25% and 128
MiB ceilings. Retained evidence must include the 400k/page-100 and page-1,000
target shapes. All limits are explicit driver options and retained in metadata
plus `gate-summary.csv`. Both refs are
required, must resolve to the pinned distinct commits, and executable guards
require ordered page/index definitions only at the optimized ref. The
normalized production diff across all twelve changed RIB production sources —
the three RIB tables, prefix map, public update/export surface, central manager,
update groups, distribution, GR/LLGR, route-refresh, and selection-deferral
seams — must match its pinned SHA-256, so extra edits inside an otherwise
allowed implementation file are rejected. After the shared overlays, all tracked Cargo
manifests and lockfiles, build scripts, Cargo config, and optional Rust
toolchain selector files must be byte-identical; dirty production files are
never measured. Retained comparisons also require a clean invoking checkout
and an exclusive, nonblocking lock on
`${RUSTBGPD_HOST_LOCK:-$HOME/.local/state/rustbgpd-host.lock}`; lock contention
exits 75 before either pinned tree is built. The driver prebuilds both trees
with `cargo bench --locked --no-run` into separate target directories and
retains one build log per side. Prebuilds use one Cargo job so the driver's own
compile phase does not manufacture a high one-minute load immediately before
the first sample. Each cell launches its side's resolved prebuilt executable
directly, so Cargo cannot rebuild between the idle preflight and the sample;
metadata retains both executable hashes.

Immediately before every fresh-process cell, the driver polls for at most 30
seconds and requires all of the following at the same point-in-time check: the
one-minute load average is below 2.0, no other `cargo`, `rustc`, `rrharness`, or
`route_paging` process is running, and the selected CPU reports the
`performance` governor. Every polling attempt, including a timeout, is retained
with UTC, load, governor, and matching process snapshot in
`cell-preflight.tsv`. The lock excludes only cooperating rustbgpd bench/soak
runners, and the process/load checks are a noise fence rather than a claim that
the whole host is isolated.
Retained metadata records the lock's default/override policy and a path digest,
not the host username or absolute home directory.

Each per-process CSV is retained under the comparison artifact's `raw/`
directory. The exact overlaid harness, bench-support module, comparison driver,
all twelve baseline/optimized production paging/index/invalidation sources
under their repository-relative paths, and common Cargo/build inputs are
retained under `measurement-sources/`, with a verified manifest for the
common Cargo/build inputs, and an explicitly selected output directory must be
empty.

`--no-taskset` marks the output `mechanics-only` and is never retained as
comparison evidence. A dirty checkout is rejected by default; the explicit
`--allow-dirty-mechanics --no-taskset` combination exists only to exercise the
driver while editing it. Metadata records the invoking HEAD, dirty flag and
status hash, evidence class, lock policy/digest, preflight thresholds, and exact driver,
harness, bench-support, and compile-input-manifest hashes.

For a quick single-process mechanics check, invoke the bench target directly
with one `--routes`, `--page-size`, and `--scope` value. Do not retain or publish
that output as comparison evidence.

Requirements: `bash`, `git`, `cargo`, `python3`, `flock`, and `taskset` from
util-linux, plus Linux `/proc/loadavg`, `/proc/self/status` `VmRSS`, and per-CPU
cpufreq governor reporting.
Use `--no-taskset` only for a quick mechanics check; its output is not
performance evidence.

The no-build driver guard test covers dirty-source rejection, the
mechanics-only override, host-lock contention/exit 75, and lock/prebuild/
preflight ordering:

```bash
bench/tests/test-route-paging-driver.sh
```

Example:

```bash
bench/compare-criterion.sh \
  --base origin/main \
  --head HEAD^^ \
  --core 5 \
  --features bench-internals \
  --package rustbgpd-transport \
  --bench fanout \
  --filter distribute_fanout \
  --attempts 2 \
  --require-performance \
  --fanout-gate-out target/fanout-criterion-receipt
```

For the default RIB benchmark surface:

```bash
bench/compare-criterion.sh \
  --base origin/main \
  --head HEAD \
  --core 8 \
  --package rustbgpd-rib \
  --bench rib_ops \
  --filter adj_rib_in_insert
```

Build-check the aligned symbols without timing, or run the placement control
for one ref (A/A between the parent and its relinked copy):

```bash
bench/compare-criterion.sh --base origin/main --build-only --no-taskset
bench/compare-criterion.sh --base origin/main --relink-control --core 8 \
  --package rustbgpd-rib --bench rib_ops --filter attr_intern_manager_vpn_churn
```

For wire-codec benches:

```bash
bench/compare-criterion.sh \
  --base origin/main \
  --head HEAD \
  --core 8 \
  --package rustbgpd-wire \
  --bench codec
```

### Local A/B recipe (the former CI workflow)

There is no CI benchmark lane: the self-hosted runner behind the
`Criterion Bench Compare` / `Criterion Bench Nightly` workflows was retired
and both workflows were removed. They were thin wrappers around this script,
so the recipe they ran is simply the local invocation below. Run it on a
quiet host. `just bench-compare rustbgpd-rib rib_ops origin/main HEAD` runs the
same comparison with its core taken from `RUSTBGPD_BENCH_CORE`; append the
`--harness-ref` and `--harness-path` flags as needed.

```bash
bench/compare-criterion.sh \
  --base origin/main \
  --head HEAD \
  --package rustbgpd-rib \
  --bench rib_ops \
  --core 8 \
  --attempts 4 \
  --harness-ref HEAD \
  --harness-path crates/rib/benches/rib_ops.rs \
  --require-performance
```

- `--attempts` ≥ 3, always; even N cancels first-vs-second order bias. One
  attempt cannot separate a delta from the host's own spread, and the summary
  says so in its verdict block.
- Pin one core (`--core`) and check the governor (`--require-performance`
  where the host exposes cpufreq; on a virtualised host it cannot).
- `--harness-ref HEAD --harness-path crates/rib/benches/rib_ops.rs` overlays
  one benchmark source on both sides so a bench-file edit is not measured as a
  code change; drop it when the benchmark itself is what changed.
- Criterion takes `--save-baseline` *or* `--baseline`, never both in one run;
  the script saves a baseline per ref and attempt and computes deltas from the
  saved medians. `--bench NAME` is required per target because the libtest
  lib target rejects `--save-baseline`.

Honesty rule for anything pasted into a PR: interleaved samples, every run
reported (no dropping the inconvenient attempt), no receipt claim from a busy
host, and the noise floor is whatever a same-SHA control on *this* host at
*this* shape measured — never a number carried over from another machine. The
retired runner's ~11% spread was that runner's figure and transfers to
nothing.

A published receipt follows the
[receipt convention](../docs/perf/README.md#writing-a-receipt): predeclared
bars, a curated comparison JSON, an artifacts README with one hash per stored
file, and `PASS` / `FAIL` / `INVALID` verdicts with a one-line reason.

## MRT growth campaign verifier

`verify-mrt-growth-campaign.py` fail-closes ordinary-MRT output-growth
A/B campaign receipts: it requires the exact control/candidate/
candidate/control block order, the two disclosed fleet shapes, pinned
source/harness/binary hashes, and complete numeric rows before a
campaign may be quoted (see
`docs/perf/mrt-snapshot-allocation-2026-07.md` for the retained
result). Guard test: `bench/tests/test_verify_mrt_growth_campaign.py`.

## Bench smoke check

`smoke-benches.sh` gives every metadata-enumerated bench target execution
coverage unless CI already invokes its native smoke contract. Criterion
benchmark bodies run exactly once through `cargo test --bench` (no measurement), while
`route_paging` and `dataplane_prefix_paging` run bounded multi-page fixtures
through their custom CLIs, `gr_end_of_rib` runs its bounded self-test, and
`addpath_selection_rescan` runs every cell once. The other two custom
harnesses (`snapshot_allocation` and `selection_deferral_release`) keep their
separate CI smoke invocations. The target list comes from `cargo metadata`, so
new bench targets are covered automatically.

## Scale drivers

See `bench/scale/README.md` for the manager-level `rrharness` and
real-transport `rrtransport` scale drivers plus their scenario
directories. `bench/scale/compare-rrharness.sh` is the A/B runner for the
rrharness flood/churn matrix between any two refs (usage and the pinned
exact-export form are in `bench/scale/rrharness/README.md`).

## RIB memory compare

`compare-rib-memory.sh` runs the ignored high-N RIB structural memory profile
at two git refs and writes a Markdown summary, CSV, logs, and metadata under
`target/rib-memory-compare/`. It measures allocator-tracked live heap for seven
RIB shapes: one-peer Adj-RIB-In (`adj_rib_in`), a one-candidate Loc-RIB with no
Adj-RIB copies (`loc_rib_only`), two-peer Adj-RIB-In + Loc-RIB (`full_rib`),
the same two-peer shape with a distinct attribute set per prefix so attribute
interning cannot dedupe (`full_rib_diverse`), a calibrated
one-set-per-seven-prefixes arm (`full_rib_representative`), and route-server /
route-reflector fanout with degenerate (`rr_fanout`) and calibrated
(`rr_fanout_representative`) attribute diversity. The seven-prefix grouping is
the preregistered approximation of the measured IPv4 full-table ratio; it is
checked in the schema test rather than inferred from a run.

Every row also carries an attribute-container structural model. It charges
the wider per-Route `Arc<[PathAttribute]>` fat pointer relative to the current
`Arc<AttrSet>` handle and credits removing one `Vec<PathAttribute>` header per
unique set. This pointer/header model does not model how a replacement container
would store `AttrSet`'s cached selection summary. It keeps nested `AS_PATH` and
community payloads unchanged and reports modeled bytes separately from
allocator-tracked live bytes. A positive modeled delta is a warning that the
slice representation is larger before allocator size classes or locality effects.

Requirements: `bash`, `git`, `cargo`, `flock`, and `python3`. The compared
refs must already include the structured `memory_profile_high_n` harness. A
base ref that predates a shape, such as v0.71.0 for `loc_rib_only`, has no row
for it; the comparison reports `missing-row`, which fails
`--fail-on-regression`.

```bash
bench/compare-rib-memory.sh \
  --base origin/main \
  --head HEAD \
  --profile quick
```

Profiles:

| Profile | Prefix counts | Use |
|---|---:|---|
| `quick` | 10k, 100k | Mechanics check / small PR review |
| `full` | 100k, 500k, 900k | Full-table memory review on a large host |

The summary flags a row for review when head grows by at least **+5%** or
**+32 MiB** for the same shape/size. Smaller movement is recorded but treated
as allocator/map-capacity noise unless the PR is explicitly memory-targeted.
The default is advisory and exits successfully after writing the receipt.
Pass `--fail-on-regression` to exit 1 for any `review` or `missing-row`; the
CSV, summary, and finalized metadata are still written before that exit. The
metadata records the fixed thresholds, selected mode, row counts, and gate
result, so an archived receipt shows whether the comparison was advisory or
enforced.

The attribute-layout prototype gate is stricter and is not implied by a green
generic summary: at the 900k calibrated shapes, a candidate must save more than
both **5%** and **50 MiB**, while the degenerate and fanout bounds must not hit
the existing review threshold. Transport/RIB throughput neutrality is a
separate required gate; this structural harness cannot prove it.

## Multiple attempts (recommended on noisy hosts)

`--attempts N` runs the full base+head comparison N times. Odd attempts run
**base first**, even attempts run **head first**. Cache and codegen state
warm during whichever ref runs first; alternating ordering lets the
across-attempt mean cancel that bias. Even N (4, 6, ...) cancels it fully;
odd N still leaves a half-attempt of residual bias.

```bash
bench/compare-criterion.sh \
  --base origin/main \
  --head perf/my-branch \
  --core 8 \
  --attempts 4 \
  --filter adj_rib_in_insert/10000
```

With `--attempts ≥ 2` the summary table reports an aggregate row per
benchmark:

| Benchmark | attempts | base median (mean) | head median (mean) | mean delta | stddev | min..max | last-run 95% CI | verdict |

The mean delta uses the head-vs-base sign convention (positive = head
slower = regression) computed from each attempt's saved baseline medians,
so it is independent of which ref ran first. The last-run 95% CI is
conservatively propagated from the last attempt's saved median CIs:
`(head_lo - base_hi)/base_hi .. (head_hi - base_lo)/base_lo`. It is wider
than Criterion's own `change/estimates.json` mean CI would be, but
computing the latter requires `--baseline` which conflicts with
`--save-baseline` — Criterion rejects the two flags combined. The
across-attempt stddev + min..max columns are the better signals on noisy
hosts anyway.

`--attempts 1` (the default) keeps the simpler single-row table used by
earlier versions.

## Regression verdict mode

`--fail-on-regression` turns the summary classifier into a tripwire. It exits
non-zero only when a row is a confident regression:

- completed attempts are at least `--verdict-min-attempts` (default: 3)
- `min..max` is entirely above zero
- `stddev` is below `--regression-max-stddev-pct` (default: 10)
- `mean delta` is at least `--regression-threshold-pct` (default: 3)
- the last run's propagated 95% CI is entirely above zero (all-positive
  across-attempt deltas whose last-run CI straddles zero stay advisory)

Verdict labels are:

- `regression`: confident regression; `--fail-on-regression` exits non-zero.
- `ci-straddles-zero`: all-positive deltas clearing the mean-delta threshold,
  but the last run's own 95% CI straddles zero — advisory, does **not** fail
  `--fail-on-regression`.
- `noise`: `min..max` brackets zero, so the sign is not reliable.
- `improvement`: the completed attempts are consistently faster.
- `positive-under-threshold`: consistently slower, but below the configured
  mean-delta threshold.
- `inconclusive-noisy`: consistently slower, but stddev is above the configured
  ceiling.
- `insufficient-attempts`: not enough completed attempts, or no stddev/min..max
  signal.
- `missing`: no usable baseline pair was found for that row.

Run this mode against the latest release tag
(`--base "$(git tag --list 'v*' --sort=-v:refname | grep -v -e -rc | head -n1)"`; a release tag
is not always an ancestor of `HEAD`, so `git describe` can name an older one)
to catch accumulated regressions without failing on noisy
single-row movement; a single-commit delta usually sits inside the host's
noise floor.

## Tuning + safety

Before taking numbers seriously, put the selected CPU into the
`performance` governor where the host allows it:

```bash
sudo cpupower frequency-set -g performance
```

The script reports the observed governor and warns when it is not
`performance`. Add `--require-performance` when a run should fail instead of
warning.

`--allow-dirty` only bypasses the local worktree cleanliness guard. Benchmark
runs still happen in detached worktrees at the resolved base/head commits, so
uncommitted changes never leak into either measurement.

`--keep-worktrees` leaves the detached worktrees under the run directory for
debugging failed or suspicious runs. Normal runs remove them after the summary
is written.

## Host coexistence (bench vs. soak)

When the bench runner shares a host with the soak runner, both
workloads acquire an exclusive `flock` on
`${RUSTBGPD_HOST_LOCK:-$HOME/.local/state/rustbgpd-host.lock}` before
doing real work — the Criterion and RIB-memory compare scripts directly,
the soak harnesses via the shared `tests/soak/host-lock.sh` helper. If
the lock is already held the script exits with a clear error rather than
producing useless numbers next to a busy soak (and vice versa). See
the host mutex section at the top of `tests/soak/README.md` for the sudo / `$HOME` trap —
running soak as root moves the lock under `/root/...` and bypasses
the guard.

The output summaries are designed to be pasted into PR comments. Keep the raw
artifact directory when reviewing regressions; Criterion's HTML report remains
the source for distribution details on timing benches, and the RIB-memory CSV is
the source for structural memory rows.

There is no CI wrapper for this script: the `Criterion Bench Compare` and
`Criterion Bench Nightly` workflows were removed with the self-hosted bench
runner they targeted (2026-08-22). Run the script locally on a quiet host.
