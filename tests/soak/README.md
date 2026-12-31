# Cross-cutting — host mutex (bench vs. soak)

> **Document class: CURRENT.** This maintained page reflects the project as it is now; dated sections remain bounded to their stated scope.

Every soak entrypoint in this directory acquires an exclusive `flock` on
`${RUSTBGPD_HOST_LOCK:-$HOME/.local/state/rustbgpd-host.lock}` before
doing real work. `bench/compare-criterion.sh`, the other bench compare
scripts, and the scale receipt runners take the same lock on the same path.
When the soak host is also the bench host, this
guarantees only one workload runs at a time — a bench run refuses to start
while a soak is active, and a soak refuses to start while a bench is
mid-attempt.

The shared logic lives in `tests/soak/host-lock.sh`; sourcing it and
calling `acquire_rustbgpd_host_lock` is a two-line block right after
log redirection in each runner.

Before opening a soak window, run `bash tests/soak/preflight.sh` —
it checks tools, competing workloads (including this lock), disk
headroom, that the daemon builds and the `rustbgpd:dev` image exists,
and requires explicit operator confirmation that no pushes to main will land
during the window.
Exit 0 means ready; nonzero prints each failed check as `FAIL:`.
Preflight checks the image behind the `rustbgpd:dev` tag and fails when it
was not built from this tree. A bare-host soak that runs host binaries can
set `SKIP_SOURCE_ID_CHECK=1` to skip that comparison; the image must still
exist. `SKIP_BUILD_CHECK=1` skips the `cargo check` compile step and keeps
the image checks. Once the lab is
deployed, each container-based runner checks every `rustbgpd:dev` container of
the lab by its image id with `tests/interop/scripts/source-id-guard.sh`, and
does not start the soak when an id cannot be read or was not built from this
tree.
Precommitted per-scenario acceptance gates and abort criteria live in
`docs/soaks/soak-acceptance-gates.md`; receipts follow
`docs/soaks/soak-receipt-template.md`.

**sudo / $HOME trap.** When the soak runs under `sudo`, `$HOME` flips
to `/root` and the default lock path becomes
`/root/.local/state/rustbgpd-host.lock` — a different file from the
non-root bench user's lock at `$HOME/.local/state/rustbgpd-host.lock`.
The two workloads would not see each other. The convention on the
shared host is:

- Run `containerlab deploy` / `containerlab destroy` with `sudo` where
  the host requires it, but invoke the soak harness as the normal
  (non-root) bench user.
- If sudo on the harness itself is unavoidable, export
  `RUSTBGPD_HOST_LOCK` explicitly so it points at the bench user's lock
  file. Run this from the bench user's shell, which expands `$HOME`
  before `sudo` changes user:

  ```bash
  sudo RUSTBGPD_HOST_LOCK="$HOME/.local/state/rustbgpd-host.lock" \
      bash tests/soak/run-<gate>-soak.sh
  ```

The lock is **always** taken (the lock directory is created if missing).
An earlier version skipped locking when `$HOME/.local/state` did not
exist — which silently disabled the mutex on the shared soak/bench host,
where that directory was absent, so a soak and the nightly bench could
run unprotected. An uncontended lock is free, so always taking it is
transparent on laptops / dev boxes too. On contention the entrypoint
exits `75` (`EX_TEMPFAIL`, "host busy") so an unattended caller (a cron
wrapper around `bench/compare-criterion.sh`) can skip cleanly rather than
fail.

Do not unlink the lock path to clear contention: the kernel lock is held by a
file descriptor, so unlinking can create a second, uncoordinated lock file.
Wait for the holder to exit, or stop a flagship runner through its verified
run directory as described below.

## Stopping and archiving a flagship run

The route-server and route-reflector flagship runners record their actual Bash
PID, boot ID, and `/proc` start time in `runner.identity`. If a launch wrapper
was backgrounded, do not signal that wrapper; stop the verified runner instead:

```bash
bash tests/soak/flagship-lifecycle.sh stop \
    tests/soak/runs/soak-rs-flagship-<UTC>
```

The command returns only after the runner has stopped its owned processes,
drained `soak.log`, and written `cleanup.complete`. A signal-interrupted run
has `status=interrupted`; interruption before analysis produces no verdict.
Retain any existing verdict alongside the interruption marker. A completed run whose analyzer rejects its gates has
`status=failed` and retains its failing `verdict.json`.
If the marker says `status=log_write_failed`, do not treat the directory as a
quiesced archive: preserve it for diagnosis and repair the host write failure.
After the stop command succeeds, copy the entire quiesced directory to the
archive location without pruning files. For a run that finishes naturally,
wait for the runner to exit and check its cleanup marker before copying:

```bash
cp -a tests/soak/runs/soak-rs-flagship-<UTC> /path/to/soak-archive/
```

---

# M33 24-Hour Soak Harness

Long-running variant of `tests/interop/scripts/test-m33-evpn-scale.sh` that
sustains 50,000 EVPN Type 2 routes plus continuous churn for `SOAK_HOURS`
hours and asserts no memory leak, no session flaps, no metric drift.
Reuses the M33 topology and binaries exactly — no Rust code changes.

The point: M33 itself runs for ~3 minutes. That's enough to gate "the RR
reflects 50k routes," but not enough to detect slow leaks in the attribute
intern table, the secondary prefix index, the per-peer Prometheus label
set, or anywhere else state can quietly accumulate. This scale soak is
separate from the [four candidate soaks](../../docs/project/release-checklist.md#10-candidate).
The EVPN reflector candidate soak uses `soak-evpn-rr`, not M33.

## Run

```bash
docker build --target dev -t rustbgpd:dev .
containerlab deploy -t tests/interop/m33-evpn-scale.clab.yml

# Full 24h run (default):
bash tests/soak/run-m33-soak.sh

# Smoke test (1h, 30s sample cadence, 5-min warmup):
SOAK_HOURS=1 SAMPLE_INTERVAL=30 WARMUP_SEC=300 \
    bash tests/soak/run-m33-soak.sh

# Auto-destroy the topology on exit (success, fail, or CTRL-C):
CLEANUP=1 bash tests/soak/run-m33-soak.sh
```

The runner expects to be invoked from the repo root (the shared
`tests/interop/scripts/test-lib.sh` preflight checks for `proto/rustbgpd.proto` relative
to the current working directory).

## Output

Each run creates `tests/soak/runs/<UTC-timestamp>/` containing:

| File | Content |
|------|---------|
| `samples.csv` | One row per sample interval (timestamp, uptime, RSS, CPU, gRPC health, three-session BGP health, EVPN RIB sizes, flap/drop/message counters) |
| `soak.log` | Mirrored stdout/stderr from the runner |
| `monitor.json` | Final report from the synthetic observer peer |
| `monitor.log` | Tracing logs from the observer peer |
| `report.json` | Analyzer verdict (slope, percentiles, gates, failure list) |
| `run.json` | Run metadata: image SHA, git rev, env vars at start |

The runner exits non-zero if the analyzer fails any gate.
`tests/soak/runs/` is gitignored — runs stay local to the host.

## Gates

| Gate | Default threshold |
|------|-------------------|
| Memory slope (steady state, MB/hour) | `< 1.0` fail; `< 0.5` clean |
| Peak resident memory (MB) | `< 512` |
| Session flap delta | `== 0` |
| Outbound route drop delta | `== 0` |
| gRPC health failures | `0` across all samples |
| BGP sessions established at end | Final sample is `1` only when exactly three valid peer gauges are present and all are established |
| Daemon unavailable in all final 3 samples (gRPC failed or RSS missing) | false |
| Process restart detected (counter monotonicity) | false |

Verdicts: `clean` (slope < 0.5 MB/h and all gates pass), `pass` (gates pass
but slope between 0.5 and 1.0 MB/h), `fail` (any gate breached).

Gate thresholds are CLI-overridable on the analyzer:
`--slope-fail-mb-per-hour`, `--slope-clean-mb-per-hour`, `--mem-max-fail-mb`.

## Configurable env vars

| Variable | Default | Purpose |
|----------|---------|---------|
| `SOAK_HOURS` | `24` | Total soak duration |
| `WARMUP_SEC` | `600` | Skip the first N seconds from the regression |
| `SAMPLE_INTERVAL` | `60` | Seconds between samples |
| `HEALTH_CHECK_INTERVAL` | `300` | Seconds between gRPC health checks (two consecutive failures abort) |
| `COUNT_PER_TESTER` | `25000` | Routes per tester (50k total) |
| `ADVERTISE_RATE` | `5000` | Bulk-advertise rate per tester |
| `CHURN_RATE` | `1000` | Churn rate per tester (rps) |
| `TESTER_LINGER_SEC` | `120` | Tester linger after churn ends |
| `CONVERGE_TIMEOUT` | `120` | Initial convergence deadline |
| `CLEANUP` | `0` | Set to `1` to `containerlab destroy` on exit |

## Methodology notes

**Memory measurement.** "Memory" is the container's cgroup working-set RSS
as reported by `docker stats`, which excludes reclaimable page cache. This
is the right proxy for application-level leaks. We do not add an in-process
`process_resident_memory` Prometheus gauge — `docker stats` is parity with
M33's existing measurement source, and adding a runtime gauge for one rare
consumer would be over-engineering.

**Warmup window.** The first 10 minutes are skipped from the regression by
default. That window covers bulk advertise (5s × 2 testers) plus initial
convergence and the allocator settling at its steady-state working set.
Including it in the regression would compress the slope toward zero and
hide late-stage drift.

**Restart detection.** If `bgp_messages_sent_total` ever decreases between
consecutive samples, the daemon process restarted. That invalidates the
soak (the regression would show a flat or negative slope and silently hide
a leak), so the analyzer force-fails and the run must be re-done.

**Resume after host reboot.** Not supported. The CSV is written
incrementally so a partial file is salvageable for diagnostics, but the
analyzer should not stitch two halves — it would silently re-introduce a
warmup window in the middle. If the host reboots mid-soak, rerun from
scratch.

**Suspicious linear slope on a known-clean build.** Confirm by reading the
container's cgroup memory accounting separately:

```bash
docker exec clab-m33-evpn-scale-rustbgpd \
    cat /sys/fs/cgroup/memory.stat 2>/dev/null \
    || docker exec clab-m33-evpn-scale-rustbgpd \
       cat /sys/fs/cgroup/memory/memory.stat
```

`rss` is the application working set. `cache` is reclaimable page cache.
`kernel` (or `kmem`) is kernel memory, which most kernels do not include
in `memory.usage`. If `rss` is flat but `docker stats` reports growth,
the growth is in cache or kmem and is not an application leak.

## What this harness is NOT

- Not in CI. Run it manually.
- No SQLite/database. One CSV per run; the directory is the audit trail.
- No live dashboard, no alerting, no notification.
- No multi-host coordination. Single host, single soak at a time.
- No `--repeat` mode. The tester/monitor binaries run once per soak with
  durations scaled up to cover the full window.

## When to run

- **Before reporting sustained M33 churn results.**
- **After any significant change to RIB internals** (intern table,
  prefix index, distribution hot path, GR/LLGR sweep paths).
- **After dependency bumps** (tokio major, hashbrown / smallvec major)
  that could shift allocator behavior.
- **Before declaring a deployment "production-ready"** for a real
  operator.

## Failure-mode validation (optional)

To confirm the harness's gates actually trip:

- `docker kill clab-m33-evpn-scale-rustbgpd` mid-soak → expect
  `daemon_unhealthy_at_end: true` and a `fail` verdict from the
  analyzer (or, if the kill happens before the health check fires, the
  outer wait loop should abort within 2 × `HEALTH_CHECK_INTERVAL`).

- Build a debug daemon with an artificial leak (e.g., `Box::leak` in a
  hot path), run a 1-hour soak, expect `slope_mb_per_hour > 1.0` and
  `fail` verdict.

---

# M37 Local-Origination MAC-Churn 24-Hour Soak

Long-running variant of the M37 local-MAC origination smoke. The M37 smoke
proves one `bridge fdb add` becomes a Type 2 advertisement and one
`bridge fdb del` becomes a withdraw. The soak keeps that loop running for
hours with a bounded rotating MAC pool so the originator's retained
`LocalMacOriginationState` map should grow to the pool size and then plateau.

This is distinct from the Gate 8b MAC-churn soak: M37 is single-homed local
origination against an FRR consumer; Gate 8b is multi-homing enforcement with
DF flips and FDB programming in flight.

## Run

```bash
docker build --target dev -t rustbgpd:dev .
containerlab deploy -t tests/interop/m37-soak.clab.yml

# 10-minute wiring check:
SOAK_SECONDS=600 bash tests/soak/run-m37-local-origination-churn-soak.sh

# 1-hour smoke:
SOAK_HOURS=1 bash tests/soak/run-m37-local-origination-churn-soak.sh

# Full 24h run:
bash tests/soak/run-m37-local-origination-churn-soak.sh

# Destroy the topology on exit:
CLEANUP=1 bash tests/soak/run-m37-local-origination-churn-soak.sh
```

The soak deploys `m37-soak.clab.yml` rather than the interop
`m37-evpn-local-origination.clab.yml`: both wire identically, but the
distinct topology name keeps the soak's containers out of the protected
`kernel-dataplane` M37 smoke's `containerlab destroy` blast radius, so a
push to main while the soak is running cannot kill it.

If your host requires elevated privileges for containerlab, run the
`containerlab deploy` / `destroy` commands using your normal local setup.
The harness itself only uses `docker exec`, `docker logs`, `curl`, and shell
tools once the topology is deployed.

## Output

Each run creates
`tests/soak/runs/m37-local-origination-<UTC-timestamp>/` containing:

| File | Content |
|------|---------|
| `samples.csv` | One row per sample interval: rustbgpd RSS, local FDB count, FRR Type 2 count, BGP Established bit, churn totals, local-origination counters, observation drops, duplicate-MAC moves |
| `soak.log` | Mirrored stdout/stderr from the runner |
| `churn.log` | Per-cycle `add` / `del` log for generated MACs |
| `rustbgpd.log` | `/var/log/rustbgpd.log` stream from the originator container |
| `consumer.log` | `docker logs -f` capture from the FRR consumer |
| `run.json` | Run metadata: git SHA, duration, pool size, churn cadence, container names |

`tests/soak/runs/` is gitignored — keep the raw run local and publish a
curated postmortem under `docs/` when the 24h run passes.

## Tunables

| Variable | Default | Purpose |
|----------|---------|---------|
| `SOAK_HOURS` | `24` | Total soak duration when `SOAK_SECONDS` is unset |
| `SOAK_SECONDS` | unset | Precise duration override for short wiring checks |
| `SAMPLE_INTERVAL` | `60` | Seconds between CSV samples |
| `CHURN_INTERVAL_SEC` | `5` | Seconds between churn batches |
| `CHURN_BATCH` | `25` | MACs deleted and MACs added per churn cycle |
| `MAC_POOL_SIZE` | `4096` | Total generated MAC keyspace; originator state should plateau here |
| `LIVE_TARGET_MACS` | `1024` | Number of MACs kept live after prefill |
| `WARMUP_SEC` | `300` | Suggested warmup window to ignore in slope analysis |
| `DRAIN_ON_EXIT` | `1` | Remove live generated MACs before exit |
| `CLEANUP` | `0` | Set to `1` to `containerlab destroy` on exit |

Default churn cadence is 25 deletes + 25 adds every 5 seconds, or roughly
10 bridge-FDB mutations per second. The pool is intentionally bounded: a
unique-MAC storm would prove that the retained ratchet map can grow, not
whether it plateaus under repeated learn/age churn. The harness rejects
configurations where `MAC_POOL_SIZE - LIVE_TARGET_MACS < CHURN_BATCH` so a
deleted batch cannot be immediately reused in the same churn cycle.

## Pass Criteria

Publish the 24h postmortem only after checking:

- BGP session stays Established outside deliberate startup/shutdown windows.
- `local_fdb_count` and `frr_type2_count` remain near `LIVE_TARGET_MACS`.
- `evpn_local_originations_total{action="inject"}` and `{action="withdraw"}`
  advance with churn.
- `evpn_local_origination_errors_total` stays flat at zero.
- `evpn_local_observations_dropped_total` stays flat at zero.
- `evpn_duplicate_mac_moves_total` stays flat unless the test deliberately
  reuses a MAC before its withdraw converges.
- Steady-state RSS slope after `WARMUP_SEC` is flat enough to rule out a
  retained-state leak.

Template: `docs/soaks/soak-m37-local-origination-churn-24h.md`.

---

# M67 Link-Drain Churn Soak

Long-running variant of the M67 ADR-0085 link-driven Ethernet Segment drain
interop proof. The M67 smoke proves one active-PE attachment-circuit failure:
pe1 drains because its bound AC loses carrier, pe2 promotes to DF, traffic
fails over, pe1's recovery is held for `recovery_delay_seconds`, and pe1 re-wins
DF after the hold-off. The soak repeats that down/up cycle for hours while
sampling route withdrawal/return, DF-role gauges, drain reasons, AC-gate state,
ping blackout, release timing, container restarts, and RSS.

This is distinct from the Gate 8b soaks: Gate 8b exercises BUM enforcement and
FDB churn across DF flips; M67 exercises the production ES drain trigger and
whole-AC gate under repeated real carrier transitions.

## Run

```bash
docker build --target dev -t rustbgpd:dev .
containerlab deploy -t tests/soak/m67-link-drain-soak.clab.yml

# 5-minute wiring check:
SOAK_SECONDS=300 bash tests/soak/run-m67-link-drain-churn-soak.sh

# 1-hour smoke:
SOAK_HOURS=1 bash tests/soak/run-m67-link-drain-churn-soak.sh

# Full 24h run:
bash tests/soak/run-m67-link-drain-churn-soak.sh

# Destroy the topology on exit:
CLEANUP=1 bash tests/soak/run-m67-link-drain-churn-soak.sh
```

The soak deploys `m67-link-drain-soak.clab.yml` rather than the protected
interop `m67-evpn-link-drain-failover.clab.yml`: both wire the same fixture,
but the distinct topology name keeps the soak's containers out of the
`kernel-dataplane` M67 smoke's `containerlab destroy` blast radius.

If your host requires elevated privileges for containerlab, run the
`containerlab deploy` / `destroy` commands using your normal local setup.
The harness itself only uses `docker exec`, `docker logs`, `curl`, `jq`,
Python, and shell tools once the topology is deployed.

## Output

Each run creates `tests/soak/runs/m67-link-drain-<UTC-timestamp>/`
containing:

| File | Content |
|------|---------|
| `samples.csv` | One row per sample or phase: PE/VTEP RSS, session bits, DF role gauges, drain reason gauges, AC-gate states, route counts, CE MAC egress set, measured blackout/release, failure count, and restart counters |
| `soak.log` | Mirrored stdout/stderr from the runner |
| `cycles.log` | Per-cycle start/done/failure records |
| `report.json` | Analyzer verdict and gate details |
| `run.json` | Run metadata: git SHA, duration, cadence, bounds, topology, container names |
| `clab-*.docker.log` | `docker logs -f` capture for vtep/pe1/pe2 |
| `clab-*.rustbgpd.log` | `/var/log/rustbgpd.log` copied from vtep/pe1/pe2 |

`tests/soak/runs/` is gitignored; keep raw runs local and publish a curated
postmortem under `docs/` only after the long run passes.

## Tunables

| Variable | Default | Purpose |
|----------|---------|---------|
| `SOAK_HOURS` | `24` | Total soak duration when `SOAK_SECONDS` is unset |
| `SOAK_SECONDS` | unset | Precise duration override for short wiring checks |
| `SAMPLE_INTERVAL` | `30` | Seconds between idle CSV samples |
| `CYCLE_INTERVAL_SEC` | `90` | Minimum spacing between link down/up cycles |
| `RECOVERY_DELAY_SECS` | `5` | Records the expected M67 PE recovery hold-off in `run.json`; change the PE config too if you intentionally alter the scenario |
| `BLACKOUT_BOUND_MS` | `30000` | Sanity bound for the measured failover blackout |
| `RELEASE_BOUND_MS` | `30000` | Bound for link-drain release after carrier returns |
| `CLEANUP` | `0` | Set to `1` to `containerlab destroy` on exit |

The runner calls `tests/soak/analyze-m67-link-drain-soak.py` at the end. Short
smokes report the mechanism gates and peak RSS but cannot pass without an
evaluated RSS slope (`--min-slope-seconds` defaults to 30 minutes).
To reanalyze a saved run with tighter bounds:

```bash
python3 tests/soak/analyze-m67-link-drain-soak.py \
    tests/soak/runs/m67-link-drain-<UTC>/samples.csv \
    --min-cycles 50 \
    --blackout-bound-ms 30000 \
    --release-bound-ms 30000 \
    --min-slope-seconds 1800 \
    --output tests/soak/runs/m67-link-drain-<UTC>/report.json
```

## Pass Criteria

Publish the 24h postmortem only after checking:

- `report.json` verdict is `pass`.
- Both VTEP sessions must be Established (`1`). A non-Established reply
  (`down`) fails immediately. Missing CLI replies (`0`) may span at most
  `--session-transient-samples` consecutive samples. The last row must
  have two `1`s. Older CSVs recorded both misses and down sessions as `0`;
  only the consecutive and terminal checks apply to those readings.
- Docker restart counters for vtep/pe1/pe2 stay flat.
- Every cycle observes pe1 link drain, pe2 DF promotion, AC-gate handover,
  bounded ping blackout, held recovery, pe1 DF restoration, and the CE MAC Type
  2 returning. The blackout is recorded as a `-1` sentinel (and the cycle fails
  as unmeasured) if the prober stopped early or produced fewer than two replies.
  Two replies before the failure do not show that the probe ran through recovery.
- `pe1_operator_drain` remains zero; the link stimulus must not leak into the
  operator reason.
- Steady-state RSS slope after warmup is flat enough to rule out retained
  drain/route/kernel-state growth.

---

# Gate 8b 24-Hour Soak

Sibling harness covering the Gate 8b multi-homing enforcement
path — the actual `apply_bum_enforcement = true` kernel-mutation
behavior under sustained DF-flip + candidate-set-recompute churn.

The M33 soak above leaves `apply_bum_enforcement = false` because
M33 has no segments configured. Gate 8b needs its own harness so
the BUM-suppression rtnetlink path is exercised on every flip.

## Topology

`tests/soak/gate8b-soak.clab.yml` deploys 2 rustbgpd PEs
(`clab-gate8b-soak-pe1` / `pe2`) with:

- shared ESI `00:00:00:00:00:00:00:00:00:01` for VNI 100,
- `apply_bum_enforcement = true` on both,
- full kernel topology per PE (br100 + vxlan100 + ce100a/b veth)
  so the BUM-suppression filter has a real CE-facing port to
  flip flags on,
- iBGP L2VPN/EVPN session between PE1 (10.0.0.1) and PE2
  (10.0.0.2).

This base runner deliberately exercises **container restart** (`docker stop` /
`docker start`), reruns the container setup script, waits for the current BGP
session gauge, and reattaches its log tail. The MAC-churn runner below uses a
daemon-process restart instead because its kernel FDB and netns must survive.

## Run

```bash
docker build --target dev -t rustbgpd:dev .
sudo containerlab deploy -t tests/soak/gate8b-soak.clab.yml

# Full 24h run (default):
bash tests/soak/run-gate8b-soak.sh

# 1h smoke with 5-min flip cadence:
SOAK_HOURS=1 FLIP_INTERVAL_SEC=300 \
    bash tests/soak/run-gate8b-soak.sh

# Auto-destroy on exit:
CLEANUP=1 bash tests/soak/run-gate8b-soak.sh
```

## What gets sampled

`tests/soak/runs/gate8b-<UTC>/samples.csv`, one row per
`SAMPLE_INTERVAL` (default 60s):

```
ts_unix, elapsed_sec,
pe1_rss_mb, pe2_rss_mb,
pe1_df_role, pe2_df_role,
pe1_df_changes, pe2_df_changes,
pe1_bum_flags, pe2_bum_flags,    # df / nondf / mixed / unreachable
pe2_running,                      # 1 / 0 driven by harness
pe1_session_established, pe2_session_established  # current-session gauges
```

The current-gauge columns are an intentional schema boundary and sit directly
after `pe2_running`. At duration expiry the runner recovers PE2 if the final
flip left it down, then always appends exactly one terminal evidence row. A
failed recovery leaves that row in the receipt and makes the runner fail.

Plus per-PE daemon logs streamed to `pe1.log` / `pe2.log` and
flip events recorded in `flips.log` so post-mortem of any anomaly
correlates the harness action to whatever the daemon was doing.

## Live monitoring

```bash
tail -F tests/soak/runs/gate8b-<UTC>/soak.log     # harness progress
tail -F tests/soak/runs/gate8b-<UTC>/samples.csv  # CSV stream
tail -F tests/soak/runs/gate8b-<UTC>/pe1.log      # daemon log
tail -F tests/soak/runs/gate8b-<UTC>/flips.log    # flip events
```

## Analyze

```bash
python3 tests/soak/analyze-gate8b-soak.py \
    tests/soak/runs/gate8b-<UTC>/samples.csv \
    --output tests/soak/runs/gate8b-<UTC>/report.json
```

Gates: per-PE memory slope < 1.5 MB/h, peak RSS < 512 MB, DF
transition counters monotone (no daemon restart inside the
window), and the terminal row reports `pe2_running = 1` with both
current-session gauges equal to 1. Keep `run.json` beside `samples.csv`.
The analyzer requires at least one PE2 stop/start cycle and at least 90%
of the planned cycles. Each cycle takes two flip intervals.

## When to run Gate 8b soak

- **After any change to** `crates/evpn/src/df_election.rs`,
  `crates/evpn/src/origination_es.rs`, `src/evpn_segment.rs`,
  `src/evpn_dataplane.rs`, `crates/evpn-linux/src/bum_filter.rs`,
  `crates/evpn-linux/src/linux/bum_filter.rs`, or
  `crates/evpn-linux/src/reconcile.rs`.
- **As a regression check** before any release that touches the
  Gate 8b enforcement path. The `apply_bum_enforcement` default
  already flipped to `true` in v0.23.0 after the 2026-05-16 Gate 8b
  24 h MAC-churn soak and the 2026-05-19 M37 local-origination 24 h
  MAC-churn soak both passed; future runs of this soak are guarding
  the production default, not gating its initial flip.

---

# Gate 8b MAC-churn 24-Hour Soak

Sibling to the Gate 8b BUM-state soak above. Same 2-PE topology,
same DF flips, but with sustained bridge-FDB churn injected on top
so the soak exercises:

- kernel-learn / local-MAC observation → Type 2 origination
- ADR-0059 receive-side aliasing-ECMP (FDB nexthop groups)
- RFC 7432 §15.1 MAC mobility sequencing
- Gate 8b BUM-suppression while FDB programming is in flight
- the ADR-0059 drift-recovery counters under realistic timing

The base Gate 8b soak validated steady memory under DF-flip churn
only (no FDB churn). This variant was the alpha-checklist exit
condition for the production-default flip of `apply_bum_enforcement`
to `true` (`apply_aliasing_ecmp` already defaulted to `true` since
v0.20.0, ADR-0059 slice 3.5); it PASSED 2026-05-16 (postmortem
`docs/soaks/soak-gate8b-mac-churn-24h.md`) and the flip shipped in v0.23.0.
Future runs guard the production default rather than gate its
initial flip.

## Topology

Reuses `tests/soak/gate8b-soak.clab.yml` unchanged. Same PE
container names (`clab-gate8b-soak-pe1` / `pe2`), same shared ESI,
same VNI 100. The harness mutates the bridge FDB via
`docker exec <pe> bridge fdb add/del <mac> dev ce100a master static`
— direct kernel mutation so the daemon's local-MAC observation
pipeline is the path under test, not the gRPC route-inject path.

## Run

```bash
docker build --target dev -t rustbgpd:dev .
sudo containerlab deploy -t tests/soak/gate8b-soak.clab.yml

# Full 24h run (default):
bash tests/soak/run-gate8b-mac-churn-soak.sh

# 1h smoke with tighter churn:
SOAK_HOURS=1 CHURN_INTERVAL_SEC=2 CHURN_BATCH_SIZE=32 \
    bash tests/soak/run-gate8b-mac-churn-soak.sh

# 6-minute aggressive stress (~25 ops/sec, useful pre-1h):
SOAK_HOURS=0.1 CHURN_INTERVAL_SEC=2 CHURN_BATCH_SIZE=50 \
    bash tests/soak/run-gate8b-mac-churn-soak.sh

# Auto-destroy on exit:
CLEANUP=1 bash tests/soak/run-gate8b-mac-churn-soak.sh
```

## Churn pattern

A bounded rotating MAC pool. The harness picks one batch action
per tick (`CHURN_INTERVAL_SEC`, default 5s):

- **Add**: install `CHURN_BATCH_SIZE` new MACs on a PE via
  `bridge fdb add`. Daemon classifies them as local and originates
  Type 2.
- **Delete**: remove `CHURN_BATCH_SIZE` MACs from a PE via
  `bridge fdb del`. Daemon withdraws the Type 2.
- **Mobility**: pick MACs on one PE, delete from src and add on
  dst using the same MAC address. Triggers RFC 7432 §15.1 mobility
  sequencing on the peer PE while ADR-0059 FDB-NHG construction is
  also under sustained shared-ESI churn.

Pool size is bounded (`MAC_POOL_SIZE`, default 512). Per-PE
occupancy bracketed by `[POOL_MIN, POOL_MAX]` around
`MAC_POOL_SIZE / 2`; the harness forces grow/shrink when the
brackets are crossed so the soak doesn't drift into an empty or
saturated state.

DF flips continue concurrently. The flip mechanism is **process
restart** (`pkill -TERM rustbgpd` inside the container, then re-
launch via `start-rustbgpd-soak-gate8b.sh`), not container
restart. Container restart via `docker stop` / `docker start`
tears down the clab-managed `eth1` veth pair on both sides,
which destroys the 10.0.0.x point-to-point and makes post-flip
BGP re-establishment impossible — process restart preserves the
netns, the veth, the bridge, the VXLAN port, and the kernel FDB
rows. The harness's `verify_topology_link` helper asserts the
eth1 + 10.0.0.x address is present on both PEs **before AND
after every flip**, and fails loud with `exit 4` if it's gone
(also runs once at warmup as a fresh-deploy sanity check).
Set `KILL_MODE=kill` to send `SIGKILL` instead — a crash-style
flip useful for catching paths the orderly-drain path masks.

> ⚠️ **Do not regress to `docker stop` / `docker start` as the
> flip mechanism.** The clab veth lives in both containers' netns;
> destroying one side's netns destroys the veth on both sides, the
> clab `exec:` block does NOT re-run on `docker start`, and BGP
> can never re-establish on the same 10.0.0.x point-to-point. This
> showed up in the first 1h soak attempt as a daemon-side
> `idle → connect → SYN-SENT` wedge — actually a topology-lost
> false positive. The `verify_topology_link` post-flip guard is
> the regression tripwire for this exact failure mode.

## What gets sampled

`tests/soak/runs/gate8b-mac-churn-<UTC>/samples.csv`, one row per
`SAMPLE_INTERVAL` (default 60s):

```
ts_unix, elapsed_sec,
pe1_rss_mb, pe2_rss_mb,
pe1_df_role, pe2_df_role,
pe1_df_changes, pe2_df_changes,
pe1_bum_flags, pe2_bum_flags,
pe2_running,
pe1_session_established, pe2_session_established,   # current bgp_peer_session_established gauges
pe1_established_seen, pe2_established_seen,         # cumulative diagnostic only; cannot prove current recovery
pe1_pool_size, pe2_pool_size,                       # harness-tracked
pe1_fdb_total, pe2_fdb_total,                       # kernel `bridge fdb show | wc -l`
pe1_fdb_extern_learn, pe2_fdb_extern_learn,         # daemon-programmed remote rows
pe1_nh_count, pe2_nh_count,                         # `ip nexthop show | wc -l` — ADR-0059
pe1_local_origs, pe2_local_origs,                   # evpn_local_originations_total
pe1_local_orig_errors, pe2_local_orig_errors,
pe1_local_obs_drops, pe2_local_obs_drops,
pe1_dup_mac_moves, pe2_dup_mac_moves,               # RFC 7432 §15.1
pe1_drift_members_repaired, pe2_drift_members_repaired,
pe1_drift_groups_replaced, pe2_drift_groups_replaced,
pe1_drift_orphans_cleaned, pe2_drift_orphans_cleaned,
pe1_drift_disabled, pe2_drift_disabled,             # ADR-0059 drift counters
churn_adds_total, churn_dels_total, churn_moves_total
```

The two current-gauge columns immediately after `pe2_running` are a deliberate
schema boundary. Every row derives both current and cumulative session values
from the same single scrape per PE. At expiry this process-restart runner
recovers PE2, rechecks current establishment and topology preservation, and
appends exactly one terminal row; cumulative counters never substitute for the
current-state evidence.

Plus per-PE daemon logs (`pe1.log` / `pe2.log`), flip events
(`flips.log`), churn batches (`churn.log`), and live pool state
under `state/`.

## Live monitoring

```bash
tail -F tests/soak/runs/gate8b-mac-churn-<UTC>/soak.log
tail -F tests/soak/runs/gate8b-mac-churn-<UTC>/samples.csv
tail -F tests/soak/runs/gate8b-mac-churn-<UTC>/churn.log
tail -F tests/soak/runs/gate8b-mac-churn-<UTC>/flips.log
```

## Analyze

By default, `tests/soak/analyze-gate8b-soak.py`
covers the BUM-state gates that still apply (memory slope, peak
RSS, DF transition monotonicity). MAC-churn-specific gates
(`evpn_local_origination_errors_total == 0`, `extern_learn` count
stable around the pool target on the receiver, ADR-0059 drift
counters non-monotone but bounded) currently surface from manual
CSV inspection.

### Short shared-ESI MAC accounting proof

Use `MAC_CHURN_PROOF=1` and the analyzer's `--mac-churn-proof` for a fresh
MAC-only accounting/recovery receipt. This explicit mode requires at least
600 seconds of successful churn **after** warmup and session readiness.
It requires continuing add/delete/move activity, local originations and
remote FDB entries on both PEs, a deliberate PE2 process restart, recovered
terminal sessions, and successful owned-resource cleanup. It does not apply
the historical memory-slope gates: ten minutes is not long-term memory proof.

Before the shared-ESI run, perform a separate positive control with the same
image, VNI and route targets but different nonzero ESIs on the two PEs.
Add the same MAC to both CE ports, allowing the first announcement to reach
the second PE before its local learn:

```bash
docker exec "$CONTROL_PE1" bridge fdb add 02:aa:ff:00:00:01 dev ce100a master static
# Wait for its Type 2 route to be received by CONTROL_PE2.
# The received route installs a remote MASTER row keyed by MAC/VLAN.
# Remove that exact row before creating a genuinely local CE entry.
docker exec "$CONTROL_PE2" bridge fdb show dev vxlan100
docker exec "$CONTROL_PE2" bridge fdb del 02:aa:ff:00:00:01 dev vxlan100 master
docker exec "$CONTROL_PE2" bridge fdb add 02:aa:ff:00:00:01 dev ce100a master static
docker exec "$CONTROL_PE2" bridge fdb show dev ce100a
```

Require the second PE's exact MAC row to show `master br100` on `ce100a`
without `extern_learn`; an existing remote row or an unsuccessful add is
not a local-learn control. Retain the command exits, FDB snapshots, and
successful raw scrapes showing a nonzero
`evpn_duplicate_mac_moves_total` on the second PE. Destroy the control lab,
verify its resources are gone, and deploy fresh shared-ESI daemons. A zero
result without this separate instrumentation control is incomplete evidence.

Use a receipt-local copy of `gate8b-soak.clab.yml`: give it a unique
`gate8b-proof-*` lab name, set its `mgmt.network` to that same name with an
unused management subnet, pin both nodes to the validated image tag, and
verify its image ID before deployment and on both created containers.
Containerlab treats a bare `sha256:...` image ID as a repository name.
Resolve config/startup binds to absolute paths. Record the runtime source
commit and image provenance; a harness checkout revision alone does not
identify the image's source. Do not reuse another lab's containers or network.

```bash
sudo containerlab deploy -t "$RUN_TOPOLOGY"

MAC_CHURN_PROOF=1 LAB_NAME="$LAB_NAME" \
TOPOLOGY_OVERRIDE="$RUN_TOPOLOGY" RUN_DIR_OVERRIDE="$RUN_DIR" CLEANUP=1 \
SOAK_HOURS=0.166667 WARMUP_SEC=30 SAMPLE_INTERVAL=10 \
FLIP_INTERVAL_SEC=120 CHURN_INTERVAL_SEC=2 CHURN_BATCH_SIZE=16 \
MAC_POOL_SIZE=256 MOBILITY_FRACTION=25 \
bash tests/soak/run-gate8b-mac-churn-soak.sh

python3 tests/soak/analyze-gate8b-soak.py "$RUN_DIR/samples.csv" \
  --mac-churn-proof --output "$RUN_DIR/report.json"
```

The runner verifies container ownership before working, preserves actual
daemon logs before each restart and at exit, and records each scrape's HTTP
success separately from its raw body. The analyzer sums every label set in
all four duplicate MAC/IP counter families. A successful scrape with no lazy
series is reported as `present: false, series: 0, total: 0`; an unavailable or
malformed running-daemon scrape fails. PE2's deliberately stopped periods
remain explicitly unavailable. PE1's process epoch must remain constant;
PE2's may change only after a recorded stopped period.

Keep the topology, configs, raw scrapes, logs, CSV, active start/end times,
cleanup status and report together. Independently check that the named
containers/network are gone; if setup failed before the runner installed
its cleanup trap, destroy only that receipt's topology with
`sudo containerlab destroy -t "$RUN_TOPOLOGY" --name "$LAB_NAME" --cleanup`.
Preserve failed receipts. Default analyzer behavior and dated receipts are
unchanged. No neighbor events are driven here, so zero duplicate-IP counters
are idle controls, not proof of IP-churn handling or MAC/IP sequence adoption.

Offline checks:

```bash
bash -n tests/soak/run-gate8b-mac-churn-soak.sh
python3 -m unittest -v tests/soak/test_gate8b_recovery_contract.py
python3 -m unittest -v tests/soak/test_gate8b_mac_churn_contract.py
```

## When to run

- **As a regression guard** for the production defaults of
  `apply_bum_enforcement` (`true` since v0.23.0) and
  `apply_aliasing_ecmp` (`true` since v0.20.0, ADR-0059 slice 3.5);
  gating evidence for both: Gate 8b 24 h MAC-churn 2026-05-16 +
  M37 local-origination 24 h MAC-churn 2026-05-19. See
  `docs/how-to/evpn-alpha-soak.md`.
- **After any change to** the local-MAC origination / withdraw
  path (`crates/evpn-linux/src/reconcile.rs`,
  `src/evpn_originator/`,
  `src/evpn_dataplane.rs`) or the ADR-0059 receive-side aliasing
  / drift-recovery path (`crates/evpn-linux/src/diff.rs`,
  `crates/evpn-linux/src/linux/nexthop_raw/`).
- **Before tagging the first release that flips either default.**

## Smoke-before-soak

Soak-before-soak discipline: always run the short stress before
committing 24 hours of wall clock.

```bash
# 5-10 minute aggressive stress — catches obvious leaks, FDB-NHG
# construction failures, or daemon hangs under load.
SOAK_HOURS=0.1 CHURN_INTERVAL_SEC=2 CHURN_BATCH_SIZE=50 \
    bash tests/soak/run-gate8b-mac-churn-soak.sh

# 1h soak — catches non-obvious slow drift.
SOAK_HOURS=1 bash tests/soak/run-gate8b-mac-churn-soak.sh

# Only then kick the 24h.
bash tests/soak/run-gate8b-mac-churn-soak.sh
```

---

# Gate 9 slice 6 24-Hour Soak

Symmetric Interface-less IRB / Type 5 churn harness. The first
Gate 9 soak: validates the transactional `L3OwnedState` model and
the `RTNLGRP_IPV4_ROUTE` wake path under sustained tenant-prefix
churn against a stable FRR peer.

## Topology

`tests/soak/gate9-slice6-soak.clab.yml` deploys 2 PEs
(`clab-gate9-slice6-soak-pe1` / `pe2`) reusing M39's config +
scripts so the soak shape matches the smoke shape:

- PE1 = rustbgpd (`rustbgpd:dev`) at 10.0.0.1, vrf1/L3VNI 100,
  L3VXLAN enslaved directly to the VRF (Interface-less),
  operator-supplied Router MAC `02:00:00:00:01:01`.
- PE2 = FRR 10.3.1 at 10.0.0.2, vrf1/L3VNI 100, tenant
  `198.51.100.0/24` advertised steady-state via
  `advertise ipv4 unicast`.
- Direct iBGP L2VPN/EVPN session between the two PEs.

## Churn pattern

The driver cycles PE1's tenant `192.0.2.1/24` on `lo-vrf1`:

1. **At start**: tenant is UP (provisioned by the script before
   the daemon launches so slice 6a's first observation pass sees
   it).
2. **Every `CHURN_INTERVAL_SEC`** (default 30 s): flip — `ip addr
   del` when UP, `ip addr add` when DOWN. Each up→down transition
   exercises the slice 6a `RTM_DELROUTE` wake → slice 6b Type 5
   withdraw → FRR drops the route. Each down→up transition
   exercises the slice 6a `RTM_NEWROUTE` wake → slice 6b Type 5
   announce → FRR re-imports.

Default 30 s churn × 24 h = 2880 add/del transitions ≈ 1440 full
churn cycles. PE2's side stays steady — slice 6c's `L3OwnedState`
keeps PE2's `198.51.100.0/24` installed the whole soak, so
import-side drift would show up as installed_routes_count
oscillation rather than steady state.

## Run

```bash
docker build --target dev -t rustbgpd:dev .
sudo containerlab deploy -t tests/soak/gate9-slice6-soak.clab.yml

# Full 24h run (default):
bash tests/soak/run-gate9-slice6-soak.sh

# 1h smoke with tighter 15 s churn:
SOAK_HOURS=1 CHURN_INTERVAL_SEC=15 \
    bash tests/soak/run-gate9-slice6-soak.sh

# Auto-destroy on exit:
CLEANUP=1 bash tests/soak/run-gate9-slice6-soak.sh
```

## What gets sampled

`tests/soak/runs/gate9-slice6-<UTC>/samples.csv`, one row per
`SAMPLE_INTERVAL` (default 60 s):

```
ts_unix, elapsed_sec,
pe1_rss_mb, pe2_rss_mb,
pe1_installed_routes,      # gauge — should sit at 1 (PE2 steady)
pe1_observed_routes,       # gauge — oscillates 0/1 with churn
bgp_established,           # 1/0 from PE2's vtysh view
tenant_present,            # 1/0 — matches harness churn state
churn_cycles               # cumulative add→del→add cycle count
```

The originated-route count is currently surfaced via gRPC
(`IpVrfState.originated_routes_count`) rather than Prometheus, so
the CSV doesn't carry it. `pe1_observed_routes` is the upstream
input to slice 6b origination (the kernel route the observer kept
after the slice 6a classifier), so it tracks the churn cadence
one reconcile-pass behind the harness `ip addr add/del` and is a
sufficient proxy for "did the originator see something to act on".

Plus per-PE daemon logs streamed to `pe1.log` / `pe2.log` and
per-cycle events recorded in `churn.log`.

## Gates

- **Memory slope** (PE1, PE2) < 1 MB/h over the post-warmup
  window for runs scheduled for at least one hour. Shorter runs
  report both slopes as **not scored** (`"pass": null`): small
  startup changes can look large when extrapolated to an hour.
  The peak and functional gates still apply.
- **Peak RSS** < 400 MB. The M39 smoke baseline is ~14 MB, so the
  budget is generous; sustained growth toward the cap is the
  failure mode to catch.
- **`bgp_established == 1`** on every sample after warmup. Any
  session flap is a regression (the BGP/TCP stack isn't supposed
  to care about Type 5 churn).
- **`pe1_installed_routes == 1`** on every sample after warmup
  (PE2's steady advertisement should stay imported).
- **`tenant_present` ↔ `pe1_observed_routes`** must agree on
  every sample after the next-reconcile latency budget
  (origination follows observation directly; if observed lags
  the harness's `ip addr add/del` for more than a sample
  interval, the wake path or the observer has a regression).
- **`churn_cycles` strictly monotone** across the run. The driver
  never goes backwards; a non-monotone column means the script
  crashed and a restart resumed mid-run.

## When to run Gate 9 slice 6 soak

- **Before flipping any Gate 9 dataplane primitive default**
  (none today — but follows the same gate as Gate 8b).
- **After any change to** `crates/evpn/src/ip_vrf/`,
  `crates/evpn-linux/src/l3_diff.rs`,
  `crates/evpn-linux/src/linux/l3.rs`,
  `crates/evpn-linux/src/linux/routes.rs`,
  `crates/evpn-linux/src/linux/notify.rs` (route classifier),
  or the daemon's `evpn_l3_originator` task and the L3 intent projection in
  `src/evpn_dataplane.rs`.
- **Before tagging any release that touches the symmetric IRB
  packet path or the L3 owned-state model.**

---

# Intern-table / churn soak harnesses

| Harness | Proves | Topology / analyzer |
|---------|--------|---------------------|
| `run-soak-gr-restart-intern-gc.sh` | The attribute intern table does not grow across GR-restart → EoR → stale-clear cycles: `bgp_rib_attr_intern_global_size` slope `< 1.0`/hr | containerlab topology + post-hoc slope analyzer |
| `run-soak-inject-churn.sh` | Sustained gRPC AddPath/DeletePath churn holds RSS + intern-table size flat; `LEASE_MODE=1` adds owner-lease renewal, expiry and re-add cycles beside it | containerlab topology + post-hoc analyzer |

Each pairs a containerlab topology with a post-hoc analyzer and runs under the
shared host mutex (see the top-of-file bench-vs-soak section); consult each
script's header for the deploy step and its env vars.

---

# Hot-reload soak (reloads, transactions and undo)

`run-soak-hot-reload.sh` keeps one bare-host daemon for the whole window (no
containerlab) while SIGHUP reloads, `config apply`, confirm, abort, confirm
timeouts, rollbacks, dataset refreshes and refused edits run in random order.
After each round it compares every client with a fresh daemon on the saved
config. The clients are Python BGP sessions from
`tests/support/config_histories.py`, one kind for each way the daemon builds a
table.

```bash
# Choose one. The smoke exits 1: the last quarter is too short to measure growth.
SOAK_SECONDS=600 GAP_SEC=2 SAMPLE_INTERVAL=10 bash tests/soak/run-soak-hot-reload.sh   # smoke
bash tests/soak/run-soak-hot-reload.sh                                                 # 24 h
```

`SEED=<n>` deals the same operations again; their timing against the sessions
differs. The runner refuses a `RUN_DIR_OVERRIDE` that holds an older run.
`DRIVER_ARGS="--plant route"` or
`"--plant loss"` plants a fault; the run must then fail. The gates are scenario
2 of [the acceptance gates](../../docs/soaks/soak-acceptance-gates.md).

---

# Route-server flagship soak (reload + max-prefix + management-plane load)

`run-soak-rs-flagship.sh` drives the flagship shape — 1000 real eBGP
route-server-client sessions × 400 routes each — against a bare-host
daemon via the `bench/scale/reloadstall` engine (no containerlab), with
the engine's steady churn running throughout. Each reload also drives the
[shared live-table gates](../../docs/soaks/soak-acceptance-gates.md#shared-live-table-gates-scenarios-10-and-11):
dual-stack wire checks, competing paths, slow and stopped readers, refresh
and three abrupt returns. The two scheduled injections are:

- a real SIGHUP policy-file reload every `RELOAD_INTERVAL_SEC`
  (default 1800 s), each verified by the engine's generation-marker
  completion barriers and terminal daemon SIGHUP outcome;
- a max-prefix trip/timed-restart cycle every `TRIP_INTERVAL_SEC`
  (default 14 400 s) on the designated member (stub 0), with the
  runner asserting the daemon-side evidence chain per cycle:
  `bgp_max_prefix_exceeded_total` reaches exactly N → hold-down
  countdown visible in `rbgp neighbor -j` → re-Established within
  `max_prefix_restart_seconds` + 60 s → headroom sane.

The reload engine checks `bgp_sighup_reload_outcomes_total` and
`bgp_sighup_signals_coalesced_total` before recording completion or advancing
its A/B alternation. A rejected generation fails the current cycle explicitly,
even if receivers observed the candidate before the daemon restored the prior
generation. Its bounded metrics checks run at most once per second while a
reload is unsettled, in addition to the load below.

After the engine's convergence barrier and before the measured window, the
runner also starts an independent management-plane load process. It scrapes
`/metrics` every second and, every five seconds, runs the shipped `rbgp` over
the scenario's existing UDS for the full JSON neighbor inventory,
`policy stats --direction both`, and an exact RIB lookup. The lookup targets
stub 1's first route, derived from `SOAK_ROUTES_PER_PEER` with the engine's
base-prefix mapping (`20.1.144.0/24` at the 400-route flagship shape), so
stub 0's deliberate max-prefix trip cannot create a false load failure. Each
surface has its own monotonic schedule and a five-second timeout with no retry.
The `rbgp` schedules are phase-offset between `/metrics` ticks and from each
other, and a CLI record's duration is the child's spawn-to-exit time; see the
[acceptance gates](../../docs/soaks/soak-acceptance-gates.md) for why CLI read
times in earlier receipts read high.
The retained JSONL contains only timing, disposition, byte count, and SHA-256
fields—not the potentially large responses. A non-ok `rbgp` result also keeps
a `stderr_excerpt` (first 512 bytes of the CLI's stderr), so a client-side
failure stays attributable without daemon-side evidence. The load must outlive
the complete measured window. At natural completion the engine holds its sessions at the
existing final evidence barrier (`engine-finish/ready`). The runner ends the
measured window, SIGTERMs the load and waits for every in-flight probe and its
atomic summary before writing `engine-finish/ack`. Only then may the engine
send its final Administrative Shutdown notifications. The existing 15-second
engine evidence deadline and per-probe timeout remain in effect; an incomplete
drain fails the run.

`management_lifetime` requires the monotonic load/window/release ordering and
checks the load summary's `completed_unix` against the first received
Administrative Shutdown in the daemon log. Missing or reversed finish evidence
fails closed, including when all probe results report success. Every operation
still counts toward the management gates; teardown is no failure exemption.
Older archived verdicts retain their original analyzer revision and result.

A fifth schedule runs `rbgp doctor` every `MANAGEMENT_DOCTOR_INTERVAL_SEC`
(default 600 s). This one is an assertion, not load: `doctor` is the shipped
surface that reads the live daemon's own run context — descriptor limits,
state-directory writability and free space, listener reachability, crash
reports, authorization posture — and a soak that measures a misconfigured host
should say so at minute one rather than publish a degraded receipt as green.
It runs with an explicit `--output` so the support bundle is rewritten in place
(`doctor-bundle.tar.gz`) instead of leaving one timestamped tarball per
attempt, and the run keeps the last one. The driver validates each report. A
passing report is discarded like every other response; an attempt that exits
nonzero keeps its `--json` report, capped at 4 MiB, as `doctor-report-NNNN.json`
beside the JSONL. When that report is a red verdict (`doctor_check_failed`),
the record also names up to four red checks outside the `peer.` namespace.
Preserve these reports with the run artifacts; the bundle keeps only the last
attempt. A red check outside the `peer.` namespace fails the run, except the
availability miss described below. Per-peer
session and flap checks are deliberately excluded: the scenario tears the
designated member down on purpose, and the session-floor, flap-budget, and
trip-evidence gates measure peer health far more exactly than `doctor`'s
fleet-wide heuristics can.

`doctor` checks descriptor limits only for the verified process at the
connected Unix socket. TCP or unavailable local process identity leaves
that check unavailable. This does not replace host isolation: `preflight.sh`
refuses a live `rustbgpd`, and the host mutex coordinates cooperating workloads.

The analyzer splits non-ok management results into two classes. Correctness
(`management_failures`, `management_doctor`) is zero-tolerance: a wrong or
inconsistent answer, an invalid success, or any red `doctor` check other than
the availability case fails the run. Availability (`management_availability`)
covers transient misses only: a probe timeout, an `rbgp` exit reporting gRPC
UNAVAILABLE or DEADLINE_EXCEEDED, or a `doctor` report whose only red non-peer
check is `daemon.healthy` with its health RPC UNAVAILABLE or past its deadline.
These are judged like `/readyz`, with bars fixed before any replay:

- 2 consecutive misses of one operation fail (each `doctor` run, each 5 s CLI
  query and `/metrics` alike);
- a miss that does not overlap a reload window fails, as does one that cannot
  be placed on the wall clock. A reload window runs from `reload N issued` in
  `cycles.log` to the later of `reload N complete` and the daemon's SIGHUP
  settlement (`runtime config settlement settled`, kind `sighup`, in
  `rustbgpd.log`, before the next reload is issued), plus 10 s;
- more than 3 misses of one operation in the run fail (at most 3 per 24 h per
  operation).

Every miss, tolerated or not, is listed with its UTC timestamp, operation,
result and overlapped reload. `/readyz` breaches carry the same reload-window
annotation, because `/readyz` and the `doctor` health RPC share the
peer-manager probe; the readyz pass rule is unchanged.

```bash
# Full 24 h flagship run (defaults):
bash tests/soak/run-soak-rs-flagship.sh

# ~7-minute smoke: expect exit 1. The last quarter is too short for the slope gates.
SOAK_PEERS=16 SOAK_ROUTES_PER_PEER=50 SOAK_SECONDS=300 \
RELOAD_INTERVAL_SEC=60 TRIP_INTERVAL_SEC=120 \
TRIP_RESTART_SECONDS=20 WARMUP_SEC=30 SAMPLE_INTERVAL=10 \
bash tests/soak/run-soak-rs-flagship.sh
```

Set `SOAK_NEIGHBOR_CHURN=1` on either command to add two checks after each
reload. One extra dynamic IPv4 source announces a host route, drops TCP,
returns during graceful restart, refreshes the route and sends End-of-RIB,
then leaves. The engine requires one retained stale route, a successful
rejoin and release of the dynamic slot. The runner adds a local IPv4
FlowSpec drop rule through the controller socket, checks selection, deletes
it and checks that it is gone. This tests controller state, not forwarding.

The checks can overlap. `cycles.log` lists FlowSpec first because the runner
finishes it before reading the engine's neighbor markers. The whole FlowSpec
check has 5 s, reduced to half a second below `SAMPLE_INTERVAL` for intervals
of 5 s or less. The neighbor check has 60 s. `RELOAD_INTERVAL_SEC` is a pause
**after** the neighbor check, not a deadline for both checks. An interval
shorter than their combined budgets can extend the run beyond its nominal
duration. Both checks must finish before the next reload.

The session, flap and message totals
track the static fleet only. Neighbor reads must still include every static
member. The read, readiness and memory limits are unchanged. This mode
does not restart the daemon and is not a release requirement.

Smokes may lengthen the probe schedules with
`MANAGEMENT_METRICS_INTERVAL_SEC`, `MANAGEMENT_CLI_INTERVAL_SEC`, and
`MANAGEMENT_DOCTOR_INTERVAL_SEC`, or change the per-attempt
`MANAGEMENT_TIMEOUT_SEC`; the runner records the exact values
in `run.json` and the terminal summary, and the analyzer requires them to
match. The management-plane load itself is not optional.

`samples.csv` extracts ten scalars per sample; every family the daemon
exposes, including the RIB actor work and readiness-wait histograms that
diagnose reload stalls, is retained by `metrics-snapshots.txt.gz`. The
runner appends the full `/metrics` body it already scraped for the sample
every `METRICS_SNAPSHOT_EVERY` samples (default `10`, so every 5 minutes at
the default 30 s sample interval; `0` disables retention), each headed by a
`# snapshot <UTC> elapsed_sec=<n>` line; `zcat` reads the file as one
stream. A failed append is rolled back so it cannot corrupt later snapshots;
a member interrupted by a hard crash is not recovered. At the 1000-peer
shape one body is about 4.4 MiB raw and about 210 KiB gzipped, so a 24 h
run keeps 288 snapshots in roughly 60 MB. Both flagship runners share this
knob.

Requires host ports 1790 (BGP) and 9179 (metrics) free — the runner
refuses to start otherwise and never kills unknown processes — and
file-descriptor headroom (see below). Output
lands in `tests/soak/runs/soak-rs-flagship-<UTC>/` (`samples.csv`,
`cycles.log`, `reloadstall.log`, `rustbgpd.log`,
`management-plane-load.jsonl`, `management-plane-load.log`,
`doctor-bundle.tar.gz`, `doctor-report-NNNN.json` for each failing `doctor`
attempt, `metrics-snapshots.txt.gz`, `run.json`,
`verdict.json`, `runner.identity`, `cleanup.complete`); the analyzer is `analyze-soak-rs-flagship.py` and the
precommitted gates are scenario 10 in
`docs/soaks/soak-acceptance-gates.md`. Note the short scenario
directory under `/tmp` is required by the gRPC UDS `sun_path` cap; the
scenario is regenerated fresh per run and copied into the run dir.

The RS readiness gate requires HTTP 200 within 250 ms and fails on three
consecutive breaches, with a default 30-second sampling interval. Missing
observations also fail the gate. Isolated breaches remain reported findings,
but do not automatically block a release when all agreed acceptance gates pass.
This is soak acceptance hysteresis; `/readyz` itself reports each current
probe result using its unchanged shared 200 ms core-actor deadline. See
[readiness acceptance and Kubernetes probes](../../docs/soaks/soak-acceptance-gates.md#readiness-acceptance-and-kubernetes-probes)
for the observation rules and the different Kubernetes defaults and RR gate.

For readiness diagnosis, retain timestamped Prometheus series or snapshots
from the measured daemon through existing monitoring. `samples.csv` does not
include the RIB actor-work or readiness-wait histograms, and
`management-plane-load.jsonl` records probe timings and response hashes, not
Prometheus payloads. The runner overwrites `.metrics.prom` as scrape scratch;
it is not a complete history. Those files alone cannot establish the histogram
correlation described in the [operations guide](../../docs/reference/operations.md).

---

# Route-reflector flagship soak (reflection correctness under churn)

`run-soak-rr-flagship.sh` drives 1,000 iBGP sessions × 100 IPv4 routes
plus an IPv6 route. It runs the same live-table and recovery checks without
the RS reloads and trips. Two non-clients must not exchange routes. One
Add-Path client must retain the alternate when the winner leaves. After
the hold, all peers refresh under churn: expect 99,900 IPv4 base routes
per client and 99,800 per non-client. For either flagship, `SOAK_BIN_DIR`
selects a directory containing prebuilt `rustbgpd`, `rbgp` and `reloadstall`.

```bash
# Full 24 h flagship run (defaults):
bash tests/soak/run-soak-rr-flagship.sh

# ~6-minute smoke: expect exit 1. The last quarter is too short for the slope gates.
SOAK_PEERS=16 SOAK_ROUTES_PER_PEER=20 SOAK_SECONDS=300 \
WARMUP_SEC=30 SAMPLE_INTERVAL=10 \
bash tests/soak/run-soak-rr-flagship.sh
```

Requires host ports 1790 (BGP) and 9179 (metrics) free — the runner
refuses to start otherwise and never kills unknown processes — and
file-descriptor headroom (see below). Output
lands in `tests/soak/runs/soak-rr-flagship-<UTC>/` (`samples.csv`,
`cycles.log`, `reloadstall.log`, `rustbgpd.log`, `metrics-snapshots.txt.gz`,
`run.json`, `verdict.json`, `runner.identity`, `cleanup.complete`); the
analyzer is `analyze-soak-rr-flagship.py` and the
precommitted gates are scenario 11 in
`docs/soaks/soak-acceptance-gates.md`. The same short-`/tmp`-scenario
and fresh-per-run rules as the route-server flagship soak apply.

---

# EVPN route-reflector soak

`run-soak-evpn-rr.sh` keeps one daemon running while `evpn-rr-soak` checks
each client's table on the wire. Each round shifts the Type 2 and Type 5
windows, moves a MAC between two sources, changes RT interest and export
policy, and checks the undo after a confirm timeout. The driver also checks
Types 1, 3 and 4, VPNv4 alongside EVPN, both refresh modes, slow and paused
readers, and initial tables on return. Run at least three rounds for full,
partial and empty replays after both GR and LLGR. Two unicast peers measure
the time an unrelated update takes. No containers or dataplane are involved.

```bash
# 24 h default (150 clients x 200 Type 2 + 50 Type 5, 60 s epochs):
bash tests/soak/run-soak-evpn-rr.sh

# Ten-minute smoke at the same load: expect exit 1 (late window under one hour).
SOAK_SECONDS=600 WARMUP_SEC=30 SAMPLE_INTERVAL=10 \
MANAGEMENT_DOCTOR_INTERVAL_SEC=60 METRICS_SNAPSHOT_EVERY=3 \
bash tests/soak/run-soak-evpn-rr.sh
```

Set `SOAK_BIN_DIR` to an absolute directory containing `rustbgpd`, `rbgp`
and `evpn-rr-soak` to use prebuilt binaries. The runner records their hashes.
For a negative control set `PLANT` to `withdrawal`, `stale`, `mobility`,
`attribute`, `missing` or `early`. Each must exit nonzero. Keep the run
directory: `driver.log` identifies the first wrong checkpoint, and
`probe.jsonl` holds the individual waits.

A small shape needs a table large enough to fill the stopped reader's socket. With
12 clients use `SOAK_TYPE2=2000 SOAK_TYPE5=500 SOAK_SHIFT2=280 SOAK_SHIFT5=70`.

It needs ports 1790 and 9179 free and the same file-descriptor headroom as the
flagship soaks. Output lands in `tests/soak/runs/soak-evpn-rr-<UTC>/` with
`driver.log` in place of `reloadstall.log`. The analyzer is
`analyze-soak-evpn-rr.py`; it reuses the route-server flagship analyzer's
generic gates. The precommitted gates are scenario 12 in
`docs/soaks/soak-acceptance-gates.md`. Stop a run with
`bash tests/soak/flagship-lifecycle.sh stop <run-dir>`.

---

# File-descriptor headroom (both bare-host flagship soaks)

Both flagship runners launch the daemon from the invoking shell. The daemon
raises its soft `RLIMIT_NOFILE` to the inherited hard limit at startup, so the
hard limit is the effective ceiling. At the 1000-peer shape a hard limit near
1024 is exhausted by peer sockets alone: the sessions establish, but every
later `accept()` on the metrics listener fails with EMFILE. Nothing
client-side notices — the scrapes that do get served still return 200, sessions
stay up, `/readyz` stays green — so the whole gate battery passes while the run
measures a crippled daemon. The only evidence is in the daemon's own log.

`fd-headroom.sh` closes that. Both runners still raise the soft limit to
`SOAK_NOFILE_SOFT` (default 65536, the soft value the shipped container unit
and compose files pin) before any daemon starts, and abort with exit 2 if the
inherited hard limit will not allow it — a soak that cannot get descriptor
headroom must not run, and a hard limit below the target aborts before launch.
The runner's achieved soft limit is recorded as `nofile_soft` in `run.json`,
so the receipt states the configuration it launched with explicitly. On the
route-server flagship the periodic `rbgp doctor` assertion re-checks the same
condition against the live daemon for the whole window.

Raise a too-low hard limit at the login session (a `LimitNOFILE=` drop-in, or
`/etc/security/limits.d`) and re-run.
