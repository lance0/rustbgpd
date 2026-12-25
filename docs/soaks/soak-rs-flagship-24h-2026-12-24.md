# Soak Receipt — Route-server flagship (SIGHUP reload + max-prefix trip + management-plane load + neighbor churn) 24 h, 2026-12-24

**Status:** Complete — verdict: **PASS**, 23 / 23 gates on the on-host
`verdict.json`; 0 management correctness failures, 0 management availability
misses, 147 of 147 `rbgp doctor` runs `ok`, and 48 of 48 neighbor-churn
cycles complete.

**This is not a run of v0.90.0.** It covers commit `4cb465b36`, three commits
before the v0.90.0 tag. One of the three, a small routing fix, changes what
the daemon does. See [Release relationship](#release-relationship).

**Run ID:** `tests/soak/runs/20261224T092737Z-rs-4cb465b36`
**Daemon version:** unreleased main commit
`4cb465b36e04cbd69829acf6205379f45a949c89` (not a tag; the daemon reports
0.89.1); bare-host,
`rustbgpd`/`rbgp` `--release --locked`, `reloadstall` `--profile scale
--locked`, built at this SHA
**Scenario config hash:** `run.json` sha256
`52c6aad9607519812ff43a63db485a1f3d1c3f804146abf8119b3c0a9984b9b9`
**Executable identities:** `rustbgpd` sha256
`c58bf65622cbe45d556d3c8ba2375f34cbd5788e79cd85848b307c433be61e6a`;
`rbgp` sha256 `1849b03ad1b509604abf8f8acf45564199af8f8259b0bfcefd0686152f14c82b`;
`reloadstall` sha256 `389ff8ae992816a41d440220377f8eb993d22b4083d356c5882f225adb705214`
**Analyzer and gate revision:** on-host `verdict.json` (sha256
`6d35e60cc34b9c1c0bd69cba1097aef4cc99b38ed42bf99d611f79f383a36801`) from
`tests/soak/analyze-soak-rs-flagship.py` at the run SHA (sha256
`d05db5d15599040a559b8d5a500888ea651726e7b855d61fb18c9302facc4982`) and
scenario 10 of `docs/soaks/soak-acceptance-gates.md` (sha256
`cf711120321bb8cfb56eb8eebcdddfa774f0e94aaca9197a9002e6ceacf71077`), unchanged
from the run SHA to this receipt's commit. Re-running the analyzer on the
copied run files exited 0 and produced a byte-identical verdict.
**Date:** runner start 2026-12-24T09:27:37Z; sampling 09:52:35Z → last sample
2026-12-25T10:15:02Z, soak complete 10:15:28Z (87,748 s = 24 h 22 m 28 s
measured window)

## Release relationship

The run covers untagged main commit `4cb465b36`. The v0.90.0 tag
(`a23d9d95d`) contains that commit and three more:

| Commit | Change | Effect on the daemon |
|--------|--------|----------------------|
| `48bbb70bb` (#5026) | Wording of release-note fragments | None |
| `539c8268b` (#5033) | Fix in `held_policy.rs` and `policy_transition.rs`: a client whose record of sent routes is still in use after a restart hold changes its export policy by itself, not together with others | Yes; v0.90.0 makes this check when a reload moves clients together |
| `a23d9d95d` (#5037) | Release preparation: versions, changelog, documentation, tests, and small rewrites in three source files (`rtr_client.rs`, `export.rs`, `peer_manager/policy.rs`) | None intended; no third-party dependency version changes |

- **Covered:** the code that v0.90.0 shares with `4cb465b36`, in the
  workload below.
- **Not covered:** the #5033 fix, the source rewrites in #5037, and the
  published v0.90.0 binaries and image. The run never restarts the daemon, so
  it also has no planned restart, which is the case that #5033 fixes.

The analyzer, the runner script and the acceptance gates are the same at
`4cb465b36` and at the tag.

## Shape

The dedicated soak-host shape is the same 8 vCPU / 15 GiB virtualized host
used for the [2026-12-22 run](soak-rs-flagship-24h-2026-12-22.md), and the
workload matches that run: 1000 eBGP route-server clients ×
400 IPv4 routes (400,000 total) under `reloadstall` churn, 48 SIGHUP reloads
every 1800 s, 6 max-prefix trips every 14400 s on `127.1.0.1` with
`max_prefixes=450`, and management-plane load (1 s `/metrics`, 5 s CLI reads,
600 s `doctor`, 5 s timeout). `neighbor_churn: true` is set again: after each
reload, a controller adds, reads and deletes one FlowSpec rule, and one
dynamic Graceful Restart neighbor joins, restarts, rejoins and leaves. The
`.rpol` policy files are byte-identical to that run's; `config.toml` differs
only in its temporary runtime directory. The runner does not exercise
Add-Path, RPKI, BFD or VPN FlowSpec, so those surfaces are not covered here.

| Injection | Planned | Executed | Notes |
|-----------|---------|----------|-------|
| SIGHUP reload | 48 | 48 | All barrier-verified complete, 6–9 s issue to completion |
| Neighbor churn (FlowSpec + dynamic GR neighbor) | 48 | 48 | Every cycle complete with all nine ordered churn lines, 1–3 s after reload completion |
| Max-prefix trip → timed restart | 6 | 6 | Full evidence chain each cycle; 0 defects; 118,792–119,475 ms of the 120,000 ms hold-down left when it was read, and the session back 120.125–120.143 s after the trip; post-recovery `usage=400 limit=450 headroom=50` |
| Management operations | 140,577 scheduled | 140,539 completed, all `ok` | metrics 87,730 of 87,768 (38 missed slots); neighbor, policy_stats and rib_prefix 17,554 each; doctor 147 of 147 |

## Gates — measured vs precommitted

| Gate | Precommitted bound | Measured | Result |
|------|--------------------|----------|--------|
| `session_floor` | `established == 1000` post-warmup; `999` only in a declared trip window | 0 violations; `999` on 24 samples, all in declared trip windows | **PASS** |
| `reload_accounting` | issued == complete; complete ≥ 0.9 × planned | 48 == 48 == 48 | **PASS** |
| `neighbor_churn` | every planned reload has one complete ordered churn cycle | 48 / 48, no missing, extra or out-of-order lines | **PASS** |
| `trip_accounting` | executed == planned; full evidence chain | 6 == 6; 0 defects | **PASS** |
| `exceeded_exact` | exceeded counter == executed trips | 6 == 6 | **PASS** |
| `flap_budget` | flap delta == executed trips | 6 == 6 | **PASS** |
| `rss_peak_mb` | < 3072 MiB | 693.4 MiB | **PASS** |
| `rss_late_slope_per_hour` | < 10 MiB/h, final 25 % (evaluated only when ≥ 1 h) | +2.18 MiB/h | **PASS** |
| `intern_late_slope_per_hour` | < 100 entries/h, same window | −0.0034 entries/h | **PASS** |
| `msgs_sent_monotone` | never decreases | 0 breaks; final 5,620,918,374 | **PASS** |
| `readyz` | < 3 consecutive misses of HTTP 200 within 250 ms; no scrape failure or gap | 0 bad samples, 0 status failures, 0 latency failures, longest consecutive 0, 0 scrape failures, 0 gaps | **PASS** |
| `outbound_registration_wait` | max sampled oldest wait ≤ 300 s | 0 s | **PASS** |
| `management_evidence` | summary matches records and `run.json` | 0 errors, 0 mismatches | **PASS** |
| `management_lifetime` | load brackets the window; ends before first Administrative Shutdown | held | **PASS** |
| `management_operations` | all five present | all present | **PASS** |
| `management_completion` | each ≥ 90 % of scheduled | metrics 0.99957; others 1.0 | **PASS** |
| `management_cadence` | misses only in reload windows, ≤ 2 per window | metrics 38, one in each of 38 reload windows; others 0 | **PASS** |
| `management_failures` (correctness) | zero non-`ok` other than availability misses; zero invalid `ok` | 0 | **PASS** |
| `management_availability` | isolated misses only inside a reload window; < 2 consecutive; ≤ 3 per operation | 0 misses, 0 violations | **PASS** |
| `management_doctor` | every `doctor` attempt `ok`, except an availability miss | 147 attempts, 0 failures, 0 availability misses | **PASS** |
| `daemon_log` | complete and well-formed; any `ERROR` fails | 82,141 records, 0 `ERROR`, 0 defects | **PASS** |
| `min_samples` | ≥ 2592 | 2925 | **PASS** |
| `no_abort` | zero `ABORT:` lines | 0 | **PASS** |

23 / 23 gates pass on the on-host verdict and on the reanalysis. Analyzer
verdict: `pass`.

## Compared with the 2026-12-22 run

Same host shape, workload and gates; one run on each commit, so small
differences are observations and not a measured change.

| Signal | 2026-12-22 (`64029ebe4`) | 2026-12-24 (`4cb465b36`) |
|--------|--------------------------|--------------------------|
| Peak RSS | 684.9 MiB | 693.4 MiB |
| RSS after warmup, median / 95th percentile | 577.5 / 602.2 MiB | 583.2 / 604.6 MiB |
| Late-window RSS slope | −0.50 MiB/h | +2.18 MiB/h |
| `/readyz` misses / maximum latency | 0 / 44.6 ms | 0 / 34.3 ms |
| Reload, issue to completion | 7–14 s | 6–9 s |
| Reload until the last client has the new routes, median / worst | 6.72 / 11.23 s | 5.96 / 6.50 s |
| Longest gap between updates at a client in one reload, median / worst | 449 / 5,660 ms | 373 / 3,316 ms |
| Same gap, 95th percentile of clients, worst reload | 1,846 ms | 2,282 ms |
| Missed 1 s `/metrics` slots | 31 | 38 |

- **Worse, slightly:** memory. The peak is 8.5 MiB higher and the median
  5.7 MiB higher, and the late-window slope is positive, at 2.18 MiB/h
  against a limit of 10. One 24-hour run does not show whether that growth
  would go on. There are 7 more missed `/metrics` slots, still at most one per
  reload window. The highest 95th-percentile gap between updates is also
  longer, although the longest single gap is shorter.
- **Better:** reloads finish sooner, and the slowest one by a wide margin.
- **Same:** readiness has no miss in either run.

## Analysis notes

- RSS: first sample 513.3 MiB, post-warmup minimum 521.9 MiB, last 572.4 MiB.
  Peak 693.4 MiB occurred at elapsed 56,513 s (2026-12-25T01:34:28Z), during
  reload 32 (01:34:22Z to 01:34:31Z), and fell to 575.9 MiB on the next
  sample. The late-window slope is +2.18 MiB/h and the intern-table slope is
  −0.0034 entries/h (intern table 999–1001 entries, final 1000). The
  693.4 MiB peak is well below the 3072 MiB ceiling.
- Readiness: `/readyz` was HTTP 200 on every one of the 2,925 samples; the
  maximum sampled latency was 34.3 ms against the 250 ms limit. There were
  no status failures, scrape failures or observation gaps, and the longest
  consecutive miss streak was 0 against the 3-sample limit. The sample
  interval was scheduled at 30 s; timestamps, in whole seconds, are 28 to 32 s
  apart.
- Management operations: all 140,539 completed operations were `ok` and all
  147 `doctor` runs passed with no availability miss. The 38 missed schedule
  slots were all `/metrics` slots, one in each of 38 reload windows, within
  the precommitted cadence bound; there were no missed slots outside reload
  windows and no management correctness failures.
- Neighbor churn: all 48 cycles completed in order after their reloads (432
  churn lines, nine per cycle). Each cycle created, selected and deleted its
  FlowSpec rule and admitted, retained across Graceful Restart, rejoined and
  removed its dynamic neighbor.
- Daemon log: 82,141 records, 0 `ERROR`, 0 log defects. There were 255 `WARN`
  records: 147 unknown-peer inbound drops (one per `rbgp doctor` run, whose
  BGP listener reachability probe connects from `127.0.0.1` or `::1`), 96 gRPC
  authorization audit decisions (FlowSpec `AddFlowSpec` and `DeleteFlowSpec`,
  two per neighbor-churn cycle), 6 `max prefix exceeded` (one per trip; count
  464 against max 450 on the designated member), and 6 `TCP connect failed`
  (one per trip's timed restart, connection refused before the member's
  listener accepted the new connection).
- Flaps: `flaps_total` rose from 0 to 6, one per deliberate max-prefix
  teardown; reloads and neighbor churn added zero flaps. Session count was
  999 on 24 samples, all inside the six trip windows, and 1000 on every other
  sample. `max_prefix_exceeded_total` rose from 0 to 6.
- Counters: `msgs_sent_total` strictly increased between every adjacent
  sample (0 monotonicity breaks), ending at 5,620,918,374. Outbound
  registration wait was 0 s on every sample.

## Scope

IPv4-only route-server shape on the dedicated 8 vCPU / 15 GiB virtualized
soak host with 1,000 sessions and neighbor churn on; durations and RSS are
diagnostic, not performance claims or cross-host comparisons. Neighbor churn
is one dynamic Graceful Restart neighbor and one FlowSpec rule per reload,
not continuous dynamic churn. The run covers commit `4cb465b36` only and no
release tag. It does not restart the daemon, and it does not exercise
Add-Path, RPKI, BFD or VPN FlowSpec.

## Artifacts

Repo-archived in `docs/artifacts/soak/soak-rs-flagship-20261224T092737Z/`:
`samples.csv`, `cycles.log`, `run.json`, `verdict.json` (on-host, run-SHA
analyzer), `binaries.sha256`, `reloadstall.log`, and `scenario/` (config and
policy files). Checkout paths in `binaries.sha256` are normalized to
`<repo>`; other files are byte-for-byte.

Retained only off-repo with the run directory (not copied to git): the
daemon log, management-plane-load JSONL, metrics snapshots, doctor bundle,
and runner/build/generator logs. The analyzer re-run used the retained daemon
log and management-plane-load JSONL from a temporary copy outside the repo;
the small repo subset alone cannot recompute the verdict.
