# Soak Receipt — Route-server flagship (SIGHUP reload + max-prefix trip + management-plane load + neighbor churn) 24 h, 2026-12-22

**Status:** Complete — verdict: **PASS**, 23 / 23 gates on the on-host
`verdict.json`; 0 management correctness failures, 0 management availability
misses, 147 of 147 `rbgp doctor` runs `ok`, and 48 of 48 neighbor-churn
cycles complete.

**Run ID:** `tests/soak/runs/20261222T071318Z-rs-64029ebe4`
**Daemon version:** unreleased main commit
`64029ebe4bed5af21a87e65547cb536dc3365fe8` (not a tag); bare-host,
`rustbgpd`/`rbgp` `--release --locked`, `reloadstall` `--profile scale
--locked`, built at this SHA
**Scenario config hash:** `run.json` sha256
`bfe838234311894f8bb473c52dad24d5ae4a99503edaca729da21017d9bc058d`
**Executable identities:** `rustbgpd` sha256
`ad08bc6fb170bf841e15f57cca554ffaeee454aee1b0396b89410707bdc0d3f4`;
`rbgp` sha256 `bdcbf4ec0efb73de995f94ef9dfa8f71cc641b1d196a3b092abfcdfb6e36e3a2`;
`reloadstall` sha256 `f6d6d70fe4d9deae5f16d3349ce351b3361cdc201c6ceeecf0fd3f02ccd6a6cf`
**Analyzer and gate revision:** on-host `verdict.json` (sha256
`7884873b7d4f86a9ff021f2c9e6aea7652ad67e89c53452ae3a0b06b3a2dcc4d`) from
`tests/soak/analyze-soak-rs-flagship.py` at the run SHA (sha256
`d05db5d15599040a559b8d5a500888ea651726e7b855d61fb18c9302facc4982`) and
scenario 10 of `docs/soaks/soak-acceptance-gates.md` (sha256
`cf711120321bb8cfb56eb8eebcdddfa774f0e94aaca9197a9002e6ceacf71077`), unchanged
from the run SHA to this receipt's commit. Re-running the analyzer on the
copied run files exited 0 and produced a byte-identical verdict.
**Date:** runner start 2026-12-22T07:13:18Z; sampling 07:31:01Z → last sample
2026-12-23T07:55:18Z, soak complete 07:55:40Z (87,857 s = 24 h 24 m 17 s
measured window)

## Release relationship and shape

The 24-hour run covers untagged main commit `64029ebe4`, one commit on the way
to the next release and not a release tag. The dedicated soak-host shape is
the same 8 vCPU / 15 GiB virtualized host used for the
[2026-12-20 run](soak-rs-flagship-24h-2026-12-20.md).

The workload matches the 2026-12-20 run: 1000 eBGP route-server clients ×
400 IPv4 routes (400,000 total) under `reloadstall` churn, 48 SIGHUP reloads
every 1800 s, 6 max-prefix trips every 14400 s on `127.1.0.1` with
`max_prefixes=450`, and management-plane load (1 s `/metrics`, 5 s CLI reads,
600 s `doctor`, 5 s timeout). This run additionally sets
`neighbor_churn: true`: after each reload, a controller adds, reads and
deletes one FlowSpec rule, and one dynamic Graceful Restart neighbor joins,
restarts, rejoins and leaves. The `.rpol` policy files differ from the
2026-12-20 run by the reject-only `probe-none` policy; `config.toml` adds the
churn peer group, dynamic neighbor and that policy, and also differs in its
temporary runtime directory. The runner does not exercise Add-Path, RPKI, BFD
or VPN FlowSpec, so those surfaces are not covered here.

| Injection | Planned | Executed | Notes |
|-----------|---------|----------|-------|
| SIGHUP reload | 48 | 48 | All barrier-verified complete, 7–14 s issue to completion |
| Neighbor churn (FlowSpec + dynamic GR neighbor) | 48 | 48 | Every cycle complete with all nine ordered churn lines, 1–4 s after reload completion |
| Max-prefix trip → timed restart | 6 | 6 | Full evidence chain each cycle; 0 defects; hold-down 118,777–119,412 ms of 120,000; post-recovery `usage=400 limit=450 headroom=50` |
| Management operations | 140,748 scheduled | 140,717 completed, all `ok` | metrics 87,845 of 87,876 (31 missed slots); neighbor, policy_stats and rib_prefix 17,575 each; doctor 147 of 147 |

## Gates — measured vs precommitted

| Gate | Precommitted bound | Measured | Result |
|------|--------------------|----------|--------|
| `session_floor` | `established == 1000` post-warmup; `999` only in a declared trip window | 0 violations; `999` on 24 samples, all in declared trip windows | **PASS** |
| `reload_accounting` | issued == complete; complete ≥ 0.9 × planned | 48 == 48 == 48 | **PASS** |
| `neighbor_churn` | every planned reload has one complete ordered churn cycle | 48 / 48, no missing, extra or out-of-order lines | **PASS** |
| `trip_accounting` | executed == planned; full evidence chain | 6 == 6; 0 defects | **PASS** |
| `exceeded_exact` | exceeded counter == executed trips | 6 == 6 | **PASS** |
| `flap_budget` | flap delta == executed trips | 6 == 6 | **PASS** |
| `rss_peak_mb` | < 3072 MiB | 684.9 MiB | **PASS** |
| `rss_late_slope_per_hour` | < 10 MiB/h, final 25 % (evaluated only when ≥ 1 h) | −0.50 MiB/h | **PASS** |
| `intern_late_slope_per_hour` | < 100 entries/h, same window | −0.0034 entries/h | **PASS** |
| `msgs_sent_monotone` | never decreases | 0 breaks; final 5,461,786,994 | **PASS** |
| `readyz` | < 3 consecutive misses of HTTP 200 within 250 ms; no scrape failure or gap | 0 bad samples, 0 status failures, 0 latency failures, longest consecutive 0, 0 scrape failures, 0 gaps | **PASS** |
| `outbound_registration_wait` | max sampled oldest wait ≤ 300 s | 0 s | **PASS** |
| `management_evidence` | summary matches records and `run.json` | 0 errors, 0 mismatches | **PASS** |
| `management_lifetime` | load brackets the window; ends before first Administrative Shutdown | held | **PASS** |
| `management_operations` | all five present | all present | **PASS** |
| `management_completion` | each ≥ 90 % of scheduled | metrics 0.99965; others 1.0 | **PASS** |
| `management_cadence` | misses only in reload windows, ≤ 2 per window | metrics 31, one in each of 31 reload windows; others 0 | **PASS** |
| `management_failures` (correctness) | zero non-`ok` other than availability misses; zero invalid `ok` | 0 | **PASS** |
| `management_availability` | isolated misses only inside a reload window; < 2 consecutive; ≤ 3 per operation | 0 misses, 0 violations | **PASS** |
| `management_doctor` | every `doctor` attempt `ok`, except an availability miss | 147 attempts, 0 failures, 0 availability misses | **PASS** |
| `daemon_log` | complete and well-formed; any `ERROR` fails | 80,419 records, 0 `ERROR`, 0 defects | **PASS** |
| `min_samples` | ≥ 2592 | 2928 | **PASS** |
| `no_abort` | zero `ABORT:` lines | 0 | **PASS** |

23 / 23 gates pass on the on-host verdict and on the reanalysis. Analyzer
verdict: `pass`.

## Analysis notes

- RSS: first sample 476.6 MiB, post-warmup minimum 502.3 MiB, last 542.7 MiB.
  Peak 684.9 MiB occurred at elapsed 71,204 s (2026-12-23T03:17:46Z), outside
  every reload window, and fell to 536.9 MiB on the next sample; the cause is
  not established. The late-window slope is −0.50 MiB/h and the intern-table
  slope is −0.0034 entries/h (intern table 999–1001 entries, final 1000). The
  684.9 MiB peak is well below the 3072 MiB ceiling.
- Readiness: `/readyz` was HTTP 200 on every one of the 2,928 samples; the
  maximum sampled latency was 44.6 ms against the 250 ms limit. There were
  no status failures, scrape failures or observation gaps, and the longest
  consecutive miss streak was 0 against the 3-sample limit. The sample
  interval was scheduled at 30 s (47 intervals took 31 s).
- Management operations: all 140,717 completed operations were `ok` and all
  147 `doctor` runs passed with no availability miss. The 31 missed schedule
  slots were all `/metrics` slots, one in each of 31 reload windows, within
  the precommitted cadence bound; there were no missed slots outside reload
  windows and no management correctness failures.
- Neighbor churn: all 48 cycles completed in order after their reloads (432
  churn lines, nine per cycle). Each cycle created, selected and deleted its
  FlowSpec rule and admitted, retained across Graceful Restart, rejoined and
  removed its dynamic neighbor.
- Daemon log: 80,419 records, 0 `ERROR`, 0 log defects. There were 255 `WARN`
  records: 147 unknown-peer inbound drops (one per `rbgp doctor` run, whose
  BGP listener reachability probe connects from `127.0.0.1`), 96 gRPC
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
  sample (0 monotonicity breaks), ending at 5,461,786,994. Outbound
  registration wait was 0 s on every sample.

## Scope

IPv4-only route-server shape on the dedicated 8 vCPU / 15 GiB virtualized
soak host with 1,000 sessions and neighbor churn on; durations and RSS are
diagnostic, not performance claims or cross-host comparisons. Neighbor churn
is one dynamic Graceful Restart neighbor and one FlowSpec rule per reload,
not continuous dynamic churn. The run covers commit `64029ebe4` only; it is
not a release tag, and it does not exercise Add-Path, RPKI, BFD or VPN
FlowSpec.

## Artifacts

Repo-archived in `docs/artifacts/soak/soak-rs-flagship-20261222T071318Z/`:
`samples.csv`, `cycles.log`, `run.json`, `verdict.json` (on-host, run-SHA
analyzer), `binaries.sha256`, `reloadstall.log`, and `scenario/` (config and
policy files). Checkout paths in `binaries.sha256` are normalized to
`<repo>`; other files are byte-for-byte.

Retained only off-repo with the run directory (not copied to git): the
daemon log, management-plane-load JSONL, metrics snapshots, doctor bundle,
and runner/build/generator logs. The analyzer re-run used the retained daemon
log and management-plane-load JSONL from a temporary copy outside the repo;
the small repo subset alone cannot recompute the verdict.
