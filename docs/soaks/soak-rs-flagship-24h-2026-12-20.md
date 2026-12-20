# Soak Receipt — Route-server flagship (SIGHUP reload + max-prefix trip + management-plane load) 24 h, 2026-12-20

**Status:** Complete — verdict: **PASS**, 22 / 22 gates on the on-host
`verdict.json`; 0 management correctness failures, 0 management availability
misses, and 147 of 147 `rbgp doctor` runs `ok`.

**Run ID:** `tests/soak/runs/soak-rs-flagship-20261219T064250Z`
**Daemon version:** unreleased main commit
`aa38905a8d6fed16646a7f2c27a20eee6a75674f` (not a tag); bare-host,
`rustbgpd`/`rbgp` `--release --locked`, `reloadstall` `--profile scale
--locked`, built at this SHA
**Scenario config hash:** `run.json` sha256
`d2a17968dc2ae9ef80fe11d644657e588503c8b9db41f7f09ad7853f883fa8ea`
**Executable identities:** `rustbgpd` sha256
`6ffe86bc58f9363b745ba0cff1930efb48c1474737e410947fc1d84d54df7c65`;
`rbgp` sha256 `22c1539b8e1f0cfe84caf58c481f0edd90c967832b360f9cae3095c45b800985`;
`reloadstall` sha256 `c3665b91c06790b69853bf146698fac3d767ffda2579b1d6ba50d862311e7605`
**Analyzer and gate revision:** on-host `verdict.json` (sha256
`ab52f2b2e0657b4a1d90f31dca7ba1605e864822a7d4510725b51000420d0632`) from
`tests/soak/analyze-soak-rs-flagship.py` at the run SHA (sha256
`aa04ad40d2a3d1b1abcbc3ce4b33d7e0ba18a7c1fbd024d422515819492a3147`, the same
file as the [2026-11-08 run](soak-rs-flagship-24h-2026-11-08.md)) and scenario
10 of `docs/soaks/soak-acceptance-gates.md`, both unchanged from the run SHA
to v0.88.0
**Date:** runner start 2026-12-19T06:42:50Z; sampling 06:43:02Z → last sample
2026-12-20T07:05:25Z, soak complete 07:05:34Z (87,748 s = 24 h 22 m 28 s
measured window)

## Release relationship and shape

The 24-hour run covers untagged main commit `aa38905a8`, between the v0.87.0
and v0.88.0 release tags; v0.88.0 was tagged on 2026-12-20 at `f9bff90b9`,
after this run ended. **It covers `aa38905a8` only, not the v0.88.0 release build.**
The dedicated soak-host shape is the same 8 vCPU / 15 GiB virtualized host
used for the [2026-11-08 run](soak-rs-flagship-24h-2026-11-08.md); the
archived run files do not record host shape.

The workload matches the 2026-11-08 run: 1000 eBGP route-server clients ×
400 IPv4 routes (400,000 total) under `reloadstall` churn, 48 SIGHUP reloads
every 1800 s, 6 max-prefix trips every 14400 s on `127.1.0.1` with
`max_prefixes=450`, and management-plane load (1 s `/metrics`, 5 s CLI reads,
600 s `doctor`, 5 s timeout). The `.rpol` policy files are byte-identical to
the 2026-11-08 run, and `config.toml` differs only in its temporary runtime
directory. The runner does not exercise Add-Path, RPKI, BFD or VPN FlowSpec,
so those release surfaces are not covered here.

| Injection | Planned | Executed | Notes |
|-----------|---------|----------|-------|
| SIGHUP reload | 48 | 48 | All barrier-verified complete |
| Max-prefix trip → timed restart | 6 | 6 | Full evidence chain each cycle; 0 defects |
| Management operations | 140,546 scheduled | 140,511 completed, all `ok` | metrics 87,714 of 87,749 (35 missed slots); neighbor, policy_stats and rib_prefix 17,550 each; doctor 147 of 147 |

The table below reports the 24-hour run and the [one-hour release-build
run](#one-hour-release-build-run) against the same precommitted bounds. The
one-hour result is recorded in the same columns for comparison; it is not a
24-hour equivalence claim.

## Gates — measured vs precommitted

| Gate | Precommitted bound | 24 h measured | 24 h | 1 h measured | 1 h |
|------|--------------------|---------------|------|--------------|-----|
| `session_floor` | `established == 1000` post-warmup; `999` only in a declared trip window | 0 violations / 2924; `999` on 24 samples | **PASS** | 0 violations / 136; `999` on 8 samples | **PASS** |
| `reload_accounting` | issued == complete; complete ≥ 0.9 × planned | 48 == 48 == 48 | **PASS** | 6 == 6 == 6 | **PASS** |
| `trip_accounting` | executed == planned; full evidence chain | 6 == 6; 0 defects | **PASS** | 2 == 2; 0 defects | **PASS** |
| `exceeded_exact` | exceeded counter == executed trips | 6 == 6 | **PASS** | 2 == 2 | **PASS** |
| `flap_budget` | flap delta == executed trips | 6 == 6 | **PASS** | 2 == 2 | **PASS** |
| `rss_peak_mb` | < 3072 MiB | 680.0 MiB | **PASS** | 638.9 MiB | **PASS** |
| `rss_late_slope_per_hour` | < 10 MiB/h, final 25 % (evaluated only when ≥ 1 h) | −2.22 MiB/h | **PASS** | not evaluated (992 s late window < 3600 s) | **PASS** |
| `intern_late_slope_per_hour` | < 100 entries/h, same window | −0.0034 entries/h | **PASS** | not evaluated (same 992 s window) | **PASS** |
| `msgs_sent_monotone` | never decreases | 0 breaks; final 5,471,290,453 | **PASS** | 0 breaks; final 259,213,850 | **PASS** |
| `readyz` | < 3 consecutive misses of HTTP 200 within 250 ms; no scrape failure or gap | 0 bad samples, 0 scrape failures, 0 gaps | **PASS** | 0 bad samples, 0 scrape failures, 0 gaps | **PASS** |
| `outbound_registration_wait` | max sampled oldest wait ≤ 300 s | 0 s | **PASS** | 0 s | **PASS** |
| `management_evidence` | summary matches records and `run.json` | 0 errors, 0 mismatches | **PASS** | 0 errors, 0 mismatches | **PASS** |
| `management_lifetime` | load brackets the window; ends before first Administrative Shutdown | held | **PASS** | held | **PASS** |
| `management_operations` | all five present | all present | **PASS** | all present | **PASS** |
| `management_completion` | each ≥ 90 % of scheduled | metrics 0.99960; others 1.0 | **PASS** | metrics 0.99877; others 1.0 | **PASS** |
| `management_cadence` | misses only in reload windows, ≤ 2 per window | metrics 35, one in each of 35 reload windows; others 0 | **PASS** | metrics 5, one in each of reloads 1–5; others 0 | **PASS** |
| `management_failures` (correctness) | zero non-`ok` other than availability misses; zero invalid `ok` | 0 | **PASS** | 0 | **PASS** |
| `management_availability` | isolated misses only inside a reload window; < 2 consecutive; ≤ 3 per operation | 0 misses, 0 violations | **PASS** | 0 misses, 0 violations | **PASS** |
| `management_doctor` | every `doctor` attempt `ok`, except an availability miss | 147 attempts, 0 failures, 0 availability misses | **PASS** | 7 attempts, 0 failures, 0 availability misses | **PASS** |
| `daemon_log` | complete and well-formed; any `ERROR` fails | 78,428 records, 0 `ERROR`, 0 defects | **PASS** | 23,656 records, 0 `ERROR`, 0 defects | **PASS** |
| `min_samples` | ≥ 2592 (24 h) / ≥ 108 (1 h) | 2924 | **PASS** | 136 | **PASS** |
| `no_abort` | zero `ABORT:` lines | 0 | **PASS** | 0 | **PASS** |

22 / 22 gates pass on both verdicts. 24-hour analyzer verdict: `pass`;
one-hour analyzer verdict: `pass`.

## Analysis notes (24-hour run)

- RSS: first sample 516.4 MiB, post-warmup minimum 524.2 MiB, last 544.6 MiB;
  5th–95th percentile 550.1–611.7 MiB. Peak 680.0 MiB occurred at elapsed
  60,245 s (2026-12-19T23:27:09Z) and fell back on the next sample; the cause
  is not established. The late-window slope is −2.22 MiB/h and the
  intern-table slope is −0.0034 entries/h. The 680.0 MiB peak is well below
  the 3072 MiB ceiling.
- Readiness: `/readyz` was HTTP 200 on every one of the 2,924 samples; the
  maximum sampled latency was 74.1 ms against the 250 ms limit. There were
  no scrape failures or observation gaps, and the longest consecutive miss
  streak was 0 against the 3-sample limit. The actual sample interval was
  30 s.
- Management operations: all 140,511 completed operations were `ok` and all
  147 `doctor` runs passed with no availability miss. The 35 missed schedule
  slots were all `/metrics` slots, one in each of 35 reload windows, within
  the precommitted cadence bound; there were no missed slots outside reload
  windows and no management correctness failures.
- Daemon log: 78,428 records, 0 `ERROR`, 0 log defects. There were 159 `WARN`
  records: 147 unknown-peer inbound drops, 6 `max prefix exceeded`, and 6
  `TCP connect failed` (one per trip and restart).
- Counters: final `flaps_total` 6, `max_prefix_exceeded_total` 6, and
  `msgs_sent_total` 5,471,290,453 with zero non-monotonic samples. Outbound
  registration wait was 0 s on every sample.

## One-hour release-build run

**Run ID:** `tests/soak/runs/soak-rs-flagship-v088-hour`
**Daemon version:** v0.88.0 tag, git SHA
`f9bff90b9d94d5badf54d93fa3fd668514d0f7f9`; same bare-host build settings.
**Scenario config hash:** `run.json` sha256
`323326dc5b2b3a7c8a98b034a792981004e4745e245ef0ba10abdf97d7ec2176`
**Executable identities:** `rustbgpd` sha256
`c8ea6ab73ce522d4a7645c030e9808c5481549eaa80387bac2a4699d66f1db5c`;
`rbgp` and `reloadstall` hashes are unchanged from the 24-hour run.
**Date:** runner start 2026-12-20T07:36:31Z; sampling 07:36:42Z → last sample
08:44:15Z, soak complete 08:44:21Z (4,057 s = 1 h 7 m 37 s measured window).

The one-hour run uses the same 1000 × 400 shape with `soak_seconds = 3600`,
reloads every 600 s (6 planned/executed) and trips every 1800 s (2
planned/executed). Its `run.json` differs from the 24-hour run only in run
ID, git head, duration/reload/trip schedule fields, and monotonic window
timestamps; its policy files are byte-identical, and `config.toml` differs
only in the temporary runtime directory.

`git diff aa38905a8..v0.88.0` contains one runtime commit,
`f9bff90b9` `fix(rib): resend held families after a forced refresh`: the
`finish_forced_resync` helper in `crates/rib/src/manager/distribution/mod.rs`
and its three call-site changes, plus a comment update in
`crates/rib/src/manager/mod.rs`. The rest of the diff is tests (two modified
test files and two new `forced_hold.rs` files), four lines in `CHANGELOG.md`,
and four lines in `docs/reference/operations.md`. There are no dependency or
other runtime changes between the 24-hour commit and the release tag.

All 22 gates pass on the one-hour verdict (values in the table above):
136 samples (limit 108), 6 reloads and 2 trips, peak RSS 638.9 MiB at elapsed
3,211 s (2026-12-20T08:30:14Z), 5th–95th percentile 516.8–571.6 MiB, no bad
`/readyz` samples (maximum sampled latency 34.3 ms), 6,496 completed
management operations of 6,501 scheduled with 5 missed `/metrics` slots (one
in each of reloads 1–5), 7 of 7 `doctor` runs `ok`, 0 management correctness
or availability failures, and 23,656 log records with 0 `ERROR` (11 `WARN`:
2 `TCP connect failed`, 7 unknown-peer drops, 2 `max prefix exceeded`). The
late-window slope fields are `null` with `slope_window_evaluated: false`
because the 992 s late window is shorter than 3,600 s; the analyzer records
them as not evaluated, not as a measured flat slope.

**The 24-hour run covers `aa38905a8`; the one-hour run covers the v0.88.0
release build. One hour is not endurance proof, and the one-hour slope is
not judged.** The release adds one runtime fix after the soaked commit, and
the gates were not changed between runs or for this receipt.

## Scope

IPv4-only route-server shape on the dedicated 8 vCPU / 15 GiB virtualized
soak host; durations and RSS are diagnostic, not performance claims. The
24-hour result covers `aa38905a8` only, not the v0.88.0 release build, which
is covered only by the one-hour run.

## Artifacts

Repo-archived in `docs/artifacts/soak/soak-rs-flagship-20261219T064250Z/`:
`samples.csv`, `cycles.log`, `run.json`, `verdict.json` (on-host, run-SHA
analyzer), `binaries.sha256`, `reloadstall.log`, and `scenario/` (config and
policy files). Checkout paths in `binaries.sha256` are normalized to
`<repo>`; other files are byte-for-byte. The one-hour run is archived in
`docs/artifacts/soak/soak-rs-flagship-v088-hour/` with the same file kinds,
including its `verdict.json`, `samples.csv`, `cycles.log`, `run.json`,
`binaries.sha256`, `reloadstall.log`, and `scenario/`.

Retained only off-repo with each run directory (not copied to git): the
daemon log, management-plane-load JSONL, metrics snapshots, doctor bundle (and
saved doctor report for the 24-hour run), and runner/build/generator logs. The
verdict cannot be recomputed from the small repo subset; the timing and log
notes above come from the retained run files.
