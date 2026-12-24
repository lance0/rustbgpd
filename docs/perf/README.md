# Performance evidence index

> **Document class: CURRENT.** This maintained index summarizes dated measurements within their published scope.

Find the measured route-server, route-reflector, and route-import results and their source receipts.

Each receipt records its workload, versions, measurement dates, limitations,
and artifacts. These results describe those workloads, not a performance
guarantee for another deployment. The [complete receipts index](../receipts.md)
also covers interop and archived soaks.

## Route-server and route-reflector results

Each result below links to its published, reproducible receipt:

- **S2 reload CPU variation**: an offline partition of all six retained process
  traces places 17.800 of the high baseline leg's 18.205 additional CPU-seconds
  outside reload windows, relative to the other two baseline legs' mean.
  The traces cannot identify the cause or isolate a causal arm CPU effect —
  [CPU phase analysis](reload-cpu-phases-2026-10.md), measured 2026-10-06.
- **Policy-reload boundary measurement null result**: a six-process native
  campaign retains 8,400 complete receiver/publication joins from its three probe
  processes but fails both stall-overhead bars (+26.81% and +23.84%). No
  production-tail attribution or optimization qualifies.
  See the [failed-method receipt](reload-boundary-attribution-2026-10.md),
  measured 2026-10-06.
- **Policy-reload observer-tail diagnostic**: a 700-peer, 400,400-prefix
  control/probe pair traces all 2,800 instrumented first chunks through release,
  admission, and FIFO-matched writes. The receipt retains receiver-processing
  ambiguity and measured probe perturbation; it selects follow-up measurements
  without qualifying an optimization —
  [observer-tail attribution](reload-observer-tail-2026-10-06.md), measured 2026-10-06
- **Dual-stack filtering reload after redundant-policy work removal**:
  the 200-member cell passed with 170 changed targets and no stable-peer
  remainder; median full-generation duration was 345.378 ms across four
  reloads. The single 700-member cell removed the remainder work but failed
  health and warning acceptance; the dated receipt preserves those limits —
  [policy-reload receipt](ixp-dualstack-policy-noops-2026-09.md),
  measured 2026-09-08
- **Policy reload at IXP scale** (700 route-server clients × 400,400 routes,
  live churn, same harness / same host — the policy-file reload, not the IRR
  filter refresh below): new policy fully delivered to every member in
  **0.77–0.83 s p50** for rustbgpd v0.84.0, against 72.40–100.04 s for
  BIRD 3.3.3 and 205.71–216.26 s for OpenBGPD 9.3 on the same host and day,
  measured 2026-11-22 — [v0.84.0 cross-daemon receipt](cross-daemon-v0840-2026-11.md).
  The daemon's own SIGHUP-to-reload-complete interval was 823.3–890.6 ms,
  against 899.0–1,021.4 ms for v0.80.0, measured 2026-10-25 —
  [v0.80.0 cross-daemon receipt](cross-daemon-v0800-2026-10.md).
  BIRD 3.4.0 is not yet measured in the matrix.
  Earlier rows, including the dated v0.68.0 and comparator rows in the
  [IXP receipt matrix](ixp-matrix-2026-07.md), last measured 2026-08-30, used
  the glibc-malloc receiver harness, and their completion rows are not directly comparable
  ([why](headline-refresh-jemalloc-2026-10.md#why-earlier-receiver-bound-rows-are-not-comparable),
  measured 2026-10-03)
- **IRR-scale filter reload** (320 route-server members × 183,040 generated
  prefixes, same harness / same host): rustbgpd v0.80.0 completion p50 was
  **0.598–0.657 s** at 0% received-view overlap, **0.650–0.673 s** at 10%
  and **0.819–0.853 s** at 50%. In the same roots BIRD 3.3.3 completed in
  12.884–15.858 s and OpenBGPD 9.3 in 44.921–64.451 s across the three
  overlaps, measured 2026-10-25 with 320/320 sessions and zero parse errors
  in every row — [v0.80.0 cross-daemon receipt](cross-daemon-v0800-2026-10.md).
  The 50% completion range is about 6% above v0.75.0's 0.768–0.801 s. BIRD
  3.4.0, released 2026-10-12, is not yet measured. The v0.68.0 rows,
  measured 2026-08-30 (0.852–1.085 s), are dated, on the earlier harness —
  [v0.68.0 receipt](irr-reload-v0680-2026-08.md)
- **Member-flap propagation** (50 members flap, 650 observers): rustbgpd
  v0.84.0 withdraw p50 **0.37–0.40 s** vs BIRD 3.3.3 0.73–0.97 s and
  OpenBGPD 9.3 8.51–9.84 s, and re-announce p50 **0.44–0.48 s** against
  3.25–4.41 s and 17.90–18.61 s, measured 2026-11-22 —
  [v0.84.0 cross-daemon receipt](cross-daemon-v0840-2026-11.md). The withdraw
  band is above v0.80.1's 0.24–0.30 s, measured 2026-10-25 —
  [v0.80.1 flap-storm addendum](cross-daemon-v0801-s3-2026-10.md); both
  v0.84.0 runs agree, and the change is not attributed
- **Cold start**: full 400,400-route table delivered to all 700 members in
  **3.9 s** for rustbgpd v0.84.0, against 68.2–71.4 s for BIRD 3.3.3 and
  376.7–443.9 s for OpenBGPD 9.3; all 700 sessions were Established in 0.8 s,
  15.3–18.3 s and 131.5–206.5 s, measured 2026-11-22 —
  [v0.84.0 cross-daemon receipt](cross-daemon-v0840-2026-11.md). v0.80.0 read
  3.1–3.3 s, measured 2026-10-25 —
  [v0.80.0 cross-daemon receipt](cross-daemon-v0800-2026-10.md)
- **Route-reflector scale**: 1,000 RR clients × 100k routes converge on the
  wire in **305–330 ms** at **350,504–383,660 KiB** direct-process RSS in nine
  v0.73.0 runs, against 332–356 ms at 376,440–419,292 KiB in nine same-night
  v0.72.0 runs, measured 2026-09-28 — [v0.73.0 refresh receipt](headline-refresh-v0730-2026-09.md). The same-night
  v0.68.0 arm read 322–349 ms, against its rows measured 2026-08-30 of
  318–341 ms; the historical receipt was measured 2026-07-03,
  [1000-peer scale receipt](scale-receipt-2026-07.md)
- **S2 reload stall**: rustbgpd v0.84.0's changed-observer stall p50 was
  **50.1–69.2 ms** (median 57.1), p95 53.9–125.3 ms and worst single observer
  139.5 ms, against 192.3–209.7 ms (median 200.0), 199.8–250.9 ms and
  251.9 ms for OpenBGPD 9.3 and 1,962–3,173 ms, 3,107–8,562 ms and 11,307 ms
  for BIRD 3.3.3 on the same host and day, measured 2026-11-22 —
  [v0.84.0 cross-daemon receipt](cross-daemon-v0840-2026-11.md). The p50 band
  is above v0.80.0's 35.4–51.8 ms, measured 2026-10-25 —
  [v0.80.0 cross-daemon receipt](cross-daemon-v0800-2026-10.md). The
  `reloadstall` harness changed after the v0.75.0 campaign, where OpenBGPD
  held the smaller tail, so the stall is compared only on the current harness
- **The losses, stated plainly**: OpenBGPD 9.3 delivers the first
  re-announced route sooner after a member flap (p50 0.11–0.15 s against
  rustbgpd v0.84.0's 0.26–0.28 s, measured 2026-11-22 —
  [v0.84.0 cross-daemon receipt](cross-daemon-v0840-2026-11.md)). From
  the same-night v0.80.0 campaign, it has the shorter changed-observer gap
  at IRR 50% overlap (365–448 against 589–623 ms) —
  [v0.80.0 cross-daemon receipt](cross-daemon-v0800-2026-10.md).
  BIRD 3.3.3 has the lower peak RSS sample at both matrix shapes (414/420
  against 510/498 MiB at S2, 347/372 against 458/462 MiB at S3) and the lower
  settled RSS under flap churn (347/372 against 402/396 MiB); rustbgpd
  settles lower at S2 (378/375 against BIRD's 414/415 and OpenBGPD's
  797/797 MiB), and its S2 cgroup peak (own scope 622–666 MiB) is below both
  containers (BIRD 792–877, OpenBGPD 987–988 MiB) —
  [v0.84.0 cross-daemon receipt](cross-daemon-v0840-2026-11.md#memory).
  Cross-daemon memory is not otherwise ranked, because daemon and container
  defaults differ.

The v0.84.0 rows above measure the v0.84.0 release commit (`5f5ca6a31`) on
2026-11-22 on one host, two runs per daemon with the daemon order rotated,
rustbgpd, BIRD 3.3.3 and OpenBGPD 9.3 in every matrix cell. The IRR rows are
the v0.80.0 tag (`871d9d269`), measured 2026-10-25, three runs per daemon.
BIRD 3.4.0 (released 2026-10-12) and GoBGP v4.10.0 (released 2026-10-04) are
not yet measured.
The v0.80.x, v0.75.0, v0.74.0, v0.73.0, current-main and v0.68.0 rows these bullets
replace remain in the [v0.80.0 cross-daemon receipt](cross-daemon-v0800-2026-10.md),
the [v0.80.1 flap-storm addendum](cross-daemon-v0801-s3-2026-10.md),
the [v0.75.0 cross-daemon receipt](cross-daemon-v0750-2026-10.md),
the [v0.74.0 cross-daemon receipt](cross-daemon-v0740-2026-10.md), the
[v0.73.0 refresh receipt](headline-refresh-v0730-2026-09.md), the
[jemalloc-harness receipt](headline-refresh-jemalloc-2026-10.md) and the
dated matrix and IRR receipts. The route-reflector bullet is still the
v0.73.0 measurement.

## Earlier route-reflector measurements

**Update-group fanout** — peers with provably identical staged output share
one staging pass: ~27x faster 100k-route convergence at 256 uniform RR
clients (15.1 s to 0.56 s), measured 2026-07-03; v2 extends sharing to
VPNv4/v6 with per-member RT filtering at emit
([receipt](scale-receipt-2026-07.md), whose current 1,000-client rows were
measured 2026-08-30).

At route-reflector shapes, the
[1000-peer scale receipt](scale-receipt-2026-07.md), measured 2026-07-03
(its v0.68.0 source-equivalent rows were measured 2026-08-30), records 1,000
uniform RR clients × 100k routes converging on the wire in 1.82 s at 419 MiB
whole-process RSS, and 1,000 clients × 100k VPNv4 in 12.60 s / 625 MiB uniform
and 3.92 s / 636 MiB with heterogeneous ~10% RT memberships (vs ~73 s / ~31 GiB
and ~12.5 s / ~5.7 GiB extrapolated per-peer), with a one-RT membership flip
delivering its 1600-route delta in ~15 ms with zero policy evaluations.

## Route import comparisons

The [v0.84.0 cross-stack bgperf2
receipt](competitive-bgperf2-v0840-2026-11.md), measured 2026-11-22, is the
latest full five-shape run and the headline same-host IPv4 import/convergence
comparison: rustbgpd v0.84.0, BIRD 2.19.2, FRR 10.7.0 and GoBGP 4.8.0, three
shuffled runs per cell. All 60 runs reached the exact expected route count, and
rustbgpd had the lowest median total time in all five shapes; the largest is
two peers × 100,000 prefixes, not a full-table cell. The [v0.68.0
receipt](competitive-bgperf2-v0680-2026-08.md) keeps the campaign of the same
daemons measured 2026-08-30 on an earlier harness. A [2026-10-19 paired-read rerun](../benchmarks.md#2026-10-19-paired-read-rerun) measured unreleased rustbgpd `3e3fba0de` against BIRD 2.19.3, released 2026-10-02, BIRD 3.3.3, and GoBGP v4.10.0, released 2026-10-04, on three of the five shapes with three repetitions per cell. rustbgpd had the lowest median total time in all three shapes on that host, at 10 peers × 1k within one sampling step of BIRD 2. BIRD 2.20.0, released 2026-10-12, and FRR 10.7.1, released 2026-08-31, are not yet measured. Microbenchmarks and memory
scaling are in [Benchmarks](../benchmarks.md). That page also retains
the corrected July campaign as explicitly historical evidence; it supports no
cross-daemon ranking. Every receipt is indexed in
[the receipts index](../receipts.md); GoBGP-specific parity is in
[the GoBGP parity reference](../explanation/gobgp-parity.md).

## Running a measurement

The benchmark drivers behind these receipts have `just bench-*` recipes;
`just bench-list` prints them with the script each one runs, and lists the
few drivers without a recipe, which run directly. A new receipt
cites the recipe invocation, for example
`just bench-compare rustbgpd-rib rib_ops <base> <head>` or
`N_PEERS=700 just bench-ixp-matrix rustbgpd`, instead of reconstructing the
driver's flags. The recipes keep each driver's host lock, quiet gate, and
thresholds. Receipts written before the recipes existed keep their original
commands as history.

`rustbgpd-rib/rib_ops` A/B builds use fixed function alignment on both sides
through `bench/compare-criterion.sh`, so small-table cells do not depend on
where the linker places a measured function. For a placement control,
`--relink-control` compares a ref with a relinked copy of itself and requires
the measured symbol addresses to move by a non-multiple of 64 bytes; it stops
with an error if nothing moves. `--build-only` runs the applicable builds and
symbol checks without timing. See `bench/README.md` for the commands and
metadata fields.

The headline refresh has one command for the whole multi-arm campaign:
`just bench-headline <out-dir> v0730=v0.73.0 v0720=v0.72.0` builds each arm
from its own tree, runs the IXP matrix S2 and S3 legs, the IRR reload roots,
and the RR1000 campaigns with the arm order rotated each run, records the CPU
placement and swap counters at every leg, and writes `summary.csv` and a
per-arm table. `just bench-headline-summary <out-dir>` re-extracts those
files from a campaign directory without running anything; for a committed
bundle, pass an output directory too, as in
`just bench-headline-summary docs/perf/artifacts/<bundle> --out <dir>`. The
receipts before 2026-09-28 ran from hand-built drivers.

RPKI origin-validation (VRP) performance changes have a daemon-level A/B cell:
`DAEMON_CPUS=<list> RTR_CPUS=<list> just bench-rpki-cell <out-dir> <base> <head>`
runs the reloadstall 700-member initial convergence with a static
500,000-entry VRP table served by a digest-pinned StayRTR container, three
alternating runs per arm. Every announced prefix validates against the table,
and a cell fails unless the daemon reports the full table before the first
route arrives. It writes `cells.csv` and `summary.txt` with the RIB actor's
`route_chunk` work, daemon CPU time and convergence wall time; `SMOKE=1` runs
a tiny shape as a pipeline check. The table is VRP only: StayRTR speaks RTR
version 1 and serves no ASPA records.

Graceful-restart helper rejoin changes have a daemon-level A/B campaign:
`DAEMON_CPUS=<list> ENGINE_CPUS=<list> just bench-converged-rejoin <out-dir> <base> <head>`
runs the reloadstall `--converged-rejoin` flapstorm at 700 peers × 400,400
prefixes, K=1 and K=50, three alternating repetitions of three rounds per
arm. Its bars are fixed in `campaign.json` before the first cell, and any
incomplete or malformed cell makes the verdict INVALID; `SMOKE=1` and
`DRY_RUN=1` check the pipeline without measuring. See
[the reloadstall README](../../bench/scale/reloadstall/README.md#converged-rejoin-ab-campaign).

The fixture helper can also prepare a dual-stack VRP table without running a
cell. `python3 bench/scale/rpki-cell/rpki_cell.py vrps 700 400400 500000
base.json 200200` assigns 200,200 IPv4 /24s and 200,200 IPv6 /48s to the
same 700 origin ASNs, with the remaining VRPs as unannounced padding. Then
`python3 bench/scale/rpki-cell/rpki_cell.py maxlen-delta 700 400400 500000
200200 1000 base.json changed.json` changes the maxLength of 1,000 spread
announced VRPs while retaining the table size and route validity. The helper
checks that its input is the canonical baseline and reports the expected
withdrawal and announcement counts. Serving and measuring the RTR delta
requires a separate driver; the existing A/B cell remains IPv4-only.

## Writing a receipt

A new receipt keeps the evidence that can catch a defect and leaves out the
rest. The page stays under about 100 lines and covers:

- the shape: workload, versions, host class, and the exact source commit of
  each arm;
- the bars, written down before the run and frozen in the campaign's manifest
  or limits file;
- a results table that includes every failed and `INVALID` run, since a failed
  run is retained rather than rerun until it passes;
- scope caveats, stating what the measurement does not establish;
- a link to the CI run or campaign that produced it;
- the curated comparison JSON.

Its directory under `artifacts/` commits that comparison JSON and a short
`README.md` listing each stored file with one SHA-256 hash. It does not commit
raw-file digest rosters, multi-hundred-KB provenance files, seals over the
receipt's own files, or audit and disposition JSONs. Raw logs and samples stay
in the CI artifact named by the run link. A local campaign has no hosted run:
its README names the campaign and says what it retains, and the commit SHAs plus
the stored hashes identify what ran. The artifact digest does so for a hosted run. The deterministic summarizer is the
audit: when it is wrong, fix it rather than adding a second audit pass.

Verdicts are `PASS`, `FAIL` or `INVALID`, each with a one-line reason. `FAIL`
means a predeclared bar was missed. `INVALID` means the evidence cannot answer
the question: a missing or malformed leg, swap, OOM, or a failed driver
invocation. A harness keeps the controls that catch real defects: separately
built control and candidate binaries checked to differ, bars frozen before the
run, seeded-defect tests that make the summarizer fail on broken input, and the
exact source commit.

Receipts published before this convention keep their artifacts and wording as
history.

## Reading the archive

This directory is a historical evidence archive. Each row reports only the
workload and metadata stated by its linked file; it is not a claim about every
deployment or the current tip. Follow the linked record before reusing a
result. `Unstated` means that the linked file does not state the field; this
index does not infer metadata from filenames, parent directories, or related
records.

## Primary records

| Document | Date stated | Workload or shape | Establishes | Does not establish |
|---|---|---|---|---|
| [RIB pacing waits and policy moves](rib-pacing-waits-2026-12.md) | 2026-11 to 2026-12 | Bulk input and reloads at 700 clients, 32-session joins, eight limited movers, 150 private EVPN receivers | Observed waits, cold-move completion and restore memory at the stated shapes | A release-wide latency bound, all-limited scale or isolated resize CPU cost |
| [v0.84.0 release qualification](release-qualification-v0840-2026-11.md) | 2026-11-22 | Candidate against v0.83.0, separately built: reload stall at 700 peers × 400,400 routes (grouped 200:2, distinct 150), the four-shape rrharness matrix and 166 paired Criterion cells, each A/A, ABBA and confirmation | Every reload-stall and rrharness bar passes, with both releases committing both reload shapes; distinct-150 completion is 11% faster and its cgroup peak 18% lower. 12 of 159 gated Criterion cells fail as the cost of correctness work: Add-Path export staging at 64 and 256 candidates (+2–5%), three `attr_intern` cells (two bimodal on the control) and `bulk_initial_load/10000` | Attribution of the Criterion cost, replication or multi-host results |
| [v0.83.0 release qualification](release-qualification-v0830-2026-11.md) | 2026-11-14 | Candidate against v0.82.0, separately built: reload stall at 700 peers × 400,400 routes (grouped 200:2, distinct 150), the four-shape rrharness matrix and 162 paired Criterion cells, each A/A, ABBA and confirmation | Reload-stall turn bars, grouped-200:2 completion and all rrharness bars pass; distinct-150 completion has no timing verdict because v0.82.0 rolls that reload back and the candidate commits it. Two accepted FAILs: distinct-150 cgroup peak +3–4% (not like-for-like) and 24 Criterion cells, mostly wide fanout at +2–5% | Attribution of the fanout cost, a single-reload memory comparison, replication or multi-host results |
| [Paced first-group build during registration](first-group-build-registration-2026-11.md) | 2026-11-19 | In-process RIB harness: one iBGP route-reflector client registering IPv4 unicast with no export policy as the first member of its update group, 400,000 and 1,000,000 routes, one concurrent UPDATE from another source; parent against candidate, A/A, ABBA and confirmation | At 1M routes, during the first policy-free plain-unicast group build, unrelated UPDATE latency fell from 2,209 ms to 0.60 ms; build polls stay under 7 ms and 1,024 slots; peak RSS is 15–18% lower | The build path of sessions with export policy, a configured role, per-client best or mixed families; the initial table replay, still one turn of 1.33–1.38 s at 1M; sustained input; wire or daemon latency |
| [Complete-frame writer admission](writer-byte-budget-2026-11-07.md) | 2026-11-07 | One controlled writer: 2,049 large routes in standard/extended modes, 10,000 distinct global/VPN FlowSpec rules, and 30 outbound timing cells (A/A, ABBA, confirmation) | The writer's queued-byte bound holds under complete-frame admission in all four allocation cases. The timing rule is FAIL: 24 of 30 cells pass and 6 have confirmed regressions; that measured cost was accepted as the cost of the correctness fix | A timing pass, a bound on transient slice preparation, or a general memory claim |
| [Shared announcement stream retention](shared-stream-retention-2026-11-07.md) | 2026-11-07 | Two-member shared stream with a delayed follower and blocked End-of-RIB; 1M grouped unicast/VPN and 100k diverse IPv4 routes; 13 timing cells | Completed buffers are released before blocked End-of-RIB; frozen allocation, max-observed memory and 13-cell timing bars pass, with an earlier failed replica retained | Daemon-scale memory or a true lifetime peak RSS |
| [EVPN core-isolation transition loss](evpn-core-isolation-loss-2026-10-20.md) | 2026-10-19 and 2026-10-20 | M121 all-active EVPN lab on one quiet host, one UDP flow at 2,000 frames/s, uplink carrier cut; 48 valid action-arm A/B cycles across two builds on 2026-10-20, plus one action and one control arm on 2026-10-19 | With `[evpn_core_isolation]` enabled the loss window had a median of about 15 ms (worst 35.5 ms); with it disabled every valid cycle lost the flow for the whole 8 s post-cut window | A hardware NIC, ASIC or line-rate bound, another probe rate, or isolation detected only by EVPN session loss |
| [Full-table dataset reload](dataset-reload-full-table-2026-10-17.md) | 2026-10-17 | Hosted daemon, 1.23M dual-stack keys × 12 receivers, UC/VPN; 1% content-only dataset swap and revert by SIGHUP; delta and group-level full-pass cells; two earlier full-pass runs retained as FAIL | No exit, exact fold and readiness 200 in all three cells; affected-keys pass 63–509 ms, group-level full pass 4.4–4.6 s with no unchanged re-sends | Hosted VPN full pass, per-member fallback families, other receiver counts or policies, or release qualification |
| [Shared VPN recovery capture scans](update-group-recovery-vpn-capture-scans-2026-10-16.md) | 2026-10-16 | Component capture scans, 1.23M-key full-uc/full-vpn and 37.5k EVPN keys, sorted and shuffled, 6 cells × 4 ABBA legs per profile/order; one earlier run retained as FAIL | Shared unicast and VPN capture pass the 1.5× flat bar: full-uc ≤ 1.10×, full-vpn 0.243–0.275× including churned pools | Daemon memory, fleet readiness, wire delivery, release qualification or EVPN activation |
| [Peer-teardown cleanup readiness at `7ff33596`](peer-teardown-cleanup-readiness-7ff33596-2026-10-16.md) | 2026-10-16 | Full 1.23M dual-stack keys, UC and VPN, 6 retirement cells × 2 arms × 2 legs (48 invocations) | Instrumented component readiness bars pass: checkpoint interval ≤ 9.16 ms (limit 25 ms), RIB reply ≤ 81.3 ms (limit 200 ms), productive overlap in every full cell | Uninstrumented cost, real attribute diversity, `/readyz` HTTP or wire-driven qualification, release qualification |
| [Wire-driven recovery at `4dac2d09`](update-group-recovery-wire-mass-dirty-4dac2d09-2026-10-15.md) | 2026-10-15 | Full 1.23M dual-stack keys × 12/24 receivers; UC no-refusal and pressure PASS, both VPN INVALID | UC no-refusal median 0.950252×; pressure cost 1.430931× descriptive, with lower held proof credit; full campaign UNQUALIFIED | VPN qualification, full-matrix/release acceptance, actual RC soak or EVPN activation |
| [Wire-driven mass-dirty recovery receipt](update-group-recovery-wire-mass-dirty-2026-10-15.md) | 2026-10-15 | Full unicast/VPN × 12/24 receivers; 1.23M dual-stack keys, B/A wire churn; `72549e20`: all four INVALID; historical `a1854eee` UC cell pass separate | Failed qualification evidence, correctness-only V5 controls and scoped historical UC comparison; full matrix and actual RC soak remain open | Whole-system acceptance, dataset acknowledgement recovery, actual RC soak or EVPN activation |
| [Slot-indexed recovery capture scans](update-group-recovery-slot-capture-scans-2026-10-15.md) | 2026-10-15 | Six fresh profile/order component campaigns, 36 cells / 144 legs; one anchor and one full target, remaining records empty | Actual unicast sharing passes the warm 1.5× component bar; negotiated VPN stays flat; cold cost and six dormant EVPN misses remain explicit | Whole-system mass-dirty readiness/convergence, daemon memory, actual-release-candidate soak or EVPN activation |
| [Merge-based recovery capture scans](update-group-recovery-merge-capture-scans-2026-10-15.md) | 2026-10-15 | Sorted-merge capture candidate; six hosted VMs, 36 component cells / 144 legs, 1.23M-key full-uc/full-vpn and 37.5k EVPN keys, sorted and shuffled OLD | FAIL: complete exact-key proofs, but shared capture misses the ~1.5× flat target in all 24 unicast/VPN cells and five of twelve EVPN cells (up to 6.691×) | Daemon memory, fleet latency or readiness, deployment or release qualification |
| [Update-group recovery capture scans](update-group-recovery-capture-scans-2026-10-15.md) | 2026-10-15 | One hosted run, 18 component cells / 72 legs, one anchor and one full target; 1.23M-key full-uc/full-vpn and 37.5k EVPN keys | Component evidence complete; shared capture took 4.13–16.33× the flat control while reserving about half the logical ledger | Accepted deployment cost, daemon or fleet latency, ADR-0099 activation |
| [Recovery snapshots across unsynchronized dirty passes](update-group-recovery-snapshot-churn-2026-10-14.md) | 2026-10-14 | Hosted manager-direct RIB: 256 × 100k IPv4, 100 × 1.23M unicast/VPN, widening and unsynchronized dirty receivers | Exact admitted-proof recovery, reservation charges and paired whole-scope memory comparisons; incomplete attempts remain separate | Timing, full-daemon or TCP memory, EVPN, component attribution, general regroup scale or deployment capacity |
| [Shared update-group recovery memory](update-group-shared-recovery-memory-2026-10-14.md) | 2026-10-14 | Hosted manager-direct RIB: 256 × 100k IPv4, 100 × 1.23M dual-stack unicast and VPN, plus 10% widening; eight separate profile/cell VMs | Exact admitted-proof recovery, reservation charges and whole-scope memory comparisons against two pinned controls, with prior invalidated campaigns separate | Timing, full-daemon or TCP memory, EVPN, component attribution, sparse-filter cohorts, or deployment capacity |
| [Update-group recovery memory](update-group-recovery-memory-2026-10-14.md) | 2026-10-14 | Hosted manager-direct RIB, 256 receivers × 100k IPv4 routes; dataset reevaluation and full-table peer-down, two repetitions per arm per cell | All eight legs recover completely; candidate charge stays within the 512 MiB daemon admitted-key budget; candidate mean scope peaks are 4.13× / 3.95× baseline | Timing, full-daemon or TCP memory, EVPN, component attribution, or deployment capacity |
| [Quiet-host S2 and IRR comparison, main against v0.75.0](quiet-main-v075-s2-irr-2026-10-11.md) | 2026-10-11 | Same host, 700 peers × 400,400 prefixes (S2) and 320 members × 183,040 prefixes (IRR 0% overlap) | FAIL under the predeclared bar: S2 RIB transition ~209→64 ms but SIGHUP-to-complete ~772→887 ms; S2 cgroup peak ~420 MiB lower; IRR flat | Other shapes, builds or hosts |
| [Shared route-refresh replay](shared-route-refresh-2026-10-11.md) | 2026-10-11 | 200-peer IPv4 route reflector, 400,000 prefixes, K=1 and K=50 queued refreshes, two processes per arm and K | K=50 completion 10.469–11.019 s → 0.257–0.295 s; K=1 also improved; K=50 sampled RSS 3–19 MiB higher | Contribution of each component change, other shapes, pooled significance |
| [Final prestaged-inventory attribution](policy-transition-final-inventory-attribution-2026-10-11.md) | 2026-10-11 | Parent vs merged child ABBA, 1,000 peers × 400,000 IPv4 prefixes, eight reloads per process | Mean actor time −139.938 ms, prestage +127.157 ms, daemon SIGHUP-to-complete −23.557 ms: fenced work moves to prestage | General end-to-end, full-wire or CPU improvement |
| [Idle readiness checkpoint](idle-readiness-checkpoint-2026-10-10.md) | 2026-10-10 | Normal-production A/B/B/A, 700 peers × 400,400 IPv4 prefixes, K=1 rejoin, two processes per arm | Inter-handler route-refresh medians about 2% lower; zero readiness misses in 144 samples; OPEN-to-table rejoin mixed | General completion, throughput or CPU improvement |
| [Shared encoding slice fairness](shared-encoding-slice-fairness-2026-10-10.md) | 2026-10-10 | 1,000 changed peers × 400,000 IPv4 prefixes, two processes and 16 reloads per arm | Daemon completion 810.666→717.065 ms and neighbor RPC 282.195→133.567 ms pooled; median observer delivery +66.9 ms (3.4%) | Every-reload improvement (ranges overlap), actor-time gain, other shapes |
| [Policy reload attribution and release limits](policy-transition-release-followup-2026-10-10.md) | 2026-10-10 | Retained Q1 logs and a short ABBA, 1,000 peers × 400,000 prefixes; separate prefix-retirement parent/child | Shorter RIB transition with longer completion under concurrent reads; prefix-map retirement actor median 561.5→518.5 ms | Allocation of the 700-peer S2 interval, general end-to-end improvement |
| [`actor-ceiling-1m-2026-07.md`][actor-ceiling-1m-2026-07.md] | 2026-07 | 500 clients, 1M routes, 300 policy changes, three SIGHUP reloads | Transition polls stayed at or below 200 ms, but the post-commit flush blocked readiness for 1.64–2.40 s on all three reloads | A high-percentile bound from a large reload sample |
| [`adj-rib-out-family-gauge-2026-07.md`][adj-rib-out-family-gauge-2026-07.md] | July 2026 | Family-gauge refresh at 8, 64, 256, and 1,000 peers | 256-peer and 1,000-peer rows improved 11.69% and 14.98% | A sevenfold whole-daemon or every-shape gain |
| [`attr-intern-hashing-2026-08.md`][attr-intern-hashing-2026-08.md] | August 2026 | Typical and rich attributes at 10k and 100k entries | NO-GO: the isolated hash control exceeded its stability limit | A production change or speedup |
| [`attr-intern-hashing-recheck-2026-08.md`][attr-intern-hashing-recheck-2026-08.md] | August 2026 | A 35-row same-source control matrix | Not evaluated: six controls exceeded their limits | A performance or regression claim |
| [`attribute-layout-2026-08.md`][attribute-layout-2026-08.md] | August 2026 | 900k prefixes with 2.7M and 4.5M route-copy models | Slice-backed attributes increased modeled memory by 17.7 and 31.4 MiB | Allocator, locality, conversion-cost, or nested-payload effects |
| [`boxed-mp-path-attributes-2026-09.md`][boxed-mp-path-attributes-2026-09.md] | September 2026 | 900k-prefix calibrated RIB rows, codec and export-probe A/B, allocation counts | Boxing the MP payloads cut `PathAttribute` from 208 to 48 B and both calibrated 900k rows by 117.7 MiB | Whole-process RSS on a real table, or daemon convergence |
| [`boxed-mp-real-table-2026-10.md`](boxed-mp-real-table-2026-10.md) | 2026-10-02 | One selected Route Views IPv4 table peer, five counterbalanced release-memory pairs and a separate DHAT pair | Median parent-minus-boxed cgroup peak 86.24 MiB and settled process RSS 81.49 MiB on the exact guarded replay | Another table, export, convergence, or an exact transient process-RSS peak |
| [`authoritative-policy-replacement-cursor-feasibility-2026-07.md`][authoritative-policy-replacement-cursor-feasibility-2026-07.md] | 2026-07 | Borrow-free, exact-once bounded-continuation feasibility gate | Gate 1 NO-GO | Gate 2 or a behavior change |
| [`competitive-bgperf2-2026-07.md`][competitive-bgperf2-2026-07.md] | Initial campaign 2026-07-26; latest refresh 2026-07-27 | Four daemons, five fleet shapes, three runs per shape | Historical observations whose cross-daemon ranking was later retracted | Any projection beyond 100 peers |
| [`competitive-bgperf2-v0670-2026-08.md`][competitive-bgperf2-v0670-2026-08.md] | 2026-08-29 | Four daemons, five import shapes, four repetitions | 79 of 80 cells reached the exact expected table | Export, reload, churn, IPv6, Add-Path, OpenBGPD, or another host |
| [`competitive-bgperf2-v0680-2026-08.md`][competitive-bgperf2-v0680-2026-08.md] | 2026-08-30 | Four daemons, five import shapes, four counterbalanced repetitions | All 80 cells reached the exact expected table | Universal throughput, memory, or CPU ranking; BIRD 2.19.3, FRR 10.7.1 or GoBGP v4.10.0 |
| [`competitive-bgperf2-v0840-2026-11.md`](competitive-bgperf2-v0840-2026-11.md) | 2026-11-22 | rustbgpd v0.84.0 (`5f5ca6a31`), BIRD 2.19.2, FRR 10.7.0 and GoBGP 4.8.0, five import shapes, three shuffled repetitions, bgperf2 fork `68b7402` | All 60 runs reached the exact expected table; rustbgpd had the lowest median total time in all five shapes | Universal throughput, memory, or CPU ranking; attribution of the change from v0.68.0; BIRD 3, FRR 10.7.1, GoBGP v4.10.0 or OpenBGPD |
| [`config-persistence-2026-07.md`][config-persistence-2026-07.md] | 2026-07-25 | Pinned persistence, history, rollback, and commit-confirm lifecycle harness | Behavioral assertions preserved by the workspace integration test | Timing or performance |
| [`controller-injection-2026-09.md`](controller-injection-2026-09.md) | 2026-09-20–21 | Unary inserts, replacements and deletes through 100k routes, one passive client | Scoped CPU reduction from deferred controller attribute collection; existing local-route reconciliation | Batch packing, multi-client scale or isolated-host latency |
| [`cross-daemon-v0840-2026-11.md`](cross-daemon-v0840-2026-11.md) | 2026-11-22 | rustbgpd v0.84.0 (`5f5ca6a31`), BIRD 3.3.3 and OpenBGPD 9.3 at IXP-700 S1/S2/S3, two runs per daemon with the order rotated, 12 legs | Same-day rows against both incumbents for every matrix cell, including the losses and the bands that moved against v0.80.x, with cgroup peaks for memory | IRR reload, three-run ranges, BIRD 3.4.0, RR1000, IPv6, or attribution of any change |
| [`cross-daemon-v0801-s3-2026-10.md`](cross-daemon-v0801-s3-2026-10.md) | 2026-10-25 | rustbgpd v0.80.1 (`2fb2cbf27`) at IXP-700 S3 (50 members flap), three runs of three flaps, against the v0.80.0 queue's OpenBGPD 9.3 rows on the same host | The v0.80.0 S3 withdraw regression is fixed: withdraw p50 0.24–0.30 s against 3.42–3.56 s at v0.80.0 and OpenBGPD's 8.46–9.60 s; OpenBGPD keeps the earlier first re-announcement | Any cell other than S3, a same-session OpenBGPD comparison, BIRD, or IPv6 |
| [`cross-daemon-v0800-2026-10.md`](cross-daemon-v0800-2026-10.md) | 2026-10-25 | rustbgpd v0.80.0 (`871d9d269`) and OpenBGPD 9.3 at IXP-700 S1/S2/S3, and those two plus BIRD 3.3.3 in IRR reload at 0%, 10% and 50% overlap, three runs per daemon, 21 legs; Criterion A/B against v0.79.0, rrharness rungs and a bgperf2 spot-check | Same-night rows against OpenBGPD 9.3 for every matrix cell and against both competitors for IRR reload, including the losses and the S3 withdraw regression, with cgroup peaks for matrix and IRR memory | BIRD in the matrix, BIRD 3.4.0, RR1000, IPv6, or attribution of any change |
| [`cross-daemon-v0750-2026-10.md`](cross-daemon-v0750-2026-10.md) | 2026-10-04 to 2026-10-05 | rustbgpd v0.75.0 daemon source (`319d14e4b`) and OpenBGPD 9.3 at IXP-700 S1/S2/S3, and those two plus BIRD 3.3.2 in IRR reload at 0%, 10% and 50% overlap, three runs per daemon, 21 legs | Same-night rows against OpenBGPD 9.3 for every matrix cell and against both competitors for IRR reload, including the losses, with cgroup peaks for the matrix memory rows | BIRD in the matrix, BIRD 3.3.3, RR1000, IPv6, or attribution of any change |
| [`cross-daemon-v0740-2026-10.md`](cross-daemon-v0740-2026-10.md) | 2026-10-03 to 2026-10-04 | rustbgpd v0.74.0, BIRD 3.3.2 and OpenBGPD 9.2 at IXP-700 S1/S2/S3 and IRR reload at 0%, 10% and 50% overlap, three runs per daemon, 27 legs | Same-night cross-daemon rows for every published comparison cell, including the losses | BIRD 3.3.3, OpenBGPD 9.3, RR1000, IPv6, or attribution of any change |
| [`enhanced-route-refresh-2026-07.md`][enhanced-route-refresh-2026-07.md] | Initial campaign 2026-07; latest refresh 2026-08-30 | 100k-route Enhanced Route Refresh inventory lifecycle | Completion dominated snapshot creation in the all-withdraw shape | Fleet-wide convergence or generic throughput |
| [`event-history-producer-2026-07.md`][event-history-producer-2026-07.md] | 2026-07 | Three event-history producer shapes at 1.3–3.3 µs per event | The offload proceed gate passed and bounded delivery completed | Independent BIRD timeout evidence |
| [`evpn-fanout-2026-09-05.md`](evpn-fanout-2026-09-05.md) | 2026-09-05 | Synthetic EVPN Type 2 reflector workload: 10,000 selected routes at 8–480 receiving peers, plus a separate ten-second churn phase | Absolute baseline: every receiver in every accepted run reached the exact 10,000-key table and withdrawal count | An optimization comparison or throughput ceiling |
| [`exact-export-fanout-2026-07.md`][exact-export-fanout-2026-07.md] | 2026-07 | Four exact-export fanout campaigns with production probes | PASS for the measured grouped fanout optimization | Resync or full-table convergence |
| [Export-probe delta S2 screen](export-probe-delta-arcvec-2026-10.md) | 2026-10-06 | 700 changed peers, 400,400 prefixes, three process legs per arm and four reloads per leg | PASS under both 60 ms stall-gain bars and all nine +2% timing bars; CPU/task switching increased | Another workload, general resource improvement or cross-daemon result |
| [`explain-cache-opt-in-2026-07.md`][explain-cache-opt-in-2026-07.md] | 2026-07 | Same-host route-server memory runs with explain cache on and off | Resident-memory cost of the opt-in import-decision cache | Throughput or competitor ranking |
| [`explain-cache-quiet-host-2026-10.md`](explain-cache-quiet-host-2026-10.md) | 2026-10-07 | Two peers × 1,000,000 routes with explain off and ceilings 4,096, 262,144 and 1,048,576 (two repetitions each), plus 1,000 × 400 at 4,096 and 1,048,576 | The 4,096 default added 40.5 MiB allocated and 25.5 MiB settled RSS; single 1,000 × 400 runs at 1,048,576 and 4,096 allocated within 0.5 MiB; every explain answer matched its expected `cache_disabled`, `evicted` or `permit` outcome and completeness fields | Another attribute shape, rejected-route retention cost, or explain latency |
| [`failover-alternates-2026-09.md`](failover-alternates-2026-09.md) | 2026-09-27 | 700 route-server members, 400,400 prefixes, 50 flappers whose prefixes partly fail over to alternates from 1 or 16 other members; three arms, three runs each | The RIB-side new-winner supplement was declined on its kill rule (CPU −11.5%, completion p50 inside main's spread); session-side mixed-pass shared encode cut down-pass daemon CPU 59.6% with completion p50 unchanged | Other fleet shapes, an isolated-host figure, or a completion-latency improvement |
| [`fanout-metrics-handle-2026-07.md`][fanout-metrics-handle-2026-07.md] | July 2026 | Homogeneous groups of 1–1,000 peers distributing 64 changed routes | Clone-once metrics handling reduced the measured distribution interval | Whole-daemon convergence |
| [`fib-kernel-dump-2026-08.md`][fib-kernel-dump-2026-08.md] | 2026-08-30 | 64 managed tables with 0, 1k, 5k, and 20k unrelated routes | Strict-table dump crossover and scaling on Linux 6.17 | Whole-reconcile latency, IPv6, realistic nexthops, or a shipped-code speedup |
| [First survivor UPDATE phase attribution](first-update-phase-attribution-2026-10.md) | 2026-10-06 | Six fresh processes, 18 flap rounds, 700 peers and 400,400 prefixes; matched control and diagnostic arms | Initial-table work remaining at trigger was 122.231 ms median; clean first-arrival p50 median was 133.376 ms | A causal A/B optimization, zero probe overhead, or a fresh comparator ranking |
| [Initial-table reconciliation qualification](initial-table-reconciliation-2026-10.md) | 2026-10-06 | Ordinary S3, 700 peers, 400,400 prefixes, 50 returning peers; six fresh processes and 18 rounds | First-survivor p50 improved 23.660 ms / 18.188%; all seven frozen bars passed, with withdrawal-tail diagnostics retained | Every-round or every-maximum improvement, GR-retained rejoin, or a comparator ranking |
| [`grouped-private-adj-rib-out-late-join-2026-07.md`][grouped-private-adj-rib-out-late-join-2026-07.md] | Unstated | Late join after a preloaded Loc-RIB, measured across client counts | Fresh grouped-join virtual-allocation reduction | A retained-RSS headline |
| [`grouped-withdrawal-fanout-2026-07.md`][grouped-withdrawal-fanout-2026-07.md] | July 2026 | Grouped withdrawal fanout across the disclosed member fleet | Absolute measurement-only baseline | Writer, socket, network, or end-to-end latency |
| [`grouped-withdrawal-probe-skip-2026-07.md`][grouped-withdrawal-probe-skip-2026-07.md] | July 2026 | Fixed 64-route withdrawal at 64, 256, and 1,000 members | Exact-probe skip improved measured medians by 6.80–9.33% | A result outside the fixed withdrawal shape |
| [GR EoR attribution](gr-eor-attribution-2026-10.md) | 2026-10-02 | Zero-change 1.2M-route EoRs with one and 148,667 synthetic live attribute sets | About 1.3 ms live-set GC and 2.8 ms exact stale counting in the diverse cell; unicast totals above 10 ms | A speedup, MRT/DFZ distribution, or post-withdrawal reclamation |
| [GR EoR stale-resolution attribution](gr-eor-stale-resolution-attribution-2026-10.md) | 2026-10-02 | Same zero-change 1.2M-route fixture with GR stale-sweep and clear timers | About 5.6–5.7 ms unicast stale sweeping, 3.0–3.5 ms stale clearing, and 2.8 ms exact counting | A safe scan removal, total EoR fix, or speedup claim |
| [`headline-refresh-jemalloc-2026-10.md`](headline-refresh-jemalloc-2026-10.md) | 2026-10-03 | IXP-700 S1/S2/S3 and IRR reload at 0% overlap, main (`481e0187d`) against the same-night harness-fix control (`370e211b9`), alternating, three runs per cell per arm, with the `reloadstall` harness linked against jemalloc in both arms | First headline rows free of the harness allocator artefact; S2 RIB transition faster on main (median 490 against 579 ms) without moving the reload clock; S1, S3 and IRR 0% harness completion within spread | Attribution of any delta to one change, a released-tree comparison, comparator daemons, RR1000, or IRR 10%/50% overlap |
| [`headline-refresh-v0730-2026-09.md`](headline-refresh-v0730-2026-09.md) | 2026-09-28 | IXP-700 S1/S2/S3, IRR reload at 0% overlap, and RR1000 on v0.73.0, v0.72.0 and v0.68.0, alternating, three or more runs per arm, plus a cross-harness v0.68.0 arm | v0.73.0 against the same-night v0.72.0 control; v0.68.0 reproduces its 2026-08-30 rows, so the v0.72.0 slowdown lies between the releases | IRR 10%/50% overlap, comparator daemons, or attribution of any delta to one change |
| [`headline-refresh-v0720-2026-09.md`](headline-refresh-v0720-2026-09.md) | 2026-09-26 | IXP-700 S1/S2/S3, IRR reload at 0% overlap, and RR1000 on v0.72.0 and current main, alternating, three or more runs per build | Main within run-to-run spread of the same-day v0.72.0 control, except consistently slower session establishment (about +0.1 s, unattributed) and small RR1000 shifts | IRR 10%/50% overlap, comparator daemons, or attribution of the gap to the August v0.68.0 rows |
| [`high-n-route-server-v0680-2026-08.md`][high-n-route-server-v0680-2026-08.md] | 2026-08-30 | Exact-source 2,500- and 5,000-peer route-server runs | Both high-N runs completed their session and route-count gates | A scaling law, interpolation, or extrapolation |
| [`irr-reload-comparison-2026-08.md`][irr-reload-comparison-2026-08.md] | 2026-08 | 320 members, 183,040 routes, 3.2M filter entries, eight reload roots | Same-host rustbgpd, BIRD, and OpenBGPD reload observations | A cause for later-reload growth or exact allocator comparison |
| [`irr-reload-current-comparators-2026-10-06.md`](irr-reload-current-comparators-2026-10-06.md) | 2026-10-06 | Unreleased rustbgpd `dcc9b6384`, BIRD 3.3.3 and OpenBGPD 9.3 at 320 members × 183,040 generated IPv4 prefixes, 0% overlap; three roots, four reloads per daemon, 36 rows | Same-run completion p50 of 0.578–0.606 s, 12.493–14.490 s and 44.429–59.541 s, all rows at 320/320 sessions with zero parse errors, with cgroup peaks through harness completion | 10% or 50% overlap, IXP S1/S2/S3, a release result, GoBGP, or attribution of any change to the comparator pins |
| [`irr-reload-grouped-per-client-best-2026-08.md`][irr-reload-grouped-per-client-best-2026-08.md] | 2026-08 | 320 members, 183,040 prefixes, four reloads per cell | Historical grouped per-client-best acceptance result | A speedup or the internal mechanism behind later-reload growth |
| [`irr-reload-realistic-mix-2026-08.md`][irr-reload-realistic-mix-2026-08.md] | 2026-08 | Canonical IRR scenario with controlled received-route overlap | Historical realistic-mix reload result | A same-commit A/B or the operational value of a hidden path |
| [`irr-reload-v0680-2026-08.md`][irr-reload-v0680-2026-08.md] | 2026-08-30 | 320 IPv4 members, 183,040 prefixes, three overlap levels | All 12 roots and 96 verifier rows passed exact route-count gates | IPv6, larger fleets, or other policy distributions |
| [`irr-transactional-apply-2026-08.md`][irr-transactional-apply-2026-08.md] | 2026-08 | 320-member, 183,040-route, 295.6 MB streamed candidate | Eight full transactional reload cycles completed and were confirmed | A memory optimization claim |
| [`ixp-matrix-2026-07.md`][ixp-matrix-2026-07.md] | Initial campaign 2026-07; latest refresh 2026-08-30 | 700-session route-server matrix for reload, churn, convergence, and memory | Dated same-host observations for rustbgpd, BIRD, and OpenBGPD | A universal memory win or cross-host ranking |
| [Qualified membership cell](ixp-membership-churn-qualified-2026-09.md) | 2026-09-20 | 700 unchanged announcers plus two rotating dual-stack receivers | All original gates pass after readiness service and terminal draining; earlier red evidence retained | Endurance, announcing-owner churn or a general capacity claim |
| [Initial-export readiness cell](ixp-initial-export-readiness-2026-09.md) | 2026-09-20 | Same 702-member workload with readiness service and the original Python cleanup | Zero readiness failures; full qualification remains red on a teardown reset warning | A passing scale qualification or a causal performance comparison |
| [Membership churn](ixp-membership-churn-2026-09.md) | 2026-09-20 | 700 unchanged announcers plus two rotating dual-stack receivers and dataset bindings | Preparation passes; full cell fails eight health deadlines; v0.70.0 rejects the first reload | A passing 702-member qualification or announcing-owner churn |
| [`ixp-dualstack-final-campaign-2026-09.md`](ixp-dualstack-final-campaign-2026-09.md) | 2026-09-10 | Fixed-source 90/10 and 50/50 dual-stack reloads at 200 and 700 members | All 13 cells qualify, including two four-cell 700-member campaigns; original cleanup-warning failures remain alongside supplemental assessments | Endurance qualification, another binary, or cross-daemon comparison |
| [`ixp-dualstack-2026-09-08.md`](ixp-dualstack-2026-09-08.md) | 2026-09-08 (stopped) | Dual-stack 90/10 and 50/50 operating campaign | Three accepted 200-member cells and one failed 200-member cell; planned 700-member cells not run | A completed 700-member result or cross-daemon comparison |
| [`ixp-dualstack-2026-09.md`][ixp-dualstack-2026-09.md] | 2026-09 (in progress) | Dual-stack route-server reload harness: 286 IPv4 + 286 IPv6 routes per member, permit-set-preserving and filtering policy changes, 20-member correctness rung run | Independent per-family completion with empty-family, missing, duplicate, leak, and bystander negative cases | Any 200- or 700-member result, a comparison with the IPv4-only matrix, or an IPv6 performance claim |
| [`ixp-dualstack-policy-noops-2026-09.md`](ixp-dualstack-policy-noops-2026-09.md) | 2026-09-08 | 200- and 700-member dual-stack filtering reloads after unchanged executable policies are retained | The 200-member cell passed the operating gate with a 345.378 ms median full-generation duration against 4,057.727 ms in the matched diagnostic; the 700-member cell failed operating acceptance | Independent repeated trials or a general readiness bound |
| [`ixp-dualstack-readiness-2026-09.md`](ixp-dualstack-readiness-2026-09.md) | 2026-09 | 200- and 700-member dual-stack filtering reloads with readiness service during policy replacement | The final normal 200- and 700-member runs passed the unchanged operating gate; earlier failed cells remain | A paired A/B isolating one change or a universal scheduling bound |
| [`jemalloc-runtime-options-2026-10.md`](jemalloc-runtime-options-2026-10.md) | 2026-10-08 | 700 peers × 400,400 prefixes S2 and the IRR 0% root, three legs per arm, plus the `GetPolicyStats` reload cell; jemalloc defaults against `_RJEM_MALLOC_CONF=background_thread:true` on the daemon only | Analyzer as run: INVALID (the read cell had no in-band calls); the predeclared prose rule gives MIXED. Headline cells: daemon cgroup peak +177 MiB (S2) and +93 MiB (IRR) at the median with separate ranges; IRR reload clocks −17 to −30 ms; defaults kept | Operator-read latency, `metadata_thp`, unprefixed `malloc` for C dependencies, statistical significance |
| [Join-cohort converged-rejoin qualification](join-cohort-converged-rejoin-2026-10.md) | 2026-10-10 | 700 route-server members, 400,400 prefixes, GR-retained converged rejoin at K = 1 and 50; three fresh processes and nine rounds per arm and K | K=50 slowest-joiner median fell from 5.972 s to 0.282 s with disjoint ranges; K=1, survivor-gap and readiness bars passed | K = 200 or 692, refresh coalescing, another shape, or a forwarding claim |
| [Join-cohort converged rejoin at K = 200 and 692](join-cohort-converged-rejoin-k200-k692-2026-10-13.md) | 2026-10-13 | 700 route-server members, 400,400 prefixes, GR-retained converged rejoin at K = 200 and 692; base `1d0e4e155` against main `9951192c3`, three fresh processes and nine rounds per arm and K | INVALID: two base K=200 processes failed the readiness rule (fixed in head by #3086), leaving 3 of 9 rounds. On the valid rounds the K=692 slowest-joiner median fell from 80.313 s to 1.257 s with disjoint ranges, and every bar passed | A PASS, a K=200 base distribution, attribution to one change, another shape, or a forwarding claim |
| [`known-path-accounting-2026-07.md`][known-path-accounting-2026-07.md] | July 2026 | Two BIRD peers, 100k prefixes each, one GoBGP monitor | Compact plain-unicast accounting reduced the measured common-case memory | An Add-Path memory win |
| [`lean-daemon-build-flavors-2026-07.md`][lean-daemon-build-flavors-2026-07.md] | July 2026 | Four release build flavors and their dependency inventories | Dependency and binary-size observations for the disclosed builds | Shipped prototype features or every production config ingress |
| [`memory-attribution-2026-08.md`][memory-attribution-2026-08.md] | 2026-08 | 100 peers × 1,000 routes, three fresh-build arms, five runs each | Attribution of the July memory step across the measured arms | Portable process-RSS or cross-host conclusions |
| [`mrt-snapshot-allocation-2026-07.md`][mrt-snapshot-allocation-2026-07.md] | July 2026 | Public snapshot encoder with ordinary and warm-checkpoint outputs | Bounded ordinary-output growth passed and was implemented | A completed warm-checkpoint preallocation result |
| [`otc-pristine-reconcile-2026-07.md`][otc-pristine-reconcile-2026-07.md] | July 2026 | Pristine OTC path, 64 routes, 1–1,000 homogeneous peers | Early return improved the exact pristine reconciliation case | Whole-daemon convergence or active OTC-blocked state |
| [`outbound-prefix-limit-admission-compaction-2026-07.md`][outbound-prefix-limit-admission-compaction-2026-07.md] | 2026-07 | Homogeneous IPv4 group, one run per revision and fleet size | Admission-compaction result for the archived harness shape | IPv6, Add-Path, heterogeneous groups, or mixed capabilities |
| [`outbound-prefix-limit-recovery-slicing-2026-07.md`][outbound-prefix-limit-recovery-slicing-2026-07.md] | 2026-07 | 400k IPv4 routes recovered across bounded member slices | Recovery became bounded actor turns at the measured fleet sizes | A short total recovery time |
| [`outbound-prefix-limit-scale-2026-07.md`][outbound-prefix-limit-scale-2026-07.md] | 2026-07 | Real daemon and TCP driver across grouped prefix-limit fleet sizes | Archived scale observations for admission, suppression, and recovery | Run-to-run variance or extrapolation past 100 members and 400k routes |
| [`outbound-prefix-limits-2026-07.md`][outbound-prefix-limits-2026-07.md] | 2026-07-24 | Pinned outbound-prefix-limit behavior harness | Limit, warning, teardown, and recovery behavior | Timing or performance |
| [`per-peer-rss-attribution-2026-07.md`][per-peer-rss-attribution-2026-07.md] | 2026-07 | 10/100 peers and 10k/100k BASE-route matrix | Both peer and route dimensions materially affect memory | “Memory tracks peers, not routes” |
| [`persisted-config-serialization-2026-08.md`][persisted-config-serialization-2026-08.md] | August 2026 | Legacy and bounded serialization over the same 342,422,071-byte config | Phase attribution and byte-identical serialization output | Portable conclusions from small `/proc` RSS movement |
| [`policy-attribution-criterion-2026-07.md`][policy-attribution-criterion-2026-07.md] | Unstated | Four Criterion policy-evaluation shapes with same-SHA and isolated controls | The measured deltas do not support CPU-gain attribution | Convergence, reload latency, throughput, or end-to-end gain |
| [`policy-fallback-per-peer-handoff-2026-07.md`][policy-fallback-per-peer-handoff-2026-07.md] | July 2026 | Clean policy transition with typed grouped and fallback outcomes | Per-member fallback work moved out of the clean actor poll | Total-work improvement or wall-clock scheduler latency |
| [`policy-regroup-shared-plan-2026-07.md`][policy-regroup-shared-plan-2026-07.md] | July 2026 | Four alternating reloads between pinned base and candidate revisions | Shared regroup-plan transition result for the disclosed fleet | General RIB-query latency during the transition |
| [`policy-transition-attribution-2026-10.md`][policy-transition-attribution-2026-10.md] | 2026-10-10 | 1,000 × 400 policy-stats reload cell at v0.73.0, #2952's parent and #2952; S2 700 × 400,400 and IRR 0% main against v0.75.0; S2 with 64 filtered routes | Same host and harness: RIB transition 576.5 ms at v0.73.0, 197.5 ms before #2952 and 56.0 ms after (Q1 PASS, Q4 PASS after re-analysis); a filtered route forces the per-peer path in both arms (Q3 PASS); Q2 INVALID on one missing v0.75.0 IRR memory value, its timing bar met | An end-to-end reload improvement at the 1,000-peer cell (cohort and SIGHUP → complete medians rose), a release result, or attribution of the steps before #2952 |
| [`prefix-retirement-2026-10.md`][prefix-retirement-2026-10.md] | 2026-10-02 | 400,400 IPv4 prefix index entries; three runs per arm | 62.4% fewer retirement instructions and 47.0% fewer cycles, retaining per-value checkpoints | End-to-end reload or IRR latency |
| [`prestaged-transition-inventory-2026-10.md`][prestaged-transition-inventory-2026-10.md] | 2026-10-04 | S2 reload-stall leg, 700 changed peers × 400,400 prefixes, ABBAAB 3 × 4 reloads per arm, instrumented builds of `65aa92cc0` vs the first #2930 commit | Fenced BuildInventory time 173.2 → 28.1 ms and changed-observer stall p50 364.9 → 208.3 ms (12-reload medians, no overlap between arms); one BuildInventory poll per fix reload; UPDATEs per member unchanged | Uninstrumented behaviour, the merged `aceacb435` code, other shapes or hosts, statistical significance, or completion/memory/CPU improvement (prestage grew by 132 ms) |
| [`private-single-best-fanout-2026-07.md`][private-single-best-fanout-2026-07.md] | 2026-07-30 | Manager-path fanout at 1, 8, 64, and 256 peers | Improvement at 8, 64, and 256 peers with linear absolute scaling there | A one-peer improvement |
| [`probe-mp-reach-borrowed-attrs-2026-08.md`][probe-mp-reach-borrowed-attrs-2026-08.md] | August 2026 | IPv6 MP_REACH exact-export probe with paired allocation campaigns | Removed a temporary attribute-vector clone in the measured path | RSS, live heap, convergence, or whole-daemon memory |
| [`readiness-checkpoint-clock-2026-10.md`][readiness-checkpoint-clock-2026-10.md] | 2026-10-03 | S2: 700 changed peers × 400,400 prefixes, ABBAABBA, four legs × four reloads per arm; main `aae915bb4` against #2920 head `5fedc3499` | Skipping the idle readiness-checkpoint clock read lowered the daemon's median SIGHUP → reload complete from 1,137.15 to 959.15 ms, and the RIB transition by about 129 ms, with separate per-reload ranges; deferred refresh dispatch rose by about 48 ms | Other shapes, operator-read latency, the merged build, a memory change, statistical significance |
| [`rebaseline-2026-07.md`][rebaseline-2026-07.md] | 2026-07 | Manager-direct RR fanout reconstruction and memory attribution | Post-update-group manager-phase and allocation breakdown | Transport, encode, writer, network, or backpressure cost |
| [`reload-authoritative-batch-discriminator-2026-08.md`][reload-authoritative-batch-discriminator-2026-08.md] | August 2026 | Two identical 320-member, 183,040-prefix roots on one candidate | Localized later-reload growth to registration/membership, with a negative adjudicator result | A mechanism, improvement, or authorization to optimize |
| [`reload-boundary-attribution-2026-10.md`](reload-boundary-attribution-2026-10.md) | October 2026 | 700 peers × 400,400 prefixes, all peers changed, four reloads per process, three control/probe pairs in AB/BA/AB order | FAIL: the probe raised changed-gap p50 by 26.81% (primary) and 23.84% (pooled) against the 2% overhead bar, so its phase measurements do not qualify | Production-tail attribution, the cause of the overhead, or any runtime change |
| [`reload-cpu-phases-2026-10.md`](reload-cpu-phases-2026-10.md) | October 2026 (offline; traces measured 2026-10-06) | Retained S2 traces from the export-probe delta receipt: 700 peers × 400,400 prefixes, four reloads, six legs in ABBAAB order, no new run | Most same-binary CPU variation lies outside reload windows: 17.800 of 18.205 extra CPU-seconds for 05-A | The cause of the variation, a mode classifier, a corrected arm effect, or a CPU regression or improvement |
| [`reload-flush-envelope-2026-07.md`][reload-flush-envelope-2026-07.md] | 2026-07 | 100-peer fleets with 100k, 300k, and 500k tables | Reload-flush depooling tracked fleet shape more than route volume | A fitted coefficient or fully orthogonalized peer-axis result |
| [`reload-generation-phase-attribution-2026-08.md`][reload-generation-phase-attribution-2026-08.md] | August 2026 | Two 320-member, 183,040-prefix roots with four SIGHUP reloads | Localized later-reload latency inside the synchronous authoritative RIB transition | A mechanism, latency improvement, or sufficient basis for a fix |
| [`reload-observer-tail-2026-10-06.md`](reload-observer-tail-2026-10-06.md) | 2026-10-06 | Native-loopback diagnostic, 700 peers × 400,400 prefixes, four reloads, one control and one probe process | Places most first-write tail time outside the sampled write future: matched writes took at most 0.194 ms; larger intervals were consumer entry to first admission and writer start to the observer event | Clean production tail estimates (the probe raised median maximum-gap p50 by about 5.38%), stable overhead, or any optimization or causal speedup |
| [`reload-stall-2026-07.md`][reload-stall-2026-07.md] | Initial campaign 2026-07-11; latest campaign 2026-07-16 | 700 clients, 400,400 routes, live churn, four reloads | Dated reload stall and completion observations | A settled RSS plateau from four cycles |
| [`revised-update-duplicate-table-2026-07.md`][revised-update-duplicate-table-2026-07.md] | 2026-07 | One clean UPDATE through the eBGP disposition branch | Fixed-table duplicate detection improved the measured parser fixture | A causal 21.73% speedup after the biased control |
| [`rib-criterion-noise-floor-2026-07.md`][rib-criterion-noise-floor-2026-07.md] | 2026-07 | Same-SHA controls plus isolated LLGR tag-lookup row | Establishes the host noise floor and one scoped CPU improvement | Convergence, pipeline, other sizes, or other hosts |
| [`rib-memory-v0680-2026-08.md`][rib-memory-v0680-2026-08.md] | 2026-08-30 | Twelve shared v0.67/v0.68 RIB memory shapes | Shared rows were byte-identical between releases | Whole-daemon RSS or live-table footprint |
| [`rib-ops-prefix-fixture-audit-2026-08.md`][rib-ops-prefix-fixture-audit-2026-08.md] | 2026-08 | Audit of the pre-fix prefix generator above 65,536 entries | Historical rows remain valid only for their duplicate-shaped workload | Unique-table throughput or high-N extrapolation |
| [`rib-rebaseline-2026-07-13.md`][rib-rebaseline-2026-07-13.md] | 2026-07-13 | Flood and churn shapes plus a two-peer 100k-route run | Production-encoder CPU attribution and a one-capture 210,338,877-byte live-heap component breakdown | Independently measured BIRD tester timeouts |
| [`rib-route-paging-2026-07.md`][rib-route-paging-2026-07.md] | Initial campaign 2026-07; ordered-index follow-up 2026-07-18 | Bounded unicast pages and grouped advertised-route materialization | Identified full-scope scans and removed grouped full-view cloning | Performance for the later ordered-index method without a receipt |
| [`route-refresh-readiness-2026-10.md`][route-refresh-readiness-2026-10.md] | 2026-10-10 | Converged-rejoin cell, 700 peers × 400,400 prefixes, K=1, three rounds; four cells per arm, base `85224b2e4` against #3038 | Base: 3 of 4 cells failed on one 200 ms readiness-probe timeout each during back-to-back full-table refresh replays (211–227 ms); fix: 4 of 4 passed with zero misses, replay 231–246 ms (about 9% slower) | A miss rate, other table sizes or families, concurrent-refresh coalescing, or a release result |
| [`route-server-1000-2026-07.md`][route-server-1000-2026-07.md] | Initial campaign 2026-07-20; latest refresh 2026-08-30 | 1,000 eBGP clients, 400k routes, uniform export policy | The real daemon completed the disclosed capacity and reload gates | Competitor comparison or universal forecast |
| [RFC 9324 local re-evaluation A/B](rpki-local-revalidation-2026-10-13.md) | 2026-10-13 | 700 dual-stack route-server members × 400,400 prefixes, reject-invalid import, 500,000 VRPs with a 0.39% Invalid share from a pinned 2026-08-08 snapshot; `local_revalidation` off and on at #3080 `7dc289613`, two cells per delta of 10, 100 and 1,000 VRPs | PASS: with local re-evaluation, zero ROUTE-REFRESH and zero replay (against 1,400 and 400,400 NLRI), settle 0.16–0.22 s and net CPU 0.17–0.29 s; 400,400 routes retained (1,574 rejects) at +52.5–69.8 MiB steady and +44.6–68.7 MiB delta peak | The store's own footprint, a delta that changes validity, clustered real Invalid routes, ASPA or IRR, or the merged code |
| [`rpki-validation-refresh-baseline-2026-10.md`][rpki-validation-refresh-baseline-2026-10.md] | 2026-10-03 | 700 dual-stack route-server members × 400,400 prefixes, reject-invalid import, 500,000 VRPs; two cells per RTR delta of 10, 100 and 1,000 replaced VRPs on main `481e0187d` | Median daemon cost at most 0.66 net CPU-seconds and 0.36 s settle, under the 1 CPU-second / 1 s bar; every delta still sent 1,400 ROUTE-REFRESH and members re-sent 400,400 NLRI | Other shapes, real member-router cost, ASPA or IRR refreshes, variance, or later builds |
| [`scale-receipt-2026-07.md`][scale-receipt-2026-07.md] | Initial campaign 2026-07-03; latest refresh 2026-08-30 | 1,000 RR clients × 100k routes in the rrharness | Absolute route-reflector fanout and memory baseline | Larger-fleet scaling or real-NIC behavior |
| [`shared-source-ordering-2026-07.md`][shared-source-ordering-2026-07.md] | 2026-07 | Multi-source speedup target with retained one-source guards | NO-GO because the 400k/1-source row regressed 5.298% | A shipped performance change |
| [`tcp-unsent-threshold-screen-2026-10.md`](tcp-unsent-threshold-screen-2026-10.md) | 2026-10-06 | 700 peers × 400,400 IPv4 prefixes, four reloads per leg; six native-loopback legs, three unset and three at a 65,536-byte TCP unsent threshold | NO-GO under the +2% completion gate: completion p50 median +3.846% while the observed cgroup peak median fell 275.559 MiB | Slow-reader, stopped-reader or RTT fleet acceptance, statistical significance, writer-wakeup attribution, or a production setting |
| [`tcp-unsent-threshold-128k-screen-2026-10.md`](tcp-unsent-threshold-128k-screen-2026-10.md) | 2026-10-06 | Same shape with six legs, three unset and three at a 131,072-byte threshold; baselines not pooled with the 64 KiB screen | NO-GO under the unchanged +2% gate: completion p50 median +4.378% while the observed cgroup peak median fell 338.922 MiB; container sizing should use whole-cgroup reload peaks | Fleet acceptance, statistical significance, another workload, or a production setting or default change |
| [`unicast-prefix-announcer-index-2026-08.md`][unicast-prefix-announcer-index-2026-08.md] | 2026-08 | Three admitted campaigns and six pairs per rung | Announcer-index compaction passed the bounded no-regression gate | Universal throughput speedup |
| [`v0.61.0-final-performance-2026-07.md`][v0.61.0-final-performance-2026-07.md] | 2026-07 | Three 1,000-client, 400k-route daemon runs plus Criterion rows | Absolute v0.61.0 release-candidate baseline | An A/B optimization or CPU-delta claim |
| [`wire-codec-allocation-2026-07.md`][wire-codec-allocation-2026-07.md] | July 2026 | Rich 11-attribute encode and six-attribute UPDATE validation fixtures | Measured fixture improvements of 28.34% and 90.57% | Framing, policy, RIB, fanout, sockets, or convergence |

[actor-ceiling-1m-2026-07.md]: actor-ceiling-1m-2026-07.md
[adj-rib-out-family-gauge-2026-07.md]: adj-rib-out-family-gauge-2026-07.md
[attr-intern-hashing-2026-08.md]: attr-intern-hashing-2026-08.md
[attr-intern-hashing-recheck-2026-08.md]: attr-intern-hashing-recheck-2026-08.md
[attribute-layout-2026-08.md]: attribute-layout-2026-08.md
[boxed-mp-path-attributes-2026-09.md]: boxed-mp-path-attributes-2026-09.md
[authoritative-policy-replacement-cursor-feasibility-2026-07.md]: authoritative-policy-replacement-cursor-feasibility-2026-07.md
[competitive-bgperf2-2026-07.md]: competitive-bgperf2-2026-07.md
[competitive-bgperf2-v0670-2026-08.md]: competitive-bgperf2-v0670-2026-08.md
[competitive-bgperf2-v0680-2026-08.md]: competitive-bgperf2-v0680-2026-08.md
[config-persistence-2026-07.md]: config-persistence-2026-07.md
[enhanced-route-refresh-2026-07.md]: enhanced-route-refresh-2026-07.md
[event-history-producer-2026-07.md]: event-history-producer-2026-07.md
[exact-export-fanout-2026-07.md]: exact-export-fanout-2026-07.md
[explain-cache-opt-in-2026-07.md]: explain-cache-opt-in-2026-07.md
[fanout-metrics-handle-2026-07.md]: fanout-metrics-handle-2026-07.md
[fib-kernel-dump-2026-08.md]: fib-kernel-dump-2026-08.md
[grouped-private-adj-rib-out-late-join-2026-07.md]: grouped-private-adj-rib-out-late-join-2026-07.md
[grouped-withdrawal-fanout-2026-07.md]: grouped-withdrawal-fanout-2026-07.md
[grouped-withdrawal-probe-skip-2026-07.md]: grouped-withdrawal-probe-skip-2026-07.md
[high-n-route-server-v0680-2026-08.md]: high-n-route-server-v0680-2026-08.md
[irr-reload-comparison-2026-08.md]: irr-reload-comparison-2026-08.md
[irr-reload-grouped-per-client-best-2026-08.md]: irr-reload-grouped-per-client-best-2026-08.md
[irr-reload-realistic-mix-2026-08.md]: irr-reload-realistic-mix-2026-08.md
[irr-reload-v0680-2026-08.md]: irr-reload-v0680-2026-08.md
[irr-transactional-apply-2026-08.md]: irr-transactional-apply-2026-08.md
[ixp-dualstack-2026-09.md]: ixp-dualstack-2026-09.md
[ixp-matrix-2026-07.md]: ixp-matrix-2026-07.md
[known-path-accounting-2026-07.md]: known-path-accounting-2026-07.md
[lean-daemon-build-flavors-2026-07.md]: lean-daemon-build-flavors-2026-07.md
[memory-attribution-2026-08.md]: memory-attribution-2026-08.md
[mrt-snapshot-allocation-2026-07.md]: mrt-snapshot-allocation-2026-07.md
[otc-pristine-reconcile-2026-07.md]: otc-pristine-reconcile-2026-07.md
[outbound-prefix-limit-admission-compaction-2026-07.md]: outbound-prefix-limit-admission-compaction-2026-07.md
[outbound-prefix-limit-recovery-slicing-2026-07.md]: outbound-prefix-limit-recovery-slicing-2026-07.md
[outbound-prefix-limit-scale-2026-07.md]: outbound-prefix-limit-scale-2026-07.md
[outbound-prefix-limits-2026-07.md]: outbound-prefix-limits-2026-07.md
[per-peer-rss-attribution-2026-07.md]: per-peer-rss-attribution-2026-07.md
[persisted-config-serialization-2026-08.md]: persisted-config-serialization-2026-08.md
[policy-attribution-criterion-2026-07.md]: policy-attribution-criterion-2026-07.md
[policy-fallback-per-peer-handoff-2026-07.md]: policy-fallback-per-peer-handoff-2026-07.md
[policy-regroup-shared-plan-2026-07.md]: policy-regroup-shared-plan-2026-07.md
[policy-transition-attribution-2026-10.md]: policy-transition-attribution-2026-10.md
[prefix-retirement-2026-10.md]: prefix-retirement-2026-10.md
[prestaged-transition-inventory-2026-10.md]: prestaged-transition-inventory-2026-10.md
[private-single-best-fanout-2026-07.md]: private-single-best-fanout-2026-07.md
[probe-mp-reach-borrowed-attrs-2026-08.md]: probe-mp-reach-borrowed-attrs-2026-08.md
[readiness-checkpoint-clock-2026-10.md]: readiness-checkpoint-clock-2026-10.md
[rebaseline-2026-07.md]: rebaseline-2026-07.md
[reload-authoritative-batch-discriminator-2026-08.md]: reload-authoritative-batch-discriminator-2026-08.md
[reload-flush-envelope-2026-07.md]: reload-flush-envelope-2026-07.md
[reload-generation-phase-attribution-2026-08.md]: reload-generation-phase-attribution-2026-08.md
[reload-stall-2026-07.md]: reload-stall-2026-07.md
[revised-update-duplicate-table-2026-07.md]: revised-update-duplicate-table-2026-07.md
[rib-criterion-noise-floor-2026-07.md]: rib-criterion-noise-floor-2026-07.md
[rib-memory-v0680-2026-08.md]: rib-memory-v0680-2026-08.md
[rib-ops-prefix-fixture-audit-2026-08.md]: rib-ops-prefix-fixture-audit-2026-08.md
[rib-rebaseline-2026-07-13.md]: rib-rebaseline-2026-07-13.md
[rib-route-paging-2026-07.md]: rib-route-paging-2026-07.md
[route-refresh-readiness-2026-10.md]: route-refresh-readiness-2026-10.md
[route-server-1000-2026-07.md]: route-server-1000-2026-07.md
[rpki-validation-refresh-baseline-2026-10.md]: rpki-validation-refresh-baseline-2026-10.md
[scale-receipt-2026-07.md]: scale-receipt-2026-07.md
[shared-source-ordering-2026-07.md]: shared-source-ordering-2026-07.md
[unicast-prefix-announcer-index-2026-08.md]: unicast-prefix-announcer-index-2026-08.md
[v0.61.0-final-performance-2026-07.md]: v0.61.0-final-performance-2026-07.md
[wire-codec-allocation-2026-07.md]: wire-codec-allocation-2026-07.md

## Supporting records

These files retain manifests, raw-output indexes, comparisons, verifier
summaries, and reproduction instructions. Their title and date are taken only
from that file; a directory name does not fill a missing date.

| Document | Date stated | Workload, shape, or role | Establishes | Does not establish |
|---|---|---|---|---|
| [Snapshot-churn recovery memory extracts](artifacts/update-group-recovery-snapshot-churn-2026-10-14/README.md) | 2026-10-14 | Numeric phase rows, exact source/build/binary/instrumentation hashes, archive digests and sanitized ownership summaries | Recomputable paired memory comparisons and admitted-proof accounting; qualifying and incomplete attempts remain separate | Public replay of original ownership checks, raw build/process logs or pooled comparisons across attempts |
| [Shared update-group recovery memory extracts](artifacts/update-group-shared-recovery-memory-2026-10-14/README.md) | 2026-10-14 | Original numeric phase rows, source/binary/instrumentation hashes, archive digests and sanitized ownership summaries for the eight-cell campaign | Recomputable memory comparisons and recovery/accounting evidence; failed and superseded attempts remain separate | Public replay of original ownership checks, raw build/process logs, or a pooled comparison across sources |
| [Update-group recovery memory extracts](artifacts/update-group-recovery-memory-2026-10-14/README.md) | 2026-10-14 | Eight hosted legs, 32 phase samples, exact numeric before/end snapshots and source/binary/instrumentation hashes | Recomputable memory ratios and compact recovery/accounting evidence | Full original ownership replay or raw build/process logs |
| [`artifacts/adj-rib-out-family-gauge-2026-07/README.md`](artifacts/adj-rib-out-family-gauge-2026-07/README.md) | Unstated | Exact unrounded estimates and controls for the linked family-gauge receipt | Unstated | Unstated |
| [`artifacts/adj-rib-out-family-gauge-2026-07/rejected-attempts.md`](artifacts/adj-rib-out-family-gauge-2026-07/rejected-attempts.md) | Unstated | Preflight-invalid and threshold-crossing attempts | Why those attempts were excluded | A retained result |
| [`artifacts/attribute-layout-2026-08/README.md`](artifacts/attribute-layout-2026-08/README.md) | Unstated | 100k, 500k, and 900k structural rows plus a 200k-route bgperf2 result | The container-layout migration was rejected before a prototype | A live-byte A/B or throughput result |
| [`artifacts/boxed-mp-path-attributes-2026-09/README.md`](artifacts/boxed-mp-path-attributes-2026-09/README.md) | Unstated | Structural rows, Criterion estimates, allocation counts, and DHAT owner summaries for the linked receipt | The retained evidence inventory | Unstated |
| [`artifacts/boxed-mp-real-table-2026-10/README.md`](artifacts/boxed-mp-real-table-2026-10/README.md) | October 2026 | Exact release cells and pairs, frozen DHAT labels, source-site excerpts, and provenance | The compact public evidence for the linked real-table memory receipt | Full raw profiles or logs |
| [`artifacts/boxed-mp-path-attributes-2026-09/codec-summary.md`](artifacts/boxed-mp-path-attributes-2026-09/codec-summary.md) | Unstated | Six-attempt wire-codec Criterion comparison summary | 12 improvements, 16 noise rows, and one confident regression (`update_parse_revised/ipv6_mp_add_path`) under the configured rule | Unstated |
| [`artifacts/boxed-mp-path-attributes-2026-09/export-probe-summary.md`](artifacts/boxed-mp-path-attributes-2026-09/export-probe-summary.md) | Unstated | Six-attempt `mp_exact_export_probe` Criterion comparison summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/boxed-mp-path-attributes-2026-09/parse-ipv6-summary.md`](artifacts/boxed-mp-path-attributes-2026-09/parse-ipv6-summary.md) | Unstated | Six-attempt revised-parse follow-up comparison including the IPv6 typical rows | No confident regressions under the configured rule | Unstated |
| [`artifacts/competitive-bgperf2-2026-07/README.md`](artifacts/competitive-bgperf2-2026-07/README.md) | 2026-07 | Four daemons, five fleet shapes, and three runs per shape | The retained inputs can recompute the linked receipt | Unstated |
| [`artifacts/competitive-bgperf2-v0680-2026-08/README.md`](artifacts/competitive-bgperf2-v0680-2026-08/README.md) | Unstated | Eighty rows across five fixed import shapes | The retained row and image inventory | A full-table campaign |
| [`artifacts/competitive-bgperf2-v0840-2026-11/README.md`](artifacts/competitive-bgperf2-v0840-2026-11/README.md) | 2026-11-22 | Sixty rows across five fixed import shapes | The retained rows, image IDs, seeds and per-run pairing counts | A full-table campaign |
| [`artifacts/controller-injection-2026-09/README.md`](artifacts/controller-injection-2026-09/README.md) | Unstated | Eight completed controller-injection cells with passive-receiver counts, paginated reconciliation, and metrics snapshots | The retained result and evidence inventory for the linked receipt | Unstated |
| [`artifacts/cross-daemon-v0801-s3-2026-10/README.md`](artifacts/cross-daemon-v0801-s3-2026-10/README.md) | 2026-10-25 | The three rustbgpd S3 legs of the v0.80.1 flap-storm addendum | Curated `comparison.json`, harness logs, status, RSS samples, VmHWM and cgroup readouts, provenance, gzipped daemon logs and the summarizer output | Competitor legs, scenario configurations or other cells |
| [`artifacts/cross-daemon-v0800-2026-10/README.md`](artifacts/cross-daemon-v0800-2026-10/README.md) | 2026-10-25 | All 12 matrix legs and 9 IRR roots of the v0.80.0 cross-daemon campaign, plus its Criterion, rrharness and bgperf2 outputs | Harness logs, status, RSS samples, VmHWM and cgroup readouts, provenance, IRR rows, gzipped rustbgpd daemon logs, and the extracted summary and tail CSVs | Scenario configurations or competitor daemon logs |
| [`artifacts/cross-daemon-v0750-2026-10/README.md`](artifacts/cross-daemon-v0750-2026-10/README.md) | 2026-10-04 to 2026-10-05 | All 12 matrix legs and 9 IRR roots of the v0.75.0 cross-daemon campaign | Harness logs, status, RSS samples, VmHWM and cgroup readouts, provenance, IRR rows, and the extracted summary and tail CSVs | Daemon logs or scenario configurations |
| [`artifacts/cross-daemon-v0740-2026-10/README.md`](artifacts/cross-daemon-v0740-2026-10/README.md) | 2026-10-03 to 2026-10-04 | All 18 matrix legs and 9 IRR roots of the v0.74.0 cross-daemon campaign | Harness logs, status, RSS samples, provenance, IRR rows, and the extracted summary and tail CSVs | Daemon logs or scenario configurations |
| [`artifacts/current-scale-v0680-2026-08/README.md`](artifacts/current-scale-v0680-2026-08/README.md) | Unstated | IXP-700 S2/S3, route-server-1000, and three RR1000 runs | Compact source-equivalent v0.68.0 evidence | Unstated |
| [`artifacts/enhanced-route-refresh-2026-07/README.md`](artifacts/enhanced-route-refresh-2026-07/README.md) | Unstated | One Enhanced Route Refresh peer with 100,000 IPv4 unicast routes | Retained phase, actor-duration, and memory boundaries | A 1M-route result |
| [`artifacts/enhanced-route-refresh-v0680-2026-08/README.md`](artifacts/enhanced-route-refresh-v0680-2026-08/README.md) | Unstated | Exact-release phase, correctness, actor-duration, and memory observations | The compact summary and provenance inventory | Unstated |
| [`artifacts/event-history-producer-2026-07/README.md`](artifacts/event-history-producer-2026-07/README.md) | 2026-07 | Criterion phases and four enabled/disabled full-daemon profiles | The machine-artifact and verdict inventory | Unstated |
| [`artifacts/explain-cache-opt-in-2026-07/README.md`](artifacts/explain-cache-opt-in-2026-07/README.md) | Unstated | Real-daemon explain-cache memory campaign across two source trees | The bounded retained artifact inventory | Unstated |
| [`artifacts/explain-cache-quiet-host-2026-10/README.md`](artifacts/explain-cache-quiet-host-2026-10/README.md) | October 2026 | Ten quiet-host cells, explain answers, cgroup wrapper and provenance | The compact public evidence for the linked explain-cache sizing receipt | Raw sample streams, logs or generated configurations |
| [First survivor phase extracts](artifacts/first-update-phase-attribution-2026-10/README.md) | 2026-10-06 | All 18 rounds and 5,850 instrumented survivor-rounds, leg receipts and signed stage spans | Recomputable endpoint, overhead and marker-correlation arithmetic with exact coverage checks | Public raw logs, full build/extraction audit, or independent observer replication |
| [Initial-table reconciliation extracts](artifacts/initial-table-reconciliation-2026-10/README.md) | 2026-10-06 | All 18 rounds, 900 returning-peer and 11,700 survivor observations, compact native receipts | Recomputable endpoints, process pairs, exact coverage and frozen payoff/regression bars | Public raw logs or independent build/extraction audit |
| [`artifacts/fanout-source-stack-2026-07/README.md`](artifacts/fanout-source-stack-2026-07/README.md) | Unstated | Four six-attempt, five-shape Criterion comparisons | Exact aggregate statistics and retained inputs | Unstated |
| [`artifacts/failover-alternates-2026-09/README.md`](artifacts/failover-alternates-2026-09/README.md) | 2026-09-27 | Every run and round of the failover alternates cell | Per-round CSVs, harness output, daemon mixed-pass path counts and warnings | Full daemon logs |
| [`artifacts/fanout-source-stack-2026-07/metrics-before-after-summary.md`](artifacts/fanout-source-stack-2026-07/metrics-before-after-summary.md) | Unstated | Criterion before/after comparison summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/fanout-source-stack-2026-07/metrics-same-sha-summary.md`](artifacts/fanout-source-stack-2026-07/metrics-same-sha-summary.md) | Unstated | Criterion same-SHA comparison summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/fanout-source-stack-2026-07/otc-before-after-summary.md`](artifacts/fanout-source-stack-2026-07/otc-before-after-summary.md) | Unstated | OTC before/after Criterion comparison summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/fanout-source-stack-2026-07/otc-same-sha-summary.md`](artifacts/fanout-source-stack-2026-07/otc-same-sha-summary.md) | Unstated | OTC same-SHA Criterion comparison summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/grouped-exact-precommit-2026-07/README.md`](artifacts/grouped-exact-precommit-2026-07/README.md) | 2026-07 | Campaign 3 of the grouped exact-export fanout receipt | Retained result rows, hashes, gate decisions, and completion marker | Unstated |
| [`artifacts/grouped-private-adj-rib-out-late-join-2026-07/README.md`](artifacts/grouped-private-adj-rib-out-late-join-2026-07/README.md) | Unstated | Same-host A/B/B/A late-join campaign | The complete retained inputs for the linked receipt | Unstated |
| [`artifacts/grouped-withdrawal-fanout-2026-07/README.md`](artifacts/grouped-withdrawal-fanout-2026-07/README.md) | Unstated | Exact-commit grouped-withdrawal baseline campaign | Retained estimates, workload, and claim boundary | Unstated |
| [`artifacts/grouped-withdrawal-probe-skip-2026-07/README.md`](artifacts/grouped-withdrawal-probe-skip-2026-07/README.md) | Unstated | A/B/B/A grouped-withdrawal exact-probe campaign at 8, 64, 256, and 1,000 members | A manager-path improvement at 64, 256, and 1,000 members | An 8-member, full-daemon, convergence, or network-throughput result |
| [GR EoR raw inputs](artifacts/gr-eor-attribution-2026-10/README.md) | 2026-10-02 | Six one-sample JSON rows across two instrumentation binaries | Source and executable identities, fixture invariants, and raw component times | A same-binary comparison between the first four-mode sample and later diversity control |
| [GR EoR stale-resolution raw inputs](artifacts/gr-eor-stale-resolution-2026-10/README.md) | 2026-10-02 | Same-binary one-set and 148,667-set dual-stack controls | Source and binary identity, fixture invariants, and raw stale-resolution times | A latency bound, post-withdrawal reclamation, or production optimization |
| [`artifacts/headline-refresh-v0730-2026-09/README.md`](artifacts/headline-refresh-v0730-2026-09/README.md) | 2026-09-28 | Matrix, IRR 0%, RR1000 and cross-harness runs for v0.73.0, v0.72.0 and v0.68.0, plus the campaign driver | Logs, status, provenance, RSS samples, daemon-log reload intervals, and a per-value summary | Full daemon logs or scenario configurations |
| [`artifacts/headline-refresh-v0720-2026-09/README.md`](artifacts/headline-refresh-v0720-2026-09/README.md) | 2026-09-26 | Matrix, IRR 0%, and RR1000 runs for v0.72.0 and current main | Logs, status, provenance, RSS samples, and a per-value summary | Full daemon logs or scenario configurations |
| [`artifacts/high-n-route-server-v0680-2026-08/README.md`](artifacts/high-n-route-server-v0680-2026-08/README.md) | Unstated | Exact-source 2,500- and 5,000-peer runs | Status, timing, settled RSS, and provenance rows | A replayable binary package |
| [`artifacts/honor-policy-waits-2026-09-12/README.md`](artifacts/honor-policy-waits-2026-09-12/README.md) | 2026-09-12 | Two honor-only SIGHUP edits across 1,000 eBGP peers with timed CLI probes | Every call met the 2-second budget and both reloads completed at the candidate revision | Soak qualification or a general operator deadline |
| [`artifacts/installed-import-counters-2026-09-13/README.md`](artifacts/installed-import-counters-2026-09-13/README.md) | Unstated | Installed import-counter descriptor construction, publication, and release at 1,000 peers | Allocation counts, requested bytes, and elapsed ranges for the disclosed label and cache shapes | A cold/warm speedup comparison or configuration limit |
| [`artifacts/installed-import-counters-isolated-2026-09-13/README.md`](artifacts/installed-import-counters-isolated-2026-09-13/README.md) | 2026-09-13 | Isolated-generator CPU placement control of the import-counter diagnostic | A comparison under the observed phase and delivered load | A scheduler-cause proof, soak qualification, or release gate |
| [`artifacts/irr-reload-comparison-2026-08/README.md`](artifacts/irr-reload-comparison-2026-08/README.md) | 2026-08 | Four verified sealed comparison roots | Verifier output and sealed-root identity digests | Unstated |
| [`artifacts/irr-reload-current-comparators-2026-10-06/README.md`](artifacts/irr-reload-current-comparators-2026-10-06/README.md) | 2026-10-06 | Three IRR 0% roots with all three daemons, 36 reload rows | Unedited root and cell rows, status, RSS samples, memory readouts, identity, the saved cross-root verifier result, and re-extraction commands | Full daemon or harness logs, configurations, or an independent `validate_root` rerun |
| [`artifacts/irr-reload-grouped-per-client-best-2026-08/README.md`](artifacts/irr-reload-grouped-per-client-best-2026-08/README.md) | 2026-08 | Eight roots across announcement overlap points 0.1 and 0.5 | Verifier output, received-view identities, and root digests | Unstated |
| [`artifacts/irr-reload-realistic-mix-2026-08/README.md`](artifacts/irr-reload-realistic-mix-2026-08/README.md) | 2026-08 | Eight roots across announcement overlap points 0.1 and 0.5 | Verifier output and sealed-root identity digests | Unstated |
| [`artifacts/irr-reload-v0680-2026-08/README.md`](artifacts/irr-reload-v0680-2026-08/README.md) | 2026-08-30 | Twenty-four comparison and eight grouped-control rows per overlap point | Every verifier-approved row and derived RSS peak | An exact-tag run |
| [`artifacts/irr-transactional-apply-2026-08/README.md`](artifacts/irr-transactional-apply-2026-08/README.md) | 2026-08 | Two verified sealed transactional-apply roots | Verifier output, transaction lifecycle, and identity digests | Unstated |
| [`artifacts/ixp-exact-export-cohorts-2026-07/README.md`](artifacts/ixp-exact-export-cohorts-2026-07/README.md) | Unstated | IXP exact-export cohort summaries and production state-machine counters | Aggregate estimates and first-invocation counters | Raw samples |
| [`artifacts/ixp-dualstack-final-campaign-2026-09/README.md`](artifacts/ixp-dualstack-final-campaign-2026-09/README.md) | 2026-09-10 | Source/build binding, complete command capture, and both gate versions | All 13 measurements, complete health capture, and reproducible original/supplemental assessments | Replacing original failures or qualifying another binary |
| [`artifacts/ixp-dualstack-2026-09-08/README.md`](artifacts/ixp-dualstack-2026-09-08/README.md) | 2026-09-08 | Source/binary binding and dual-stack operating cells | Four 200-member cells, warning review, and retained failed 200- and 700-member diagnostics | Unrun acceptance cells or complete 700-member operating proof |
| [`artifacts/ixp-dualstack-2026-09/README.md`](artifacts/ixp-dualstack-2026-09/README.md) | 2026-09 | Pinned dual-stack shape (400,400 total = 200,200 per family at 700 members) and the 20-member correctness cells | The shape definition committed before measurement and the rung-1 raw cells | A 700-member result |
| [`artifacts/ixp-dualstack-policy-noops-2026-09/README.md`](artifacts/ixp-dualstack-policy-noops-2026-09/README.md) | Unstated | Inputs, instruments, gate, and build bindings for the 200- and 700-member policy-reload reduction cells | The retained evidence behind the linked receipt, including the failed 700-member cell | Rewritten earlier measurements |
| [`artifacts/ixp-dualstack-readiness-2026-09/README.md`](artifacts/ixp-dualstack-readiness-2026-09/README.md) | Unstated | Seven completed readiness cells with source and build bindings | Per-cell gate results and health-capture completeness | A qualification of another binary |
| [`artifacts/ixp-initial-export-readiness-2026-09/README.md`](artifacts/ixp-initial-export-readiness-2026-09/README.md) | Unstated | Readiness-corrected 702-member cell evidence, original qualification, and provenance | The retained evidence; the sole qualification failure is a teardown `ConnectionReset` warning | Unstated |
| [`artifacts/ixp-matrix-2026-07/v0840-refresh-2026-11/README.md`](artifacts/ixp-matrix-2026-07/v0840-refresh-2026-11/README.md) | 2026-11-22 | All 12 matrix legs of the v0.84.0 cross-daemon matrix: rustbgpd, BIRD 3.3.3 and OpenBGPD 9.3, two runs each | Harness logs, status, RSS samples, VmHWM and cgroup readouts, provenance, gzipped rustbgpd daemon logs, the extracted summary and tail CSVs, and a checksum manifest | Scenario configurations, competitor daemon logs or IRR roots |
| [`artifacts/ixp-matrix-2026-07/README.md`](artifacts/ixp-matrix-2026-07/README.md) | 2026-07 | Seven hundred peers and 400,400 prefixes across three daemons | Raw data behind the linked route-server matrix | Unstated |
| [`artifacts/ixp-membership-churn-2026-09/README.md`](artifacts/ixp-membership-churn-2026-09/README.md) | Unstated | 20+2 preparation, 702-member qualification, and v0.70.0 first-reload rejection archives | Preparation passes; the 702-member qualification fails on eight health deadlines | Unstated |
| [`artifacts/ixp-membership-churn-qualified-2026-09/README.md`](artifacts/ixp-membership-churn-qualified-2026-09/README.md) | Unstated | Fresh 702-member cell with initial-export readiness service and the corrected terminal lifecycle | The original passing qualification and its provenance | Unstated |
| [`artifacts/jemalloc-runtime-options-2026-10/README.md`](artifacts/jemalloc-runtime-options-2026-10/README.md) | October 2026 | All 12 headline legs, the two completed policy-stats runs, the predeclared bars, analyzer, allocator watcher and its per-daemon rows | The compact public evidence for the linked jemalloc run-time option receipt | Daemon logs, scenario configurations or metrics scrapes |
| [First-group build registration comparison data](artifacts/first-group-build-registration-2026-11/README.md) | 2026-11-19 | All 16 scale cells and six control cells, source commits, executable hashes and both harness patches | Recomputable per-cell intervals, work counters and memory ratios behind the linked receipt | Raw logs, quiet-host samples or binaries |
| [Join-cohort converged-rejoin evidence](artifacts/join-cohort-converged-rejoin-2026-10/README.md) | 2026-10-10 | All 12 cells and 36 rounds, harness logs, quiet samples and identities | Recomputable per-round samples and the predeclared B1–B4 verdict | Daemon logs or binaries |
| [Join-cohort converged rejoin K = 200 and 692 evidence](artifacts/join-cohort-converged-rejoin-k200-k692-2026-10-13/README.md) | 2026-10-13 | All 12 cells including the two invalid ones, harness logs, quiet samples, readiness-miss extract, manifest and the driver's local patch | Recomputable samples and the INVALID verdict with the in-repository analyzer | Daemon logs or binaries |
| [`artifacts/known-path-accounting-2026-07/README.md`](artifacts/known-path-accounting-2026-07/README.md) | July 2026 | Eight admitted bgperf2 rows with sixteen BIRD logs | The manifest, route-count rows, and zero `RMT` log scan | Independent timeout evidence from bgperf2's structural field |
| [`artifacts/memory-attribution-2026-08/README.md`](artifacts/memory-attribution-2026-08/README.md) | 2026-08 | Seven sealed coarse-to-single-commit campaigns | Preregistered manifests, result tables, verdicts, and identity seals | Unstated |
| [`artifacts/mrt-attribute-scratch-2026-09/README.md`](artifacts/mrt-attribute-scratch-2026-09/README.md) | 2026-09 | `snapshot_allocation` encoder bench at `ixp-700` and `dual-full-feed`, control against one reused attribute buffer | Allocation calls halved and encode time 12.86% / 14.09% lower with byte-identical output | Daemon dump wall time, which also covers RIB collection and file I/O |
| [`artifacts/mrt-ipv6-mp-reach-2026-09/README.md`](artifacts/mrt-ipv6-mp-reach-2026-09/README.md) | 2026-09 | `snapshot_allocation` encoder bench at `ipv6-full-feed`, `ixp-700`, and `dual-full-feed` across control, scratch, and stack-built MP_REACH arms | The stack-built MP_REACH removed 800,800 allocation calls and 3.36% of encode time on `ipv6-full-feed` over the scratch arm, with byte-identical output | Daemon dump wall time |
| [`artifacts/mrt-snapshot-allocation-2026-07/README.md`](artifacts/mrt-snapshot-allocation-2026-07/README.md) | Unstated | Two-shape ordinary and warm-checkpoint allocation control | Feasibility evidence for a separately measured candidate | A future candidate's speedup or timing comparator |
| [`artifacts/operator-query-wait-2026-09-12/README.md`](artifacts/operator-query-wait-2026-09-12/README.md) | 2026-09-12 | Two reloads of a 1,000-peer route server with 16 timed CLI calls | The exported operator query wait histogram reconciles with the observed calls | Soak qualification or a general operator deadline guarantee |
| [`artifacts/outbound-prefix-limit-admission-compaction-2026-07/README.md`](artifacts/outbound-prefix-limit-admission-compaction-2026-07/README.md) | Unstated | One cell per revision and fleet size through 100 members and 400,000 IPv4 routes | The acceptance allocator delta and behavior summary | Exact retained-heap ownership, run variance, or larger-shape extrapolation |
| [`artifacts/outbound-prefix-limit-recovery-slicing-2026-07/README.md`](artifacts/outbound-prefix-limit-recovery-slicing-2026-07/README.md) | Unstated | One source, 400,000 IPv4 routes, and 1, 10, or 100 recovering members | The six-cell recovery summary | Run variance or reduced total replay work |
| [`artifacts/outbound-prefix-limit-scale-2026-07/README.md`](artifacts/outbound-prefix-limit-scale-2026-07/README.md) | Unstated | One source and 400,000 IPv4 routes across the retained fleet sizes | Scale rows and adjacent same-SHA control subtraction | Run-to-run variance |
| [`artifacts/per-peer-rss-attribution-2026-07/README.md`](artifacts/per-peer-rss-attribution-2026-07/README.md) | Unstated | Real-daemon peer and BASE-route RSS attribution campaign | The exact 6,150,300-byte eager-reserve allocation stack | An attributable RSS improvement |
| [`artifacts/persisted-config-serialization-2026-08/README.md`](artifacts/persisted-config-serialization-2026-08/README.md) | Unstated | AB/BA/AB serialization of 320 policy definitions with 10,000 statements each | Byte identity and the retained memory and latency gates | Unstated |
| [`artifacts/policy-attribution-criterion-2026-07/README.md`](artifacts/policy-attribution-criterion-2026-07/README.md) | Unstated | Six-attempt policy-attribution Criterion package | The retained row classifications and verifier inputs | Unstated |
| [`artifacts/policy-attribution-criterion-2026-07/control-summary.md`](artifacts/policy-attribution-criterion-2026-07/control-summary.md) | Unstated | Same-SHA Criterion comparison summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/policy-attribution-criterion-2026-07/isolated-summary.md`](artifacts/policy-attribution-criterion-2026-07/isolated-summary.md) | Unstated | Isolated Criterion comparison summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/policy-attribution-criterion-2026-07/red-proofs.md`](artifacts/policy-attribution-criterion-2026-07/red-proofs.md) | Unstated | Independent verifier mutations | The named mutations make their verifier paths fail | Unstated |
| [`artifacts/policy-reload-cohort-partition-2026-07/README.md`](artifacts/policy-reload-cohort-partition-2026-07/README.md) | Unstated | Seven hundred sessions, 400,400 routes, 600 changed peers, 100 stable peers, and four reloads | Completion p50 improved 116.185 times while delivery-gap p50 worsened 2.070 times | An unconditional performance acceptance or sub-second delivery stall |
| [`artifacts/policy-reload-cohort-partition-2026-07/REPRODUCE.md`](artifacts/policy-reload-cohort-partition-2026-07/REPRODUCE.md) | Unstated | Reproduction instructions for the mixed export-policy reload campaign | Unstated | Unstated |
| [`artifacts/policy-set-store-2026-07/README.md`](artifacts/policy-set-store-2026-07/README.md) | 2026-07 | Common sets at 1, 10, 100, and 1,000 peers plus unique sets around 32-peer chunk boundaries | Bounded chunk sharing passed its common-set and unique-set gates | Arbitrarily many distinct sets per peer or a shipped CPU-regression claim |
| [`artifacts/policy-stats-owner-published-2026-09-26/README.md`](artifacts/policy-stats-owner-published-2026-09-26/README.md) | 2026-09-26 | Isolated `GetPolicyStats` reload cell at 1,000 route-server peers across the ADR-0136 slices | The in-band summed capture stage fell from 469 ms to under 1 ms on merged main, passing the flat criterion at this shape | Soak qualification, larger fleets, other placements or a general operator deadline |
| [`artifacts/private-single-best-fanout-2026-07/README.md`](artifacts/private-single-best-fanout-2026-07/README.md) | Unstated | Sanitized control and A/B summaries with exact Criterion estimates | The retained artifact inventory | Unstated |
| [`artifacts/private-single-best-fanout-2026-07/ab-summary.md`](artifacts/private-single-best-fanout-2026-07/ab-summary.md) | Unstated | Private single-best A/B Criterion summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/private-single-best-fanout-2026-07/control-summary.md`](artifacts/private-single-best-fanout-2026-07/control-summary.md) | Unstated | Private single-best same-SHA Criterion summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/raw-bridge-event-skew-2026-08/README.md`](artifacts/raw-bridge-event-skew-2026-08/README.md) | 2026-08-31 | One 4,000-pair run for each of six kernel and traffic-profile tuples | Every measured pair was FDB-first, with descriptive inter-arrival observations | Variance, a worst-case bound, freshness window, kernel regression, or production behavior |
| [`artifacts/reload-generation-phase-attribution-2026-08/README.md`](artifacts/reload-generation-phase-attribution-2026-08/README.md) | Unstated | Two four-row campaigns with 320 sessions | Later-reload growth is inside the synchronous batched authoritative RIB transition | The internal mechanism, an improvement, or authorization to optimize |
| [`artifacts/reload-stall-2026-07-16/README.md`](artifacts/reload-stall-2026-07-16/README.md) | 2026-07-16 | Accepted 700-member, 400,400-route reload-stall campaign outputs | The raw outputs behind the linked receipt's current numbers | Unstated |
| [`artifacts/revised-update-duplicate-table-2026-07/README.md`](artifacts/revised-update-duplicate-table-2026-07/README.md) | Unstated | Six same-revision and six immediate-baseline/candidate pairs plus allocation diagnostics | One allocation and 48 requested bytes removed per call, plus a narrower fixture-scoped timing separation | A formal bias correction, daemon, fleet, full-table, network, convergence, or RSS result |
| [`artifacts/revised-update-duplicate-table-2026-07/REPRODUCE.md`](artifacts/revised-update-duplicate-table-2026-07/REPRODUCE.md) | Unstated | Reproduction instructions for the duplicate-table comparisons | Unstated | Unstated |
| [`artifacts/revised-update-duplicate-table-2026-07/control-summary.md`](artifacts/revised-update-duplicate-table-2026-07/control-summary.md) | Unstated | Same-revision Criterion comparison summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/revised-update-duplicate-table-2026-07/target-summary.md`](artifacts/revised-update-duplicate-table-2026-07/target-summary.md) | Unstated | Immediate-baseline/candidate Criterion summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/rib-criterion-noise-floor-2026-07/README.md`](artifacts/rib-criterion-noise-floor-2026-07/README.md) | Unstated | Four six-attempt Criterion comparisons | The retained noise-floor and isolated-row evidence | Unstated |
| [`artifacts/rib-criterion-noise-floor-2026-07/runs/control-adj-rib-in-same-sha/summary.md`](artifacts/rib-criterion-noise-floor-2026-07/runs/control-adj-rib-in-same-sha/summary.md) | Unstated | Adj-RIB-In same-SHA Criterion summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/rib-criterion-noise-floor-2026-07/runs/control-pipeline-bulk-same-sha/summary.md`](artifacts/rib-criterion-noise-floor-2026-07/runs/control-pipeline-bulk-same-sha/summary.md) | Unstated | Pipeline and bulk same-SHA Criterion summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/rib-criterion-noise-floor-2026-07/runs/llgr-tag-guard-isolated/summary.md`](artifacts/rib-criterion-noise-floor-2026-07/runs/llgr-tag-guard-isolated/summary.md) | Unstated | Isolated LLGR tag-guard Criterion summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/rib-criterion-noise-floor-2026-07/runs/v0.60.0-to-head/summary.md`](artifacts/rib-criterion-noise-floor-2026-07/runs/v0.60.0-to-head/summary.md) | Unstated | v0.60.0-to-head Criterion summary | No confident regressions under the configured rule | Unstated |
| [`artifacts/rib-memory-v0680-2026-08/README.md`](artifacts/rib-memory-v0680-2026-08/README.md) | Unstated | Twelve shared v0.67/v0.68 shapes and six v0.68-only shapes | The complete compact comparison output | A/B deltas for the six v0.68-only rows |
| [`artifacts/rib-rebaseline-2026-07-13/README.md`](artifacts/rib-rebaseline-2026-07-13/README.md) | 2026-07-13 | Eight CPU profiles and the full-daemon memory-attribution run | The revision-pinned artifact and classifier inventory | Unstated |
| [`artifacts/rib-route-paging-2026-07/README.md`](artifacts/rib-route-paging-2026-07/README.md) | 2026-07-13 | Four-repetition route-paging matrix | The retained matrix and manifest inventory | Unstated |
| [`artifacts/rib-route-paging-2026-07/ordered-index-ab/ab-final-post-fix.md`](artifacts/rib-route-paging-2026-07/ordered-index-ab/ab-final-post-fix.md) | Unstated | Three-group ordered-index post-fix A/B | Confident recompute regressions remained at sizes 1, 2, 4, and 8 | Unstated |
| [`artifacts/rib-route-paging-2026-07/ordered-index-ab/ab-initial-repro.md`](artifacts/rib-route-paging-2026-07/ordered-index-ab/ab-initial-repro.md) | Unstated | Two-attempt initial ordered-index reproduction | No confident regressions under the configured rule | A conclusion beyond the insufficient attempt count |
| [`artifacts/rib-route-paging-2026-07/ordered-index-ab/ab-noop-discriminator.md`](artifacts/rib-route-paging-2026-07/ordered-index-ab/ab-noop-discriminator.md) | Unstated | Three-attempt no-op-body discriminator | Confident recompute regressions at sizes 1, 4, and 8 | Unstated |
| [`artifacts/rib-route-paging-2026-07-route-churn-control.md`](artifacts/rib-route-paging-2026-07-route-churn-control.md) | 2026-07-13 | Four counterbalanced route-churn comparisons | No confident regression | Unstated |
| [`artifacts/rib-summary-rollback-2026-09-12/README.md`](artifacts/rib-summary-rollback-2026-09-12/README.md) | 2026-09-12 | Baseline/candidate pair of authoritative rollbacks at 1,000 route-server peers | Both runs kept operator reads within the 2-second deadline; the candidate served eight calls inside its frozen-summary interval | A reproduced baseline deadline failure or a speedup |
| [RFC 9324 local re-evaluation evidence](artifacts/rpki-local-revalidation-2026-10-13/README.md) | 2026-10-13 | All 12 cells: daemon-event, metrics and neighbor extracts, cgroup readings, poll and readiness samples, harness and RTR cache logs, fixture provenance and the as-run scripts | The summary and per-cell rows, recomputed from the extracts | Full daemon logs, metrics scrapes, binaries or the VRP fixtures |
| [`artifacts/route-server-1000-2026-07/README.md`](artifacts/route-server-1000-2026-07/README.md) | Unstated | Real-daemon 1,000-peer route-server campaign artifacts | The bounded retained artifact inventory | Unstated |
| [`artifacts/selection-deferral-release-v0680-2026-08/README.md`](artifacts/selection-deferral-release-v0680-2026-08/README.md) | Unstated | Three timer-release modes at 700 peers and 400,400 routes, five runs per variant | Fully reusable homogeneous-wire cohorts improved 35.83 to 66.09 times | Whole-daemon convergence, policy reload timing, mixed-capability fleets, or fallback paths |
| [`artifacts/session-notification-flapstorm-2026-08/README.md`](artifacts/session-notification-flapstorm-2026-08/README.md) | 2026-08-25 | One 700-session, 400,400-prefix run with three 50-session flap rounds | All ten checkpoints drained notification accounting to zero | Handling completion, queue capacity, latency, memory, or an optimization bound |
| [`artifacts/tcp-unsent-threshold-screen-2026-10/README.md`](artifacts/tcp-unsent-threshold-screen-2026-10/README.md) | October 2026 | All six legs and 24 reload rows of the 64 KiB screen | Reload CSV rows, per-leg peaks and audits, CPU brackets, provenance, archived raw hashes, and a recompute script for the published comparison | Unpublished raw traces or writer-wakeup attribution |
| [`artifacts/tcp-unsent-threshold-128k-screen-2026-10/README.md`](artifacts/tcp-unsent-threshold-128k-screen-2026-10/README.md) | October 2026 | All six legs and 24 reload rows of the 128 KiB screen | Reload CSV rows, per-leg peaks and audits, CPU brackets, provenance, archived raw hashes, and a recompute script for the published comparison | Unpublished raw traces or pooling with the 64 KiB baselines |
| [`artifacts/unicast-prefix-announcer-index-2026-08/README.md`](artifacts/unicast-prefix-announcer-index-2026-08/README.md) | Unstated | Isolated allocator rows and 24 accepted A/B pairs from three campaigns | The verifier-bound memory and paired-result inventory | Unstated |
| [`artifacts/v0.61.0-final-performance-2026-07/README.md`](artifacts/v0.61.0-final-performance-2026-07/README.md) | Unstated | Three real-daemon route-server runs and one Criterion archive | The absolute release-tip baseline artifact inventory | An A/B optimization or CPU-delta claim |
| [`artifacts/v0.61.0-final-performance-2026-07/commands.md`](artifacts/v0.61.0-final-performance-2026-07/commands.md) | Unstated | Reproduction commands for the release-tip baseline | Unstated | Unstated |
| [`artifacts/wire-codec-allocation-2026-07/README.md`](artifacts/wire-codec-allocation-2026-07/README.md) | Unstated | Rich attribute-encode and six-attribute validation artifacts | The retained estimates, diagnostics, controls, and hashes | Unstated |
| [`artifacts/wire-codec-allocation-2026-07/red-proofs.md`](artifacts/wire-codec-allocation-2026-07/red-proofs.md) | Unstated | Six mutation-sensitive allocation-receipt gates | Exact output, error semantics, and diagnostic sensitivity | RSS, jemalloc, retained or peak heap, deallocation, or whole-daemon evidence |
| [`artifacts/wire-codec-production-parser-2026-07/README.md`](artifacts/wire-codec-production-parser-2026-07/README.md) | Unstated | Production parser, IPv6 MP Add-Path, and attribute encode/decode rows | Production-path coverage and sensitivity to each named path | An optimization or before/after performance gain |

## Metadata gaps

Every top-level Markdown file in this directory other than this index,
methodology pages included, has a primary record. Some files under
`artifacts/` have no row of their own, such as
[`artifacts/ixp-dualstack-2026-09-08/200-validation-50-P/warning-review.md`](artifacts/ixp-dualstack-2026-09-08/200-validation-50-P/warning-review.md);
reach them through their parent receipt.
Supporting artifacts often rely on their parent receipt for context; this
index deliberately leaves their own missing metadata as `Unstated` instead of
copying it down.

Among primary records, every file states a workload or shape. Two do not
state a date:

- [`grouped-private-adj-rib-out-late-join-2026-07.md`][grouped-private-adj-rib-out-late-join-2026-07.md]
- [`policy-attribution-criterion-2026-07.md`][policy-attribution-criterion-2026-07.md]

Every primary record states a claim and claim boundary. In the supporting
table, a file that does not state its own date, an independent claim, or an
independent claim boundary shows `Unstated` in the affected field; every
supporting file states at least its role or workload.

Both tables derive every field from the linked record rather than treating a
filename, parent directory, or neighboring receipt as evidence.
