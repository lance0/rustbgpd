# Source excerpts for RIB pacing waits

These are local campaigns, with no hosted run. [The measurement receipt](../../rib-pacing-waits-2026-12.md) gives each topology. The CSVs select fields from the original machine output; revision, leg, block, repetition, direction and burst-message labels identify their source. They are not complete event logs.

* [Scored bulk and reload windows](scored-windows.csv): for each control on `7d24a5ac3`, the bounds are from the original `pacing_window` and the worst probe's sequence, send and arrival are from `pacing_sample`. The grader includes probes sent by `end_us` that had not arrived before `start_us`. `max_us` is its largest `arrived_us - sent_us`. The `bulk` interval spans both announcements and withdrawals; the reload windows extend through settlement. These are the 15 values in the receipt's table.
* [Phase-labelled summaries](window-maxima.csv): `n`, `max_us` and `p99_us` are from `update_wait_summary`, which groups samples by their individual phase labels. Its `7d24a5ac3` `bulk` rows exclude samples labelled `bulk_announce` or `bulk_withdraw`; they do **not** measure the outer bulk window. Four `afbcac6b6` rows cover the separate full-change reloads; the [actor log](reload-actors.txt) gives the actor clock on those same four reloads. The `373b9ff18` row contains the later whole-reload maximum. The [fence comparison](fence-grading.txt) is grader output, not individual wire samples. All three runs recorded Linux x86-64, kernel 7.0.0-30-generic and rustc 1.100.0.
* [Mixed-family join](join-probes.csv): all 50 scored first-row probes on `bdc880276` with the limits message queued. Subtract `admission_ns` from `applied_ns` for the wait. The campaign used fresh Linux cgroups, optimized builds without the test checkpoint tally, and live TCP inventory checks. The later 31-peer replay on `929935ffa` was observed, but neither probe position timed it.
* [New-group and limited-client moves](policy-moves.csv): all 64 direction windows. `seq`, `send_start_ns` and `seen_ns` come from the original probe TSV at the grader's worst sequence. Subtract the two timestamps for wire wait. `whole_ns`, peak and settled bytes come from the per-direction grading output. P is `8bc2a8e53`; C is the instrumented build of the product change at `a489944de`. A-forward and B-restore target new groups. A-restore and B-forward target existing groups. Blocks 7 (C) and 8 (P) are the confirmation. The local campaign used x86-64 Linux, cgroup memory counters, release optimization, jemalloc and rustc 1.100.1; startup state refers to the IPv6-unicast hold.
* [Private EVPN growth](evpn-events.csv): for each indicated 1,024-route message, the first `chunk` and last `evpn_cont` rows retain the original start and duration fields. Last start plus duration minus first start gives the processing span. Message 29 followed 28,672 rows; 57 followed 57,344; 113 followed 114,688. The correspondence to outbound-table resize thresholds comes from the contemporaneous source analysis, not resize instrumentation. The diagnostic ran on `5c3be7e47` with a scale-profile transport harness on a shared Linux host; the host log recorded concurrent compilation. No quiet-host timing claim follows.

The published samples do not establish CPU model, core affinity or matched host load across these separate campaigns. [Source revisions and file map](comparison.json).

| Stored file | SHA-256 |
| --- | --- |
| `scored-windows.csv` | `6d96d83649e7f796e9cca2db9ea79b27708413aa41af10ed914f264d22c2fffc` |
| `window-maxima.csv` | `355e9f37029718aec4dc735c2d5441285f8b05850d16974a1c2810cb24bd94ef` |
| `join-probes.csv` | `a9cdafb6a901079811ead6c4107b270806f23a62d13ffea79a2b51067c5d3ef9` |
| `policy-moves.csv` | `d05363d63d7a3701abb42afc4670a3d90f262229f42faa294b16ce87dbb866af` |
| `evpn-events.csv` | `d3fb2a4c92ce40075f139dd8b2b7585361676aa63af6b8b7c5b6ef16a51a9ad3` |
| `reload-actors.txt` | `3b190a1f2c6f42ba51612824be665c7ed776d06dce1d260d214ebcba67bc0455` |
| `fence-grading.txt` | `1539bc838fe12c35550c3109a9231ac0790189170adf76a4712244d98b597217` |
| `comparison.json` | `441b1d39d804de854b8d691edffa3fdaf15c9e7229f6f4003c2a4d411cd8a23a` |
