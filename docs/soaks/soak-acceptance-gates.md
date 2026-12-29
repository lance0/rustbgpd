# Soak Acceptance Gates (precommitted)

> **Document class: REFERENCE.** This maintained page defines a contract, specification, or reusable procedure; follow any stated version scope.

Precommitted pass/fail criteria for every soak scenario shipped in
`tests/soak/`. This document is written **before** a soak window opens;
a soak receipt quotes the bounds from here (at the receipt's git SHA)
and publishes measured-vs-precommitted for every gate — **including
when the verdict is red**. A receipt whose gates were chosen after the
run is not evidence.

Three standing rules govern every gate in this file:

1. **Gates are precommitted.** The bound, the metric evidencing it, and
   the abort criteria are fixed here before anything runs. Receipts may
   publish red; they may not renegotiate bounds.
2. **A gate's metric must refresh on every scenario path.** Each gate
   below names the exact metric / CSV column / log that evidences it
   *and* the scenario action that moves it. A gate on a metric its
   scenario never updates is a false green. Metric names below are
   verified against `crates/telemetry/src/metrics.rs` at the time of
   writing; re-verify on rebase (the per-peer intern gauge was replaced
   by the daemon-wide `bgp_rib_attr_intern_global_size` long ago —
   never cite a dead metric).
3. **Abort criteria preserve evidence.** An aborted soak is a data
   point, not a discard. See "Abort criteria" below.

Enforced bounds live in the analyzers
(`tests/soak/analyze-soak-*.py`, `tests/soak/analyze-*.py`); this
document adds the window-level floors and the evidence mapping. Where
a bound is chosen here rather than inherited from an analyzer, the
rationale is stated inline.

## Abort criteria (all scenarios)

A soak stops early — and the run is recorded as **aborted**, never
silently rerun — when any of the following occurs:

| Abort trigger | Detection |
|---------------|-----------|
| Daemon process restart mid-soak | Counter monotonicity break (e.g. `bgp_messages_sent_total` decreases between samples), or the harness's own restart detection. A restart flattens the slope regression and would hide a leak, so the run is invalid as a *pass* but preserved as evidence of the crash. |
| Harness step fails closed | The runners are `set -euo pipefail` and (since the fail-closed hardening) exit non-zero when required evidence is missing (e.g. GR active/stale not observed, apply cycle fails, injection RPC errors). |
| Metrics endpoint unreachable for 5 consecutive samples | `curl` scrape failures in the sampler — a blind sampler cannot certify anything. |
| Host disk < 5 GiB free | Daemon logs grow multi-GB over multi-day windows; running the disk to zero corrupts the evidence it was collecting. |
| Competing workload appears | Host-lock contention, an unexpected clab topology, or a bench dispatch. The bench/soak `flock` mutex makes this structural, but a manual discovery also aborts. |

**On abort, evidence is preserved, in this order:**

1. Leave the topology **up**. Copy daemon logs out of every container
   (`docker cp` / `docker logs`) into the run directory *before* any
   `containerlab destroy`.
2. Keep the entire `tests/soak/runs/<run-id>/` directory. `samples.csv`
   is written incrementally, so the partial series survives.
3. Run the scenario's analyzer over the partial CSV and record its
   verdict (`fail` is expected and fine).
4. Fill a receipt from `docs/soaks/soak-receipt-template.md` with the
   abort record section completed (trigger, UTC time, elapsed, artifacts
   preserved).

Do not stitch a resumed run onto an aborted CSV — the analyzer slope
regression would silently re-introduce a warmup window mid-series.
Rerun from scratch.

## Primary multi-day scenarios

The three fail-closed harnesses below are the pre-designed
failure-injecting set for multi-day windows. Scenarios 1 and 3 run in a
container lab and share the rules in this introduction; scenario 2 is a
bare-host run with its own rules. The bounds of scenarios 1 and 3 were
calibrated on the archived 24 h receipts under `docs/soaks/` (RSS
plateaus of 20–30 MB with slopes ≤ 0.2 MB/h on clean builds), so the
1.0 MB/h fail line has an order-of-magnitude margin over observed-clean
while still catching a ~25 MB/day leak.

The slope gates are precommitted for windows of **24 h or longer**. On
sub-hour smokes and rehearsals the allocator's settle dominates the
regression and overshoots the hourly bound (the archived 24 h receipts
show cumulative slope monotonically tightening from > 1 MB/h at hour 2
to < 0.2 MB/h at terminal); a short run's red slope gate is a
small-window artifact, not leak evidence — exactly as a short run's
green slope would not be clean evidence.

Both analyzers require `run.json` with positive integer `soak_seconds`
and scenario interval, plus nonnegative integer `warmup_sec`. Cycle floors
round up to whole cycles and use the configured window, not the last observed
sample. GR-restart warms up before that window; inject-churn
subtracts its in-window warmup, which must be shorter than the window.
Missing or malformed metadata is an input error.

Both also require a nonempty, valid `rustbgpd.log`. Any daemon `ERROR`
record or malformed log fails the verdict. `WARN` records are counted by
message and retained for review, using the same parser as the flagship soaks.
Older archived verdicts retain their original analyzer revision and result;
any new analysis must be labelled as reanalysis.

### 1. GR-restart intern-gc — `run-soak-gr-restart-intern-gc.sh`

Injection: repeated peer daemon restart (`killall -9 bgpd` in the FRR
container; watchfrr restarts it, harness-supervised past watchfrr's
restart-abandon threshold — never `frrinit.sh stop`, which kills
the container's PID 1 and destroys the clab veth) driving rustbgpd
through session-down → stale-mark → reconnect → EoR → stale-clear →
intern GC. Analyzer: `analyze-soak-gr-restart.py`.

| Gate | Precommitted bound | Evidence | Refreshes under scenario via |
|------|--------------------|----------|------------------------------|
| Intern-table slope | < 1.0 entries/h | `bgp_rib_attr_intern_global_size` gauge → CSV `intern_size` | Re-announce after every peer restart re-interns attributes; `gc_intern_table` reclaims after stale-clear. The sampler also fires inside the restart routine at the GR-active and post-clear points, so the column moves every cycle. |
| RSS slope (post-warmup) | < 1.0 MB/h | `/proc/<pid>/status` VmRSS → CSV `rss_mb` | Allocation churn on every restart/re-announce cycle. |
| Peak RSS | < 512 MB | CSV `rss_mb` max | Same. |
| Restart cycles completed | ≥ 0.8 × (duration ÷ `RESTART_INTERVAL_SEC`) | CSV `restart_cycles` max | Incremented by the harness on every completed cycle. Analyzer-enforced window floor (at least one) rejects a run that silently stalled mid-window. 0.8× rather than 1.0× because per-cycle work (GR polling + re-establish, ~15–45 s) rides on top of the interval — a 72 h run at the 300 s default must show ≥ 692 cycles. |
| GR evidence ordered | positive `gr_active`+`stale` observed, then both clear, every cycle | `bgp_gr_active_peers`, `bgp_gr_stale_routes` → CSV columns | Set by GR entry on peer death; cleared by EoR + stale-clear. Harness fails closed mid-run if either phase is not observed within 30 s. |
| Session recovered at end | Final CSV `bgp_established` == 1 | FRR `show bgp neighbors` → CSV `bgp_established` | Every restart flips it 1→0→1. |
| Re-establish latency | ≤ 60 s after peer returns | harness `wait_established 60` (fail-closed), `cycles.log` | Checked every cycle. |
| Zero crash | no daemon restart | `bgp_messages_sent_total` monotone across samples (abort criterion) | Counter advances with every keepalive/update. |

### 2. Hot-reload (reloads, transactions and undo) — `run-soak-hot-reload.sh`

One bare-host daemon runs for the whole window with real loopback BGP
sessions. After each round of operations a fresh daemon starts from the
saved config file, and every client must hold the same routes with the same
attributes from both. This scenario replaced a container lab that edited one
neighbor's description every two minutes. Driver: `hot_reload_soak.py`.
Analyzer: `analyze-soak-hot-reload.py`.

**Shape.** Four sources announce 30,000 unicast prefixes (10,000 of them
twice), and one source each 15,000 VPNv4 routes, 15,000 EVPN routes (Type 2
and Type 5) and 1,000 FlowSpec rules. A table goes out in pages from 10,000
routes, a source leaves in pages above 1,024 routes, and the unicast table of
a FlowSpec client goes out in pages up to 1,024 rules. Checked clients:

| Kind | Clients | What it adds |
|------|---------|--------------|
| shared table | 3, and one that operations delete and add | route-server clients in one update group |
| own policy | 2 | an export policy that reads the peer, so a unicast table of its own |
| Add-Path | 2 | up to four paths per prefix |
| dataset policy | 2 | an `.rpol` export policy with an external dataset |
| unicast with VPNv4 | 2 | reflector clients with a shared VPN table |
| VPNv4 with own policy | 2 | a VPN table of its own |
| unicast with FlowSpec | 2 | rules next to a paged unicast table |
| EVPN | 2 | reflector clients |

**Load.** A round deals every operation once and four more, in random order
from a seed: SIGHUP reload, `config apply`, confirm, abort, confirm timeout,
rollback to history, dataset refresh and refused edit. Four of five
candidates change the export policy of every kind of client: about half of
them deny one more tenth of the routes and the others permit one again, and
the next candidate of the same operation does the opposite. The rest are
descriptions, hold times, neighbor sets, added communities, import policy, another update
group and a deleted neighbor. Pauses are about `GAP_SEC` (default 20 s) and
sometimes zero, so that an operation meets the jobs of the one before it.
Meanwhile about 20 routes change each second, and in each round clients of
each kind leave and return, one client of each kind stops reading for at
least the length of a pause, and one source leaves and returns. The sources
take turns. One of them negotiates graceful restart, so the daemon keeps its
routes as stale. After an import-policy change the daemon keeps nothing until
the source has sent its routes again. That source therefore offers Enhanced
Route Refresh, which marks the end; with basic Route Refresh the daemon waits
five minutes.

| Gate | Precommitted bound | Reason |
|------|--------------------|--------|
| Quiet points | no route or attribute differs for any client; equal within 60 s after the load stops; every client has exactly the number of prefixes that the config lets through | A wrong route is never acceptable. The driver counts the prefixes itself, because both daemons run the same build and can be wrong in the same way. The 10-minute calibration run on a busy host needed 4 to 6 s, most of it for the fresh daemon and its sessions; ten times that is stuck, not slow. |
| Saved and running config | after every operation, both are what its answer said; settings in use equal those of a fresh daemon at each quiet point | The answer is all that an operator sees. The driver stops at the first wrong one, because later steps build on it. |
| Session losses | 0 outside an operation that announced a reset of that peer and that adds, deletes or changes the hold time of it, with 5 s for the close to arrive; 0 on the unrelated pair | A plan names the sessions it resets. No other edit of this soak needs a reset, so a plan that names more does not excuse a loss. |
| One daemon | one start, exit code 0 at the end of the full window, at least 90 % of the samples, and no gap between them over 120 s or three intervals | A restart would hide a leak and a lost state. Samples that end early would hide the last hours. |
| Daemon log | no malformed record and no `ERROR`, except exactly one `SIGHUP reload rejected without runtime effect` within the span of each refused reload; `bgp_log_lines_dropped_total` is 0 | The daemon must report a refused reload. No other message is planned. A dropped line could be an `ERROR`; the queue of 8 MiB holds minutes of this log. `WARN` is counted. |
| `/readyz` | longest time without a 200 at most 1 s, asked five times a second | One second is the default timeout of a Kubernetes probe. |
| Unrelated client | longest wait for one route change at most 1 s, 99th percentile at most 250 ms | One second is the keepalive interval of the shortest legal hold time (3 s). The percentile is the bound of the other soaks for `/readyz`; the calibration run had 92 ms, with a longest wait of 130 ms. |
| Allocated memory | slope below 10 MB/h over the final 25 %, fails if that window spans less than 1 h | The bound of scenarios 10 to 12. Route changes add attribute sets for the first hours until every version of a route has been drawn, so a short run says nothing about growth. Allocated bytes do not move with free pages that the allocator keeps, so RSS is only reported. The slope does not see growth that ended before the last quarter; the verdict reports the median of each quarter for that. |
| Rounds | at least the window divided by `20 * GAP_SEC + 180` s (149 in 24 h) | The operations and pauses of a round take about six minutes at the default; the bound is three fifths of that pace. The long constant is for short pauses, where slow clients decide the length. |
| Progress | no gap over `20 * GAP_SEC + 180` s (580 s at the default) between two completed operations, or between two client events, from the start to the end | Totals alone would pass a run that did its work early and then stopped. In runs of 7 minutes to 1 hour the longest gap was 180 s at the default pace, and 126 s against a limit of 220 s at `GAP_SEC=2`. The longest ones are at the end, where no new operation starts while the clients of the last round finish. |
| Operations | each of the eight in every completed round; the first round may lack a rollback | An empty run must not pass, and extra operations of one round must not hide missing ones of another. The first round may have no older config to return to. |
| Export-policy changes | for each kind of client, permit to deny and deny to permit at least as often as there are rounds, and at least once in any four completed rounds in a row; each combination of operation (SIGHUP, apply, confirm, abort, timeout, rollback), kind and direction at least once in eight rounds | A change counts only if at least half of the rows it covers moved on the wire. A round changes each kind about nine times, so the bound leaves room for changes that a new operation overtakes. The draw decides which kinds change in which direction, so one round cannot promise all of them: in 101 rounds of the first runs one kind lacked one direction twice, and never in two rounds in a row. A combination with an operation was missing for up to six rounds in a row, so only its total counts. |
| Clients that leave and return | each kind and a source in every completed round | As above. |
| Retained restarts | the daemon kept the routes at no less than half of the losses of the source with graceful restart, and at one or more | From the daemon's `peer entered graceful restart` records. Without it, every loss can take the path of a plain departure, and the run says nothing about stale routes. Half leaves room for losses right after an import-policy change. |
| Clients that read slowly | each kind in any two completed rounds in a row | It counts only when at least 4,096 bytes wait in the receive buffer of the client, so that the daemon had something to send. |
| Paged work | tables of returning clients go out in pages for each kind that has a paged path, in a quarter of the rounds; both kinds of source departure pages; at least 10,000 prefixes in each of these tables at every quiet point | While a client gets its table, the routes in it keep changing. A prefix that arrives twice before End-of-RIB proves pages: a table sent in one turn leaves no room for the second version. A small table or a fast join can miss it, so not every return counts. |
| Paged fallbacks | whole tables sent in one turn in at most 10 % of operations and returns | From `bgp_rib_paced_fallback_total`, for the jobs that build, replay or retire a table. `ineligible_shape` is a shape that has no paged path, and the shortcut jobs fall back to pages; both are reported only. |

`/readyz` and the unrelated client also need a record at least every 120 s from
the first operation to the end. A probe that stopped fails the run, and a host
that stood still for half a minute does not count as one.

The verdict lists the ten longest waits of the unrelated client and of
`/readyz` with the operations that ran at the time, and `samples.csv` has the
major page faults of the daemon and the time that the whole host waited for
disk and memory. The run folder of 24 h
stays below 3 GB, and the driver stops the run above it.

**Not covered:** unicast with VPNv4 checks correctness, not pages, for its VPN
routes, because a shared VPN table goes out in one turn. IPv6, ORF, optimal
route reflection, conditional advertisements, dynamic neighbors, restarts of
the daemon and gRPC or gNMI edits are left to the config-history test.

### 3. Inject-churn (gRPC route injection) — `run-soak-inject-churn.sh`

Injection: sustained `InjectionService` AddPath/DeletePath churn
(`rbgp rib add`/`delete`), bounded rotating prefix pool. Analyzer:
`analyze-soak-inject-churn.py`.

| Gate | Precommitted bound | Evidence | Refreshes under scenario via |
|------|--------------------|----------|------------------------------|
| Intern-table slope (post-warmup) | < 1.0 entries/h | `bgp_rib_attr_intern_global_size` → CSV `intern_size` | Every injected path interns an attribute set; deletes release. |
| RSS slope (post-warmup) | < 1.0 MB/h | VmRSS → CSV `rss_mb` | Continuous add/delete allocation churn. |
| Peak RSS | < 512 MB | CSV `rss_mb` max | Same. |
| Churn cycles completed | ≥ 0.5 × ((duration − warmup) ÷ `CHURN_INTERVAL_SEC`) | CSV `churn_cycles` | Analyzer-enforced window floor (at least one). 0.5× of nominal because each batch is 2 × `CHURN_BATCH` sequential `docker exec` RPCs whose wall time rides on top of the 5 s interval; the receipt must state the achieved cadence. At defaults a 72 h run must show ≥ 25 908 cycles. |
| Final consumer convergence | FRR route count == live target, exactly, within 30 s of churn end | FRR `show bgp ipv4 unicast` → CSV `frr_route_count` vs `live_target` | The consumer count tracks every add/delete batch; an off-by-anything at terminal means a lost announce or withdraw. |
| Session-flap budget | flap delta == 0 | CSV `flap_count` / `uptime_seconds` from `rbgp neighbor -j` | Sampled every interval. |
| Session established at end | Final CSV `bgp_established` == 1 | CSV `bgp_established` | Every sample. |
| Injection RPC failures | 0 (fail-closed) | harness exit path + `churn.log` | Every `rbgp rib` call is checked; a failed RPC aborts the run. |

The runner samples from t = 0, right after prefill, and starts churn at
`warmup_sec`. Both slope fits use only samples with `elapsed_sec ≥ warmup_sec`;
peak RSS still covers every sample. Fewer than two distinct post-warmup sample
times is insufficient evidence and an input error (exit 2), not a fail. A
falling post-warmup RSS passes the slope gate.

To re-analyze an archived run with a newer analyzer, write a separate verdict
and keep the original `verdict.json`, which belongs to the analyzer revision in
the run's `run.json` `git_head`:

```sh
python3 tests/soak/analyze-soak-inject-churn.py RUN_DIR --output RUN_DIR/verdict-reanalysis.json
```

Label the receipt with the analyzer commit used for the re-analysis.

**Lease mode** (`LEASE_MODE=1`, off by default) adds ADR-0141 owner leases
beside the unowned churn: `LEASE_OWNERS` (default 4) controllers each hold
`LEASE_KEYS_PER_OWNER` (default 512) leased /32s from a pool disjoint from
the churn pool, under a `LEASE_SECONDS` (default 30) lease renewed every
`LEASE_RENEW_SEC` (default 10). The last owner flaps every
`LEASE_FLAP_INTERVAL_SEC` (default 600): it stops renewing, lets the lease
expire, and re-adds, renewing its old generation once before and once after
the re-add. The controllers
use grpcurl against the lab's gRPC TCP listener with the shared public
test-only token. Lease mode adds these gates; missing or malformed lease
evidence is an input error.

| Gate | Precommitted bound | Evidence |
|------|--------------------|----------|
| Controllers | every owner's controller exits 0; no failed leased add | `lease-events.log` |
| Ordinary renewals | every owner renews at least once; no ordinary renewal refused or failed | `lease-events.log` |
| Healthy-owner presence | every post-warmup sample: FRR holds all of each healthy owner's keys, and `ListInjectionLeases` shows its lease live | `lease-samples.jsonl` |
| Flap expiry | per cycle, FRR's first drop is no earlier than the last renewal's send + lease, all keys are gone by its reply + lease + 5 s, and all are back after the re-add; at least max(1, (duration − warmup) ÷ (2 × (flap interval + lease))) complete cycles | `lease-events.log` (FRR polled twice a second during the cycle) |
| Stale renewal refused | per cycle, a renewal at the old generation after the expiry (no resurrection) and again after the re-add (superseded generation); attempts > 0 and refusals (`FAILED_PRECONDITION`) == attempts | `lease-events.log` |
| Generation | the flapping owner's incarnation is constant and its sequence strictly increases at every add | `lease-events.log` |
| `/readyz` | every 1 Hz probe returns 200; at least duration ÷ 2 probes | `readyz.csv` (status and latency) |

RSS, intern-table, session and daemon-log gates are the same as above; the
unowned consumer count excludes the leased pool.

## Additional shipped scenarios

These harnesses are part of the suite and can anchor a multi-day window
when their subsystem is in scope. Bounds are the analyzer / README
values; window floors follow the same 0.9× rule as above.

### 4. M33 EVPN scale — `run-m33-soak.sh` (`analyze-soak.py`)

50 k EVPN Type 2 routes + continuous tester churn. Gates: RSS slope
< 1.0 MB/h fail / < 0.5 clean; peak RSS < 512 MB; session-flap delta
== 0 (flap/drop counters in `samples.csv`); outbound route-drop delta
== 0; zero gRPC health failures; exactly three valid peer-session gauges
and all Established in the final sample; restart detection via counter
monotonicity (`bgp_messages_sent_total`). Abort: two
consecutive gRPC health-check failures.

### 5. M37 local-origination MAC churn — `run-m37-local-origination-churn-soak.sh`

Bounded bridge-FDB churn against the local-MAC origination pipeline.
Precedent: the 2026-05-18 24 h PASS (`soak-m37-local-origination-churn-24h.md`,
slope 0.184 MB/h, ledger 430 400 == 430 400). Gates: session
Established outside deliberate windows; `local_fdb_count` /
`frr_type2_count` hold at the live target and drain to 0 at terminal;
`evpn_local_originations_total{action="inject"}` ==
`{action="withdraw"}` at terminal (ledger balance);
`evpn_local_origination_errors_total` == 0;
`evpn_local_observations_dropped_total` == 0;
`evpn_duplicate_mac_moves_total` == 0 unless deliberately injected;
post-warmup RSS slope < 1.0 MB/h (precedent says expect ≲ 0.2).

### 6. M67 link-drain churn — `run-m67-link-drain-churn-soak.sh` (`analyze-m67-link-drain-soak.py`)

Repeated real carrier down/up on the active PE's attachment circuit.
Gates (analyzer defaults): verdict `pass`; per-node RSS slope
< 1.5 MB/h (requires `--min-slope-seconds`, default 1800 s, and at
least five post-warmup samples; otherwise the gate fails); peak RSS
< 512 MB; measured failover blackout ≤ 30 000 ms and drain release
≤ 30 000 ms per cycle (a `-1` unmeasured sentinel fails the cycle —
a missing prober log can never read as a perfect 0 ms failover);
cycle count ≥ floor; no reported session loss, ≤ 2 consecutive unanswered
probes per peer and both sessions
Established in the final CSV row; docker restart counters flat;
`pe1_operator_drain` stays 0 (the link stimulus must not leak into the
operator-drain reason).

### 7. Gate 8b BUM-state — `run-gate8b-soak.sh` (`analyze-gate8b-soak.py`)

DF flips via PE2 container stop/start, including setup-script replay, current
session recovery, and log-tail reattachment. Gates: per-PE RSS slope < 1.5 MB/h;
peak RSS < 512 MB; DF transition counters (`evpn_df_role_changes_total`)
monotone — a reset means an unplanned daemon restart; ≥ 1 full flip
cycle (window floor 0.9× applies); the single terminal row has
`pe2_running = 1` and both `pe*_session_established = 1`.

### 8. Gate 8b MAC-churn — `run-gate8b-mac-churn-soak.sh`

Scenario 7 plus sustained FDB churn and RFC 7432 §15.1 mobility moves.
This runner flips only the in-container daemon process (SIGTERM; opt-in SIGKILL)
so the netns and FDB survive, and retains its before/after
`verify_topology_link` tripwire. Its terminal recovery must restore the current
sessions and preserve that topology; cumulative establishment counters are
diagnostic only.
Analyzer coverage is scenario 7's (`analyze-gate8b-soak.py`); the
MAC-churn-specific gates are precommitted here and read from
`samples.csv`: `evpn_local_origination_errors_total` == 0 (CSV
`pe*_local_orig_errors`); observation drops == 0 (`pe*_local_obs_drops`);
receiver `extern_learn` FDB count stable around the pool target
(`pe*_fdb_extern_learn`); duplicate-MAC moves advance **only** with
harness mobility batches (`pe*_dup_mac_moves` vs `churn_moves_total`);
drift-recovery counters bounded and `pe*_drift_disabled` == 0.
Known gap: these are manual-inspection gates until a dedicated
analyzer exists — a receipt must include the inspection outcome per
gate, not just the base analyzer verdict.

### 9. Gate 9 slice 6 symmetric IRB — `run-gate9-slice6-soak.sh`

Tenant Type 5 add/del churn. The per-PE RSS slope must be < 1.0 MB/h
for runs scheduled for at least one hour. Shorter runs report both
slopes as not scored. All runs require peak RSS < 400 MB;
`bgp_established == 1` on every
post-warmup sample (flap budget 0); `pe1_installed_routes == 1` on
every post-warmup sample; `tenant_present` ↔ `pe1_observed_routes`
agree within one sample interval (wake-path latency ceiling);
`churn_cycles` strictly monotone.

### 10. Route-server flagship (reload + max-prefix + management-plane load) — `run-soak-rs-flagship.sh` (`analyze-soak-rs-flagship.py`)

The flagship shape on a bare-host daemon: 1000 real eBGP route-server-client
sessions × 400 routes each (400 k total), driven by the
`bench/scale/reloadstall` engine with its steady churn running throughout.
Two serialized injections: a real SIGHUP policy-file reload every
`RELOAD_INTERVAL_SEC` (default 1800 s → 48/24 h), each verified by the
engine's generation-marker completion barriers, and a max-prefix
trip/timed-restart cycle every `TRIP_INTERVAL_SEC` (default 14 400 s →
6/24 h) on the designated member (stub 0, `127.1.0.1`,
`max_prefixes = routes + 50`, `max_prefix_restart_seconds = 120`).

#### Shared live-table gates (scenarios 10 and 11)

The route server runs one round per reload. The reflector distributes one
round per started half hour across the hold, with at least three even in
a smoke. Both need at least 16 peers and two IPv4 routes per peer to keep
the restart sources outside the eight churners and allow partial replay.
The default day gives 48 rounds, or 16 full/partial/empty GR rotations.
Only completed rounds count. Missing, extra or out-of-order evidence fails.

- Require every receiver's current eligible IPv4 keys and policy generation,
  plus the IPv6 route from peer 3. Check the entire path on arrival, including
  next hop, AS path, communities and reflector attributes. Withdrawals clear
  membership. A base or IPv6 withdrawal is accepted only while the harness has
  taken that source away, so withdrawing a route and announcing it again fails
  even though the settled table is right. Freeze four churn blocks at a time
  while the other four move; prove each block present and then absent on all
  eligible receivers before refresh and after recovery. A subsequent replay
  cannot excuse a missed change.
  One churner also stops during the reload (RS), one as the slow
  readers replay, and one while peer 3 is down. Each makes one more change
  first, a withdrawal in odd rounds and an announcement in even ones, and every
  receiver must hold that change before the block moves again.
- Each single change must settle on every receiver within 5 s: a churn block, a
  special or IPv6 route, a lost source, and the source's return. The time runs
  from just before the change was sent, not from the later check. A receiver
  that was itself reloading, restarting or not reading has 5 s from the end of
  that. `settle_us` is the slowest one of the round.
- On the RS, two sources compete. Require the alternative for the client that
  rejects the winner, selective suppression, and no control tags on export.
  On the RR, two non-clients cannot reflect to each other; one Add-Path
  receiver must keep the other path when the winner leaves.
- Require a normal replay through End-of-RIB (EOR) and an enhanced replay
  between start and end markers during churn. Require unread socket bytes
  on both the throttled and stopped reader, then complete catch-up. While
  blocked, `queued_bytes` records what the daemon's own writer still holds for
  the stopped reader. It must be positive from 50,000 IPv4 prefixes; a smaller
  replay fits in the kernel's socket buffers and proves only unread bytes.
  Another client must see an IPv6 withdrawal within 1 s, the
  unrelated update ceiling from scenario 2. This is one probe per round,
  not a percentile or a service guarantee.
- Drop TCP without Cease in order: peer 2 without GR, peer 3 with GR, peer 7
  through LLGR promotion. Require withdrawal or retained paths as appropriate,
  exact returning IPv4 and IPv6 base coverage at each negotiated EOR, and the intended
  survivor set after replay and stale removal **before** restoring missing keys.
  Peer 3's IPv6 route is retained, replayed and swept with its IPv4 routes.
  Allow 60 s for a full replay or a timed promotion and 120 s overall per
  returning peer (the connection deadline). Require one `live_down`/`live_up`
  pair per peer, timed inside the measured run, followed by `live_round` with the right replay, receiver count,
  positive backlogs and bounded wait. A recovery window spans the pair's
  wall times plus one sample interval either side for scrape alignment.
  Windows never authorize two missing peers. No other losses are permitted.

Both bare-host flagship runners raise their own `RLIMIT_NOFILE` soft limit to
`SOAK_NOFILE_SOFT` (default 65536, the soft value the shipped container unit
and compose files pin) before the daemon is launched, and refuse to run if the
inherited hard limit will not allow it. The daemon itself raises its soft limit
to the inherited hard limit at startup, so the remaining hazard is a low hard
limit: at the 1000-peer shape a 1024 ceiling is consumed by peer sockets, and
the metrics listener then fails every `accept()`
with EMFILE while the served scrapes still return 200, the sessions stay up,
and `/readyz` stays green — a crippled daemon behind an entirely green
client-side gate battery. The achieved limit is recorded as `nofile_soft` in
`run.json`, so each receipt states the configuration it measured.

Both flagship analyzers (scenarios 10 and 11) also require `rustbgpd.log`.
The `daemon_log` gate streams the complete captured log and rejects missing,
empty, malformed, or unterminated evidence and unexpected non-JSON output.
Only blank lines and one complete startup banner matching the flagship
configuration shape are accepted outside JSON. Every `ERROR` fails, including
EMFILE, decoder failures, and errors during deliberate trips or terminal
teardown: no scenario-justified ERROR exceptions are currently established.
The verdict reports `WARN` counts by message without failing on warnings.
All existing client-side gates still apply. These added requirements apply to
new receipts; historical receipts retain their original acceptance contract.

The measured window also carries mandatory management-plane load, started
after convergence and before sampling. Five independent monotonic schedules
exercise the shipped surfaces until the engine exits: HTTP `/metrics` every
1 s, plus `rbgp --json neighbor`,
`rbgp --json policy stats --direction both`, and
an exact RIB lookup over the existing UDS every 5 s, and `rbgp --json doctor`
every `MANAGEMENT_DOCTOR_INTERVAL_SEC` (default 600 s). The lookup is stub 1's
first route, derived independently from `SOAK_ROUTES_PER_PEER` using the
reloadstall base-prefix mapping (`20.1.144.0/24` at flagship scale); stub 0
remains reserved for the intentional max-prefix trip. The `doctor` schedule is an assertion, not load: it is the shipped surface that
reads the live daemon's own run context (descriptor limits, state-directory
writability and free space, listener reachability, crash reports, authorization
posture), and its cadence is set so a misconfigured host fails the receipt at
the start of the measured window instead of degrading it silently for 24 h. It
runs with an explicit `--output`, rewriting one `doctor-bundle.tar.gz` in place
rather than accumulating a timestamped tarball per attempt. Each attempt has a
5 s timeout and no retry. Evidence is bounded JSONL: it
retains schedule/start/completion time, operation, duration, exit/result,
response bytes, and SHA-256, followed by one atomic clean-SIGTERM
summary. A non-ok `rbgp` result also keeps `stderr_excerpt`, the first 512
bytes of the CLI's stderr decoded as lossy UTF-8, so a failure that never
reached the daemon (a refused socket, a client-side transport error) stays
attributable; `ok` and `/metrics` records never carry it. Response payloads are
not retained, with one exception: a `doctor` attempt that exits nonzero saves
its `--json` report, capped at 4 MiB, as `doctor-report-NNNN.json` beside the
JSONL. Its record names that file in `doctor_output`; a `doctor_check_failed`
record also lists up to four red non-peer check names in `failed_checks`. The
excerpt and these fields are diagnostic: the analyzer reports them with every
non-ok result, and uses the excerpt and the saved report only to tell a
transient availability miss (`management_availability`) from a correctness
failure (`management_failures`). Evidence recorded before the fields existed
remains valid.

The `/metrics` schedule starts with the load; the four `rbgp` schedules start
0.35, 0.5, 0.65 and 0.8 metrics intervals later (wrapped into their own
interval), recorded in the start record's `phase_offset_seconds`, so a CLI
read does not systematically land on a `/metrics` render. A CLI record's start, completion and duration are the child
process's spawn and exit, stamped by a blocking wait with a kill watchdog for
the timeout. Evidence recorded before this change started every schedule at
load start and timed CLI reads with a polled wait, so its CLI `duration_ms`
values are rounded up to waitpid poll points (about 15, 31, 63, 113, 163 and
213 ms) and most of its CLI reads overlapped a `/metrics` render. CLI read
medians quoted in receipts from that evidence overstate the read itself and
are not comparable with later evidence.

RSS bounds rationale: the ceiling is calibrated from the
`bench/scale/route-server-1000` retained receipt, whose one-shot
4-reload run at this exact shape enforces a 2 GiB process-tree ceiling.
The soak retains 1 GiB of conservative reload-cycle headroom (3 GiB).
The [historical allocator comparison](../benchmarks.md) observed reload
retention on stock-glibc builds and background decay under jemalloc.
The flagship runners build with default jemalloc; RSS growth in a current
soak requires attribution from that run's evidence. The
[flagship receipt's analysis notes](soak-rs-flagship-24h.md#analysis-notes)
attribute growth to glibc, although that run used default jemalloc.
That allocator attribution is incorrect; the measured RSS and gate verdict
remain unchanged, and the receipt does not establish the cause of the growth.
The slope gate bounds only the LATE window (final 25 % of the run), not the
early settle; 10 MB/h is well above the ±30–50 MiB anonymous-residency variance
band averaged over ≥ 6 h of 30 s samples, while still catching a
~240 MB/day leak. The late-window slope gates are evaluated only when
the late window spans ≥ 1 h (`--min-slope-seconds`). On a shorter smoke
the analyzer records `null` for the slopes, marks the gates failed and
exits 1. Check the other gates in `verdict.json` separately.

| Gate | Precommitted bound | Evidence | Refreshes under scenario via |
|------|--------------------|----------|------------------------------|
| Session floor | 1,000 after warmup; 999 allowed only in a recovery window or a trip (`announce_over` to `reestablished` ± one interval) | CSV `established` and `cycles.log` | Only the scheduled member may disconnect. |
| Reload accounting exact | issued == barrier-verified complete == planned, numbered 1..planned, with no missing or extra round | `cycles.log` `reload N issued` (engine SIGHUP marker) / `reload N complete` (only after the engine's completion + marker barriers and integrity check pass) | Every reload cycle appends both lines; a reload whose barrier never completes stalls the engine's fail-closed watchdog. |
| Trip accounting exact | executed == planned; per cycle the full evidence chain, in order and inside the measured run: breach counter reaches exactly N, hold-down countdown observed via `rbgp neighbor -j` (`max_prefix_restart_remaining_millis`, action `restart`), re-Established no earlier than `max_prefix_restart_seconds` after teardown (both by the engine's own clock, less 1 s; older receipts have only whole-second log stamps) and at most 60 s after that, post-recovery `usage == routes`, `limit == max_prefixes`, `usage + headroom == limit`; zero unexpected latch-offs | `cycles.log` trip lines; `bgp_max_prefix_exceeded_total`, `bgp_max_prefix_usage/limit/headroom` (`family="aggregate"`, `stage="accepted"`) | Each trip cycle drives breach → teardown → countdown → timed restart → compliant re-announce; the runner polls the CLI and metrics inside every window and fails closed on any missing link. |
| Exceeded-counter exact | final `sum(bgp_max_prefix_exceeded_total)` == executed trips | CSV `max_prefix_exceeded_total` | Incremented once per deliberate breach; any spurious latch-off breaks the equality. |
| Session-flap budget exact | executed trips + 3 × planned live rounds | CSV `flaps_total` delta | One flap per planned teardown, none from reload itself. |
| Peak RSS | < 3072 MB (rationale above) | daemon process-tree RSS → CSV `rss_mb` | Full-table re-advertisement on every reload; teardown/re-announce churn on every trip. |
| RSS late-window slope | < 10 MB/h over the final 25 % of the run (evaluated only when that window ≥ 1 h; rationale above) | CSV `rss_mb` | Same. |
| Intern-table late-window slope | < 100 entries/h over the same window (the scenario's attribute universe is fixed; reload re-interning must return to plateau) | `bgp_rib_attr_intern_global_size` → CSV `intern_size` | Every reload re-interns per-chain attributes; GC reclaims after transition. |
| Counter monotonicity (no restart) | `bgp_messages_sent_total` never decreases between samples | CSV `msgs_sent_total` | Advances with every keepalive/UPDATE across 1000 sessions; a decrease means a daemon restart (abort criterion). |
| readyz availability | Fewer than 3 consecutive samples miss HTTP 200 within 250 ms. The failure count follows the [Kubernetes readiness-probe default](https://kubernetes.io/docs/concepts/workloads/pods/probes/#configure-probes), but the 30 s sampling interval permits longer outages than its default 10 s interval: three samples span at least 60 s. Missing observations fail closed: any logged sample scrape failure, or a gap of at least two sampling intervals between rows or at the planned window edges, fails the gate. Gaps do not join breach streaks. The verdict reports complete counts and the longest consecutive run, plus the first 20 offending samples and observation gaps. Status failures include non-200 responses and the sampler's `000` curl-failure sentinel; latency failures are late 200 responses. Isolated breaches remain findings even when the gate passes | CSV `readyz_code`, `readyz_ms`, `elapsed_sec`; `cycles.log` scrape failures | Probed every sample, including mid-reload and mid-trip. |
| Management-load lifetime and cadence | Load start ≤ measured-window start ≤ measured-window end ≤ stop request ≤ load end ≤ engine release; load end precedes the first received Administrative Shutdown; all five operations present; each operation completes ≥ 90% of its scheduled attempts; every missed schedule slot falls inside a reload window (`reload N issued` − 2 s to `reload N complete` + 2 s in `cycles.log`, placed on the wall clock through the terminal summary's UTC anchor) and no window holds more than 2 missed slots per operation; a miss outside every window, a third miss in one window, a schedule off the interval grid, or a miss with no UTC anchor fails; terminal summary is the final complete JSONL record and its counts/configuration match independently observed records plus `run.json` | `management-plane-load.jsonl` start/operation/summary records + monotonic window/release bounds and exact intervals in `run.json`, plus the terminal summary UTC timestamp and daemon shutdown log | The runner starts the load only after convergence, then ends measurement and SIGTERMs/drains it while the engine holds all sessions at its final ready/ack barrier. Missing or reversed finish ordering fails closed; no operation is excluded. Smoke interval knobs remain fail-closed because both evidence sources must agree. The reload-window allowance encodes the operator read path decision (ADR-0132): a read that lands during the reload commit gets its deadline, not priority over route work, and one slow 1 s `/metrics` scrape per commit is the observed cost; misses anywhere else still fail. |
| Management-load correctness | Zero non-`ok` results other than the availability misses defined in the next row, and zero invalid `ok` results. Wrong or inconsistent data, count mismatches, management-evidence errors and every other red `doctor` check stay zero-tolerance | Every bounded JSONL operation record must be schema-valid, non-empty, and report `ok`; metrics must report HTTP 200, CLI operations must exit 0 (doctor may exit 2 when only excluded peer checks fail), neighbor cardinality must equal configured peers, the policy root must contain a `chains` array, and the route array must contain exactly the independently recomputed stub 1 first prefix | Every attempt validates the live response before discarding its payload. There is no enable/skip switch and no retry that can hide a failed attempt. |
| Management-load availability | A transient availability miss is judged like `/readyz`, not as a wrong answer. A miss is a probe `timeout` (the per-attempt deadline), an `rbgp` exit whose stderr reports gRPC UNAVAILABLE or DEADLINE_EXCEEDED (`Error: temporarily unavailable` or `Error: deadline exceeded`), or a `doctor` report whose only red non-peer check is `daemon.healthy` with a health RPC that failed with either code. Bars, fixed before any replay: 2 consecutive misses of one operation fail (each `doctor` run, each 5 s CLI query and `/metrics` alike); a miss whose start-to-completion span does not overlap a reload window fails, as does a miss that cannot be placed on the wall clock; more than 3 misses of one operation in the run (at most 3 per 24 h per operation) fail. A reload window runs from `reload N issued` in `cycles.log` to the later of `reload N complete` and the daemon's SIGHUP settlement (`runtime config settlement settled`, kind `sighup`, in `rustbgpd.log`, before the next reload is issued), plus 10 s. Every miss, tolerated or not, is listed in `management_availability` with its UTC timestamp, operation, result and the reload it overlapped | `management-plane-load.jsonl` operation records, the saved `doctor-report-NNNN.json`, `cycles.log` reload lines, and `rustbgpd.log` settlement records | A read that lands during a reload commit gets its deadline, not priority over route work (ADR-0132). The same window annotates `/readyz` breaches, because `/readyz` and the `doctor` health RPC share the peer-manager probe. |
| Doctor configuration assertion | Every `doctor` attempt reports `ok`, and at least one attempt exists. The one exception is an availability miss as defined above (only `daemon.healthy` red, its health RPC UNAVAILABLE or past its deadline), which the availability row judges and this gate counts as `availability_misses`. The driver accepts `doctor`'s documented exit 2 ("bundle written, at least one check red") as a report rather than a CLI failure, parses the `--json` line, and records the verdict as the bounded `doctor_check_failed` result. A nonzero exit also saves the report as `doctor-report-NNNN.json`, and the failure record names that file and, for `doctor_check_failed`, the red checks. Per-peer session and flap checks are excluded from that verdict — the scenario tears the designated member down on purpose, and the session-floor, flap-budget, and trip-accounting gates above measure peer health exactly; what `doctor` uniquely contributes is the host/daemon configuration verdict. The rlimit check covers every `rustbgpd` process on the host, so another daemon with a low descriptor limit also turns it red. A healthy second daemon does not; host isolation still relies on preflight and the shared host mutex | `management-plane-load.jsonl` `doctor` operation records, the `doctor-report-NNNN.json` report of each nonzero exit, and the retained `doctor-bundle.tar.gz` from the last attempt | Every attempt re-reads the live daemon's rlimits, state-directory space, listener reachability, and crash directory; the run's own fd-headroom guard sets the limit, and this re-asserts it from the daemon side for the whole window. |
| Outbound registration wait | The run's maximum sampled `bgp_rib_outbound_registration_pending_oldest_seconds` is recorded and must not exceed 300 s. A deferred registration clears within seconds once queued imports drain, and a member held down after a max-prefix trip has no pending entry, so only a registration that is stuck or lost from the deferral queue exceeds it. The bound matches the `BgpPeerOutboundUnregistered` alert's five-minute hold. It is a soak gate only; daemon readiness does not use it | `bgp_rib_outbound_registration_pending_oldest_seconds` → CSV `registration_pending_oldest_sec` | Sampled every row, including across reloads and the trip re-establishment. |
| Neighbor churn (only with `SOAK_NEIGHBOR_CHURN=1`; off by default) | For every planned reload N, `cycles.log` holds these lines in this order, with none missing and none extra: `reload N issued`, `reload N complete`, then `churn N` followed by `flowspec created`, `flowspec selected`, `flowspec deleted`, `flowspec empty`, `admitted`, `retained`, `restarting`, `rejoined` and `removed`. Every other bound in this table stays the same: the extra dynamic neighbor is left out of the session, flap and sent-message sums, and the neighbor list may hold it as one extra row | `cycles.log`; `neighbor_churn` in `run.json` | After each reload, a controller adds, reads back and deletes one FlowSpec rule, and one dynamic neighbor joins, restarts with Graceful Restart, rejoins and leaves. A step that fails aborts the run. |
| Minimum sample count | ≥ 0.9 × (`SOAK_SECONDS` ÷ `SAMPLE_INTERVAL`) | CSV row count | One row per interval; scrape failures skip the row (and ≥ 5 consecutive failures abort). |
| No abort record | zero `ABORT:` lines | `cycles.log` | The runner writes one before any fail-closed exit (daemon death, blind sampler, evidence deadline, disk floor, watchdog). |

#### Readiness acceptance and Kubernetes probes

The daemon's [`/readyz` endpoint](../reference/operations.md#http-probes)
reports the result of the current core probe. Its shared 200 ms deadline covers
the peer-manager and RIB checks; it is not a promise that every HTTP request
finishes within 200 ms. Scheduling delays and HTTP delivery also affect the
latency observed by the sampler. The endpoint applies no consecutive-failure
filter of its own.

The route-server flagship soak applies hysteresis: it requires repeated failed
observations before failing the readiness gate. This follows Kubernetes's
default failure-count policy, with different sampling and latency settings:

| Setting | Kubernetes readiness-probe default | Route-server flagship soak |
|---|---|---|
| Consecutive failures to fail the check | 3 | 3 |
| Probe interval | 10 seconds | 30 seconds by default; actual interval recorded in `run.json` |
| Response limit | 1 second | HTTP 200 within 250 ms |

Kubernetes defaults and HTTP success semantics are documented in its
[probe reference](https://kubernetes.io/docs/concepts/workloads/pods/probes/#configure-probes).
The soak has a stricter per-response latency limit, but samples less often:
three failures at its default interval span at least 60 seconds. It therefore
permits longer outages than the default 10-second cadence. These are sampled
observations, not proof of continuous failure between probes. A 503 fails an
individual Kubernetes HTTP probe even when it arrives within one second;
three consecutive failures are what fail its overall readiness check. A
30-second archive cannot establish what intervening 10-second probes would
have observed.

Missing evidence is not a healthy sample. Logged scrape failures or gaps of
at least two sample intervals, including planned window edges, fail the soak
readiness gate. A gap resets the breach streak. The verdict preserves complete
breach counts and the longest streak, with detailed lists capped at 20.
This acceptance policy tolerates isolated breaches and rejects missing
observations; it is neither uniformly stricter nor uniformly looser than the
previous zero-breach gate.

An isolated breach remains visible and can guide latency investigation, but
does not automatically block a release when all agreed soak gates pass.
Samples during reloads and trips are still counted; there is no reload-window
exemption. Each breach names the reload window it fell in, using the
management availability gate's definition, because `/readyz` and the `doctor`
health RPC share the peer-manager probe; the annotation does not change this
gate's pass rule. A passing readiness gate does not excuse failed management, session,
reload, memory, or evidence gates. Preserve earlier verdicts under their
original analyzer and record any reanalysis separately.

The [RIB timing histograms](../reference/operations.md#routing)
support investigation; component durations do not bound full probe latency,
and admitted-query wait is not the entire HTTP response time. A passing soak
does not by itself demonstrate that the source of every latency spike was fixed.
The [fixed-shape route-server receipt](../../bench/scale/route-server-1000/README.md)
and scenario 11 below retain their own, different readiness gates.

### 11. Route-reflector flagship (reflection correctness under churn) — `run-soak-rr-flagship.sh` (`analyze-soak-rr-flagship.py`)

The RR flagship uses 1,000 real iBGP sessions × 100 IPv4 routes each
(100 k total) against a bare-host daemon. Two peers are non-clients.
The shared live-table gates in scenario 10 apply. There is no management
load, policy reload or prefix-limit trip. Both flagship runners enforce
descriptor headroom. During the 24 h hold the engine checks integrity at
least every minute between rounds, then asks every observer for a fresh
replay while churn continues. It checks the live table before and after.

RSS bounds rationale: calibrated from the in-process rrharness
flood-1000×100k receipt, which converges at 213 MiB manager-direct at
this exact route shape. Real transport adds 1000 TCP sessions,
per-peer Adj-RIB-Out state, and update-group buffers on top; the
historical real-transport measurement at this shape is the DATED
419 MiB scratch-harness figure (quoted as calibration input only, not
as a refreshed number; refreshing it is a separate decision). The
1024 MB ceiling is ~2.4× that
dated transport figure: wide enough that anonymous-residency variance
(±30–50 MiB at 100p×1k) and measurement drift cannot trip it, tight
enough to catch a leak of a few hundred MB. There are no reload cycles
here, so no additional reload-cycle headroom is added (contrast
scenario 10's 3 GiB). The late-window slope bounds match scenario 10:
10 MB/h is above the anonymous-residency variance band averaged over a ≥ 6 h late
window while catching a ~240 MB/day leak; slope gates are evaluated
only when the late window spans ≥ 1 h (`--min-slope-seconds`). A shorter
window gives `null` slopes, failed gates and exit 1, as in scenario 10.

| Gate | Precommitted bound | Evidence | Refreshes under scenario via |
|------|--------------------|----------|------------------------------|
| Session floor | 1,000 after warmup; 999 allowed only in a recovery window | CSV `established` and `cycles.log` | Only the scheduled peer may disconnect. |
| Session-flap budget exact | 3 × planned live rounds | CSV `flaps_total` delta | One per planned loss. |
| Terminal reflected-delivery exact | 99,900 base routes per client, 99,800 per non-client, 1,000 sessions up, no parse errors | `rr_terminal_receipt` minimum and maximum after every client passes | No self routes or non-client to non-client reflection. |
| Churn-cycle floor | final `churn_cycles` ≥ 0.5 × 64 × `SOAK_SECONDS` (8 churners × one flap message per 125 ms nominal; 0.5× tolerates timer drift + send backpressure, same rationale as scenario 3's floor), nondecreasing across hold lines | engine churn counter → `cycles.log` `rr_hold` lines + `rr_terminal_receipt` `churn_cycles` | Incremented on every churner announce/withdraw actually written to a live session; a wedged churner or dead session stalls it. |
| Reflection under churn | churn add + withdraw propagate to the full fleet for the whole window | CSV `msgs_sent_total` strictly advancing across every adjacent sample, including warmup and the terminal window (1000-session fan-out of every churn flap) + the terminal gate above (a daemon that stopped reflecting cannot re-deliver an exact table) | Churners flap dedicated blocks every 125 ms; the daemon reflects each to 999 other clients. |
| Max-prefix flat | `sum(bgp_max_prefix_exceeded_total)` == 0 on every sample (no bounds configured; any latch is spurious enforcement) | CSV `max_prefix_exceeded_total` | Column kept from the shared sampler; the scenario never breaches. |
| Peak RSS | < 1024 MB (rationale above) | daemon process-tree RSS → CSV `rss_mb` | 100 k-route table held + churn allocation/free every 125 ms. |
| RSS late-window slope | < 10 MB/h over the final 25 % of the run (evaluated only when that window ≥ 1 h; rationale above) | CSV `rss_mb` | Same. |
| Intern-table late-window slope | < 100 entries/h over the same window (the attribute universe is fixed; churn re-interns the same attribute sets) | `bgp_rib_attr_intern_global_size` → CSV `intern_size` | Every churn announce interns; every withdraw releases. |
| Counter advancement | `bgp_messages_sent_total` strictly increases across every adjacent sample; equal or decreasing intervals fail | CSV `msgs_sent_total`, with the first equal interval reported by timestamp and value | Advances with every keepalive/UPDATE across 1000 sessions; a decrease remains the daemon-restart diagnostic, while equality identifies a non-advancing sample interval. |
| readyz availability | (a) HTTP 200 within 250 ms on every sample inside the hold (before the terminal-refresh window) — where the operational claim lives, unchanged; (b) inside the terminal-refresh window (from the engine's `rr_terminal refresh` marker onward) every sample must record an HTTP response, any code: `/readyz` is a deadline-bounded active core-actor probe that fails closed (`src/metrics_server.rs`), so a 503 is the documented busy signal under the deliberate 1000-way simultaneous full-table refresh avalanche — a worst case present in no operational claim — while a timeout or refused connection still fails; (c) recovery: 200 within 250 ms again no later than 60 s after `rr_terminal_receipt` — the guarantee worth pinning — evidenced by the runner's `terminal_readyz recovered_ms=` line (probe every 2 s, fail-closed abort at the 60 s deadline). Missing observations fail closed: any logged sample scrape failure, or a gap of at least two sampling intervals between rows or at the planned window edges, fails the gate. Rows after the terminal receipt are not sampled because that window covers the harness's own fleet teardown | CSV `readyz_code`, `readyz_ms` + `cycles.log` `rr_terminal refresh` marker and `terminal_readyz` line | Probed every sample, including during the terminal full-table re-send; the post-receipt probe loop pins the recovery bound. |
| Outbound registration wait | The run's maximum sampled `bgp_rib_outbound_registration_pending_oldest_seconds` is recorded and must not exceed 300 s. A deferred registration clears within seconds once queued imports drain, so only a registration that is stuck or lost from the deferral queue exceeds it. The bound matches the `BgpPeerOutboundUnregistered` alert's five-minute hold. It is a soak gate only; daemon readiness does not use it | `bgp_rib_outbound_registration_pending_oldest_seconds` → CSV `registration_pending_oldest_sec` | Sampled every row, including across reloads and the terminal refresh. |
| Minimum sample count | ≥ 0.9 × (`SOAK_SECONDS` ÷ `SAMPLE_INTERVAL`) | CSV row count | One row per interval; scrape failures skip the row (and ≥ 5 consecutive failures abort). |
| No abort record | zero `ABORT:` lines | `cycles.log` | The runner writes one before any fail-closed exit (daemon death, blind sampler, disk floor, watchdog). |

The accepted 24 h archive has 2,882 strictly advancing adjacent message-counter
intervals, so this stricter future-analysis rule does not change its verdict;
its exact terminal reflected-delivery receipt remains independently valid. This
sampled aggregate counter proves neither that every churn update propagated in
real time nor that partial or sub-sampling-interval stalls were absent, and the
churn-floor slack is unchanged.

### 12. EVPN route reflector — `run-soak-evpn-rr.sh` (`analyze-soak-evpn-rr.py`)

One daemon serves 150 iBGP reflector clients and scenario 2's unrelated
unicast pair for 1,440 rounds of 60 s. Each reflector client keeps 200 Type 2
and 50 Type 5 routes under RT 64512:100. Over the first 30 s of each round
each replaces 20 and 5 respectively. That gives 7,500 changes and 1,117,500
reflected announcements and withdrawals before refreshes and session
changes. At rest each client must hold exactly 37,250 other clients' routes.
The 24 h target is eight CPUs and 15 GiB. No container or dataplane is needed.

`reflector_version = 1` requires 18 ordered checks per round. Each uses the
same table built from received UPDATEs and may take 10 s to settle. During
churn those 10 s start when the stopped reader resumes, and cover both the
refresh replies and its whole table. The four resets and two reloads must each
come just before the step that checks them. The
driver compares membership and contents, including RT, encapsulation,
labels, ESI, gateway, mobility, unchanged next hop, originator and cluster.
A bad path on an ordinary route fails even if a later update replaces it.
So does the withdrawal of a route that its source has not given up, during
any step: a restart, a refresh or a reload may not interrupt a kept route.
The same holds for the RT 200 and VPNv4 routes below. Each step names what
every client may lose.

* During churn, clients 4 and 8 request plain and enhanced refresh. Each
  must receive all unchanged keys again before the end marker. Those keys
  cannot come from churn. Client 9 alternates socket reads and pauses at
  least twice to distinguish it from client 10, which stops for the whole
  churn (at least one second) and also requests an enhanced refresh, so that
  its whole table waits for it. Before client 10 reads again, the daemon's
  writer must hold bytes for it that its socket would not take. Both must
  catch up.
* Client 11 sends Cease/Administrative Reset and rejoins after its old
  routes leave the other tables. Compare the new table at End-of-RIB,
  before a later update can hide a premature marker.
* Clients 0 and 3 originate Types 1–5 under RT 64512:200. Check the home
  path, the higher sequence, the move back, and a lower-sequence sticky
  winner. Two other RDs keep the same MAC independently. Client 7 sends
  a labeled VPNv4 route to client 6. Removing and restoring client 6's
  RT 200 membership must change both families, leaving RT 100 intact.
  While RT 200 is removed, client 6 sends a Cease, returns and names only
  RT 100. Its first table must hold every RT 100 route and nothing else.
* Two SIGHUPs deny and restore the RT 200 slice at client 5. Commit the
  same deny with a ten-second confirmation window (long enough to check
  the pending table inside the round), then require `auto_reverted`, the
  permitted table and no configuration drift. The undo, including those
  checks, must be complete between 9 s and 20 s after the apply returns.
  Withdraw the fixtures.
* Clients 1 and 2 lose TCP without a Cease, one at a time. Verify the
  stale count, including LLGR promotion on the wire for client 2, then
  reconnect with forwarding preserved. Client 1 has a 30 s restart time, so
  a slow reconnect does not end its restart. Client 2 has 3 s, which keeps
  the deliberate wait for promotion short. A 60 s
  LLGR interval leaves a convergence window. Replay all routes, Type 2
  only, then none in successive rounds. Check the stale sweep after EOR
  before restoring the full table. Three rounds cover both sets of cases.

The runner keeps client 0 up for management reads. Every five seconds it
rotates the route-type filter from 1 to 5 on received, source-filtered
best and advertised pages. It reads `/metrics` each second and runs
`rbgp doctor` every 600 s. The file descriptor and daemon log checks
match scenarios 10 and 11. Older receipts without the version, step
records or probe keep their original Type 2/5 gates.

RSS ceiling rationale: a 5-minute run of the default shape pinned to eight
CPUs peaked at 2,512 MB during the initial table dump and held 2.13–2.16 GB
under churn, flaps and reloads. The daemon held one update group with 150
members. Scenario 10's 3 GiB ceiling would leave a 1.2× margin over that
peak, so this scenario precommits 4096 MB, about 1.6× the measured peak. It
leaves more than 10 GiB of a 15 GiB host for the driver, the management load
and the page cache. Without swap, a leak of about 1.5 GB still trips the gate;
the slope gates catch slower growth.

With `reflector_version = 1` the ceiling is 1,700 MB, by the same 1.6×
margin. A ten-minute run of the default shape on eight CPUs peaked at
1,043 MB, and allocated memory stayed between 989 and 1,005 MB.

Memory slope rationale (changed 2026-12-25): the 10 MB/h limit applies to
memory allocated by the daemon, not to RSS. When a client leaves, the runtime
can start extra threads, which spread memory over more allocator arenas. The
arenas keep free pages, so RSS rises in one step without any growth in live
data. In a 6-hour run, four such threads in the last half hour raised the
late RSS slope from 7 to 35 MB/h, while allocated memory grew by 4 MB/h. The
RSS slope is still reported, and the RSS ceiling still applies. Runs recorded
before the change have no `allocated_mb` column and keep the RSS slope gate;
their verdicts stand. Scenarios 10 and 11 keep the RSS slope gate.

| Gate | Precommitted bound | Evidence | Refreshes under scenario via |
|------|--------------------|----------|------------------------------|
| Sessions | `SOAK_CLIENTS + 2` after warmup, except one down within one sample of its flap window; exactly four flaps per round (11, 6, 1, 2), each back within 120 s; exact flap delta | `established`, `flaps_total`, `evpn_flap` | Baseline and final samples with all sessions held |
| Policy | Two complete SIGHUPs per round, no other outcome, pending deny and automatic undo | `reload`, `evpn_step` | Check both directions on the wire |
| Tables and coverage | All 18 steps above, then exact windows on all clients; no invalid, self-reflected or unparseable routes, no withdrawal of a kept route; each check within 10 s, the undo 9 s to 20 s after the apply | `evpn_step`, `evpn_epoch` | Every round, with replay mode rotating over three rounds |
| Progress | Full requested duration up to `SOAK_SECONDS + EPOCH_SEC`, no gap between completed rounds or at either end over `EPOCH_SEC + 60` | Driver check times and sampler times | One nominal round plus one convergence allowance; a longer run means the schedule slipped |
| Unrelated update and readiness | Maximum 1 s each, update p99 ≤ 250 ms, no loss or unseen update, no gap > 10 s | `probe.jsonl` | Scenario 2's independent probe and wait limits; a longer gap means that the probe stopped |
| Liveness and counters | `/livez` 200 within 1 s, zero dropped logs, no refresh-stale entries at the end | CSV | Liveness must answer within the readiness limit; lost logs invalidate evidence and completed refreshes leave no debt |
| EVPN terminal receipt | exactly one `evpn_receipt` matching the planned epochs, flaps and reloads, with every client at the exact expected count | `cycles.log` `evpn_receipt` | Emitted once after the last epoch. |
| No lost session | zero `evpn_session_lost` lines (an unrequested session close also aborts the run) | `cycles.log` | Any non-deliberate session close. |
| Deferred-update recovery | every `outbound channel full — EVPN update deferred` record before the first received Cease/Administrative Shutdown (the final teardown) is followed by an `evpn_epoch` line whose exact check the driver started strictly later, by its own `check_wall_us` and not by the runner's `cycles.log` stamp (equal or missing is no proof), and that epoch passes the convergence row above: the full announced set present and every withdrawn route absent on every client. A deferral with no later epoch line fails. `verdict.json` (`evpn_deferral_recovery.value`) records the count, the first and last timestamps, the distinct peers and the teardown deferrals it excluded, and the 24 h receipt document quotes those values. The driver's `evpn_receipt` line does not carry them: the driver never reads the daemon log. The gate only evaluates deferrals that occur; recovery itself is pinned independently by the RIB test `deferred_evpn_churn_recovers_exact_announces_and_withdrawals`, which saturates a one-slot outbound channel during Type 2/5 churn with withdrawals | `rustbgpd.log` (no metric counts deferrals) + `cycles.log` | Churn and flap re-dumps can fill a peer's outbound channel; the daemon marks the peer dirty and resends later. |
| Per-series sent counters | every `bgp_messages_sent_total{peer,type}` series in a retained `/metrics` snapshot is present in each later snapshot and never decreases; at least two snapshots with at least one series | `metrics-snapshots.txt.gz` (every `METRICS_SNAPSHOT_EVERY` samples; 0 is refused) | Flaps reconnect a peer; a counter reset or a dropped series on reconnect fails. |
| Aggregate sent counter | `bgp_messages_sent_total` sum never decreases (scenario 10 rule) | CSV `msgs_sent_total` | Churn and keepalives on every session. |
| Max-prefix flat | `sum(bgp_max_prefix_exceeded_total)` == 0 on every sample | CSV `max_prefix_exceeded_total` | No bounds are configured. |
| Peak RSS | < 1,700 MB; < 4096 MB for receipts without the version (rationale above) | CSV `rss_mb` | Full-table dumps at start and after every flap; route identities rotate every epoch. |
| Allocated-memory slope / intern slope | < 10 MB/h and < 100 entries/h over the final 25 %, fails if that window spans less than 1 h; a missing or zero `allocated_mb` sample makes the run invalid (analyzer exit 2) | `jemalloc_allocated_bytes` → CSV `allocated_mb`; CSV `intern_size` | Route identities rotate every epoch. |
| readyz availability | scenario 10 rule (fewer than 3 consecutive misses of 200 within 250 ms; no dropped scrape or observation gap) | CSV `readyz_code`, `readyz_ms` | Probed every sample under churn, flaps and reloads. |
| Outbound registration wait | scenario 10 rule (the run's maximum sampled oldest registration wait is recorded and must not exceed 300 s); client flaps re-register, and a deferred registration clears within seconds once queued imports drain | `bgp_rib_outbound_registration_pending_oldest_seconds` → CSV `registration_pending_oldest_sec` | Sampled every row under churn, flaps and reloads. |
| Management plane | Scenario 10's gates with `evpn_peer == 127.1.0.1`; each row matches its requested type, sourced from client 0 (received and best) or never from client 0 (advertised) | `management-plane-load.jsonl` | Bounded reads throughout the measured window |
| Minimum sample count / no abort / daemon log | scenario 10 rules | CSV, `cycles.log`, `rustbgpd.log` | As scenario 10. |

## Failure-injection inventory

What each scenario actually injects (inventoried from the harness
scripts), mapped to the daemon guarantee it tests.

| Injection | Mechanism | Scenario(s) | Guarantee under test |
|-----------|-----------|-------------|----------------------|
| Peer daemon restart (session loss + GR) | `killall -9 bgpd` in FRR container (watchfrr restarts it, harness-supervised) | 1 | GR state machine: stale-mark, EoR, stale-clear, intern GC; bounded re-establish |
| Reloads, transactions and undo | SIGHUP, `rbgp config apply`, confirm, abort, confirm timeout, rollback, dataset refresh and refused edits in random order | 2 | The state equals that of a fresh start with the same file; no unannounced session loss; no leak |
| Client and source sessions that leave, and slow readers | TCP close and reconnect; a client that stops reading | 2 | Paged tables, departures and recovery stay correct while policies change |
| Controller route churn | gRPC AddPath/DeletePath | 3 | Injection path RIB + intern stability; exact announce/withdraw delivery |
| Route churn at scale (50 k) | tester bulk advertise + sustained churn | 4 | RIB/intern/label-set stability at scale |
| Kernel FDB churn (learn/age) | `bridge fdb add/del` | 5, 8 | Local-MAC observation → Type 2 ledger balance; retained-state plateau |
| Daemon process restart (orderly) | `pkill -TERM rustbgpd` in-container | 7, 8 | DF re-election, BUM-enforcement re-init, kernel-state reconcile after restart |
| Daemon crash (SIGKILL) | `KILL_MODE=kill` | 7, 8 (opt-in, non-default) | Same as above minus the orderly-drain mask |
| MAC mobility move | same MAC deleted on src PE, added on dst PE | 8 | RFC 7432 §15.1 sequence ratchet under concurrent ESI churn |
| Link carrier down/up | AC interface down/up | 6 | ES drain trigger, DF failover, recovery hold-off, bounded blackout |
| Tenant route add/del | `ip addr add/del` in VRF | 9 | L3 owned-state transactionality; route-wake path |
| SIGHUP policy-file reload at scale | engine copies next `.rpol` generation over the live file + real SIGHUP, every 30 min under churn | 10 | Signal-driven reload path: barrier-verified full-fleet re-advertisement, no session impact, no reload-cycle leak |
| Max-prefix trip + timed restart | designated member announces over its `max_prefixes` bound; daemon Cease teardown, hold-down, one timed restart; compliant re-announce | 10 | ADR-0108 enforcement + latch/restart cycle: exact breach accounting, countdown visibility, bounded recovery, headroom re-arm |
| Dynamic neighbor and FlowSpec cycle after each reload | `SOAK_NEIGHBOR_CHURN=1`: one dynamic neighbor joins, restarts, rejoins and leaves; one FlowSpec rule is added and deleted over gRPC | 10 (opt-in) | Dynamic admission, Graceful Restart retention and controller FlowSpec at flagship scale |
| Route churn at RR flagship scale | engine churners flap dedicated blocks every 125 ms across 1000 real iBGP RR-client sessions for 24 h, closed by a full-fleet ROUTE_REFRESH re-request | 11 | RFC 4456 reflection correctness under sustained churn: exact terminal Adj-RIB-Out delivery (99 900 non-self prefixes per observer), zero flaps, no RIB/intern leak |
| EVPN reflection | Type 1–5 mobility and policy changes, RTC, VPNv4, both refresh modes, late and slow readers, Cease, GR and LLGR | 12 | Exact per-client paths, restart sweep and unrelated update waits |

### Coverage gaps — guarantees with NO soak injection

Listed explicitly so a window plan cannot mistake absence of red for
coverage:

1. **Daemon SIGKILL on the plain BGP/RR path.** Crash-style kills are
   exercised only inside the EVPN Gate 8b harness (and only when
   `KILL_MODE=kill` is set). Scenarios 1–3 never kill rustbgpd itself —
   the GR soak restarts the *peer*. Crash-recovery of the core BGP
   daemon (durable commit-confirm boot-revert included) has test
   coverage but no soak-duration injection.
2. **SIGHUP file-reload path.** ~~The daemon handles SIGHUP
   (`src/main.rs`), but the hot-reload soak drives only the gRPC
   transactional apply. The signal-driven reload path is unsoaked.~~
   **Closed by scenario 10**, which drives real SIGHUP policy-file
   reloads every 30 minutes at the 1000-peer flagship shape, each
   verified by the engine's completion barriers. Scenario 2 reloads
   neighbor edits as well.
3. **Listener kill.** No scenario kills or wedges the gRPC listener or
   the Prometheus exporter mid-soak; listener-death behavior (audit
   continuity, reconnect handling) is untested at duration.
4. **RTR / RPKI cache withdrawal.** No soak exercises the rpki path at
   all — cache restart, serial desync, or mass VRP withdrawal under
   load are uncovered.
5. **Rapid peer flap storm.** Scenarios 2 and 12 take individual clients
   down and back. Sub-minute repeated flaps of the same peer
   (session re-establishment and pending-withdrawal pressure; rustbgpd
   implements no route flap dampening, see
   [ADR-0138](../adr/0138-route-flap-dampening.md)) have bench coverage
   but no soak.
6. **Prefix-limit trip and timed restart.** ~~No soak drives a peer over
   a configured max-prefix bound and through the timed-restart cycle.~~
   **Closed by scenario 10**, which trips the designated member's
   aggregate `max_prefixes` bound every 4 hours and asserts the full
   breach → countdown → timed-restart → compliant-recovery evidence
   chain per cycle. (Per-family `max_prefixes_ipv4_unicast/ipv6_unicast` bounds and the
   failed-restart indefinite latch remain soak-uncovered — they have
   unit coverage only.)
7. **Transport-level disturbance.** No packet loss / latency / MTU
   churn (netem) injection anywhere in the suite.
8. **BMP / BFD subsystems.** No soak establishes a BMP station or BFD
   sessions; their long-run stability is uncovered.

A gap being listed here is not a commitment to close it — it is the
boundary of what a receipt from this suite can honestly claim.
