# reloadstall

Deliberate manual performance harness: CI compiles, lints, and unit-tests it, but the measured run is operator-initiated.

Route-server-scale policy-reload UPDATE-stall driver.

## Concurrent neighbor inventories

Use `target/scale/reloadstall --fleet ROLE N` with a separate daemon on
`127.0.0.1:1790` in an isolated Linux network namespace. This mode plays
both ends of the route inventory, not the daemon. It does not write config,
inject API rules or change the network. Use the build command below.

The first `N` sessions have zero-based IDs `i`, with address
`127.81.(i / 250).(1 + i % 250)` (integer division). Reserve IDs `N` through
`N + 199` for extra receivers at `127.82.0.1` through `127.82.0.200`.
Use a 12-second hold time. Start with no export tag.

- `rr` (static) or `dyn` (one `127.81.0.0/16` range): AS 65000, IPv4 and
  IPv6 unicast, reflector clients. Set `dynamic_neighbor_limit` above `N`
  for the range. Two more iBGP sessions at `127.83.0.1` and `127.83.0.2`
  (IDs `N + 200` and `N + 201`) send 50,000 routes each. Deny exports
  toward them. The first sends IPv4 /24s from `20.0.0.0/24`; the second
  sends IPv6 /48s from `3001::/48`.
- `rs`: IPv4 route-server clients, AS `4200000000 + i / 2`. Add community
  `64512:(1 + i / 2)` on import at each member's peer group. Session `i`
  originates indices `[150000 * i / N, 150000 * (i + 1) / N)` in the IPv4
  sequence. Only the originating session omits those routes on receive.
  Extra receivers originate nothing.
- `flow`: AS 65000, IPv4 FlowSpec. Inject the first 2,000 IPv4 /24s above
  through `AddFlowSpec`, one destination component and zero traffic rate
  per rule.

Send one command per line on stdin. Ranges are half-open. For example,
`open 0 1000 gr` and `open 1200 1202 gr` start the clients and both sources
of a 1,000-client reflector. `open` replaces any existing sessions in range;
omit `gr` to omit the graceful restart capability. `expect LO HI` marks
expected disconnects and stops automatic reconnect after the close.
`close` drops the range. `flap` redials without pause after each first
KEEPALIVE until replaced. `slow` clears the selected observations, requests
a fresh table and waits 8 ms after each message. `resume` removes that delay.
These commands return `ok` on dispatch, not convergence.

`status` checks the untagged inventory. Use `status tag` after adding
`64513:1` on export. The reply contains, in order: live sessions, exact
inventories, unexpected disconnects, failed dial or handshake attempts,
establishments, received Ceases, live peers with the restart bit, longest
observed KEEPALIVE interval in milliseconds, first incomplete live ID
(`4294967295` if none) and its key count. Require **both** live and exact
counts to equal the intended session count. A new connection starts empty.
This checks the final keys, member and policy tags and discard action, not
forwarding continuity or every path attribute.

## Random histories on real sessions

From the workspace root on Linux:

```sh
cargo build --locked --release --bin rustbgpd --bin rbgp
cargo build --locked --profile scale -p reloadstall
python3 tests/interop/large-histories/run.py
python3 tests/interop/large-histories/run.py --seed 1 --clients 40 --histories 20 --cycles 6 --restart
```

The first run is one cycle with 20 clients. The second keeps one daemon
and roster for 20 histories, then restarts it twice. Use the same starting
seed, client count and cycle count to repeat a run. The seed selects the
roster and event order, not TCP scheduling. Keep stdout and stderr: the
driver prints the roster, history seeds, stages, progress at each observed
overlap, settled resident pages, cumulative fallback counters and a matrix
including zeroes. A pair means the next event was triggered on partial
wire delivery. It does not establish which actor turn was running. A
completed delivery at the first observation earns no overlap.

Three sources feed a reflector with 50,000 IPv4 routes, 1,024 IPv6 routes,
20,000 VPNv4 routes, 10,000 EVPN IMET routes and 256 IPv4 FlowSpec rules.
Each prefix has one path. ORR has no topology feed and uses the standard
best path. The conditional gate stays open and the outbound limit changes
without excluding the probe. The RTC receiver requests nothing; it gets
the reflector's default membership but no VPN or EVPN routes.

The receiver checks keys, MEDs, path continuity and initial family markers
against the generated inventories. Policy transitions allow the union of
old and new permissions until the exact new inventory arrives. The probe
changes MED between events. Both its delivery to reading clients and the
removal of all 25,000 routes from the non-restarting source have a
10-second deadline from dispatch. This is a lab failure threshold, not a
protocol timer: twice the flagship single-change allowance to include a
queued table replay. The source stays down through a second probe. The
other IPv4 source returns with graceful restart. In the first cycle it
replays 20,000 keys, waits until 5,000 are still stale and disconnects
again. Only those 5,000 must disappear. A complete replay and End-of-RIB
must clear retention before another cycle starts.

Each history ends with full best-table key comparisons, neighbor counts,
wire inventories, reload convergence and a memory sample. Three consecutive
settled RSS samples more than 20% above the high mark of histories 3–6
fail the run from history 10 onward. This catches sustained growth above
that threshold, not every leak. During restart recovery the daemon can
refuse a second `prepare-restart`; the driver reports this and performs a
coordinated stop with Cease instead. It checks fresh tables after restart,
not forwarding continuity.

## Full-table mass-dirty recovery qualification

`run-recovery-mass-dirty.sh` compares the exact candidate daemon against a
control derived from that same source by changing only the full-OLD capture
sharing argument after `&group.table,` from `true` to `false`. Grouping,
projection, empty/incremental admission, eligibility and the 64 MiB peer /
512 MiB daemon recovery limits stay identical. Both unicast and VPN arms compare
shared against exact flat full-OLD capture. Source-anchor drift fails the run.

The instrument opens one real iBGP source and 12 receiver clients for a
no-refusal cell, or 24 for a separate cap-pressure cell. Each receiver gets
1,000,000 IPv4 and 230,000 IPv6 keys, either unicast or VPN. VPN identity includes
two raw RDs with identical display text, path ID zero, the exact label, prefix
and next hop. Three dense bitmaps retain each receiver's actual fold, generation
coverage and withdrawal coverage; Python never retains a table-sized route set.
Their logical storage is about 5.5 MB for 12 receivers or 11.1 MB for 24.

Policy, config and the static origin-AS dataset remain byte-identical within
both arms. The source changes existing routes A→B→A over BGP; no SIGHUP or
runtime dataset acknowledgement is involved. Each 80-key chunk has one paired
private four-byte origin: A is 4200100000 + 2×chunk, B is A+1. All 15,375 B
origins are preloaded in the dataset. Exact wire validation derives the AS_PATH
from the family, key, chunk and marker, including permitted prior-value replay.
No-refusal cells preserve every key and require zero withdrawals. Cap-pressure
cells additionally reject four known keys in each family in B; A restores them.

Receivers use SO_RCVBUF=4096 before connect (Linux reports 8192). This fixed
pressure fixture does not establish normal-buffer throughput. After every
churn chunk, one matching-family EoR settles the preceding distribution window
through the existing O(1) non-route actor boundary, with no GR/LLGR active:
15,375 EoRs per operation, 30,750 per leg, plus two baseline EoRs. There is no
per-chunk API roundtrip or route-refresh table sweep. The final source-writer
receipt follows actual TCP write_all/flush; it is not a RIB acknowledgement.

After every receiver acknowledges pause, the controller starts the whole window
before sending the churn command. While all remain paused, it requires two
complete detail-query sweeps with every receiver pending in the unchanged group
and the source clean. A CURRENT dirty episode with floored age d and query bounds
[b,e] guarantees the interval [e−d,b]. All intervals from both sweeps must have
a common instant. Raw bounds, ages and the intersection are retained; correctness
mode publishes null clocks and the proof boolean. This establishes actual
overlapping dirty episodes rather than treating sequential queries as atomic.
An ordinary neighbor snapshot that returns the specific RIB snapshot
`DeadlineExceeded` error retries the complete witness, discarding any partial
sweeps. Each CLI process remains capped at 30 seconds and the remaining original
whole-leg budget. `ordinary-snapshot-failures.jsonl` retains every failed CLI or
JSON parsing attempt's phase, peer, failure sequence, exit status and exact stdout/stderr; leg
results disclose the derived counts. Replay checks these records independently
under the complete raw-evidence hash roster, including an empty failure file.
Successful calls alone supply the dirty-query bounds. A slow or failed public
readiness sample is recorded and judged by the readiness bars below; it does not
abort the leg.
Dirty retained recovery entries/capacity are sampled before release. After resume,
every target needs a real JSON `outbound routes resynced` receipt with dirty=true
and force=false, exact final wire fold, unchanged identity/group and clean state.
Missing receipts fail the cell; backpressure or a trigger alone is insufficient. Every named
withdrawal must have an actual prior route, and every final family fold must be
exact. Session replacement, slow-peer isolation, bystander/duplicate withdrawals,
unexpected families, labels, attributes or next hops fail the run.
Receivers are held paused with full queues on purpose, so the fixture sets
`slow_peer_duration = 0` and `send_hold_time = 0`; the cell does not measure
slow-peer detection or the RFC 9687 send hold timer.
The source session uses an Ethernet-sized 1448-byte MSS. Loopback's 64 KiB
segments can exceed the daemon's autotuned receive buffer, which forces
receive-queue drops and leaves the feed waiting on backed-off TCP timers.
Announcement checks cover the complete semantic attribute set, including the
expected reflector additions; UPDATE packing and attribute order may differ.
During recovery, an already-present value may be replayed before that key's
first target event. It supplies no target coverage, and returning to the old
value after a target announcement or withdrawal fails. The final controller
boundary rechecks receiver errors, inventory and source/session continuity.

The manifest fixes these bars before any result:

- Candidate and flat daemons use isolated Cargo targets with identical locked
  build commands and default features. Their actual binary hashes must differ
  before any cell starts; the consumer checks this again, independently of the
  recorded source patch and binary roster.
- Public `/readyz` is probed at 4 Hz with a 1 s per-request deadline, and
  every sample's status, elapsed time and failure phase is recorded. Contiguous
  probe sequences retain actual start/end `CLOCK_MONOTONIC` timestamps, matching
  the controller's trigger, source-drain, resume and observed-fold clock. Probes
  must bracket each complete trigger-to-fold interval; consecutive probe starts,
  including both brackets, must be at most 1.25 seconds apart, or the campaign is
  INVALID. Each B/A receipt reports its bracketed sample count and maximum gap.
  This is sampled availability, not a claim about every instant. The harness
  writes directly to the evidence file, so controller waits cannot fill an
  undrained stdout pipe and stop probing. Correctness-only timing fields remain null.
- Readiness ceiling, per leg in either arm: any non-200 or failed sample, any
  sample over 1 s, or 3 consecutive samples over 250 ms is a FAIL.
- Readiness comparison, full-uc and full-vpn: over samples started between
  source drain and observed fold, pooled per arm, the candidate p99 must be at
  most flat p99 × 1.25 + 25 ms and its maximum at most flat maximum × 1.5 + 50 ms.
  The verdict reports per-leg p50/p99/max, the count over 250 ms and the longest run of
  consecutive samples over 250 ms. The daemon's 200 ms core readiness probe
  deadline is unchanged.
- No-refusal cells enter no recovery fallback. Across matched operations and
  legs, both median and worst **source-churn command → observed exact final fleet fold**
  must be at most flat × 1.10 + 30 ms. This includes all ingress filling, cold capture
  and the mandatory paused dirty-witness work. Post-resume receiver quantiles
  are diagnostic and cannot replace the whole-operation bar.
- Source churn is attributed, not assumed. Each operation retains the harness's
  source-socket write timing (every write that blocked at least 20 ms, with its
  offset), the harness process CPU, kernel TCP counter deltas, `ss -tinmo` for both
  ends of the source session (also sampled every 100 ms during the churn, with
  the feeder's sampled persist and retransmit timer time as a diagnostic that
  never feeds a bar; a failed sample makes it unavailable), and per-CPU host steal on the daemon and harness CPUs. Steal
  above 5% of those CPUs' time during a churn makes the campaign INVALID with the
  leg and generation named; it is never charged to the fold bar.
- Cap-pressure cells must recover correctly within the fixed 1,800-second
  whole-leg deadline and disclose every fallback cause. They are resource and
  correctness controls, not pure storage performance comparisons. Flat payload
  alone is 472.32 MB for 12 full proofs or 944.64 MB for 24, before headers and
  overlap; the latter exceeds the unchanged 512 MiB recovery budget.
  Measured flat arms must exercise `daemon_limit` during the operations. The
  shared UC and VPN candidates must have zero fallback deltas in that same
  window; startup values are disclosed separately.
- Recovery entries, retained capacity charge and peak reservation charge are
  mandatory at the clean baseline and both operation boundaries. Settled entries
  and current charge must return to the actual empty baseline. Peak includes
  attempted overlapping reservations, including refusals; it is not RSS or an
  admitted high-water measurement and can exceed the admission limit.
- The runner must have at least 12 GiB available before each measured leg.
  Daemon/harness scopes have fixed 10 GiB/2 GiB limits and zero swap; ownership
  drift, missing samples, OOM, swap or inadequate capacity fails qualification.
  Profiles, cohorts, deadlines and resource limits never shrink automatically.

Published manager-direct actor receipts around 1.3 GiB UC / 2.5 GiB VPN at 100
receivers support feasibility only. They do not predict this daemon's transport,
policy or allocator peak. The retained daemon-only cgroup samples and whole-scope
peak establish the actual measured memory boundary.

Run on a fresh GitHub-hosted Linux VM, with a committed instrument and candidate:

```sh
bash bench/scale/reloadstall/run-recovery-mass-dirty.sh \
  --head FULL_SOURCE_SHA --output-dir NEW_DIRECTORY \
  --profile full-uc --cohort no-refusal
python3 bench/scale/reloadstall/recovery_mass_dirty.py finalize NEW_DIRECTORY
```

Repeat independently for `full-vpn` and `cap-pressure`. Three repetitions alternate
arm order. Builds finish before cells start; daemon and harness CPUs are disjoint
and frozen in `campaign.json`. The output retains exact source/binary hashes,
the one-expression control patch, instrument sources, raw wire receipts, neighbor
witnesses, all fallback counters, daemon ownership, memory samples and verdict.
The finalizer rejects missing/failed legs, altered evidence and changed bars.
Each generated config must pass the actual daemon's `--check --strict` before
launch; its output is retained. A TOML parse alone does not qualify the config.

`--correctness-only` uses the same full 1,000,000/230,000-key, 80-key-chunk
stimulus with two receivers. It emits proof counts and null durations, omits
memory measurement, and requires the same actual overlapping dirty episodes and
exact wire folds. A smaller local trial did not create backpressure and was
retained as INVALID; correctness mode does not substitute that smaller workload.
It can validate the pipeline after an authorized local build, never release
performance. A separate soak on the actual release candidate
remains required and is owned by the soak operator; this driver does not touch
the soak host.

## Full-table dataset-reload qualification

The `dataset-delta` and `dataset-full` cohorts of the same driver qualify the
operator path that a scheduled IRR or origin-list refresh takes: change a
dataset file, send SIGHUP, and expect every receiver to converge while the
daemon stays ready. The instrument, build, CPU pinning, cgroup scopes,
readiness probe, exact receiver bitmaps and evidence layout are the mass-dirty
ones above. Differences:

- One candidate daemon, no derived control: the bars are absolute.
- The source announces the full 1,000,000 IPv4 + 230,000 IPv6 table (unicast
  or VPN) once and never changes it. Twelve receivers use kernel-default
  receive buffers and the daemon's default slow-peer and send-hold timers.
- `generation_b` starts with the 15,375 unused B origins. Operation `b` adds
  the origin of every hundredth 80-key chunk (154 chunks, 10,000 IPv4 + 2,320
  IPv6 keys, about 1%); those keys must change from community 65400:1000 to
  65400:2000. Operation `a` restores the base file. Each swap is an atomic
  rename followed by one SIGHUP.
- `dataset-delta` expects the affected-keys path. `dataset-full` adds a
  community-set dataset read through `route.communities in` (it never matches
  the source routes) and changes it in the same SIGHUP. That probe cannot be
  bounded, so the daemon must take its group-level full re-evaluation pass.

The manifest freezes these bars before any result:

- **Fail-stop:** the daemon runs through both reloads. Any exit, including
  fail-stop exit 70, is FAIL. The controller watches the daemon and every
  receiver from daemon startup through the finish boundary: a daemon exit or
  receiver failure that interrupts any step (startup, the baseline table load,
  the `last-reload` query, the next arm, the exit record) is the same FAIL. So
  is a live daemon that stops answering: a metrics scrape that fails or a
  `last-reload` query that times out, or startup or the baseline load not
  finishing by the leg deadline. INVALID is kept for an instrument error, even
  one that interrupts a step after a bar was breached, and for an exit before
  the owned PID is first seen running the daemon binary, which cannot be told
  from a launcher failure.
- **Applied:** each SIGHUP adds exactly one `complete` to
  `bgp_sighup_reload_outcomes_total`, nothing to any other outcome, and nothing
  to `bgp_sighup_signals_coalesced_total`, and `rbgp config last-reload`
  reports outcome `complete` with nothing unapplied. Otherwise FAIL, including
  an outcome that lands after the reload wait but before the post-reload
  scrape. A counter that decreases is INVALID.
- **Exact fold:** every receiver reaches the table a fresh start with the new
  dataset would send. A wrong verdict, a return to the prior value after the
  new one, a withdrawal or a session loss is FAIL. A prior-value replay before
  a key's first new value is allowed and counted.
- **Readiness:** every `/readyz` sample (4 Hz, 1 s deadline) is 200. Any
  non-200 or failed sample is FAIL, and each contiguous non-200 window is
  reported with its duration. Broken sampling coverage (a gap over 1.25 s, or
  no sample before SIGHUP and after the fold) is INVALID.
- **Path:** every `dataset export re-evaluation complete` log record for an
  operation must carry the cell's path: `mode=delta` with no `full_pass`, or
  `mode=full` with `full_pass=group`. A per-member full pass or any other path
  means the cell did not measure its path and is INVALID. A breach of the bars
  above, readiness included, remains a FAIL that also reports the path.

SIGHUP→reload complete, SIGHUP→exact fold, receiver fold p50/max, the logged
re-evaluation `elapsed_ms` and affected keys, unchanged re-announcements,
`/readyz` latency and the daemon cgroup peak are reported, not gated. One leg
covers one swap and its revert; repeat by dispatching again.

```sh
bash bench/scale/reloadstall/run-recovery-mass-dirty.sh \
  --head FULL_SOURCE_SHA --output-dir NEW_DIRECTORY \
  --profile full-uc --cohort dataset-delta
python3 bench/scale/reloadstall/recovery_mass_dirty.py finalize NEW_DIRECTORY
```

Hosted, select `recovery_receipt_mode=dataset-reload` with
`recovery_memory_receipt=true`; it runs full-uc and full-vpn `dataset-delta`
and full-uc `dataset-full` on fresh runners. `--correctness-only` keeps the full
table with two receivers and null clocks, for pipeline checks only.

## Unsent-data threshold experiment

The experimental Linux socket hook is compiled only with
`rustbgpd-transport/bench-internals`; ordinary daemon builds ignore it. It sets
neither a production default nor a memory cap. `TCP_NOTSENT_LOWAT` controls
unsent queueing and writable notification ([kernel documentation](https://docs.kernel.org/networking/ip-sysctl.html)); socket buffers and bytes already
in flight remain separate costs. The experiment uses the existing coalescing
writer, so a parked writer can retain a private batch as well as shared chunks.

Build in a dedicated worktree, with its own `target`:

```sh
cargo build --release --locked --bin rustbgpd --features rustbgpd-transport/bench-internals
cargo build --profile scale --locked -p reloadstall
```

`bash bench/scale/reloadstall/run-unsent-leg.sh OUT_DIR unset|BYTES [RTT_MS]`
runs the existing matrix's rustbgpd cell with a fresh artifact directory. The
unset arm leaves the socket option alone. A positive `u32` threshold is applied
to every newly connected accepted and outbound BGP writer, including reconnects;
setter/getter failures terminate that writer, and requested/read-back values are
logged once per connection. A raw readback of zero on the unset arm means the
kernel uses its sysctl value. The wrapper records that value before and after
the leg and never writes it. Matrix shape knobs and the canonical cooldown are
preserved, and threshold/RTT/diagnostic inputs are included in provenance.
`experiment.head` and `experiment.diff` record the commit and a binary patch of
staged, unstaged and untracked (non-ignored) changes that applies to it.

A leg passes only when every `session established` event in the daemon log,
reconnects included, follows its own readback for that peer: the requested
value read back on a positive arm, nothing requested and a raw zero on the
unset arm (`check-unsent-readback.py`, result in `readback.exit`). A daemon
built without `rustbgpd-transport/bench-internals` logs no readback, so it
fails either arm instead of silently measuring the kernel default.

The side sampler records `memory.current` before/after each `memory.stat` read,
the kernel's whole-scope `memory.peak`, `anon`/`sock`/other charges, VmHWM, daemon
CPU seconds, and cumulative per-task voluntary/involuntary context switches at
25 ms intervals. It requires a daemon-only scope with swap fenced. A row's
stat fields are near-contemporaneous samples, not an atomic attribution of
`memory.peak`; report the split at the largest sampled current alongside the
kernel peak. Read duration and raced thread counts expose sampling overhead.
Context switches count daemon tasks, not writer future wakeups.

Start with an interleaved unset/64-KiB A/B on the same main-based binary and
harness: three legs per arm, four reloads per leg at 700 peers × 400,400 prefixes.
Report each whole-leg peak and each reload's completion/stall p50, worst observer,
CPU window, and session/parse checks. Do not infer a win from `sock` alone.
Require at least 100 MiB lower whole-cgroup peak, at most 2% regression in
completion/stall p50, and retained tails, CPU/scheduling cost, and session health
before considering a production opt-in. Smaller/larger thresholds are screening
arms, not a substitute for repeated acceptance measurements.

Reader qualification arms use `RELOADSTALL_READER_COUNT` (the first non-churner
changed peers), `RELOADSTALL_READER_DELAY_MS`, `RELOADSTALL_READER_BYTES` (1–65536),
and `RELOADSTALL_READER_PAUSE_MS`. Pacing is acknowledged before each reload
trigger. Slow readers retain a delay between chunks; stopped readers start their
finite pause at the first base UPDATE carrying that round's generation marker,
before recording it or reading more output. Old-generation traffic and compile
time do not consume the pause. A stopped-reader round fails if any selected reader
does not activate its pause. Readers then resume so recovery is checked. Every
observer must still complete, sessions and decode checks still hold, and separate
`healthy_completion_s`/`healthy_maxgap_ms` lines report the unpaced survivors.
For example, repeat both arms with 50 readers at 4 KiB per 5 ms, then with a
5-second stopped-reader interval. These are separate qualification shapes.

An RTT argument runs both loopback endpoints in a disposable user/network
namespace. Where unprivileged namespaces are unavailable, add `--container`:

```sh
docker build -f bench/scale/reloadstall/Dockerfile.runtime -t unsent-runtime .
UNSENT_CONTAINER_IMAGE=unsent-runtime \
    bash bench/scale/reloadstall/run-unsent-leg.sh OUT_DIR unset 20 --container
```

Build the tools image before starting a leg. Its pinned Ubuntu base supports
binaries built against glibc 2.39; use `--build-arg BASE=...` with an appropriate
pinned image for other build hosts. The wrapper resolves the runtime tag to an
immutable image ID, records its inspection, and mounts the separately built,
hashed daemon and harness binaries. It does not compile or pull images during
the measured leg.

The daemon runs directly as PID 1 in a `--network none` container. A second
container shares its network and PID namespaces, so the existing receiver can
SIGHUP PID 1, replace the policy file, and scrape loopback metrics. Tools and
receivers stay in that second container's cgroup; no `docker exec` processes
enter the daemon cgroup. The daemon runs as the invoking host UID without
capabilities. The receiver adds `NET_ADMIN`, `KILL`, `DAC_OVERRIDE` and `FOWNER` to an empty
capability set; the last lets the unchanged receiver preserve policy-file
permissions when copying a generation owned by the daemon UID. Both containers have equal memory and memory-swap limits
(default 100 GiB, override `UNSENT_CONTAINER_MEMORY_BYTES`), disabling swap.

The sampler labels this memory boundary `container-daemon-only`. Its ownership
receipt pins the full container ID, image ID, host PID, PID start time, binary
inode and exact cgroup. It rejects a different image/binary, shared or populated
child cgroups, changed ownership, mismatched memory caps or nonzero swap limit.
Native legs retain their daemon-only systemd scope and process-group checks.
Receivers stop before the daemon. Logs, exits and OOM state are retained before
removal. The `daemon-memory.pre-stop.*` files capture the whole-cgroup high-water
mark, statistics and events **before daemon shutdown**; they are not a final
lifetime peak. The fast trace continues through shutdown until the process exits,
retaining later observed peaks when available. Cleanup bounds TERM then KILL, including
interruptions and failed starts, and only removes this invocation's containers.

Both RTT modes use `receiver-netem.py`: observer TCP (`127.0.0.1` ↔
`127.1.0.0/16`) is redirected from loopback **ingress** into an IFB queue with
half the requested RTT as each direction's delay. Loopback metric scrapes are
unshaped. Receiver ingress avoids the TCP Small Queues interaction documented
by [netem](https://www.man7.org/linux/man-pages/man8/netem.8.html#LIMITATIONS);
[tc-mirred](https://www.man7.org/linux/man-pages/man8/tc-mirred.8.html#EXAMPLES)
describes the IFB redirect. The helper refuses the host namespace, retains queue
and filter JSON plus live observer `ss` TCP RTT samples at one-second intervals,
and fails on missing/mismatched delay, inactive filters, queue/filter drops, or
absent RTT evidence. A successful capability setup alone is insufficient.
The namespace disappears with its owned processes; no host links, routes,
sysctls, bridges or published ports are changed. Creating the IFB device and
its qdiscs/filters can load the `ifb`, `sch_netem`, `cls_flower` and `act_mirred`
modules into the host kernel on first use; they stay loaded. The wrapper records
which of them were loaded before the leg in `modules-before`.

The container mode supports the existing IPv4 reload workload and reader pacing,
including mixed changed peers. Dual-stack, membership churn, flapstorm and host
CLI probes are rejected. External file and command options (`RELOADSTALL_OVERLAP_FILE`,
`RELOADSTALL_EVIDENCE_DIR`, `RELOADSTALL_PRE_CHURN_EVIDENCE_DIR`,
`RELOADSTALL_RECEIVED_VIEW_FILE` and `RELOADSTALL_STAGE_CMD`) are rejected before
startup, including empty values; their host paths are not mounted into the receiver.
The driver supplies the loopback reload-metrics address only when `RELOADS` is
positive, ignoring an inherited address in container mode. The matrix host mutex,
two quiet-host samples and full 300-second cooldown still apply. The source patch,
tool/binary hashes, image ID, workload inputs, per-establishment socket readback
and harness status remain required evidence. For a functional check, run both
`unset` and `65536` with
`N_PEERS=12 TOTAL_PREFIXES=1200 RELOADS=2`, 20 ms RTT and slow/stopped readers.
A passing smoke validates the driver; it does not qualify the 700-peer timing or
memory gates. Test both reader qualification shapes at scale before shipping a
setting.

Container legs require a fresh, non-symlink `ARTIFACTS_DIR`; existing receipts
cannot be resumed or overwritten. Use a new output directory for every attempt,
and retain earlier IDs, traces and exit records when investigating a failed leg.
Native matrix resume behavior is unchanged. Repeated interruptions are caught
while owned cleanup finishes; cleanup children retain their normal signal handling.

`RUSTBGPD_BENCH_WRITER_POLLS=1` enables per-write poll/pending-poll diagnostic
logs with epoch markers, including failed/canceled attempts but excluding any
teardown linger. They are future poll/resume counts, not actual kernel wakeups.
These logs and their clock reads perturb the burst: keep them off for acceptance
timings and run matched diagnostic arms separately. A smoke only validates the
hook, accounting, and controls. No production setting is approved by this harness.

## What it measures

`N` real BGP stub clients dial a running rustbgpd route server over loopback
TCP (real OPEN/KEEPALIVE/UPDATE wire exchange), announce a full table, run
steady churn from a subset of members, then the driver copies successive
`.rpol` generations over the daemon's live policy file and SIGHUPs it. It
records every observer's inter-UPDATE gaps and post-SIGHUP re-advertisement
completion, so it can answer: how long do UPDATEs stall while the route server
reloads policy under churn, at the receiver. It supports both the historical
all-peer import+export change and a mixed export-only change where only a prefix
of the peer fleet should receive a new export generation.

Stubs bind distinct `127.1.x.y` source addresses with router-ids `240.1.x.y`
(higher than the daemon's, so the inbound connection wins RFC 6286 collision
resolution), use a non-loopback synthetic NEXT_HOP (a `127/8` NEXT_HOP is
rejected with UPDATE error subcode 8; route-server mode passes it through), and
answer ROUTE_REFRESH by re-sending their base slice. It reports per-observer
max-gap / completion percentiles, samples delivered communities to verify which
policy generation is live, and reads daemon RSS from `/proc/<pid>`. In mixed
mode, completion is measured only for changed observers, while max-gap and
session-health checks still cover the full fleet. After every changed observer
has completed the new generation, the harness resets its evidence threshold;
every stable observer must then receive a fresh announced UPDATE carrying the
`stable-out` community marker. Steady churn supplies that independent proof. A
reload is rejected before its CSV row if any session is down, post-completion
stable-marker evidence is missing, or a daemon UPDATE fails to decode. Each
valid reload emits a `reloadstall_csv` record for durable raw receipts.

At successful exit, peers that received a ROUTE-REFRESH also emit one
`route_refresh_accounting` line per family. `received` counts wire requests;
`suppressed` counts requests ignored while that peer/family's replay latch was
pending or its converged-rejoin source replay was blocked; `completed` counts
replays whose final UPDATE was written (or empty
replays); `sent_nlri` counts announced NLRI in replay UPDATEs after successful
socket writes. Counts are cumulative for the whole run, including reconnects;
they are not reset at reload boundaries. The pending latch retains its existing
behavior across reconnects. Existing CSV headers and rows are unchanged.

Native SIGHUP reloads also require a terminal daemon success from
`bgp_sighup_reload_outcomes_total` and no coalesced signal from
`bgp_sighup_signals_coalesced_total`. Receiver delivery alone can precede a
failed apply acknowledgement and rollback. The driver snapshots the counters
before staging and timing each signal, then checks them while waiting for
receiver completion. A rejected, partial, or failed outcome, or a coalesced
signal, aborts that reload before its CSV row and before the next A/B policy
copy. Missing, decreasing, duplicate, or malformed evidence also fails closed.

The metrics address defaults to `127.0.0.1:9179`, matching the scenario
generators; set `RELOADSTALL_RELOAD_METRICS_ADDR` for another loopback address.
Scrapes have a five-second deadline and run at most once per second while
settlement is pending. This is additional measurement load. Receiver timings
retain their signal/UPDATE timestamps; the `daemon_applied` marker records the
separate settlement check. Older daemons without these counters cannot supply
this proof. Command-driven peer implementations keep their command exit-status
and receiver checks; these are not rustbgpd SIGHUP settlement evidence.

Reload, flapstorm, and `--convergence-only` runs gate initial convergence on
exact unique-prefix bitmap coverage at every observer: the full table minus its
own slice. Duplicate, own-slice, and out-of-range announcements cannot advance
completion. Reload and flapstorm runs disarm the bitmap before the pre-churn
evidence barrier and churn begin; convergence-only keeps it armed through the
ready/ack evidence boundary and rechecks it before exiting. One
`first_exact_bitmap` receipt records the mode and fleet coverage.

After all measurements and any final evidence acknowledgment, successful runs
stop and join churn tasks, send each stub a final Cease, and keep receiving
daemon output until EOF. One 15-second deadline bounds the fleet cleanup.
Read, write, or task failures and cleanup timeouts fail the run; remaining
reader, writer, and refresh tasks are canceled and joined before exit.

Depends only on `crates/wire` (wire encode/decode for the stub sessions).

## Backs

- `docs/perf/reload-stall-2026-07.md` (LAN-333). The full daemon-side scenario
  (700 `[[neighbors]]` route-server-client blocks, `member-in` / `member-out`
  rpol chains, gRPC UDS, and the two policy generations) is pinned there.

## Build and run

Root-workspace member excluded from `default-members`; build it explicitly
with the profiling profile:

```text
cargo build --profile scale --locked -p reloadstall
./target/scale/reloadstall <n_peers> <total_prefixes> <daemon_port> \
    <daemon_pid> <policy_live> <policy_a> <policy_b> <reloads> <control_secs> \
    [changed_peers]
```

The daemon must already be running (load-gated `--release` start) with
`n_peers` route-server-client neighbors and its live policy file at
`<policy_live>`; `<policy_a>` / `<policy_b>` are the two generations copied over
it on alternating reloads.

Set `GEN_MRT=1` when generating any scenario to add an `[mrt]` section that
writes uncompressed dumps to `<out_dir>/mrt` with a one-day interval. Take a
dump against the loaded daemon with
`rbgp --addr unix://<out_dir>/grpc.sock mrt-dump`, scraping
`http://127.0.0.1:9179/metrics` immediately before and after it. With the knob
absent, the generated files are unchanged.

Set `GEN_RPKI_CACHE=127.0.0.1:3323` when generating a route-server scenario
to add an RTR cache and a reject-invalid term to every member's shared import
chain in both policy generations. A bracketed numeric IPv6 cache address such
as `[::1]:3323` also works. The cache must be started separately; this knob
does not produce VRPs, inject deltas, or hold sessions for measurement.
It is unavailable in the policy-free `GEN_IBGP_RR_ASN` scenario. With the
knob absent, the historical generated files are unchanged.

## Allocator

The harness links jemalloc as its global allocator, the same allocator the
daemon uses. Hundreds of stub readers on a 24-worker runtime grow their frame
buffers and NLRI vectors at the same instant when the daemon delivers a
coalesced post-reload burst; under glibc malloc those reallocations contended
on the arena lock, and the resulting futex wait made the completion median
bimodal from one process start to the next while the daemon sat idle on the
receivers' TCP windows. Receiver-bound receipts taken before this change
(glibc malloc) are not directly comparable on completion time.

## Arg contract

From `src/main.rs` (fewer than 9 positional args prints the usage string and
exits 2):

```text
reloadstall <n_peers> <total_prefixes> <daemon_port> <daemon_pid> \
    <policy_live> <policy_a> <policy_b> <reloads> <control_secs> \
    [changed_peers] [reload_cmd] [--flapstorm K [--flap-rounds N]]
    [--convergence-only] [--no-churn]
    [--converged-rejoin]
```

- `n_peers` — stub sessions to establish. The default IPv4 workload requires evenly divisible source slices. Pacing windows accept at least four peers and distribute any remainder among the producers.
- `total_prefixes` — base-table size; each stub owns `total/n_peers` /24s.
- `daemon_port` / `daemon_pid` — the running daemon's listen port and PID (PID
  is used for SIGHUP and RSS sampling).
- `policy_live` — the daemon's live `.rpol` file (copied over each reload).
- `policy_a` / `policy_b` — the two policy generations (alternated per reload).
- `reloads` — number of SIGHUP reload cycles.
- `control_secs` — quiet control-window length (baseline inter-UPDATE gap). With
  `--no-churn`, hold the established sessions for this finite window without
  starting churn tasks or their warmup. This requires `reloads=0`, a positive
  `control_secs` and daemon PID, and no flapstorm, reload command,
  `--convergence-only`, or iBGP-RR mode. The final session/decode checks, optional
  evidence acknowledgment, bounded cleanup, and refresh accounting still run.
  Empty inter-UPDATE gap samples in this mode are not performance evidence.
- `changed_peers` — optional number of leading observers whose effective export
  chain changes. Completion waits only for these observers; all-observer gap and
  session checks still include every peer. Omit it for the historical all-peer
  import+export scenario.
- `reload_cmd` — optional (IXP matrix, LAN-334): each reload runs
  `sh -c <reload_cmd>` (e.g. `docker exec <c> birdc configure`) instead of
  SIGHUP-ing `daemon_pid`; a nonzero exit fails the run like a failed SIGHUP.
  The policy-file copy still happens first, so for BIRD/OpenBGPD the "policy"
  files are the generation include/rule files.
- `--flapstorm K` — optional flag (anywhere in argv): alternative mode
  replacing the reload loop. After convergence + the control window, the first
  `K` stubs (never the churners) are closed simultaneously; every survivor
  timestamps receipt of all `K` slices' withdrawals, the `K` reconnect after
  10 s and re-announce, and survivors timestamp re-announce completion.
  Each flapped peer also prints `rejoin_complete_s` from its successful OPEN
  write to the first instant it has both received its first IPv4 End-of-RIB
  and currently holds every expected base prefix (the full table minus its
  own slice and any overlap extras); withdrawals clear coverage until a fresh
  announcement. `eor_before_full_table=true` identifies an EoR that preceded
  the last required route. Missing EoR or incomplete coverage fails the run
  by default. The matrix's OpenBGPD and GoBGP cells use `--rejoin-coverage-only` because
  those daemons send no EoR to these non-GR stubs: their rejoin time ends at exact
  coverage, and absent EoR prints `eor_before_full_table=absent eor=absent`. An observed EoR prints `eor=present`; no EoR time
  is fabricated. rustbgpd and BIRD cells retain the EoR requirement. Each round prints
  rejoin p50/max alongside the existing survivor percentiles and unchanged
  `flapstorm_csv` records. The rounds still reconnect and re-announce
  without GR retention, so rejoin time can include other flapped peers'
  return and re-announcement. It cannot alone attribute delay to serialized
  initial-table joins.
- `--rejoin-coverage-only` — complete rejoin on exact current table coverage
  without requiring EoR. Valid only with `--flapstorm`; incomplete coverage
  still fails the run.
- `--flap-rounds N` — flapstorm round count, `1..=100` (default 3, the
  historical receipt shape). Valid only with `--flapstorm`.
- `--converged-rejoin` — opt-in rustbgpd GR-helper qualification with
  `--flapstorm K`. Generate its matching scenario with
  `GEN_CONVERGED_REJOIN=1`. It requires zero reloads, the disjoint all-peer
  IPv4 route-server shape, and EoR completion. Other flapstorm instruments,
  overlap, filtering (including `GEN_RPKI_CACHE`), mixed export policies,
  iBGP-RR, and coverage-only completion are rejected. The historical flapstorm mode and CSV stay intact.
  `RELOADSTALL_REJOIN_METRICS_ADDR` selects the loopback metrics/readiness
  endpoint, default `127.0.0.1:9179`.

  Initial OPENs advertise IPv4 GR with R=0; reconnects set R=1 and F=1.
  The fixture declares retained control-plane input, with a 180-second
  disconnected retention cap and 360-second post-reconnect EoR window.
  It makes no forwarding-survival claim. Every round closes K sockets,
  holds them down for 10 seconds, and requires each disconnected peer's
  helper-active flag and exact stale-source-prefix count. Two surviving
  observers with disjoint own slices then request fresh snapshots; both
  must receive EoR and exact table-minus-own coverage. Together these
  snapshots cover the whole retained table. Retention is checked again
  immediately before reconnect.

  No reconnecting source reannounces until **every** joiner has completed
  its successful-OPEN → first-EoR-and-exact-table measurement. Only then
  is current coverage checked again before the first replay message, so
  a latched completion cannot conceal a lost key. Incoming ROUTE-REFRESH
  requests for reconnecting sources are counted and suppressed until this
  guarded boundary opens the whole cohort; initial and survivor refresh
  responders remain active. Source slices and their
  EoRs are then sent to settle GR, followed by fresh
  survivor snapshots and current joiner-coverage checks. Survivor session
  loss, any new base-prefix withdrawal, decode errors, or incomplete GR
  settlement fail the run. `/readyz` is sampled once per second throughout
  each round; non-200 responses and responses beyond 250 ms fail before
  the round's receipt. These probes and the snapshot proofs add load.

  Per-peer `rejoin_complete_s` lines retain the existing EoR-order signal.
  `converged_table_checkpoint` records disconnected and settled proofs;
  `converged_rejoin_csv` records round, fleet size, K, prefixes, rejoin
  p50/max, survivor maximum inter-UPDATE gap during reconnect, readiness
  sample count, RSS, sessions, and decode errors. Survivor gap measures
  continuing churn; unchanged retained routes need no reannouncement.
  A small functional run qualifies the harness, not K=1/K=50 performance.
  That comparison and its optimization decision require a quiet host.

  Example, after separately starting the daemon from the generated config:

  ```text
  GEN_CONVERGED_REJOIN=1 python3 bench/scale/reloadstall/gen-scenario.py 12 /tmp/rejoin 1790
  ./target/scale/reloadstall 12 240 1790 <daemon_pid> \
      /tmp/rejoin/member.rpol /tmp/rejoin/gen-a.rpol /tmp/rejoin/gen-b.rpol \
      0 1 --flapstorm 2 --flap-rounds 1 --converged-rejoin
  ```
- `RELOADSTALL_HEAP_METRICS_ADDR` — optional, valid only with `--flapstorm`;
  a loopback socket address with a nonzero port for the daemon's Prometheus
  endpoint. After each round's `rss_mib` sample the harness scrapes it and
  prints `flap N heap allocated_mib=A active_mib=B resident_mib=C
  mapped_mib=D` from the `jemalloc_*_bytes` gauges (whole MiB), so a post-round
  RSS change can be split between live heap (`allocated`) and allocator
  retention (`resident` minus `allocated`). A gauge the daemon does not export
  prints `absent`, never 0; a failed scrape fails the run. The IXP matrix sets
  it for rustbgpd flapstorm cells.
- `RELOADSTALL_IXP_WITNESS=clean|filtered` — use `matrix/run-matrix.sh`
  with `COMPETITOR_GENERATION=current` and `RELOADSTALL_UPDATE_WAIT=1`
  (train) or `0` (same two sessions, silent). Use a fresh artifact directory
  for each arm. All three route servers use the same IPv4 probe pair.
  `clean` leaves the fleet policy alone. `filtered` denies the last 16 base
  /24s on export in **both** generations; use equal slices larger than 16.
  Each receiver expects the whole table except its own slice and those
  denials, counted only once for their origin. Flap the first members,
  not the origin. Delivery of a denied prefix invalidates the run.
  OpenBGPD sends no End-of-RIB to these non-GR stubs: its probe startup
  and rejoin checks are coverage-only. Every active arm needs a decoded
  witness receipt before the control window. `ixp_<phase>_sample` rows
  record the sequence, send and arrival times in microseconds, and whether
  the receipt was direct. Report phases with no samples as unobserved,
  never as zero wait.
- `RELOADSTALL_UPDATE_WAIT=1` — optional, reload or flapstorm mode:
  the whole-run unrelated-UPDATE wait probe. The generator
  must emit the probe pair (`GEN_UPDATE_WAIT=1`, which defaults to this
  variable; use the matrix setting above for the other daemons). From
  churn start to the end of the run, an extra source session (stub index
  `n_peers`) announces `198.18.0.0/24` every 20 ms with its sequence number as
  MED, and an extra witness session (`n_peers + 1`) records each receipt. Both
  start after End-of-RIB where supported (see OpenBGPD above). The wait runs from
  the tick, immediately before the source writes the UPDATE, to the witness's
  receipt: the quantity rrharness's cold-join marker train reports (stamped at
  its FIFO admission), so a stalled socket shows as wait. Both sessions run
  on a dedicated thread with its own runtime, so the witness never waits
  behind the fleet's readers while they drain reload envelopes.

  The pair's own route-server policy isolates it. The witness's export chain
  admits only the probe prefix and the source's admits nothing, so neither
  session ever queues fleet rows (table transfer, flap fan-out or reload
  re-export). The probe adds no export denial to the fleet: an extra denial
  could change which reload path runs (ADR-0105).
  Members therefore receive the probe prefix, one small UPDATE per
  20 ms each; their readers strip it before every other measure. The pair's
  chains are the same in both generations, so a reload that changes every
  member (the IXP S2 shape) is probed too. The summary reports
  `witness_other_updates` (non-probe UPDATEs at the witness, End-of-RIB
  excepted), and the run fails if it is nonzero; `member_probe_updates`
  (probe UPDATEs at members) is report-only. The settlement smoke
  (`bench/tests/test-reloadstall-settlement.py`) runs each probe case beside a
  probe-off twin and fails unless paced-fallback counts and export-policy
  transition outcomes match.

  A receipt also completes every earlier sample still pending (the daemon may
  send only the newest path; these count as `coalesced`). The run prints one
  `update_wait_summary {json}` line with `max_us`, `p99_us`, `p50_us` and the
  worst sample's sequence and phase over the whole run, plus `n`, `max_us` and
  `p99_us` per phase (`warmup`, `control`, `flapN_pre`, `flapN_withdraw`,
  `flapN_down`, `flapN_rejoin`, `flapN_quiesce`, `reloadN`, `reloadN_quiesce`,
  `tripN`, `final_quiesce`), and fails if a recorded sample never arrives or
  a probe session fails.
- `RELOADSTALL_QUIET_PROBE=1` adds a second source at stub index `n_peers + 2`.
  It sends `198.18.1.0/24` to the same witness as the 20 ms train. It waits
  for the witness to receive that UPDATE, then waits `RELOADSTALL_QUIET_GAP_MS`
  before sending another. The default gap is 75 ms; integers from 50 to
  100 ms are accepted. There is never more than one quiet UPDATE in flight.
  Set `GEN_QUIET_PROBE=1` and `GEN_UPDATE_WAIT=1` when generating the scenario.
  Each generator switch defaults to its matching `RELOADSTALL_` switch.
  The daemon accepts only the source's own marker on each probe import chain.
  Neither source receives fleet exports. The witness accepts both markers;
  fleet members see both, with no new
  export denial, named set or route-server control community.

  The quiet source measures the wait of an unrelated UPDATE without building
  its own backlog. A source with more than two small envelopes queued toward
  the RIB waits for fleet ingest credit. The 20 ms train can reach that limit:
  on the 700-peer, 400,400-route fixture its observed worst waits were about
  250 ms during reload and 635 ms during bulk. Keep those waits for comparison;
  they do not grade a quiet-probe run.

- `RELOADSTALL_PACING_WINDOWS=1` runs a disjoint IPv4 route-server workload
  with two native full-change reloads. The first N−1 peers originate the
  complete table. The last peer opens a new session after the table has
  converged and all configured probe sessions have received End-of-RIB.
  On the enabled leg the witness also receives a marker from each source before the join.
  Run the same generated scenario twice with `GEN_UPDATE_WAIT=1` and
  `RELOADSTALL_UPDATE_WAIT=1` or `0`. Keep the daemon, harness and workload
  identical across the pair. For a quiet-probe comparison, keep
  `RELOADSTALL_QUIET_PROBE=1` and the same gap on **both** legs; only
  `RELOADSTALL_UPDATE_WAIT` changes. The off leg establishes the same sessions
  and sends only keepalives. A typical matrix shape uses `N_PEERS=700`,
  `TOTAL_PREFIXES=400400` and `RELOADS=2`.

  Add `RELOADSTALL_PACING_DENY=1` on both legs to deny
  `20.0.0.0/24` on fleet export in both generations. The oracle rejects a
  leak of that prefix and adjusts the expected inventory of each receiver.
  The probe pair keeps its own original policies.

  The windows cover the fresh join, A→B and B→A policy changes, one
  non-GR flap, bulk announcements and withdrawals, and permanent departure.
  The first 50 sources flap and later depart (at smaller scales, at most
  N−2). Sixteen sources each announce up to 16,373 additional disjoint /24s
  in standard UPDATEs with at most 900 NLRI, then withdraw them. At smaller
  scales the bulk uses at most N−1 sources and one base table's worth of
  additional rows. The outer bulk window spans both subphases and the interval
  between them. These operations have no background churn, and use standard
  UPDATE packing. The historical matrix flap and reload workloads keep
  their eight churn sources. Every receiver decodes its exports. The oracle checks
  split horizon, source ASN, next hop, origin, generation community and
  withdrawal direction. An identical reannouncement leaves the receiver's
  inventory unchanged. Join and rejoin require the exact expected snapshot
  before the initial End-of-RIB. Source replay starts after all rejoining
  receivers finish.

  During the flap, every affected source must finish teardown and survivors
  must receive all withdrawals before any source reconnects. Permanent
  departure ends at the later of the last required withdrawal and the last
  terminal teardown poll among the departing peers. Both checks use the
  daemon JSON log. Before/after clock samples bound the conversion from its
  Unix timestamps to the harness monotonic clock.

  For the skewed shape, set `RELOADSTALL_PACING_FIRST_SOURCE_ROWS=200000`
  at 700 peers and 400,400 prefixes. The other 698 producers share the
  remaining 200,400 routes. The flap still closes 50 sources. Permanent
  departure closes only the first producer, checks the inventory at all
  699 survivors and requires a positive source-departure input page counter
  on both legs. Grade this pair with `--first-source-rows 200000`.
  Each window also reports `departure_private_pages`, the pages that released
  a departed peer's detached outbound tables. Grouped clients can report
  zero, so the grader does not require a positive count.

  Each reload requires all members' new export inventories, one successfully
  applied SIGHUP and one IPv4 refresh reply per member, including the receive-only
  peer. The harness appends an empty IPv4 End-of-RIB to each refresh reply
  on both legs, adding 700 synthetic UPDATE messages per full-size reload.
  Their ordered RIB actor turns confirm application of the preceding source
  routes. This extra traffic is part of the measured workload.

  The daemon log links each registered SIGHUP operation to the RIB batches
  acknowledged by its peer manager. Each batch reports how many source groups
  it moved, how many members stayed and when cleanup finished. For a paged
  source, the harness waits for the RIB to release its final payload. The grader checks these statements
  against the complete pre- and post-reload fleet and probe group gauges.
  `pacing_reload` records the times for receiver convergence, refresh
  settlement and final completion. `pacing_retirement` records when the
  harness observed the complete set of native terminal events. Both legs at
  every size require positive evidence for each reload, flap and departure.
  A reduced log that lacks this evidence retains its diagnostic measurements
  and grades INVALID.

  For a separate reduced interoperability check, `RELOADSTALL_PACING_EXTENDED=1`
  advertises Extended Message on source zero and requires it in the peer OPEN.
  After the standard bulk operation, it sends one UPDATE with 1,200 prefixes,
  waits for every standard receiver, then withdraws them in standard frames.
  `pacing_interop` records the encoded input size, largest received frame and
  exact receiver inventories. Use at most 16 peers and at least 1,200 bulk
  rows per producer. This cell measures interoperability only.

  `pacing_window` records monotonic action and exact wire-completion times,
  the source range and row count, receiving population, expected and observed
  final inventory, daemon RSS and high-water mark, and per-window fallback
  and transition counter deltas. `pacing_sample` records every source
  timestamp, wake-to-wire receipt and direct/coalesced status for the
  dedicated train. The matrix artifacts retain cgroup peak, settled memory
  and swap on hosts using the native daemon memory scope. For each full-size
  leg, run the compiler sampler from `rrtransport/grouped_old.py` every
  second, starting before the harness and stopping after it exits. Save
  `compiler-watch.json` beside `reloadstall.log` with strictly increasing
  Unix microseconds in `samples_unix_us`, integer `observed`, and nullable
  `first_compiler`. The grader requires zero sightings and samples before,
  during and after the harness lifetime with a maximum gap of two seconds.
  The matrix’s `quiet.tsv` records the pre-cell quiet check.

  Run `python3 bench/scale/reloadstall/check_pacing_window.py ON/rustbgpd OFF/rustbgpd`.
  Pass `--stable-denial` for the denial pair.
  On reduced fixtures supply `--peers N --prefixes T`. The grader reports
  overlapping outstanding samples at event entry, direct and coalesced
  receipts, p99, max and maximum send gap. Missing coverage, a gap above
  40 ms, or unmatched fallback or transition counts invalidate an interval.
  A positive fallback requires work attribution before qualification.
  The lifetime row also includes sends between named windows and during
  final settlement, from the start of the join through the train's final
  decoded marker. Without the quiet probe, qualification requires each valid
  full-size window and the lifetime maximum to be below 50 ms.

  With the quiet probe, `pacing_quiet_sample` records each direct witness
  receipt. The grader reports the sample count and worst send-to-receipt wait
  for each probe in each window. Only the quiet wait in each **reload** window
  is graded for latency; the train and other windows are report-only.
  A reload with no quiet send in its window is invalid. So is a quiet send
  less than one configured gap or more than two gaps after the prior receipt.
  Time spent waiting **for** that receipt is latency, not a missed send.
  Use `--quiet-reload-ms` to set the inclusive maximum before scoring a run.
  Its default of 95 ms is about 1.3 times the worst quiet wait (72.8 ms) seen
  on main over five full-size legs of this shape, rounded up to 5 ms.
  Coverage and export-path checks still apply.

- `RELOADSTALL_CHANGED_ROW=S|X` runs one leg of the
  `one-changed-row-per-reply` campaign. **This report-only stress case isn't
  a typical client mix and can't pass the pacing finish line. It has never
  been run live.** Only its unit and checker tests have run.

  All 700 clients connect before the two reloads. There is no join, flap,
  bulk change, departure or denial. In both arms, each producer sends its
  first row alone in an UPDATE with a MED, then its other rows without one.
  `S` always sends MED 1000. `X` sends 1001 after the first reload and 1002
  after the second. Rows, messages and bytes are the same in both arms. Each
  refresh reply still ends with one test-added End-of-RIB.

  Run four legs in the order S, X, X, S, with the same binaries. Give each
  leg its own new `ARTIFACTS_DIR` in one otherwise empty folder outside the
  source tree:

  ```sh
  N_PEERS=700 TOTAL_PREFIXES=400400 RELOADS=2 GEN_UPDATE_WAIT=1 \
    RELOADSTALL_UPDATE_WAIT=1 RELOADSTALL_PACING_FIRST_SOURCE_ROWS=200000 \
    RELOADSTALL_CHANGED_ROW=S ARTIFACTS_DIR="$ROOT/changed-row-1-S" \
    bash bench/scale/matrix/run-matrix.sh rustbgpd
  # Then X in changed-row-2-X, X in changed-row-3-X and S in changed-row-4-S.
  python3 bench/scale/reloadstall/check_changed_row.py "$ROOT"
  ```

  Run the compiler sampler for each leg, as described above, and save
  `compiler-watch.json` beside `reloadstall.log`. The harness refuses any
  other `GEN_*` or `RELOADSTALL_*` setting, any extra argument and any reload
  count other than two. The matrix sets `RELOADSTALL_DAEMON_LOG` and
  `RELOADSTALL_RELOAD_METRICS_ADDR` itself. It also refuses pacing windows,
  denials, flaps, joiners, query load and existing leg folders. For this
  mode only, it also refuses `RUSTBGPD_WORKER_THREADS`, `RUST_LOG`,
  `MALLOC_CONF`, `_RJEM_MALLOC_CONF` and any `RUSTBGPD_BENCH_*` variable that
  is set, even if it's empty. The daemon could inherit them, and the recorded
  inputs don't include them. Build and run from a clean source tree. The
  checker rejects a leg unless its provenance says the tree was clean.

  Each reload is graded over the first 500 probes sent from its SIGHUP, in
  both arms. The window doesn't shrink when a reload finishes early or grow
  when it finishes late. During it, the harness reads `/metrics` 19 times,
  after probes 25, 50 and so on up to 475. It records when each of those
  probes was sent and when its read finished. Each read must finish before
  the next of those probes is sent, and the last must finish before the
  500th is sent. The harness never skips or moves a read, so a late one
  makes the leg INVALID. One of the reads must show that the reload finished,
  and `applied_us` must equal a recorded read finish time. It also can't be
  earlier than the daemon's settlement of that reload could have been, because
  the reload counter moves only after settlement. This can't prove that it was
  the first read to show completion, because the records don't include each
  read's counters.
  If work finishes after the 500th probe is sent, or no read shows that it
  finished in time, the leg is INVALID. A gap over 40 ms between probes is
  also INVALID, including just before the first one and after the 500th.

  The harness counts every announced row that the fleet receivers decode,
  including repeats, but not the probe route or End-of-RIB. It records the
  count just before each SIGHUP, right after each window and at the end. The
  end count is taken after the probes finish and every fleet reader has
  stopped. The count can't change between the windows or after the last
  one. Each `S` reload must add exactly 279,879,600 rows, one full table for
  every receiver. Any other total could mean that `S` replies also sent something.
  Each `X` reload must add at least 279,879,600 rows, because every receiver
  needs the new table at least once. `X` has no exact total or upper limit,
  because the daemon may combine updates.

  All records start with `changed_row_` and use schema
  `reloadstall-changed-row-v1`. The checker accepts only these four legs, so
  they can't be pooled or compared with other modes. The four real leg
  folders must be the only entries in the root, and each must hold only a
  real `rustbgpd` folder. Extra files, folders and symlinks directly inside
  the root or a leg are refused. Extra files inside `rustbgpd` are allowed.
  Duplicate keys in any JSON record the checker parses are refused. It
  reports each reload separately. For each one, it compares the range of the
  two S maxima with the range of the two X maxima, and reports `UNDECIDED`
  if they overlap or touch. `X_ABOVE_S` and `X_BELOW_S` only mean that the
  ranges don't overlap, even if the gap is only 1 µs. The checker never
  reports pass or fail, and two legs per arm can't show statistical
  significance. `X` makes receivers on the daemon's host decode more
  UPDATEs, so an S/X difference can include observer load. The checker exits
  0 for a report. For missing or bad data, it prints `INVALID` with no
  results and exits 2. Keep an invalid leg and stop.

- `RELOADSTALL_SESSION_NOTIFICATION_METRICS_ADDR` — optional B2 receipt seam,
  valid only with `--flapstorm`. It must be a loopback socket address with a
  nonzero port. The exact 700-peer/400400-prefix/50-flap shape polls the
  daemon's Prometheus endpoint at 1 + 3 × rounds phase boundaries (ten at
  the default three rounds) and emits
  `session_notification_receipt` rows after the notification population has
  reached zero. This proves dequeue accounting only: the monotonic lifetime
  high-water value is not a per-round peak, capacity, latency, or bound.
- `RELOADSTALL_OVERLAP_FILE` with `--flapstorm` — the failover shape. The
  file (from `gen-failover-overlap.py`) gives part of each flapped member's
  slice an alternate announced by a surviving member. The harness announces
  those extras with the stub's ASN prepended, so they lose the initial
  tie-break and become best only when the flapped member closes. The
  withdraw phase then counts each flapped prefix on the alternate's
  announcement, or on a withdrawal at the alternate itself and for prefixes
  without one. Before the first close the run fails unless every alternate
  covers the flapped cohort, no alternate is a churner, each alternate
  currently holds its owner's path, i.e. it lost the initial tie-break. Each round prints a
  `flapstorm_failover_csv` row: daemon CPU-seconds from `/proc/<pid>/stat`
  between the close and the harness's detection of the last survivor's
  completion (a 100 ms poll), survivor completion p50/max, the window's wall
  length, and the daemon's churn-only CPU rate sampled over 2 s just before
  the close. The window also contains that background churn. With
  `RELOADSTALL_FAILOVER_METRICS_ADDR` (the daemon's Prometheus address), the
  row also carries the `distribute_flush` actor-work sum and count between a
  metrics scrape just before the opening CPU read and one just after the
  closing CPU read (`scrape_bracketed_flush_*`: the CPU window plus both
  scrapes). `failover_cell.sh` runs one such cell end to end; a daemon
  built with `--features rustbgpd-rib/bench-internals` additionally logs
  which grouped members took the shared payload or the per-member walk in
  each mixed pass, and the script totals them. First receipt:
  [failover alternates cell](../../../docs/perf/failover-alternates-2026-09.md).
- `--convergence-only` — fail-closed capture mode. It requires `reloads=0`, `control_secs=0`, no flapstorm or
  reload command, an empty `RELOADSTALL_EVIDENCE_DIR`, and no `RELOADSTALL_PRE_CHURN_EVIDENCE_DIR`.
  It verifies exact table-minus-own-slice coverage, healthy sessions, and zero parse errors; signals `ready`;
  waits up to 15 seconds for `ack`; rechecks; emits `convergence_only_receipt`; and exits before churn work.

`daemon_pid` may be `0` when an outer sampler owns RSS measurement (RSS
columns report 0); that requires `reload_cmd`, `--flapstorm`, or `--convergence-only`. The
9/10-positional-arg SIGHUP invocation above is a frozen contract and behaves
exactly as before.

### Soak extensions (env vars, all additive)

Every knob absent reproduces the frozen one-shot contract exactly. The
route-server flagship soak (`tests/soak/run-soak-rs-flagship.sh`) sets them to
turn the fixed reload sequence into a self-paced long window with periodic
max-prefix trip cycles:

- `RELOADSTALL_CYCLE_QUIESCE_SECS` — inter-reload quiesce in seconds
  (default 20, the historical value). The soak sets this to its reload
  interval, so `reloads × interval` paces the whole window.
- `RELOADSTALL_TRIP_EVERY` — after every K-th reload cycle, run one
  max-prefix trip cycle on the designated member, stub 0 (0/absent = never).
  Requires the SIGHUP reload mode with `changed_peers == n_peers`, no
  overlap file, and `n_peers > 8` (stub 0 must not be a churner). A trip
  cycle: disarm generation markers → arm survivors' withdraw bitmap over
  stub 0's slice → announce `RELOADSTALL_TRIP_PREFIXES` prefixes over the
  daemon's configured `max_prefixes` bound → wait for the Cease teardown →
  verify withdraw propagation at every survivor → arm the announce bitmap →
  reconnect-retry through the hold-down until the daemon's one timed
  restart admits the session → re-announce only the compliant base slice →
  verify re-announce propagation → integrity check (all sessions up, zero
  parse errors). Each phase prints a `trip N <phase> wall_us=…` marker and
  each cycle emits one `trip_csv` record
  (`trip_csv_header,trip,peers_total,teardown_s,withdraw_s,holddown_s,reannounce_s,rss_mib,sessions_up,parse_errors`).
- `RELOADSTALL_TRIP_PREFIXES` — over-limit block size (default 64), drawn
  from base indexes `[total, total + K)`: outside every observer's
  completion bitmap and the churn space, but shaped like base routes for
  the daemon's import path and session accounting.
- `RELOADSTALL_TRIP_REESTABLISH_SECS` — teardown-to-re-established deadline
  (default 300); must exceed the daemon-side `max_prefix_restart_seconds`.
- `RELOADSTALL_FINAL_QUIESCE_SECS` — post-run session hold in seconds
  (default: the cycle quiesce), applied only when the LAST reload carries a
  trip cycle: the engine sleeps with every stub session still up after
  `trip N complete`, so an outer runner can drain the trip's daemon-side
  evidence (`bgp_max_prefix_usage`/`limit`/`headroom`) from live metrics
  before teardown. Never applies to the one-shot contract (no trips).

`gen-scenario.py` grows a matching additive pair: setting both
`GEN_TRIP_MAX_PREFIXES` and `GEN_TRIP_RESTART_SECONDS` adds
`max_prefixes` / `max_prefix_restart_seconds` to neighbor 0; absent, the
emitted config is byte-for-byte the historical one.

### Flagship recovery and iBGP reflection

Both flagship runners set `RELOADSTALL_FLAGSHIP=1` for generation and
execution. Use at least 16 peers and two routes per peer. The route server
runs a recovery round per reload. The reflector requires the same switch,
`GEN_IBGP_RR_ASN` on the generator and `RELOADSTALL_IBGP_RR_ASN` on the
driver (same two-octet AS). Use zero reloads and no trips or overlap.
`RELOADSTALL_IBGP_RR_HOLD_SECS` sets the hold; `RELOADSTALL_LIVE_ROUNDS`
spreads the requested rounds across it. The runner requests at least three.

See the [live-table gates](../../../docs/soaks/soak-acceptance-gates.md#shared-live-table-gates-scenarios-10-and-11)
for peer roles and limits. `rr_terminal_receipt` reports the minimum
(non-client) and maximum (client) live base counts after fleet refresh.

### Small-UPDATE packing (env vars, all additive)

Absent, every stub packs 900 IPv4 NLRI per announce UPDATE, the frozen
contract.

- `RELOADSTALL_NLRI_PER_MSG=k` (1..=900) — announce UPDATEs carry at most
  `k` NLRI, and each UPDATE of a stub carries its own MED so the daemon cannot
  pack them back into fewer outbound UPDATEs. Applies to the base announce,
  `ROUTE_REFRESH` re-sends and flapstorm re-announcement; churn keeps its
  one-UPDATE 16-prefix flap.
- `RELOADSTALL_NLRI_PER_MSG_STUBS=K` — apply the packing only to the first
  `K` stubs (default: every stub). With `--flapstorm K`, exactly the flapped
  members announce in small UPDATEs, so the cell compares their
  re-announcement against the packed default at an equal prefix count.

### Dual-stack and filtering extensions (env vars, all additive)

Both knobs absent reproduces the frozen IPv4-only contract and the
generator's historical output byte for byte.

- `RELOADSTALL_DUALSTACK=1` — every stub negotiates `ipv4_unicast` **and**
  `ipv6_unicast` on its one IPv4-transport session. The daemon's OPEN must
  carry both multiprotocol capabilities, or establishment fails (an
  un-negotiated family is never reported as delivered). `<total_prefixes>`
  becomes the **total across both families**, split evenly by default. Set
  `RELOADSTALL_IPV4_PREFIXES=N` for an exact IPv4 inventory; IPv6 receives
  `total - N`. Each family is divided into contiguous slices: every member
  receives `family_total / n_peers` prefixes, and the first
  `family_total % n_peers` members receive one extra. Every member must have
  at least one prefix in each family. IPv4 /24s use body NLRI and IPv6 /48s
  (`3001:HHHH:LLLL::/48`) use `MP_REACH_NLRI` with a
  synthetic `fd09::x:y` next hop; churners flap one 16-prefix block per
  family (`3002:c:j::/48` for IPv6). Every observer keeps an independent
  per-family unique-prefix bitmap: initial convergence, reload completion,
  and post-completion stable-marker evidence each require **both** families
  at every observer, and the historical `completion` of an observer is its
  slower family. A second `first_exact_bitmap6` receipt and a
  `reloadstall_dualstack_csv` row per reload (per-family completion,
  leading stall, family-restricted max-gap, withdrawal accounting, and
  per-family stable-marker counts, explicit IPv4/IPv6 totals) are printed after the historical lines,
  which keep their format (`prefixes` is the total). Requires the reload
  mode: no flapstorm, trips, iBGP-RR, overlap, received-view, or
  `--convergence-only`.
- `RELOADSTALL_FILTER_COUNT=K` — filtering policy shape, paired with the
  generator's `GEN_FILTER_COUNT=K`. Generation B rejects base indexes
  `0..K` of every family (the head of member 0's slice) at the changed
  observers; generation A permits them again. Completion of a B reload
  additionally requires a withdrawal of every named prefix at every changed
  observer other than member 0. A named prefix delivered **with** the marker
  (`filtered_leaked`), a withdrawal of any other base prefix at a changed
  observer (`bystander_withdrawn`), or any base withdrawal at a stable
  observer (`stable_withdrawn`) fails the reload; duplicate named
  withdrawals are counted and published. Works with or without dual-stack.

For 700 members and 400,400 total routes, `RELOADSTALL_IPV4_PREFIXES=360360`
selects exactly 90/10: 360,360 IPv4 and 40,040 IPv6. Members 0–559 own
515 IPv4 prefixes and the rest own 514; members 0–139 own 58 IPv6 prefixes
and the rest own 57. The filtering count must fit member 0 in **both**
families (at most 58 for this shape; the historical equal-family count of
64 does not fit). Omitting the count selects 50/50, or specify
`RELOADSTALL_IPV4_PREFIXES=200200` explicitly. Odd totals require an explicit
IPv4 count. The IPv4 count knob is rejected without dual-stack mode.
Use a fresh `ARTIFACTS_DIR` for each mix and policy shape. The matrix runner
compares effective workload inputs before resuming a passing cell; changed or
missing input identity fails closed. Historical receipts remain verifiable
offline, but cannot be resumed without that identity.

Churn tasks start before the control window and remain active throughout
all reloads. Each dual-stack reload prints `reloadstall_churn_overlap`:
per-family successful socket-write counts and first/last monotonic timestamps
inside the trigger-to-last-changed-observer-completion window. Only the dedicated
churn blocks count; base announcements, refresh replies, channel enqueues,
and writes after completion do not. `overlap_observed=false` reports a window
with no write in one or both families; it does not change route-correctness
acceptance or extend completion. A concurrent-churn campaign must require
`overlap_observed=true` for each reload as a separate proof gate. Socket writes
show sender progress; receiver inventory and stable-marker checks remain the
independent delivery proof.

The eight churners flap on one fixed 125 ms grid, evenly phased 15.625 ms
apart. A late flap fires once and the churner returns to its grid slot, so a
stall shared by every churner no longer leaves their phases collapsed. The
control window prints `control_churn_write_maxgap_ms`: the largest gap in the
merged churner socket-write stream, edges included. Above the 31.25 ms bound
(twice the nominal spacing), observer gaps include a hole in the harness's own
churn stream, so the run prints `INVALID: <reason>` and exits 3 before any
reload or flapstorm and reports no stall. The iBGP-RR soak logs the row without exiting. `--no-churn` skips
the check.

The existing 20-member 50/50 receipt is historical. These inventory options
and overlap rows do not establish asymmetric or 700-member scale proof.

`gen-scenario.py` grows the matching pair: `GEN_DUALSTACK=1` emits
`families = ["ipv4_unicast", "ipv6_unicast"]` on every neighbor, and
`GEN_FILTER_COUNT=K` gives generation B a `prefix-set filtered` (base indexes
`0..K` of each emitted family) rejected by `member-out` before tagging.
`bench/scale/matrix/run-matrix.sh` passes both env pairs through unchanged
and adds `CHANGED_PEERS` (the mixed export-only cohort for the rustbgpd cell)
and `PROBE_PREFIXES` (a 50 ms `rbgp health` loop plus a 250 ms
`rbgp rib --prefix` loop over the listed prefixes, logged per call). The
pinned dual-stack shape lives in
[`docs/perf/artifacts/ixp-dualstack-2026-09/README.md`](../../../docs/perf/artifacts/ixp-dualstack-2026-09/README.md).

### Route-server control-community share (env vars, all additive)

Absent or `0`, no route carries a control community and the announcements
are byte-for-byte the historical ones.

- `RELOADSTALL_RS_CONTROL_TAG_SHARE=F` (0.0..=1.0) tags about `F` of the IPv4
  base routes with RFC 7947 route-server control communities. Each tagged
  route names one to three target member ASNs (never its own), drawn
  Zipf-weighted (exponent 1.5) over a seeded member ranking, so the five
  heaviest members collect most targets. About 5% of tagged routes say
  "announce only to" (`RS:0:0` plus `RS:1:<asn>` per target). The rest say
  "do not announce to", half as standard `0:<asn>` and half as large
  `RS:0:<asn>`. `RS` is the generator's daemon ASN, 4200000000. Each packing
  chunk is split into one UPDATE per control set, so a tagged run sends more,
  smaller UPDATEs. Route Refresh replays send the same attributes. The
  generated route-server neighbors keep `rs_control_communities` at its
  default, which is on for route-server clients, so the generator needs no
  extra knob.
- `RELOADSTALL_RS_CONTROL_TAG_SEED=N` (default 1) seeds both the per-route
  choices and the member ranking.

A withheld route is excluded from that observer's initial-convergence and
reload-completion targets. An observer with nothing left to receive
completes at the trigger. After each reload,
`reloadstall_rs_control_leaks,reload,count` counts withheld routes that
reached a changed observer. A nonzero count fails the run. A delivery
during initial convergence or after that row stays latched. The check
before the next reload or after the final teardown then fails the run. The run prints one
`rs_control_tags_summary {...}` JSON line before the sessions start. It
records `share`, `seed`, `routes`, `tagged`, `tagged_share`,
`distinct_control_sets`, `announce_only`, `standard`, `large`, `zipf_s`,
`heavy_target_asns` (the five heaviest) and `suppressed_pairs` (route and
observer pairs the daemon must withhold). Requires the native SIGHUP IPv4
reload mode: no flapstorm, dual-stack, iBGP-RR, overlap, received-view,
filtering, trips, pacing windows, or `--convergence-only`.

Every native SIGHUP reload, tagged or not, also prints
`reloadstall_policy_transition,reload,{"outcome":count,...}`. It is the
increase in `bgp_rib_policy_transition_total` by outcome, from a scrape before
staging to one after receiver completion. `committed` is the clean shared
transition. `fallback_handoff` means the cohort went to the per-peer apply.
The value is `absent` when the daemon does not export the family.

Smoke shape (small and untimed; the CI settlement test uses the same shape):

```text
python3 gen-scenario.py 12 <scenario-dir> <port> 12
RELOADSTALL_RS_CONTROL_TAG_SHARE=0.7 RELOADSTALL_CYCLE_QUIESCE_SECS=1 \
  reloadstall 12 12000 <port> <daemon_pid> <live.rpol> <gen-a.rpol> <gen-b.rpol> 2 1 12
```

### Heterogeneous export shape and actor-turn record (all additive)

The phase log counts the initial cohort and the remainder separately.
The remainder can itself contain whole-pair clean transitions. The default
mixed shape has a single changed pair and no remainder.

- `GEN_EXPORT_PAIRS=G` (generator, mixed mode only, `1..=changed_peers`) splits
  the changed peers into `G` contiguous groups; the first `changed % G` groups
  get one extra peer. Group 0 keeps the global `member-out`; group `k >= 1`
  gets a per-neighbor `member-out-k` chain that adds the generation marker plus
  the constant community `65401:k`; with `GEN_FILTER_COUNT`, generation B
  rejects the named set in every pair chain. Group 0 is the initial cohort
  (`ceil(changed / G)` peers, when at least 2). The remaining groups run
  serially, each eligible for its own preparation. `G = changed` is the distinct
  shape: no cohort, every changed peer in the walk. Seven pairs at 700 changed
  peers give cohort 100 and remainder 600. `G` absent or 1 emits the historical
  files byte for byte.
- `GEN_EXPORT_PEER_CONTEXT=1` (generator, mixed mode only) adds a first
  `peer-gate` term to `member-out` and every `member-out-k`, in both
  generations, that rejects routes toward peer AS 64496, which no stub uses.
  The term reads peer context, so no changed peer is update-grouped: the
  cohort cannot take the clean or shared transition and every member goes
  through the authoritative batch's per-member path, the shape of an
  ungrouped, per-client-best or private-family cohort. The wire output is
  unchanged. Absent or 0 emits the files unchanged.
- `RELOADSTALL_EXPORT_PAIRS=G` (harness) requires an explicit `changed_peers`
  and prints `# export_shape pairs=G changed_peers=C expected_cohort=..
  expected_remainder=..`. Set it to the generator's `G`. On every IPv4 or
  IPv6 base announcement carrying the active generation marker, changed
  observers in group `k > 0` must receive `65401:k` as their only
  `65401:*` community. Group 0 must receive none. A mismatch fails the
  reload even if a later UPDATE corrects it.
- `RELOADSTALL_DAEMON_LOG=<path>` (native SIGHUP only): the daemon's JSON log.
  For each reload the harness reads the first `reload_generation_phase` line
  written after the pre-trigger scrape (after staging, so a reload a stage
  command causes is not attributed) and reports its fields below. A missing
  line reports `absent`; an unreadable file fails the run.

Every native SIGHUP run prints three new records; existing rows are unchanged.
Each `/metrics` render resets `bgp_rib_actor_slice_max_microseconds`, so the
harness records `{stage="actor_poll"}` from every scrape it makes: the
outcome baseline before staging, one scrape just before the SIGHUP, each
one-second settlement check, and one closing scrape at receiver completion.
The scrape before the SIGHUP resets the gauge, so polls that finish during
staging (for example while a stage command waits for a previous roster to
settle) stay out of the reload window. The daemon publishes each poll's
duration when the poll returns, so the window edges are poll-completion
boundaries, not strict bounds on when the work ran. A poll that started during
staging and returns after the pre-trigger scrape counts in full toward the
reload, and a poll that returns after the closing scrape is missing from that
reload's max (it lands in the next `pre_stage` value). Another `/metrics`
reader during the reload also resets the gauge and hides part of the window
from these records.

- `reloadstall_actor_scrape_csv,reload,seq,window,since_trigger_ms,actor_poll_max_us`:
  one row per scrape. `window` is `pre_stage` (the outcome baseline, covering
  the time since the previous scrape), `pre_trigger` (covering staging), or
  `reload`. The two bracket rows have `seq` 0 and are not counted in the
  reload window; reload-window scrapes are numbered from 1.
- `reloadstall_actor_csv,reload,outcome,scrapes,actor_poll_pre_us,actor_poll_stage_us,actor_poll_max_us,
  phase_lines,phase_outcome,cohort_targets,remainder_targets,
  authoritative_remainder_apply_us,phase_total_us`: one row per reload.
  `outcome` names the counter that moved: a `bgp_sighup_reload_outcomes_total`
  label (`complete`, `rejected_no_effect` for a rolled-back reload),
  `coalesced` for `bgp_sighup_signals_coalesced_total`, or `pending` when the
  reload failed before it settled. Every failure exit after the
  trigger (a non-complete outcome, a failed scrape, a delivery watchdog stall,
  or an integrity check) prints this row and the run row, flushed, before its
  `FAIL:` line (the soak runner stops the harness on that line), then fails
  as before. Command reloads have no metrics window. `actor_poll_pre_us`
  and `actor_poll_stage_us` are the two bracket values; `actor_poll_max_us` is
  the max over the reload window only. The `phase_*` and target columns come from
  `RELOADSTALL_DAEMON_LOG`; `phase_lines` above 1 means a generation
  compensation re-applied the prior policy.
- `reloadstall_actor_run_csv,reloads,actor_poll_max_us`: the max over every
  reload window in the run so far, also printed before any failure exit.

Remainder sweep shape (heavy, quiet host): 700 peers × 400,400 routes, with
`GEN_EXPORT_PAIRS` and `RELOADSTALL_EXPORT_PAIRS` set to the same `G`, and
`changed_peers` and `G` chosen for the remainder size `R`. The distinct shape
uses `changed = G = R`. The grouped shape uses `changed = 700, G = 7` for
`R = 600`.

Cross-daemon cells generate their route-server configs with
`gen-bird-scenario.py` / `gen-obgpd-scenario.py` (same addressing contract)
and are sequenced by `bench/scale/matrix/run-matrix.sh`. The runner defaults
to the frozen `historical` comparator generation (BIRD 3.3.1 / OpenBGPD 9.1).
Set `COMPETITOR_GENERATION=current` to select the explicit current pair:

- BIRD 3.3.3, built as `bird:v3.3.3-m101` from the checksum-pinned
  `tests/interop/Dockerfile.bird-v332` with the
  [current comparator build args](../../../docs/interop.md#pinned-bird-3-images-m43-and-m101);
- OpenBGPD 9.3 at
  `openbgpd/openbgpd@sha256:8f4b44f25796beaecb72ab7f099a3914961ac444a9de094ffca6a4614e741412`.

The pair is not independently overridable. Initial runs record the requested
reference and resolved image ID; resumes require both identities to match.
The generators accept the same optional final `historical` / `current`
selector. The first two version/image header comments are the only generated
config differences; every remaining config line and all policy bytes are
identical.

Generate matching daemon configuration and policy generations with:

```text
python3 gen-scenario.py <n_peers> <out_dir> [listen_port] [changed_peers]
```

When `changed_peers` is supplied, the generator keeps
`member-in` byte-for-byte stable, changes `member-out` between generations for
the leading observers, and assigns the remaining observers a content-stable
`stable-out` chain.

Receipt run shape (heavy — 700 real sessions × 400k routes; do not run casually):

```text
python3 gen-scenario.py 700 <scenario-dir> 1790 600
reloadstall 700 400400 <port> <daemon_pid> <live.rpol> <gen-a.rpol> <gen-b.rpol> 4 30 600
```

## Membership and dataset churn

The opt-in matrix cell keeps the 700 announcing members and their 400,400
dual-family routes, and adds two receive-only members. Each of four reloads
replaces that pair with two new addresses and ASNs. One member in every pair
uses TCP MD5; every core and rotating member uses GTSM. Each member's import
policy references its own ASN dataset and dual-family prefix dataset. Removed
members' policy files and dataset bindings leave the active configuration.
This exercises membership and binding changes alongside export-policy reloads;
it does not rotate ownership of the announcing fleet's routes.

Build the daemon, CLI, and harness from the source under test. The helper
requires Linux and Python 3.11 or newer (`asyncio.TaskGroup` and `timeout`).
From the repo root, run on an otherwise quiet lab host:

```bash
out=$(mktemp -d /tmp/membership-cell.XXXXXX)
ulimit -n 65536
GEN_DUALSTACK=1 RELOADSTALL_DUALSTACK=1 RELOADSTALL_GTSM=1 \
RELOADSTALL_MEMBERSHIP_CHURN=1 RELOADSTALL_CYCLE_QUIESCE_SECS=20 \
N_PEERS=700 TOTAL_PREFIXES=400400 CHANGED_PEERS=600 RELOADS=4 CONTROL_SECS=30 \
PROBE_PREFIXES='20.0.0.0/24 3001::/48' ARTIFACTS_DIR="$out" \
    bash bench/scale/matrix/run-matrix.sh rustbgpd >"$out/driver.log" 2>&1
printf '%s\n' "$?" >"$out/driver.exit"
python3 bench/scale/reloadstall/check_membership_cell.py \
    "$out" 700 400400 200200 600 0 4 >"$out/qualification.json"
```

Use `N_PEERS=20 TOTAL_PREFIXES=11440 CHANGED_PEERS=16` for preparation, and
pass `20 11440 5720 16 0 4` to the checker. This mode supports an equal family
split and permit-set-preserving export changes. It owns the stage and final
evidence hooks; do not supply other commands for those hooks.
The watcher waits for stage requests and final evidence while the harness
is alive. The matrix caps the whole membership run at 900 seconds plus
`CONTROL_SECS` plus `RELOADS × (600 + RELOADSTALL_CYCLE_QUIESCE_SECS)`
seconds (default quiesce: 20 seconds). This does not extend the join or
evidence acknowledgement deadlines.

The matrix retains its host mutex, two quiet-host samples, per-family exact
wire inventories, continuous churn overlap, zero-failure health/RIB probes,
and core session/error checks. The membership mode additionally aborts at
16 GiB daemon-tree RSS. Every new pair must establish and receive every unique
base-table prefix in both families, carrying the current generation's export
marker, within 60 seconds of staging. Each stage
checks the exact neighbor and dataset-status rosters, nonempty error-free
datasets, and removal of the old pair's dataset metric series. The checker
requires the generation reload route and zero daemon ERROR records.

Unchanged-member continuity uses paired daemon-side TCP socket inodes and
four-tuples from Linux `/proc/net/tcp`, unchanged API flap counts, and
nondecreasing uptime. The core harness never reconnects these members and
retains its independent session checks. These observations constrain socket
reuse ambiguity; they do not expose or compare the daemon's internal actor
session IDs. Intentional departures are allowed only for the scheduled pair
after its corresponding reload trigger. They cannot exempt a core peer loss.

`membership_churn.py` is the bounded two-receiver helper, not a second scale
driver. `RELOADSTALL_STAGE_RELOAD` gives its stage command the 1-based reload
number; `RELOADSTALL_STAGE_GENERATION` remains `a` or `b`. Scenario receipts
retain the before/after TCP snapshots, loaded dataset status, metric snapshots,
and joining IPv4/IPv6 inventories for replay. Run its focused regressions with:

```bash
python3 -m unittest discover -s bench/scale/reloadstall -p test_membership_churn.py
```

The [September 2026 membership receipt](../../../docs/perf/ixp-membership-churn-2026-09.md) retains a passing 20+2 preparation, a 702-member cell that failed readiness, and the v0.70.0 rejection control.

## Policy-stats reload cell

`policy_stats_cell.sh` measures `GetPolicyStats` through changed-policy
reloads on the isolated-generator placement: the daemon on CPUs 2–3 (two
runtime workers), this harness on CPUs 4–5 and the probes and CPU sampler on
CPUs 8–15. It runs 1,000 peers with 400 IPv4 prefixes each and 12 reloads in
alternating directions. Each reload gets one concurrent `neighbor` and
`policy stats --direction both` pair, aimed to start in the −220 to 0 ms band
before the RIB commit. The cohort hot-apply completion starts the RIB
transition; the pair fires after it by the previous reload's observed
hot-apply-to-commit time less `PAIR_LEAD` (0.110 s), or at once on the first
reload and whenever the transition is shorter than the lead. An under-bar run
names each out-of-band pair start in milliseconds from its commit. A
quiescent `policy stats --direction both` probe follows 20 s after the reload
completes, inside the 40 s inter-reload quiesce. Nothing is retried.

Build release `rustbgpd` and `rbgp` from the source under test, and
`reloadstall` from the root workspace. On an otherwise quiet host, from the repo
root:

```bash
cargo build --locked --release -p rustbgpd -p rustbgpctl --bin rustbgpd --bin rbgp
cargo build --locked --profile scale -p reloadstall
bash bench/scale/reloadstall/policy_stats_cell.sh target/release \
    target/scale/reloadstall "$(mktemp -d)/run"
```

The run directory keeps the daemon log, every probe row and reply body, the
engine log, metric snapshots, a 1 s CPU sample of the pinned cores and their
SMT siblings, and `environment.json` (source, binary hashes, placement). The
analyzer matches each statistics call to its audit record and writes
`summary.json`: per-stage timing and the import capture detail (publications
read, waits taken) for in-band, all pair and quiescent calls, deadline
misses, reload durations, per-row `policy_generation` values, and the flat
verdict. It exits 0 (PASS) only if every call returns complete rows within 2 s,
at least six complete pairs start in the band, and the in-band maximum of the
summed stage `elapsed_ms` stays within twice the quiescent median plus 50 ms;
a missed criterion exits 1 (FAIL). Every statistics call must match exactly
one audit record with well-formed `export`, `import` (with its capture detail) and
`datasets` stages, or a prefix ending at a failed stage. Otherwise the run
exits 3 (INVALID), and `invalid_calls` names each such call. Run caps scale
with `RELOADS`, `CONTROL_SECS` and `QUIESCE_SECS`.
Re-run the analyzer alone with
`python3 bench/scale/reloadstall/policy_stats_cell.py analyze RUN_DIR`.
Neighbor stale rows are counted, not gated. The CPU sample reports load from
other processes on the daemon's cores; a run with material foreign load is not
comparable. Run the focused checks with:

```bash
python3 -m unittest discover -s bench/scale/reloadstall -p test_policy_stats_cell.py
```

## Converged-rejoin A/B campaign

`run-converged-rejoin.sh` compares two commits on the `--converged-rejoin`
flapstorm above: the disjoint 700-peer × 400,400-prefix IPv4 route server,
K peers flapped per round under GR helper, at a low and a high K. It builds
each arm's daemon at its ref (`cargo build --release --locked -p rustbgpd
--bin rustbgpd`) and this checkout's `reloadstall` and generator, holds the
shared host lock throughout, and runs one fresh daemon per cell behind the
quiet-host gate. Odd repetitions run base-Klo, head-Klo, head-Khi, base-Khi;
even repetitions run the reverse.

```bash
DAEMON_CPUS=12-31 ENGINE_CPUS=40-63 just bench-converged-rejoin "$(mktemp -d)/cr" <base> <head>
SMOKE=1 DAEMON_CPUS=12-31 ENGINE_CPUS=40-63 just bench-converged-rejoin "$(mktemp -d)/cr" <base> <head>
DRY_RUN=1 DAEMON_CPUS=12-31 ENGINE_CPUS=40-63 just bench-converged-rejoin "$(mktemp -d)/cr" <base> <head>
```

The defaults are `KS="1 50" REPEATS=3 ROUNDS=3`. `SMOKE=1` is a pipeline
check at 16 peers × 1,600 prefixes, not a measurement. `DRY_RUN=1` prints the
arms, the campaign file and every command without locking or building.

Before the first cell, `converged_rejoin.py init` fixes the shape and the bars
in `OUT_DIR/campaign.json`, and the driver hashes that file as soon as init
writes it, before the builds, and records the sha256 in `manifest.txt`. The verdict reads no other bars, and a
`campaign.json` edited after init no longer matches the recorded digest, so
the verdict is INVALID rather than a different PASS or FAIL. The default bars:

- **B1:** at the high K, head's `rejoin_max_s` median is below base's and its
  range is disjoint below base's.
- **B2:** at the low K, head's median is at most base's × 1.10 + 30 ms.
- **B3:** at each K, head's `survivor_maxgap_ms` median is at most base's
  × 1.10 + 50 ms, and its maximum at most base's × 1.10 + 100 ms.

To change them, point `ACCEPTANCE` at a JSON file written before the run, for
example `{"high_k": "not_worse"}` for a change that must not slow the high K
rather than speed it up. An unknown key is refused.

The verdict is PASS, FAIL or INVALID (exit 0, 1 or 4). It fails closed:
INVALID results from any of the following:

- a malformed `campaign.json`, or one whose sha256 differs from
  `manifest.txt`'s `campaign_sha256` (or that line is missing);
- a missing cell, or a `runs.tsv` or `schedule.txt` that differs from the
  campaign's schedule;
- a non-zero harness or daemon exit;
- a quiet-host gate that is not two accepted samples: quiet, no competitors,
  load1 below 2.0, performance governors, unchanged swap, and at least 30 s
  apart;
- a `converged_rejoin_csv` row with the wrong fleet, K, prefix count,
  session count, decode errors, zero readiness samples or malformed timings.

A `SMOKE=1` campaign gets every validity check but no bars, so its verdict
is SMOKE (exit 0) or INVALID. The harness exits non-zero on any
`/readyz` miss, so a readiness regression is INVALID rather than FAIL. Re-run
the analyzer with
`python3 bench/scale/reloadstall/converged_rejoin.py analyze OUT_DIR`, and
the focused checks with:

```bash
python3 -m unittest -v bench/scale/reloadstall/test_converged_rejoin.py
```
