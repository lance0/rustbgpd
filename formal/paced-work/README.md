# Paced RIB work

`just check-paced-work` runs TLC on the RIB's event ordering and completion
rules. **First-group build, initial replay and per-client best have no
completion guarantee under endless input.** A green run requires safety,
the three seeded invariant failures, completion for reload and departure,
and a `Completes` counterexample for each of the other three jobs (TLC exit
13 and a cycle). An unexpected proof fails the command: when a fix removes
a cycle, update the model and switch that job to require completion. This
is an optional local check.

Run from the repository root with Bash, GNU coreutils and Java (tested with
OpenJDK 21). The script downloads TLA+ tools 1.7.4 and verifies the pinned
SHA-256, or uses `TLA2TOOLS_JAR` offline with the same check. Each invocation
gets one worker, a 512 MiB heap and 90 seconds. A timeout is not a proof.

## Mid-job events

[PacedWork](PacedWork.tla) starts each job in flight. `Offer` chooses an
event independently of the rules. `Classified` requires exactly one owner.
`Dispatch` applies the event, holds it until completion, or abandons the
current work for recovery or teardown. `QueueOwned` checks acquisition and
retention. `Changes` and `Advance` can interleave while a command waits;
`Drain` releases it. The model tracks one pending command, not a FIFO's depth.

The table covers a targeted command at an open seam. C means continue,
Q means queue (including a deferred answer), A means abort the current scan.
The second first-group column has a policy writer ordering the affected peer.

| Event | First | With writer | Replay | Reload | Per-client best | Departure |
|---|---|---|---|---|---|---|
| Policy reload into this group | Q | Q | A | Q | C | Q |
| Reload needing a different build slot | Q | Q | C | Q | Q | Q |
| Another source departs | C | Q | C | Q | C | Q |
| Release fan-out touches this member | C | C | A | C | C | Q |
| Regroup or replace this session | A | Q | A | Q | A | Q |
| Refresh answer | Q | Q | Q | Q | Q | Q |
| Selection release via End-of-RIB | C | C | A | Q | C | Q |
| Selection deadline before seal | C | C | A | C | C | Q |
| Outbound prefix limit | C | Q | C | Q | C | Q |
| Ordinary advertised-route read | C | C | C | Q | C | Q |
| Readiness | C | C | C | C | C | C |

A redirect keeps the writer; a flap ends its obligation. `DirtyAge` compares
successive ages (clean, new, older, saturated). A scan restart doesn't count
as writer progress. `FallbackRecorded` requires a matching recorded cause
at entry to the one-turn path, before that work can finish. The driver
mutates temporary copies: restart age on redirect, remove the replay refresh
rule, omit fallback accounting. Each must fail its own invariant with TLC
exit 12. These checks cover the model, not the Rust metrics registry.

## Completion under input

[Progress](Progress.tla) checks `Completes` separately for each job. `Input`
and `Serve` alternate under weak fairness. The producer never stops being
scheduled, even after completion. Nothing forces a quiet interval, a
particular key, a successful page or a finish. There is no trace cutoff or
state constraint. The writer accepts every page. This checks route churn,
not perpetual replacement, closed writers or starvation by other actor lanes.

* **First and replay:** a cold founder shares registration turns with a
  coalescing replay. A one-chunk message gives one turn after admission
  (the founder can't publish) and one after distribution (the replay sends).
  Each message can add zero or one page of distinct changes to both scans.
  A scan starts with four discovery pages left. Each repair page removes at
  most 1,024 keys; above 2,048 repairs take every turn. Adding one page per
  message can replace every drained page forever without exceeding 4,096.
  Neither the founder's three overflow retries nor the replay's eight rearms
  bound this case. An unpublished group and a missing initial End-of-RIB can
  persist even while the writer accepts updates.
* **Per-client best:** after discovery, two crowded keys each take multiple
  polls to rank. Collapse a stretch of unchanged polls to one rank step.
  Change B while ranking A, then A while ranking B. Each completed rank
  clears its own discard count. The two-discard forced rank and the second
  overflow fallback never have to fire.
* **Reload:** the same four-page suffix with one input page per poll at most.
  Closing discovery seals intake (empty residual frontier here); 64 behind
  turns cause counted retirement and fallback. Both paths finish.
* **Departure:** four detached pages. Independent input cannot grow that
  inventory and conflicting input waits. All pages finish.

## What the actor did under finite input

These are observations, not rate limits. An optimized Rust test on
`a0645da979` polled `run_actor`, draining each writer after every poll. A
separate producer respected session and fleet credit but never read the
jobs. It sent decoded route batches, not TCP traffic. Rates depend on the
machine and test instrumentation. Every run finished after input stopped
if it hadn't already, with one End-of-RIB per negotiated family.

* **Shared turns.** A dual-stack founder and an IPv4 replay in recovery
  shared a 24,576-prefix table. A peer changed existing IPv4 /16s in
  rotating blocks. At 1,024 changes per UPDATE (3,072 bytes of NLRI),
  768 back-to-back messages delivered about 265,000 changes/s. The replay
  sent 783,373 rows without End-of-RIB; the founder sent none. Input drained
  at poll 3,071. Replay ended at 3,160, the founder first sent at 3,174 and
  ended at 3,205. At 1,023 changes per UPDATE the replay ended at poll 210
  and the founder sent at 474, but its own End-of-RIB still followed input.
  Spacing 1,024-row messages 8 ms apart (128,000 changes/s) let both finish
  during a 384-message feed.
* **Per-client best.** On a 12,000-prefix table the producer alternated one
  losing-path change between two keys. Each cell ran three times with fixed
  gaps and three with random gaps from zero to twice the nominal gap. The
  table counts runs with **no first page before input drained** in feeds
  targeting 240 ms. Individual forced ranks completed even in stalled runs;
  the actor need not follow the model's exact alternating cycle.

| Paths per key | Nominal gap | Target changes/s | Fixed | Random |
|---:|---:|---:|---:|---:|
| 128 | 320 µs | 3,125 | 0/3 | 0/3 |
| 128 | 192 µs | 5,208 | 3/3 | 0/3 |
| 128 | 128 µs | 7,813 | 3/3 | 1/3 |
| 1,024 | 4,096 µs | 244 | 0/3 | 0/3 |
| 1,024 | 3,000 µs | 333 | 3/3 | 0/3 |
| 1,024 | 2,048 µs | 488 | 3/3 | 2/3 |
| 1,024 | 1,024 µs | 977 | 3/3 | 3/3 |

## Source crosswalk

The correspondence is by inspection. Paths below are relative to
[`crates/rib/src/manager`](../../crates/rib/src/manager/). Update the rules
and bounds when the corresponding owner changes.

| Model | RIB owner and decision |
|---|---|
| `Offer`, `Dispatch`, `Drain` | `first_group_order.rs`: `intake_for`, `reload_route_intake`, `retain_first_group_intent`; `first_group_build.rs`: `first_group_writer_claim`, `reserve_other_policy_destination` |
| `refresh`, `read`, `readiness` | `route_refresh.rs`: `send_route_refresh_response_with_readiness`, `refresh_waits_for_registration`; `service_opportunity.rs`: `departure_read_allowed`; `mod.rs`: `run_actor`, `drain_readiness_queries` |
| `fanout`, `selection`, `deadline` | `distribution/release_fanout.rs`: `poll_unicast_release_distribution`; `selection_deferral.rs`: `mark_release_resync`, `run_released_selection_resyncs` |
| `Changes`, `Write`, `Page`, `Repair` | `../loc_rib.rs`: `RegistrationScan::record`, `behind`, `take_scan_page` |
| `Recover`, `Reconcile`, `Redirect` | `initial_member_replay.rs`: `recover_initial_member_replay`, `move_blocked_policy_member`, `enroll_grouped_reconcile`, `replay_writer_current` |
| `Retry`, `Overflow`, `Note`, `Whole` | `first_group_build.rs`: `advance_first_group_build_inner`, `count_founder_overflow`, `authoritative_registration_due`, `retire_reload_build`; `initial_member_replay.rs`: `note_paced_fallback`, `recover_initial_member_replay` |
| `Input`, `Serve`, `SharedInput`, `SharedPoll` | `mod.rs`: `run_actor`, `drain_ready_updates`; `initial_member_replay.rs`: `service_initial_member_replay`, `advance_initial_member_replay`; `first_group_build.rs`: `advance_busy_first_group` |
| `RankInput`, `RankPoll` | `first_group_build/pcb.rs`: `FirstGroupPcb::advance`, `discard`; `../loc_rib.rs`: `registration_candidate_queued` |
| `ReloadInput`, `ReloadPoll` | `first_group_build.rs`: `first_group_outrun`, `advance_first_group_page`, `commit_authoritative_reload` |
| Departure `Poll`, `Finish` | `source_departure.rs`: `classify`, `poll_source_departure_unit`, `advance_departure_retirement_page` |
