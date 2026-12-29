# Paced RIB work

`just check-paced-work` runs TLC on the RIB's event ordering, completion,
repeated refresh-start, join proof-walk and cohort-rejoin rules. A lone
per-client-best build finishes if its
outstanding repairs fit one priority burst. Above that budget the actor bounds
the pause, not the time to finish. The check distinguishes access to a turn
from completion under endless changes. This is an optional local check.

Run from the repository root with Bash, GNU coreutils and Java (tested with
OpenJDK 21). The script downloads TLA+ tools 1.8.0 and verifies the pinned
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
| Removal of a limit that has withheld routes | C | Q | A | Q | C | Q |
| Ordinary advertised-route read | C | C | C | Q | C | Q |
| Readiness | C | C | C | C | C | C |

Replay models a grouped unicast client. The first table of a reflector
client with VPN uses the same event owners. Its private RT-Constrain
table, when negotiated, precedes VPN, and both precede unicast catch-up.
If the scan must stop, a one-turn resync takes over
instead of the model's unicast rewind. The private first table of an
Add-Path client also starts over when a limit that withheld a route is raised.

A redirect keeps the writer; a flap ends its obligation. `DirtyAge` compares
successive ages (clean, new, older, saturated). A scan restart doesn't count
as writer progress. `FallbackRecorded` requires a matching recorded cause
at entry to the one-turn path, before that work can finish. The driver
mutates temporary copies: restart age on redirect, remove the replay refresh
rule, omit fallback accounting, make the proof seek inclusive, stop before the
last prefix, never mark the walk complete, finish a rejoining member at the
current cursor, reset the shared scan or keep a rejoining session's old rows.
Each must fail its own invariant with TLC exit 12, except the never-complete
walk, which must show a `Completes` cycle (exit 13). These checks cover the
model, not the Rust metrics registry.

## Repeated refresh starts

`Focus = "refresh"` isolates one peer's refreshed family from the completion
runs. Three routes (`A`, `B`, `C`) stand for the live set; `ResentLimit` is 2,
scaled from the 1,024-route production bound. A BoRR opens a window and marks
the live routes stale. An announcement adds the route to the live set, clears
its stale mark, and notes it in the window's resent list while that list is
below the limit. Withdrawals clear both live and stale state but leave the
resent list alone; the repeated BoRR filters its keys through the live set.
One more announcement than the limit drops the list, so the next repeated BoRR
reads the live table again. With a recorded list, a repeated BoRR keeps the
old stale keys and adds only the keys in the list that are still live; stale
routes from the first BoRR are not dropped. EoRR removes stale routes from the
live set, closes the window and clears the list.

`RefreshExact` requires that in an open window the stale set is exactly the live
routes that the peer has not sent since the last BoRR, so right after any BoRR
it equals the live set. A repeated BoRR with a recorded list must not take the
whole-table branch. The second clause models the original fault: reading the whole table
again on every repeated marker. One control forces this scan. Another trusts
the empty list after overflow and misses routes the peer sent again. A third
leaves the stale mark on a route that was sent again, which the EoRR would
then remove.

The isolated run leaves out several families sharing one stale inventory,
GR/LLGR stale exclusions, the seven route-key types, attribute cleanup,
readiness checkpoints, metrics, deadlines, session replacement and Add-Path.

## Completion under input

[Progress](Progress.tla) checks `Completes` separately for each completion
focus; the refresh focus is a safety run with no completion bound. `Input`
and `Serve` alternate under weak fairness. The producer never stops being
scheduled, even after completion. Nothing forces a quiet interval, a
particular key, a successful page or a finish. There is no trace cutoff or
state constraint. The writer accepts every page. This checks route churn,
not perpetual replacement, closed writers or starvation by other actor lanes.

* **Access:** a busy lane alternates between registration and replay
  separately inside a batch and at its boundary. Pending distribution
  leaves the replay at the head. At a boundary the oldest eligible paged
  join gets in after enough busy registration turns. Two ready clients
  each get a scan turn, even when one drains an ordered log first. We
  scale the 64-turn join wait and eight cumulative log turns to two each.
* **First and replay:** in a second run there is no pending distribution
  at admission. Both jobs can scan then, but only a boundary can finish.
  A one-chunk message adds zero or one page of distinct repairs per job.
  At one page per message, each job could spend every turn replacing a
  drained page without overflowing the four-page log. The replay's
  catch-up ends that: at a boundary it sends page after page. Its time
  limit can cut the turn to one page, its writer can refuse the borrowed
  slot, and the last page of its unfinished turns takes the one-turn path.
  A replay's pass over the table gets a page after four pages of repairs in
  a row, so it ends however many changes wait, and only the turns after it
  count as unfinished.
  We scale four pages of repairs to two, eight pages in a turn to three and
  64 pages in unfinished turns to six. The first build ends because the replay does.
  An endless supply of new replays beside it is not modeled. Nor are the
  FlowSpec rules that a full writer left owed: a turn sends them before its
  page, but the next free slot belongs to a page, so rules that never stop
  changing take at most every second slot. This run
  isolates coalesced repairs, not ordered-log drains.
* **Clients:** two replays take turns in step with one-chunk messages, so
  that one meets only open batches and the other only boundaries. Whenever
  `b` ends, a new client takes its place. The changed keys fit the log, so
  no restart can end a replay. `a` still ends, because a boundary serves
  the first replay in the queue that is owed a catch-up. This run gives
  each client its own scan and does not model the log between a shared scan
  and its readers; the isolated JoinProof and CohortRejoin runs below cover
  the proof page cursor and a returning member's lap end. In Rust, a scan
  can offer a reader its whole pass before its first send turn. The reader
  can then take a catch-up. Log pages that were unread when the turn started
  do not count toward the unfinished-page limit, but each turn counts at least
  one. The
  [steady-change tests](../../crates/rib/src/manager/tests/first_group_build/rs_cohort_work/shared_scan/steady_changes.rs)
  cover that case.
* **Per-client best:** after discovery, two crowded keys need repeated
  ranking. A losing-path change can invalidate a partial rank or queue a
  completed key again. The lone founder borrows up to four turns after
  two lagging turns (1,024 after 64 in Rust). It cannot force a rank
  during the burst. Two steps per key fit and finish; four per key need
  not. `FairShare` counts actual borrowed turns and requires at least
  that many normal turns before borrowing again after exhaustion.
* **Reload:** a shared destination table. The
  [private reload model](../private-reload/README.md) covers clients without
  an update group. Here the build has the same four-page suffix with zero or
  one ordinary input page per poll, or a selection release larger than the
  repair log.
  Closing discovery seals intake (empty residual frontier here); 64 behind
  turns cause counted retirement and fallback. An overflow starts the scan
  over with no behind turns. With the original source still available,
  the fourth overflow hands off to a whole pass, not the first. All paths finish. One page
  of repairs covers a full chunk of input at any number of paths per prefix:
  the candidate limit of per-client-best pages ends only discovery pages,
  which come before this suffix and are more with it. The build
  pages also compare the new table with the old one, which the model leaves
  out: the old table is read once, and behind the sealed intake nothing adds
  to its change log.
* **Events of denied paths** go out in pages of their own. They are not
  modeled either. A pass reads the group's denied paths in prefix order and
  tells those up to a number. That number and the last prefix are fixed when
  it starts, so input that denies higher prefixes does not prolong it. A
  page has the usual bounds of rows, events and candidate paths, and every
  page passes at least one prefix. Every other page of a group goes to its
  oldest pass, so later passes do not hold it back. A page waits for the end
  of an open distribution window, which has a bound of its own. No reload
  waits for the pages.
* **Departure:** four detached pages. Independent input cannot grow that
  inventory and conflicting input waits. All pages finish.

The recipe requires a `Completes` cycle (TLC exit 13) for over-budget
ranks. It also requires cycles when a temporary edit removes the boost,
shares one alternator, rotates a stalled head, skips the join or forgets
log charges. For replays it removes the catch-up, offers it only to the
front of the queue, stops counting unfinished turns, or takes away
the share of the pass. Shortening the
normal interval must violate `FairShare` (exit 12).
Handing off a reload on its first overflow must violate `Recorded`.

## Join proof and cohort rejoin

Two isolated runs cover steps that the completion runs leave out.

[JoinProof](JoinProof.tla) models a grouped single-best join's proof walk over
three ordered prefixes with a one-row page, the smallest legal page. Each page
visits the next prefix strictly after the last checked one; a page after the
last prefix marks the walk complete. `NoRevisit` requires one visit per prefix
and `ProofExact` requires every prefix when the walk ends. `Completes` requires
the walk to finish under weak fairness. The inclusive-seek control visits the
last checked prefix again, the skip-last control finishes with two prefixes,
and the never-complete control cycles after the last prefix. In Rust,
`prepare_initial_member_proof_page` uses `AdjRibOut::unicast_prefixes_after`,
which seeks strictly after the cursor and keys each prefix at path ID zero.
The old inclusive `iter_ordered_from` seek could not advance past the last
prefix with a one-row page. The
[one-row tests](../../crates/rib/src/manager/tests/one_row_pages.rs) cover the
walk.

[CohortRejoin](CohortRejoin.tla) models two members on one circular cohort
scan over three ordered prefixes, one row per page. Each boundary is a shard
boundary and the table is stable. A real join inside a shard can revisit its
suffix when rounding up to the next boundary; `NoRepeat` does not cover that
case or a rehash. Member `b` leaves and its
new session joins again in one action between two pages, within the first
pass; member `a` stays. The returning session starts empty and completes one
full lap after the current cursor. `NoRepeat` requires no prefix twice in a
member's pass; `ExactJoined` requires every prefix in both tables when both
finish. Controls finish the returning session at the current cursor, reset the
shared cursor while `a` stays, or keep `b`'s old rows. In Rust,
`join_cohort_scan` sets the lap end from `cohort_replay_lap_end` (one lap
later) and its `seq` at the log tail; `leave_cohort_scan` keeps the scan while
another rider remains. The
[cohort test](../../crates/rib/src/manager/tests/first_group_build/initial_member_replay/per_client_best/cohort.rs)
leaves and rejoins a member within a turn and compares every table with a
one-turn join; the
[walk test](../../crates/rib/src/manager/tests/first_group_build/rs_cohort_work.rs)
checks a departure, a joiner and a rewind keep one walk.

## Where the rules come from

Only our documentation specifies `DirtyAge`, `FallbackRecorded`, `Recorded`,
`FairShare` and the completion bounds; the scaled schedules are
internal checks. RFC 7313 section 4 and
[ADR-0038](../../docs/adr/0038-enhanced-route-refresh.md) define the refresh
window's replacement semantics. BGP does not say how an implementation divides
its work or remembers routes sent in an open window. The
[RIB lifecycle](../../docs/reference/rib-lifecycle.md), the list of
[paced-job fallbacks](../../docs/reference/operations.md#paced-job-fallbacks)
and the enhanced route refresh notes in
[rfc-notes](../../docs/reference/rfc-notes.md#rfc-7313--enhanced-route-refresh)
describe the behavior for operators.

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
  during a 384-message feed. This was before the catch-up turn.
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
| `refresh`, `read`, `readiness` | `route_refresh.rs`: `send_route_refresh_response_with_readiness`, `refresh_waits_for_registration`; `intake.rs`: `resend`, `waits_beside_fifo`; `service_opportunity.rs`: `departure_read_allowed`; `mod.rs`: `run_actor`, `drain_readiness_queries` |
| `fanout`, `selection`, `deadline` | `distribution/release_fanout.rs`: `poll_unicast_release_distribution`; `selection_deferral.rs`: `mark_release_resync`, `run_released_selection_resyncs` |
| `limit`, `unblock` | `outbound_prefix_limits.rs`: `install_outbound_limit` |
| `Changes`, `Write`, `Page`, `Repair` | `../loc_rib.rs`: `RegistrationScan::record`, `behind`, `repair_turn`, `take_scan_page`; `take_ordered_replay_page` for a shared first table or a private reconcile, which reads the group's table in prefix order before any required buckets |
| `Recover`, `Reconcile`, `Redirect` | `initial_member_replay.rs`: `recover_initial_member_replay`, `coalesce_rewind`, `move_blocked_policy_member`, `enroll_grouped_reconcile`, `replay_writer_current` |
| `Retry`, `Overflow`, `Note`, `Whole` | `first_group_build.rs`: `advance_first_group_build_inner`, `count_founder_overflow`, `authoritative_registration_due`, `restart_reload_overflow`, `retire_reload_build`; `initial_member_replay.rs`: `note_paced_fallback`, `recover_initial_member_replay` |
| `Owed`, `CatchUpTurn`, `Borrows`, `Clients` | `initial_member_replay.rs`: `catch_up_owed`, `catch_up_initial_member`, `catch_up_unfinished`, `service_initial_member_replay` |
| `JoinProof` pages | `initial_member_replay.rs`: `prepare_initial_member_proof_page`, `join_cohort_scan`; `../adj_rib_out.rs`: `unicast_prefixes_after` |
| `CohortRejoin` pages | `initial_member_replay.rs`: `join_cohort_scan`, `leave_cohort_scan`, `next_cohort_page`; `../loc_rib.rs`: `cohort_replay_lap_end`, `cohort_replay_lap_reached` |
| `Input`, `Serve`, `Shared`, `Access` | `mod.rs`: `run_actor`, `drain_ready_updates`; `initial_member_replay.rs`: `service_initial_member_replay`, `advance_initial_member_replay`; `initial_member_replay/changes.rs`: `take_ordered_turn`, `push`; `first_group_build.rs`: `advance_busy_first_group` |
| `RankInput`, `RankPoll` | `first_group_build/pcb.rs`: `FirstGroupPcb::advance`, `discard`, `finish_turn`; `first_group_build.rs`: `pcb_burst_due`; `../loc_rib.rs`: `registration_candidate_queued` |
| `ReloadInput`, `ReloadPoll` | `first_group_build.rs`: `first_group_outrun`, `advance_first_group_page`, `commit_authoritative_reload`; `update_groups/reload_comparison.rs`: `walked`, `reload_comparison_settled` |
| Departure `Poll`, `Finish` | `source_departure.rs`: `classify`, `poll_source_departure_unit`, `advance_departure_retirement_page` |
| Refresh `Borr`, `Withdraw`, `Announce`, `End` | `route_refresh.rs`: `RefreshStale::begin`, `remove`, `resent`, `add`, `take_refresh_stale`; `RibManager::begin_route_refresh_with_readiness`; `distribution/unicast.rs`: `process_withdraw_chunk`, `process_announce_chunk`; `distribution/flowspec.rs`: `process_flowspec_withdraw_chunk`, `process_flowspec_announce_chunk`; `distribution/evpn.rs`: `ingest_evpn_withdraw_chunk`, `ingest_evpn_announce_chunk`; `mod.rs`: `handle_bgpls_routes_received`, `handle_vpn_routes_received`, `handle_labeled_routes_received`, `handle_rtc_routes_received` |
