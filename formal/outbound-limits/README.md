# One client's outbound prefix limit

An update group shares one table. A member with an outbound prefix limit, or
one that stopped reading, holds something else. Does the daemon still know
what, while the limit is set, lowered, removed and set again? Run
`just check-outbound-limits` from the repository root. This optional check uses
Bash, Java and the [shared TLC runner](../tlc.sh). Allow about half a minute.

## What TLC checks

One client, one unicast family, four prefixes and limits of one to three. In
any order, prefixes come and go, an operator edits the limit, the client stops
and starts reading, and a client that is behind leaves its group.

`wire` is what the client was sent. The sender never reads it: it has the
group's table, the client's own admitted set (only while a limit or its removal
is open), a record of what a client that fell behind was sent, and candidate
withdrawals. That record can be refused for lack of room.
When the record is available, each admitted withdrawal removes a key and
each admitted announcement adds one. `Exact` compares the result with `wire`.
A recovery offers either the whole table or, when the client's admitted set is
known and no resync is due, only the prefixes it lacks, stopping after one
prefix more than fits. Later checks can refuse some of that partial scan's
offers; if the limit withheld none, the next recovery must scan the whole table.

- `Served`: while work is pending and the client reads, the daemon can always
  take a step of its own. No work waits for a table change or an operator.
- `Settled`: with nothing pending, the client holds only current prefixes, and
  as many as the limit admits. Which ones is left open.
- `NothingLost`: the sender can always name every prefix that the client holds
  and should lose.
- `Within`: the client holds more than its limit only if the edit was made
  without a record, and then a resync is pending that corrects it.
- `NoGrowth`: a message that adds a prefix never leaves the client above its
  limit.
- `Marked`: a resync that leaves the client with the whole table and no resend
  also ends the blocking episode, even if the table exactly fits the limit. In
  its group, a client with the whole table and nothing pending is never marked.
- `Honest`: with nothing pending, a client that lacks a prefix of the table is
  marked as blocking.
- `ScanEnds`: if the partial scan leaves a recovery queued, the whole pass
  can finish without another route change. `Settled` checks the resulting
  occupancy against all eligible prefixes, including those never offered.
- `Exact`: usage and the advertised list show what the client was sent. Two
  exceptions: during a rebuild usage is reported as unknown, and a client that
  fell behind without a limit shows its group's table.
- `Checked`: a new limit below what the client holds is refused, and one that
  fits is not. Without a record the promise is weaker: a grouped client is
  checked against its group's count, a split one against nothing.

TLC explores every reachable state, twice: once with resyncs in one turn, once
with resyncs in pages where the code allows them. The check prints the distinct
state count for each run. This is a safety check: it does not show that the
pending work ends, or when.

## The strict rule fails

Two states get past `Checked` with a limit that is too low. In both, the client
stopped reading and there was no room to record what it was sent:

- `StrictInGroup`: a prefix was withdrawn, so the group's count is lower than
  what the client still holds.
- `StrictAfterSplit`: the client left its group, and its private table is empty
  until the next resync.

`check.sh` requires both rules to fail, so a fix has to update this model. The
other rules hold in these states: the next resync brings the client down to the
limit. [ADR-0113](../../docs/adr/0113-outbound-prefix-limits.md) documents the
gap.

## Replay in the RIB

The [replay test](../../crates/rib/src/manager/tests/outbound_prefix_limits/model_cases.rs)
puts random histories of this model through the RIB, once with resyncs in one
turn and once in pages. After each event it compares how many current and how
many withdrawn prefixes the client holds, the usage that the RIB shows, and
whether it accepted the limit. No message may add a prefix and leave the client
above its limit. It is an ordinary `cargo test` and needs no TLC.

[cases.sh](cases.sh) writes the
[histories](../../crates/rib/src/manager/tests/outbound_prefix_limits/model_cases.txt):
375 of 12 events, each of which begins with a client that stops reading. After a
change to the model, write that file again:

```sh
formal/outbound-limits/cases.sh >crates/rib/src/manager/tests/outbound_prefix_limits/model_cases.txt
```

`just check-outbound-limits` fails while the file is not current. To replay
others, such as 5000 of 24 events with seed 7, set `OUTBOUND_LIMIT_CASES` to the
absolute path of a file from `formal/outbound-limits/cases.sh 5000 24 7`.

A difference means that the model or the RIB is wrong; the replay can't tell
which. It can't see a rule that is wrong in both. A history can't express:

- An event in the middle of the RIB's work: between two pages, or between a
  resync and the resend that follows it. [LimitCases](LimitCases.tla) lets the
  RIB finish after each event.
- Several prefixes in one event, or a client that reads only some messages.
- Which prefixes the client holds. The test compares numbers, because the model
  leaves open which ones a limit admits.
- A resend that repeats what the client has, or the work it takes.
- The `blocking` mark, gauges, BMP statistics and the advertised list.
- A second limited client, whose resend waits for a later turn.
- What the model leaves out, see [Limits](#limits).

## Where the rules come from

Only our documentation defines `Settled`, `Within`, `NoGrowth`, `Marked`, `Honest`, `ScanEnds`, `Exact` and `Checked`.

| Rule | Source |
|---|---|
| `Settled`, `Within`, `NoGrowth`, `Marked`, `Honest`, `ScanEnds`, `Exact`, `Checked` | Our own documentation only: `max_prefixes_out_ipv4_unicast` and `max_prefixes_out_ipv6_unicast` in the [configuration reference](../../docs/reference/configuration.md#neighbors), and [ADR-0113](../../docs/adr/0113-outbound-prefix-limits.md#reload-and-transaction-semantics) |
| `NothingLost` | RFC 4271 §9.1.3: a route that is no longer advertised is withdrawn |
| `Served` | Internal consistency; no outside source |

## Wrong versions

Each breaks one rule. TLC must exit with 12 and name the invariant.

| Wrong version | Caught by |
|---|---|
| `drop-count`: removing a limit forgets the client's own count at once, as shipped before the fix | `Exact`, `Checked` |
| `early-resend`: the resend after a removal does not wait for a resync that is due | `Exact` |
| `early-raise`: the resend after a raise does not wait for withdrawals that the client's own set does not count, as shipped before the fix | `NoGrowth` |
| `early-end`: a paged resync ends the resend after a raise although the limit still withholds a prefix and has room | `Settled` |
| `keep-mark`: a resync in one turn does not clear the blocking mark before it decides again | `Marked` |
| `no-count`: the last page does not compare the client's own set with its group's table | `Marked` |
| `no-fit`: a withheld prefix goes away while a grouped client is at its limit, and the mark stays | `Marked` |
| `blind`: every resync ends the blocking episode, although the limit withholds a prefix | `Honest` |
| `seed`: a first limit starts from the group's table although a record exists | `Exact`, `Checked` |
| `group-count`: a check during a rebuild ignores the group's count | `Checked` |
| `proof-send`: the record omits an admitted announcement | `Exact` |
| `no-check`: every limit is accepted | `Within` |
| `tombstone`: a withdrawal that the client missed is not recorded | `NothingLost` |
| `keep-blocked`: during a rebuild a blocked prefix is not withdrawn | `Settled` |
| `headroom`: room that opens under a limit is not used | `Settled` |
| `serve`: the daemon never catches up by itself | `Served` |
| `no-rewind`: the pages of a resync do not start over when a limit that withheld a prefix is removed | `Settled` |
| `no-whole`: complete a stopped partial recovery after later checks refused offers and the limit withheld nothing | `Settled` |

With one slot free, both of the first two offers can fail the final export
check. `no-whole` then leaves a third, eligible prefix waiting indefinitely.

## Action map

Paths start at `crates/rib/src/manager/`. The mapping is manual.

| Action or state | Rust implementation |
|---|---|
| `cap`, `set`, `blocking`, `rebuilding`, `Max` | `outbound_prefix_limits.rs` `FamilyAdmission` and its `removed` flag; `release_family_admission` |
| `Commits` | `outbound_prefix_limits.rs` `enforce_outbound_prefix_limits`, `admit_batch_into`; called from `distribution/mod.rs` `try_send_and_commit_outbound_update_with_group_prior_and_otc_scope` |
| `Shown`, `Usage` | `outbound_prefix_limits.rs` `outbound_prefix_limit_rows`, `outbound_family_usage`, `outbound_limit_install_usage` |
| `Change` | `distribution/mod.rs` `distribute_changes`; `update_groups.rs` `defer_unsent_outbound_pass`, `capture_group_admitted_keys`, `record_group_recovery_refusal` |
| `AtFit` | `outbound_prefix_limits.rs` `settle_limit_at_fit` |
| `Resync`, `Recheck`, `Synced`, `Settle` | `mod.rs` `resync_dirty_peers_with_readiness`; `update_groups/views.rs` `assemble_group_resync`; `update_groups.rs` `clear_grouped_member_synced`; `outbound_prefix_limits.rs` `settle_limit_inventory`, `begin_limit_recheck`, `settle_limit_recovery` |
| `Headroom` | `outbound_prefix_limits.rs` `recover_outbound_limit_headroom` |
| `Eligible`, `StartPages` | `initial_member_replay.rs` `resync_reconcile_refusal`, `enroll_grouped_reconcile`, `prepare_initial_member_proof_page` |
| `Page`, `EndPages` | `initial_member_replay.rs` `send_initial_member_page`, `sweep_initial_member_page`, `commit_initial_member_batch`, `complete_initial_member_replay`; `initial_member_replay/changes.rs` `record_initial_replay_changes` |
| `Recover`, `Waits`, `Partial`, `RecoveryNext` | `outbound_prefix_limits.rs` `drain_outbound_limit_recovery`, `outbound_limit_recovery_ready`, `lift_for_limit_recovery`, `complete_outbound_limit_recovery`, `recovery_room`, `unsent_prefixes`, `stop_limit_recovery`; `route_refresh.rs` `send_route_refresh_response_with_readiness` |
| `Split` | `update_groups.rs` `handle_peer_slow_state`; `update_groups/membership.rs` `recompute_update_group_inner` |
| `Edit` | `outbound_prefix_limits.rs` `prepare_outbound_prefix_limits`, `apply_outbound_prefix_limits`, `tightened_outbound_limit`, `install_prepared_limits` |
| `Install`, `Unneeded` | `outbound_prefix_limits.rs` `install_outbound_limit`, `grouped_admitted_from_proof`, `outbound_limit_recovery_unneeded`; `initial_member_replay.rs` `recover_initial_member_replay` |

## Limits

A row is a prefix: the model has no attributes, paths or second family. The
table is what the client can be sent: a route that the export check refuses for
it is not in it. The client reads an admitted message at once. A page holds one
prefix. A client that left its group and caught up stays readable and stays
out; the [owed withdrawal model](../owed-withdrawals/README.md) covers private
tables and moves between groups. The paged first table of a client that never
joins a group is left out: `rewind_blocked_table` starts it over when a limit
that withheld a prefix is raised or removed. `private_pages_allowed` also
keeps a client with a configured or removed limit out of the private reload
page path. Outside a group, `Marked` speaks about the end of a resync: if the
withheld prefix goes away while the client is at its limit and nothing is
pending, the mark stays until the next resync or until the client has room.
Also left out are selection deferral, a pending ORF, sessions that come up
between the check and the commit of an edit, and the undo of an edit, which no
client can refuse: it can leave a client above its limit. The model checks the
client's prefixes, not duplicate messages. The general runs and Rust replay
histories treat recovery as one whole pass. `RecoveryInit` isolates a client
with a known sent set and free space. It varies which of four candidates pass
the last check and the order of offers. No route or limit changes between the
partial pass and its retry. The model does not track the cursor between
successive recoveries.

## What this model assumes about others

| Assumption | Evidence |
|---|---|
| A client ignores the withdrawal of a prefix that it never received. The withdrawals that the daemon keeps as candidates may name such a prefix. | RFC 4271 does not say. Read in the source of the releases below: each keeps the session and its routes as they are. |
| A replaced route does not count as another prefix. | RFC 4271 section 9: a route with the same prefix replaces the earlier one. |
| A client reads an admitted message at once. | A simplification, see [Limits](#limits). |

| Release | Withdrawal of an unknown prefix |
|---|---|
| FRR 10.5.1 | `bgp_withdraw` in `bgpd/bgp_route.c` logs it |
| BIRD 2.19.3 | `rte_update2` and `rte_recalculate` in `nest/rt-table.c` count it as ignored |
| BIRD 3.3.3 | `rte_import` and `rte_recalculate` in `nest/rt-table.c` count it as ignored |
| GoBGP 4.6.0, 4.11.0 | `explicitWithdraw` in `internal/pkg/table/destination.go` logs it and removes nothing |
| OpenBGPD 9.1, 9.3 | `prefix_withdraw` in `src/bgpd/rde_rib.c` returns without a change |
