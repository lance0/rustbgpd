# Withdrawals owed to a slow client

A client can still hold a route after the shared export table stops showing it.
Where can the sender find the key when the client starts reading again?
Run `just check-owed-withdrawals` from the repository root. This optional check
uses Bash, Java and the [shared TLC runner](../tlc.sh). Allow about a minute.

## What TLC checks

Two clients start in the same group, except in the private-table run. Both
hold the winning source's two prefixes. When that source goes down, one
prefix disappears. The other has a backup whose control community hides it
from client A but not from B. The group records a deletion (a tombstone)
only for the first prefix. For the second, the sender must check the slots
that A cannot see, including when A leaves the group.

`wire` records the result of applying explicit announcements and withdrawals.
A replay that omits a key leaves it at the client. The sender cannot read
`wire` to assemble a message. A private table advances on successful sends.
A group stages changes before sending, so a member that falls behind needs a
snapshot of admitted keys. When memory runs out, it falls back to group
tombstones, hidden slots and the keys it carried from earlier moves.

- `DepartureApplied`: the source's end fixes the expected routes when it
  enters the queue. Clearing the queue must leave those routes in the RIB.
- `CaughtUp`: once the sender has no work left for a connected client, the
  client has the routes and values that current policy permits.
- `Recorded`: even before retry, the sender can name every route the client
  still holds but should lose. Outside a dirty resync, a key or a whole-family
  obligation covers each difference. A request for a refresh is not proof.
- `AnswerComplete`: check that a ROUTE-REFRESH answer reannounces every permitted key,
  including unchanged routes, and leaves the receiver with exactly that view.
- `HeldRemoval`: a retry sends live injected routes and withdraws removed
  ones. Elsewhere it preserves learned routes the client already had,
  without sending any new learned replacements.
- `BuildReady`: check the staged rows against current inputs both when
  repairs finish and when the destination commits.

Only the run with two independent slow clients limits the number of events.
It allows five external events, with no limit on returning credit or serving
either client. The other runs explore their finite state spaces to exhaustion.
TLC checks for deadlock; the model can
stop only with no pending work. This is a safety check, not a delivery
deadline or a fairness guarantee.

| Run | Events in addition to route changes, writer stalls and both kinds of refresh |
|---|---|
| `moves` | A changes policy, moves to private export or back, disconnects or rejoins. B reads promptly. |
| `private` | A starts private. One key fits; a second makes the whole family due. A can change groups before draining. |
| `siblings` | Either member can stall, leave or rejoin. The last dirty member owns the remaining tombstones. |
| `reload` | A new group denies the first prefix. Ordinary withdrawals can pass the builder. A source session end waits for commit. |
| `hold` | Start with two injected routes. Delete, replace or restore them before the first restart waiter arms selection. Retry before or after release. |

The script then removes one rule at a time. The first three controls reproduce
past bugs: skip the withdrawal for a held replacement, skip hidden slots on a
forced resend, or leave those slots behind on a move. The move must fail both
at the loss of the record and after the client catches up. Further controls
drop carried keys on force, bypass the peer-refresh barrier, miss a build
repair, drop the queued session end entirely, clear a sibling's tombstones
or discard an overflowing set. Others commit before repair, answer with
the unfiltered group table or no announcements at all, send a learned replacement
early or withdraw a learned row during the hold. Each requires the named invariant and TLC
exit 12, not a timeout or parse error.

## Where the rules come from

Only our documentation requires `BuildReady` and the exception for injected routes in `HeldRemoval`.

| Rule | Source |
|---|---|
| `CaughtUp`, `Recorded` | RFC 4271 §3.1 and §9.1.3: a route that is no longer advertised is withdrawn or replaced |
| `AnswerComplete` | RFC 2918 §4: the answer is the whole outbound table |
| `HeldRemoval` | RFC 4724 §4.1 for learned routes. That injected routes pass the hold departs from it and is only in our own [RFC notes](../../docs/reference/rfc-notes.md#injected-unicast-during-selection-deferral) |
| `BuildReady` | Our own documentation only: a table is [never visible while partly built](../../docs/reference/rib-lifecycle.md#invariants) |
| `DepartureApplied` | Internal consistency; no outside source |

## Action map

Paths below start at `crates/rib/src/manager/`. The mapping is manual.

| Action or state | Rust implementation |
|---|---|
| `Init`, `Join`, `Leave` | `peer_lifecycle.rs` `handle_peer_up`, `peer_down_teardown_inner`; `update_groups.rs` `leave_group_keeping_table` |
| `Change`, `Stage`, `Pass` | `distribution/mod.rs` `distribute_changes`, `distribute_changes_with_readiness` for grouped output; `update_groups.rs` `defer_unsent_outbound_pass` |
| `SourceDown`, `ReplayDown` | `source_departure.rs` `start_source_departure`; `first_group_order.rs` `reload_route_intake` queues session ends; plain unicast from another session can pass |
| Writer full, credit returns, `Send` | `outbound_owing.rs` `owing_gate`; `distribution/mod.rs` `try_send_and_commit_outbound_update` |
| `Capture`, `Tidy` | `update_groups.rs` `group_capture_fresh`, `capture_begun_group_admitted_keys`, `clear_grouped_member_synced` |
| `Mark`, `Drain` | `outbound_owing.rs` `mark_owed_inner`, `owing_drain_step`, `owing_keyed_step` |
| `Move`, `Carry`, `Moved` | `update_groups/membership.rs` `regroup_baseline_is_actual`, `recompute_update_group_inner` for tombstones and earlier moves; `update_groups.rs` `visit_suppressed_rows` |
| `Begin`, `Repair`, `Commit` | `first_group_build.rs` `open_first_group_scan`, `stage_first_group_non_pcb_page`, `commit_authoritative_reload`, `finish_first_group_build`; `../loc_rib.rs` `record` and `take_repairs` |
| Force, `Retry`, `Candidates`, `Reconcile` | `distribution/mod.rs` `handle_refresh_peer_outbound`; `initial_member_replay.rs` `try_paged_refresh` for the clean-only shortcut; `mod.rs` `resync_dirty_peers`; `update_groups/views.rs` `assemble_group_resync` for hidden slots and admitted proof |
| Peer request, `Answer` | `route_refresh.rs` `handle_route_refresh_request`, `refresh_waits_for_group_withdrawals`, `send_route_refresh_response_with_readiness` for the barrier and admitted withdrawals; `outbound_owing.rs` `absorb_owed_family` |
| `Arm`, `Partial`, `Release` | `selection_deferral.rs` `classify_session`, `recompute_released_selection_family`; `selection_deferral/unicast_release.rs` `advance_unicast_release`; `distribution/mod.rs` `replaced_exempt_rows` and `filter_deferred_unicast_recovery`; `distribution/release_fanout.rs` `ReleaseProof` and `admit_missing_release_rows` |

## Limits

One unicast family, one path per prefix. The hold case covers the grouped
host-route failure. It does not model FlowSpec selection. See the
[update group model](../update-groups/README.md) for paged sends and retained
sessions. Here the client reads each admitted message immediately. A fresh
session discards all routes and gets its initial table in one step. A full
writer refuses admission; the model does not simulate TCP, message sizes,
queue order within a batch, or the memory allocator.

The whole-family step compares both keys at once instead of walking a cursor.
The [private reload model](../private-reload/README.md) walks that cursor
alongside discovery and checks when the RIB can report convergence.
A dirty move keeps candidate keys instead of optimizing equal announcements.
The build starts after one discovery page and checks its contents before
switching policy. A selection release may page its fan-out; `ReleaseProof`
skips a member's missing-row pass only when its admitted proof covers every
position of the page, so the rows were already sent to that member. The model
omits multi-member commit planning, cancellation, scan overflow, route changes
during the hold, and refresh marker encoding.
It checks the resulting client table, not duplicate messages or withdrawal
counts. The Rust fixture in `tests/first_group_build/initial_member_replay/per_client_best/owed_withdrawal.rs`
also checks the withdrawal list.
