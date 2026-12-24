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
- `AnswerComplete`: compare the receiver with its own policy at the end
  of a ROUTE-REFRESH answer, before a later resync can hide a mistake.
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
the unfiltered group table, send a learned replacement early or withdraw
a learned row during the hold. Each requires the named invariant and TLC
exit 12, not a timeout or parse error.

## Where the rules come from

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
| `Init`, `Join`, `Leave` | `peer_lifecycle.rs:2688` `handle_peer_up`, `:749` `peer_down_teardown_inner`; `update_groups.rs:5719` `leave_group_keeping_table` |
| `Change`, `Stage`, `Pass` | `distribution/mod.rs:14493` `distribute_changes`, `:16306` grouped output; `update_groups.rs:4594` `defer_unsent_outbound_pass` |
| `SourceDown`, `ReplayDown` | `source_departure.rs:476` `start_source_departure`; `first_group_order.rs:547` `reload_route_intake` holds session ends |
| Writer full, credit returns, `Send` | `outbound_owing.rs:2054` `owing_gate`; `distribution/mod.rs:5502` `try_send_and_commit_outbound_update` |
| `Capture`, `Tidy` | `update_groups.rs:3206` `group_capture_fresh`, `:3560` fallible capture, `:5422` `clear_grouped_member_synced` |
| `Mark`, `Drain` | `outbound_owing.rs:2131` `mark_owed_inner`, `:2829` `owing_drain_step`, `:3198` `owing_keyed_step` |
| `Move`, `Carry`, `Moved` | `update_groups/membership.rs:62,399,588` actual baseline, tombstones and earlier moves; `update_groups.rs:1888` `visit_suppressed_rows` |
| `Begin`, `Repair`, `Commit` | `first_group_build.rs:313,1470,1614` open, stage and commit; `../loc_rib.rs:212,230` register and drain repairs |
| Force, `Retry`, `Candidates`, `Reconcile` | `distribution/mod.rs:12528` `handle_refresh_peer_outbound`; `initial_member_replay.rs:1186` clean-only shortcut; `mod.rs:5478` dirty tick; `update_groups/views.rs:241,280,353` hidden slots and admitted proof |
| Peer request, `Answer` | `route_refresh.rs:653,1188,1269,2085` request, proofless barrier and admitted withdrawals; `outbound_owing.rs:3971` absorption |
| `Arm`, `Partial`, `Release` | `selection_deferral.rs:797,2235` classify and release; `distribution/mod.rs:13769,13796` `replaced_exempt_rows` and `filter_deferred_unicast_recovery` |

## Limits

One unicast family, one path per prefix. The hold case covers the grouped
host-route failure. It does not model FlowSpec selection. See the
[update group model](../update-groups/README.md) for paged sends and retained
sessions. Here the client reads each admitted message immediately. A fresh
session discards all routes and gets its initial table in one step. A full
writer refuses admission; the model does not simulate TCP, message sizes,
queue order within a batch, or the memory allocator.

The whole-family step compares both keys at once instead of walking a cursor.
A dirty move keeps candidate keys instead of optimizing equal announcements.
The build starts after one discovery page and checks its contents before
switching policy. The model omits multi-member commit planning, cancellation,
scan overflow, route changes during the hold, and refresh marker encoding.
It checks the resulting client table, not duplicate messages or withdrawal
counts. The Rust fixture in `tests/first_group_build/initial_member_replay/per_client_best/owed_withdrawal.rs`
also checks the withdrawal list.
