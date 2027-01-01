# Who owns a kernel route

Run `just check-fib-ownership` from the repository root to check two models of the routes that the daemon writes to the Linux kernel: [`FibTables`](FibTables.tla) for `[[fib_tables]]` and [`Discards`](Discards.tla) for BLACKHOLE discard routes. This is a local check, not a CI gate.

Use a JDK (tested with OpenJDK 21), Bash and GNU coreutils; curl is needed for the first run only. [`formal/tlc.sh`](../tlc.sh) downloads TLA+ tools 1.8.0 once and verifies the pinned SHA-256. For offline use set `TLA2TOOLS_JAR` to that jar. Two TLC runs share the machine at a time, each with four workers and a 1 GiB heap. The whole recipe takes a few minutes.

## What it covers

The daemon marks its routes with `proto bgp`, but FRR and BIRD do the same, so the kernel cannot tell whose route it is. The daemon therefore keeps a list of what it installed, on disk as well. The question is when that list and the kernel can disagree, and who loses a route then.

`FibTables` has one prefix in two route tables:

- the kernel's rows for that prefix and metric, up to two of them, from the daemon or from another program: other protocols, BGP rows with either next hop, and BGP rows that use a nexthop object
- the best route, which appears, changes its next hop and goes
- one reconcile pass: read the kernel, compare, save the list, send one request at a time, save again, report the status
- requests that the kernel refuses, and requests that took effect or not when the reply was lost
- the list on disk, with the request in flight and the table sets before and after a change
- table changes over the API and by reload, with undo and with the exit when a change cannot be completed, and edits while the daemon is down
- another program that adds, replaces or deletes a row at any time
- kernel reads that fail, and reads that end normally but leave out a live row
- a clean stop at any point, a crash and the next start
- the guarded per-key delta path: a complete ownership dump becomes the baseline, bounded dirty batches touch one key at a time, a complete read and uninterrupted notification history prove the row is ours or absent before any write, a receipt ahead holds the previous value and the attempted target, and the per-key cursor advances only for the touched key
- kernel notification continuity proofs that fail closed on a gap, overrun, alias or drift; a foreign insert seen on the subscription also invalidates delta to a full pass
- unknown replies and refused installs stop delta; full recovery follows, and a fail-closed invalidation or a broken proof hands all keys to the full pass

`Discards` has one host prefix in the main table: the route that asks for the discard, the list on disk, adoption at the start with the time limit for unclaimed rows, and the same faults. The table worker refuses the main table, so the two workers never write to the same key and are checked apart.

| Property | Meaning |
|---|---|
| `KeepsForeign` | The daemon never replaces or deletes another program's row. The limits below name the exceptions. |
| `RowsRecorded` | The receipt on disk covers the daemon's rows, including a possible in-flight value in `FibTables`. |
| `CleanStop` | Cleanup is best effort. With a complete read, successful deletes and no competing writes, only conflicting table rows may remain. `Discards` checks confirmed ownership with no unanswered request, not pending adoption. |
| `Converged` | At rest, `FibTables` requires the exact target only without foreign rows. With no demand, only conflicting rows of ours may remain. `Discards` requires a nonempty key on demand and no discard of ours otherwise. |
| `HonestStatus` | A row that the last read did not show, and that was not installed since, is not reported as installed. |
| `NothingStuck` | Until everything is settled, some step can go on. |
| `Settles` | Once no new event comes, everything settles. This relies on the fairness stated in the modules: work that can go on does. |

All but `Settles` are invariants. `ours` on a row and the last fields of the state are read only by the properties.

## Where the rules come from

Only our documentation specifies kernel ownership, receipts, cleanup, convergence and status; the two progress checks are internal.

| Rule | Source |
|---|---|
| In `FibTables`: `KeepsForeign`, `RowsRecorded`, `CleanStop`, `Converged`, `HonestStatus` | [ADR-0061](../../docs/adr/0061-opt-in-unicast-linux-fib-integration.md#8-ownership-and-foreign-routes) §8 and §9, and [FIB tables](../../docs/reference/configuration.md#fib_tables) |
| The same five in `Discards` | [ADR-0060](../../docs/adr/0060-rfc-7999-blackhole.md#5-kernel-discard-is-a-second-explicit-opt-in) §5 and [BLACKHOLE discards](../../docs/reference/operations.md#rfc-7999-blackhole-discards) |

## Bounds

| Run | Events | Distinct states |
|---|---|---|
| `tables` | 4, of every kind but the next two | 1,927,621 |
| `tables-incomplete-dumps` | 3, with reads that leave out a row, and installs put off by route changes | 127,554 |
| `tables-stop-after-skip` | 5: route, other program, stop, incomplete read, crash | 998,440 |
| `tables-lost-after-skip` | 5: route, other program, lost reply, incomplete read, crash | 597,138 |
| `tables-settle` | 3, of every kind but those two, for `Settles` | 126,303 |
| `discards` | 8, of every kind | 59,332 |
| `discards-settle` | the same, for `Settles` | 59,332 |
| `tables-delta` | 3: route, other program, kernel stream fault | 47,872 |
| `tables-delta-replies` | 3: route, refused request, lost reply, stream fault | 3,307 |
| `tables-delta-stop` | 3: route, stop, crash, stream fault | 5,693 |
| `tables-stream-refusal` | 4: offline edit, route, refusal, stop, stream fault | 451,436 |

An event is something the daemon does not decide. The work that follows is not bounded. The recipe fails if any action is never taken.

## Seeded defects

Each run removes one rule through `Dropped` and must fail with the named property alone. The first fifteen were shipped bugs, or are the code before a fix:

| Rule removed | Violates |
|---|---|
| The table worker reads again before it gives up a row that a read did not show | `RowsRecorded` |
| A stop keeps the record of a row that no read showed | `RowsRecorded` |
| A missing row whose repair waits is not reported as installed | `HonestStatus` |
| A row that uses a nexthop object is never the daemon's | `KeepsForeign` |
| All rows with equal keys count, not only one | `RowsRecorded` |
| A stop during a kernel read frees the connection for the cleanup | `CleanStop` |
| A start finishes a table change that a crash interrupted | `RowsRecorded` |
| Reads cover an address family that a table no longer has | `RowsRecorded` |
| An edit of one table leaves the list for the others valid | `RowsRecorded` |
| The table worker saves its list before it installs | `RowsRecorded` |
| The discard worker gives up a row only after several reads in a row without it | `RowsRecorded` |
| Another program's row at the prefix does not prove that the discard is gone | `RowsRecorded` |
| The discard worker deletes only a row that the last read showed | `KeepsForeign` |
| A start adopts a discard only if the list names it | `KeepsForeign` |
| The discard worker saves its list before it installs | `RowsRecorded` |
| A delete names the next hop | `KeepsForeign` |
| A row that another program changed is given up | `HonestStatus` |
| Another program's row is not replaced | `KeepsForeign` |
| A table request without a reply counts as unknown | `Converged` |
| The next read decides which of the two values of such a request is there | `RowsRecorded` |
| An install that the kernel refused leaves the list | `KeepsForeign` |
| A table change takes effect only after both table sets are saved | `RowsRecorded` |
| A discard from an earlier run that no route has claimed is reported as installed only if the last read showed it | `HonestStatus` |
| A missing discard that is still wanted is not given up at all | `RowsRecorded` |
| A discard request without a reply counts as unknown | `RowsRecorded` |
| The delta path ignores a broken kernel notification continuity proof, so a key whose notification was dropped stays stale | `Converged` |

The last made-up fault, `delta-skipped-continuity`, removes the notification continuity guard and checks that the delta path fails closed to `Converged`. The model found the first three, and the eleventh and twelfth. The regression tests are in `src/fib_runtime.rs` (`shutdown_dump_that_leaves_out_a_route_does_not_strand_it`, `shutdown_drain_keeps_the_record_of_a_missing_kernel_route` and `missing_route_with_a_deferred_repair_is_not_reported_installed`) and in `src/blackhole.rs` (`withdrawn_discard_is_deleted_once_a_dump_shows_it` and `refused_install_keeps_the_receipt_of_a_missing_discard`). `netns_blackhole_discard_survives_unrelated_route_churn` shows such reads on a real kernel.

## Action map

TLC checks the models, not the Rust code. [functions.txt](functions.txt) tracks changes to selected Rust functions, not the correspondence below.

| `FibTables` | `src/fib_runtime.rs`, or `src/fib.rs` where marked |
|---|---|
| `Start`, `Loaded` | `load_owned_state`; `spawn` for a start without tables |
| `BeginPass`, `NoDump`, `Plan` | `reconcile_once_inner`; `keep_churn_op` for `defer` |
| `Listed`, `Dumps` | `tables_to_dump`, `dump_configured_routes`, `ingest_route_message` |
| `Unsettled`, `Read` | `dump_until_settled`; `unsettled_keys` and `update_key` in `fib.rs` |
| `Resolved` | `resolve_in_flight` in `fib.rs` |
| `Diff`, `Match`, `Conflict` | `compute_fib_diff`, `contains_owned`, `delete_conflict` in `fib.rs` |
| `Ahead` | `record_write_ahead`, `persist_write_ahead` |
| `Apply`, `Request` | `apply_plan`, `apply_with_deadline`, `record_unconfirmed_apply`; `record_fib_success` in `fib.rs` |
| `Kernel`, `Hit` | the Linux kernel, for the messages of `build_route_message` |
| `EndPass`, `Shown` | `persist_owned_state`, `build_statuses` |
| `Change`, `Reload`, `EndChange` | the `OwnedReplaceTables` command in `run_loop`, `merge_pending_transition_tables` |
| `Publish` | `owned_fib_mutation_body` in `src/fib_table_control.rs`. The model undoes definite nonpublication. Rust fences ambiguous durability or a lost commit acknowledgement; neither case is modeled. |
| `Drain`, `Stopped` | `drain_owned_with_events`, `drain_shown` |
| `Continuity` | kernel route notification continuity proof for the per-key delta path: the environment can drop a pending key on a gap, overrun, alias or drift |
| `DeltaPlan`, `DeltaInvalidate`, `DeltaEnd` | the guarded per-key delta path: complete dump baseline, uninterrupted notifications through the last check before send, receipt ahead with previous and attempted target, one-key dirty cursor, and fallback to full recovery on invalidation, refusal or an unknown reply |

Both `Match` and `contains_owned` exclude nexthop objects. With our inline row first and a BGP object showing the same target second, `Diff` allows deletion or replacement; Rust blocks both. Conversely, `Conflict` blocks deletion for any earlier object, even one with a different IPv4 gateway that Rust can skip. `CleanStop` and `Converged` use that same `Conflict` to excuse leftovers. Both checks and `RowsRecorded` skip an entire table once it enters `lost`, not just the affected row.

| `Discards` | `src/blackhole.rs`; `OwnershipState` is in `src/blackhole/owned_state.rs` |
|---|---|
| `Start` | `OwnershipState::load` |
| `Dump`, `Presence` | `reconcile_once_with_shutdown`, `presence_by_prefix` |
| `Settle` | `settle_unconfirmed` |
| `Sweep`, `Reap` | the adoption at the first dump there, `reap_or_report_adopted` |
| `Count`, `miss` | `count_missed_rows` |
| `Decide` | the candidate loop in `reconcile_once_with_shutdown`, `withdraw_undesired`, `reap_or_report_adopted` |
| `Apply` | `install_eligible`, `remove_then_release_until`. The model covers failed saves but not a failed `verify_authority` check, which stops Rust from sending a delete. |
| `Reached`, `Other` | `LinuxBlackholeFib::discard_request` names loopback on IPv6 deletes. The model selects a marker if present and cannot put a foreign unicast row on another device ahead of our discard at the same metric. |
| `Save` | `OwnershipState::flush` |
| `Drain` | One observation stands for up to three dumps in `drain_owned_until` and `drain_shown`. |

The stream-refusal run enables a second table with an offline edit. It must reach a refused request with another operation still pending in both a full pass and a shutdown drain. Only an active delta stops at a refusal. An unknown reply stops every batch. A failed full pass cannot arm delta, and a delta updates only the touched key’s status.

For `FibTables` delta runs, the whole recipe includes `tables-delta`, `tables-delta-replies`, `tables-delta-stop` and `tables-stream-refusal`, plus the seeded defect `delta-skipped-continuity`. Run all checks with `bash formal/fib-ownership/check.sh` from the repository root (or `just check-fib-ownership`); each new run uses the normal `FibTables.cfg` edited by `check.sh`.

## What the models leave out

These are known windows in which another program's row can be lost or the daemon's row can stay:

- Another program writes between the last read and the request. The kernel has no compare-and-delete. The models allow this window and check everything outside it. A read that hides another program's row counts as the same window.
- Another program writes a row that is equal to one that the daemon installed or recorded. Nothing tells them apart. See [known issues](../../docs/reference/known-issues.md).
- Several reads in a row leave out the same row. The table worker gives up a row at another program's key after three reads, half a second apart; `FibTables` lets the second read show it. The discard worker gives up a row after five reads, each at least 20 seconds after the one before; `Discards` uses three, and does not let the last of them leave out a live row. At a stop, and for a discard that is still wanted, there is no such limit.
- An IPv6 discard delete also matches another program's `unreachable` or nexthop-object route with the same protocol and metric. The daemon sends it only if the last read showed its own row.
- A table is edited while the daemon is down. The daemon then leaves the rows of that table alone, as [documented](../../docs/reference/configuration.md#fib_tables).
- An unreadable, malformed, or future-schema receipt. `load_owned_state` quarantines or ignores it and starts with no remembered rows, leaving old kernel rows foreign; `OwnershipState::load` starts with no receipt and disables BLACKHOLE kernel mutations until restart. The models assume a valid receipt at start.
- Discards that are turned off. The worker then does not start, and what a crash left stays.

The models also leave out:

- The preserved forwarding of a restart: the daemon has none for these routes, so a clean stop always removes them.
- More than one prefix, and with it the limits on routes and installs, except that a pass can put an install off.
- Which next hops can be reached, weights, multipath sets and interface scopes. A next hop is one of two values.
- How the kernel orders IPv6 rows and merges them into multipath routes. The rows are kept in the way of IPv4.
- Real time: the five seconds of a stop, the pauses between reads and the 500 seconds before unclaimed discards are removed.
- EVPN routes, neighbors and nexthop objects, which have their own workers.
- The delta path has two keys, one per table, a batch of one key, and a notification stream that drops one pending key on a fault. It assumes a complete ownership dump enables delta and that the exact lookup is an atomic read of that key; the read-to-write window above remains, and a foreign row, alias, drift or missing owned row seen by the lookup invalidates delta instead of writing. Unknown or refused replies stop delta and force a full pass.