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
- the per-route protocol number (default 186 or custom 201, enabled by the `"protocol"` event marker): a table's configured protocol is not part of its persisted signature, so a live change, reload or offline edit keeps the previous receipt rows and replaces their protocol together with the next hop; the receipt records the protocol of both the prior and attempted values; a delete must name the installed protocol; a crash before or after the kernel replace settles either value; and a foreign row that carries our number but is not in the receipt stays foreign
- kernel notification continuity proofs that fail closed on a gap, overrun, alias or drift; a foreign insert seen on the subscription also invalidates delta to a full pass
- unknown replies and refused installs stop delta; full recovery follows, and a fail-closed invalidation or a broken proof hands all keys to the full pass
- a restart hold for recovered rows without an accepted best path. Each prefix stops waiting at the first best path that the table accepts, even an unchanged one. A rejected best path is no answer yet. End-of-RIB or the original deadline releases the rest. A reboot voids the receipt. A prepared stop leaves routes in place and says so in the receipt: the next start on the same boot finds them by table id and metric even if the table was edited, and withdraws those of a table that is gone. An ordinary stop still drains them. A released row keeps a mark on disk until the table accepts a best path for it or the row leaves the map, so a second crash does not hold that row again or grant a fresh window.

`Discards` has one host prefix in the main table: the route that asks for the discard, the list on disk, adoption at the start with the time limit for unclaimed rows, and the same faults. The configuration refuses `[[fib_tables]]` in the main table together with discards, so the two workers never write to the same key and are checked apart.

| Property | Meaning |
|---|---|
| `KeepsForeign` | The daemon never replaces or deletes another program's row, including a foreign row that happens to carry the configured protocol number. The limits below name the exceptions. |
| `RowsRecorded` | The receipt on disk covers the daemon's rows with their installed protocol, including a possible in-flight value in `FibTables`. |
| `CleanStop` | Cleanup is best effort. With a complete read, successful deletes and no competing writes, only conflicting table rows may remain. `Discards` checks confirmed ownership with no unanswered request, not pending adoption. |
| `Converged` | At rest, `FibTables` requires the exact target and protocol only without foreign rows. With no demand, or with another program's route for the prefix in the main table, only conflicting rows of ours may remain. `Discards` requires a nonempty key on demand and no discard of ours otherwise. |
| `HonestStatus` | A row that the last read did not show, and that was not installed since, is not reported as installed. |
| `WithdrawShown` | A full pass cannot send a delete for a row the kernel did not show. A gateway selector alone does not protect an IPv6 nexthop object. |
| `NoHeldRemoval` | While a table is held and it has accepted no best path for the prefix, no remove is sent for a key without demand; an ordinary stop is exempt. |
| `NoHeldRepair` | While a table is held and it has accepted no best path for the prefix, no add or replace is sent for a key without demand. |
| `HoldBounded` | A hold deadline never moves past the deadline recorded for the current boot, so a repeated crash cannot extend it. |
| `ReleasedKept` | While a released receipt names an owned row without an accepted best path, the mark stays and the row is not held again; only an accepted best path or the row leaving the map clears it. |
| `PreparedStopKeeps` | A prepared stop ends in `down` and leaves the receipt it latched. |
| `RebootVoids` | While the boot ID differs from the receipt's, no row is remembered or held. |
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
| `tables` | 4, of every kind but the next two | 1,922,929 |
| `tables-incomplete-dumps` | 3, with reads that leave out a row, and installs put off by route changes | 127,486 |
| `tables-stop-after-skip` | 5: route, other program, stop, incomplete read, crash | 995,570 |
| `tables-lost-after-skip` | 5: route, other program, lost reply, incomplete read, crash | 594,618 |
| `tables-settle` | 3, of every kind but those two, for `Settles` | 126,235 |
| `tables-main` | 4: table 1 is the main table, where another program can have a route for the prefix at another metric; route, crash, stop, refused, lost and failed reads | 220,742 |
| `tables-main-restart` | 4: the same with a restart hold and End-of-RIB | 153,918 |
| `discards` | 8, of every kind | 59,332 |
| `discards-settle` | the same, for `Settles` | 59,332 |
| `tables-delta` | 3: route, other program, kernel stream fault | 47,868 |
| `tables-delta-replies` | 3: route, refused request, lost reply, stream fault | 3,305 |
| `tables-delta-stop` | 3: route, stop, crash, stream fault | 5,687 |
| `tables-stream-refusal` | 4: offline edit, route, refusal, stop, stream fault | 450,858 |
| `tables-restart-eor` | 4: route, crash, End-of-RIB, recovery | 2,371 |
| `tables-restart-limit` | 5: route, crash, deadline, recovery | 6,990 |
| `tables-restart-missing` | 4: route, another program, crash, recovery | 124,605 |
| `tables-restart-stop` | 3: route, crash, ordinary stop, prepared stop, recovery | 1,324 |
| `tables-restart-reboot` | 3: route, crash, reboot, recovery | 722 |
| `tables-restart-replay-withdraw` | 4: route, crash, recovery | 1,989 |
| `tables-restart-unprojected` | 5: route, crash, End-of-RIB, recovery, rejected best path (`project`) | 11,540 |
| `tables-restart-prepared-edit` | 4: route, another program, prepared stop, offline edit, recovery | 870,757 |
| `tables-restart-released-receipt` | 6: route, conflicting alias, crash, End-of-RIB, receipt | 32,006 |
| `tables-restart-receipt-clear` | 4: route, crash, End-of-RIB, receipt | 2,451 |
| `tables-protocol-switch` | 4: route, protocol change and revert, crash | 109,001 |
| `tables-protocol-edit` | 3: route, crash, offline edit, reload | 35,329 |
| `tables-protocol-other` | 3: route, another program, stop | 71,479 |

An event is something the daemon does not decide. The work that follows is not bounded. The recipe fails if any action is never taken.

## Seeded defects

Each run removes one rule through `Dropped` and must fail with the named property alone. The first sixteen were shipped bugs, or are the code before a fix:

| Rule removed | Violates |
|---|---|
| The table worker reads again before it gives up a row that a read did not show | `RowsRecorded` |
| The table worker deletes only a row that a read showed | `WithdrawShown` |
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
| A route in the main table is withdrawn while another program has one for the prefix at another metric | `Converged` |
| A table request without a reply counts as unknown | `Converged` |
| The next read decides which of the two values of such a request is there | `RowsRecorded` |
| An install that the kernel refused leaves the list | `KeepsForeign` |
| A table change takes effect only after both table sets are saved | `RowsRecorded` |
| A discard from an earlier run that no route has claimed is reported as installed only if the last read showed it | `HonestStatus` |
| A missing discard that is still wanted is not given up at all | `RowsRecorded` |
| A discard request without a reply counts as unknown | `RowsRecorded` |
| The delta path ignores a broken kernel notification continuity proof, so a key whose notification was dropped stays stale | `Converged` |
| Held withdrawals are not delayed and matching rows are removed at once | `NoHeldRemoval` |
| A missing held row is repaired from the receipt without demand | `NoHeldRepair` |
| A second crash resets the hold deadline and extends it | `HoldBounded` |
| The released receipt is cleared while an unreplayed owned row remains | `ReleasedKept` |
| A reboot keeps and uses the old receipt | `RebootVoids` |
| A prepared stop runs the ordinary drain | `PreparedStopKeeps` |
| An ordinary stop skips held rows | `CleanStop` |
| The hold blocks writes for a present best route | `Converged` |
| A current best path seen for the prefix does not end its hold | `Converged` |
| A best path that the table rejects ends the hold | `NoHeldRemoval` |
| After a prepared stop, the next start compares the whole table entry instead of its id and metric | `RowsRecorded` |
| Replacement compares only the next hop and ignores a protocol change | `Converged` |
| A delete ignores the row's protocol and takes a row with another number | `KeepsForeign` |
| The receipt drops the installed protocol of a non-default route | `RowsRecorded` |
| The write-ahead alternate keeps the previous protocol instead of the attempted one | `RowsRecorded` |
| In-flight settlement matches only the next hop and keeps the wrong protocol | `RowsRecorded` |
| A delete names the table's configured protocol instead of the recorded one | `RowsRecorded` |
| A row with our protocol number proves ownership without the receipt | `KeepsForeign` |

The two replay runs require an actual removal before End-of-RIB or expiry. The seeded defects keep the old row on withdrawal after replay, or remove it while the table has only a rejected best path. The released-receipt run blocks an unreplayed withdrawal behind a conflicting alias through a clean full pass and a second crash; the other shows that a best path or an acknowledged removal still clears the mark. The prepared-edit run must reach a start with an edited table and one whose table is gone. The seeded defect clears the released receipt on that clean blocked pass, so the next start holds the stale row again with a new deadline.

The protocol faults model a table protocol change that is ignored by the diff, a delete that matches another protocol number, receipt and write-ahead records that lose the installed or attempted protocol, in-flight settlement that ignores the protocol, a delete that uses the newly configured protocol instead of the recorded one, and a foreign row that is claimed from its protocol number alone. The protocol positive runs prove that a live change, reload and offline edit keep the previous rows and replace their protocol (`ProtocolOp`, `OnlineProtocolOp`, `OfflineProtocolOp`), and that a crash before and after the kernel replace leaves prior and attempted values on disk (`CrashProtocol`, `CrashProtocolApplied`).

The last delta fault, `delta-skipped-continuity`, removes the notification continuity guard and checks that the delta path fails closed to `Converged`. The model found the first three, and the eleventh and twelfth. The regression tests are in `src/fib_runtime.rs` (`shutdown_dump_that_leaves_out_a_route_does_not_strand_it`, `shutdown_drain_keeps_the_record_of_a_missing_kernel_route` and `missing_route_with_a_deferred_repair_is_not_reported_installed`) and in `src/blackhole.rs` (`withdrawn_discard_is_deleted_once_a_dump_shows_it` and `refused_install_keeps_the_receipt_of_a_missing_discard`). `netns_blackhole_discard_survives_unrelated_route_churn` shows such reads on a real kernel.

## Action map

TLC checks the models, not the Rust code. [functions.txt](functions.txt) tracks changes to selected Rust functions, not the correspondence below.

| `FibTables` | `src/fib_runtime.rs`, or `src/fib.rs` where marked |
|---|---|
| `Start`, `Loaded` | `load_owned_state`; `spawn` for a start without tables. Equal `sig` is `PersistedFibTableSignature::same_table`: both spellings of a default are one signature. The restart runs add boot ID, the recorded absolute deadline, the per-table hold, and the released mark from the ownership file. `disk.kept` is `kept_on_purpose`. |
| `BeginPass`, `NoDump`, `Plan` | `reconcile_once_inner`; `keep_churn_op` for `defer` |
| `Beside`, `OtherMetric` | `observe_foreign_main` and `settle_kept_out` in `fib.rs`; `main_table_wakes` starts the next pass |
| `Listed`, `Dumps` | `tables_to_dump`, `dump_configured_routes`, `ingest_route_message` |
| `Unsettled`, `Read` | `dump_until_settled`; `unsettled_keys` and `update_key` in `fib.rs` |
| `Resolved` | `resolve_in_flight` in `fib.rs` |
| `Diff`, `Match`, `Conflict` | `compute_fib_diff`, `contains_owned`, `delete_conflict` in `fib.rs` |
| `Ahead` | `record_write_ahead`, `persist_write_ahead`; the prior and attempted route values each carry their protocol |
| `Apply`, `Request` | `apply_plan`, `apply_with_deadline`, `record_unconfirmed_apply`; `record_fib_success` in `fib.rs` |
| `Kernel`, `Hit` | the Linux kernel, for the messages of `build_route_message`: replace changes the protocol atomically, and a delete only matches a row with the recorded protocol |
| `EndPass`, `Shown` | `persist_owned_state`, `build_statuses` |
| `Change`, `Reload`, `EndChange` | the `OwnedReplaceTables` command in `run_loop`, `merge_pending_transition_tables` |
| `Publish` | `owned_fib_mutation_body` in `src/fib_table_control.rs`. The model undoes definite nonpublication. Rust fences ambiguous durability or a lost commit acknowledgement; neither case is modeled. |
| `Drain`, `Stopped` | `drain_owned_with_events`, `drain_shown` |
| `Continuity` | kernel route notification continuity proof for the per-key delta path: the environment can drop a pending key on a gap, overrun, alias or drift |
| `DeltaPlan`, `DeltaInvalidate`, `DeltaEnd` | the guarded per-key delta path: complete dump baseline, uninterrupted notifications through the last check before send, receipt ahead with previous and attempted target, one-key dirty cursor, and fallback to full recovery on invalidation, refusal or an unknown reply. `Journal::stage` and `Journal::settled` append to the saved state in one step: after a crash the line is whole, or the next start ignores it. A failed rewrite of the file at the start is not modeled. |
| `Eor`, `Expire` | End-of-RIB for each expected source of a family and the absolute restart deadline release the hold and ask for a full comparison; the model uses one event tick per environment event and a fixed one-tick window. |
| `PreparedStop` | the shutdown keep latch after a prepared restart: write the receipt with `kept_on_purpose` (`keep_for_next_start`) and leave routes installed instead of starting the drain. |
| `Reboot` | a machine reboot between runs: the old rows stay in the kernel but become foreign, and a boot ID mismatch voids the receipt. |
| `replay`, `seenBest`, `Holdable`, `Absent` | the per-prefix recovery latch and its ghost (`FibOwnedState::accept_best`): a full pass or delta in which the table accepts a best path for the prefix clears that prefix's hold, even if the route is unchanged (`want` in `Hops`). `want = 0` (no best path) and a best path that the table rejects (`want = Unprojected`, enabled by the `project` event) are held, and withdrawn after the release. `seenBest` records an accepted best path independently of the defect rule. |
| `releaseDeadline`, `ClearReceipt`, `keep-released-receipt` | `FibOwnedState::end_recovery` marks each row that is left without an accepted best path (`hold_ended` in the receipt). The model has one prefix per table, so a nonzero `bootDeadline` that no longer waits is that mark. |
| `ProtocolOn`, `Entries`, `RVal` | `FibTableConfig.protocol` and `PersistedFibTableSignature`: protocol is excluded from signature equality so an online or offline protocol edit keeps the receipt; an unset `maximum_paths` and a written `1` are one signature; the default 186 leaves existing configuration and receipt output unchanged. `Edit`, `Change` and `Reload` carry the configured protocol into the desired route. |
| `Recorded`, `Attempt`, `Resolved` | owned and in-flight receipt rows carry the installed protocol; `resolve_in_flight` distinguishes the prior and attempted protocol when both are recorded. |
| `Diff`, `DeltaOp`, `DeleteV`, `Hit` | `compute_fib_diff` replaces a row when only its protocol changes and deletes by the recorded protocol; the delta path compares the full route value. |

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

The stream-refusal run enables a second table with an offline edit. It must reach a refused request with another operation still pending in both a full pass and a shutdown drain. Only an active delta stops at a refusal. An unknown reply stops every batch. A failed full pass cannot arm delta, and a delta updates only the touched key’s status. It can also update the count of policy rejections and the examples shown, which the model leaves out. A policy rejection counts as no best path for a delta, except during a restart hold: then a full pass decides.

For `FibTables` delta runs, the whole recipe includes `tables-delta`, `tables-delta-replies`, `tables-delta-stop` and `tables-stream-refusal`, plus the seeded defect `delta-skipped-continuity`. The restart runs use focused event sets and budgets from `check.sh`: `tables-restart-eor`, `tables-restart-limit`, `tables-restart-missing`, `tables-restart-stop`, `tables-restart-reboot`, `tables-restart-replay-withdraw`, `tables-restart-unprojected`, `tables-restart-prepared-edit`, `tables-restart-released-receipt`, `tables-restart-receipt-clear`, and the eleven `restart-*` rejects. The `project` event adds an unprojected best path; without it `want` stays in `Hops` or `0` and the earlier runs keep their behavior. The `receipt` event enables the released-receipt mask and ghost; without it those fields stay constant and the earlier runs keep their behavior. Run all checks with `bash formal/fib-ownership/check.sh` from the repository root (or `just check-fib-ownership`); each new run uses the normal `FibTables.cfg` edited by `check.sh`. To run one focused case alone, copy `FibTables.tla` and a `FibTables.cfg` edited by the matching `hold_cfg` line into a scratch directory and run TLC there.

## What the models leave out

These are known windows in which another program's row can be lost or the daemon's row can stay:

- Another program writes between the last read and the request. The kernel has no compare-and-delete. The models allow this window and check everything outside it. A read that hides another program's row counts as the same window.
- Another program writes a row that is equal to one that the daemon installed or recorded. Nothing tells them apart. See [known issues](../../docs/reference/known-issues.md).
- Several reads in a row leave out the same row. The table worker gives up a row at another program's key after three reads, half a second apart; `FibTables` lets the second read show it. The discard worker gives up a row after five reads, each at least 20 seconds after the one before; `Discards` uses three, and does not let the last of them leave out a live row. At a stop, and for a discard that is still wanted, there is no such limit.
- An IPv6 discard delete also matches another program's `unreachable` or nexthop-object route with the same protocol and metric. The daemon sends it only if the last read showed its own row.
- A table is edited while the daemon is down, without a prepared stop. A protocol-only edit keeps the receipt and replaces the rows; any other signature edit leaves the rows of that table alone, as [documented](../../docs/reference/configuration.md#fib_tables).
- An unreadable, malformed, or future-schema receipt. `load_owned_state` quarantines or ignores it and starts with no remembered rows, leaving old kernel rows foreign; `OwnershipState::load` starts with no receipt and disables BLACKHOLE kernel mutations until restart. The models assume a valid receipt at start.
- Discards that are turned off. The worker then does not start, and what a crash left stays.

The models also leave out:

- Restart timing and peer lists. Each table gets one End-of-RIB event or a one-event deadline. The model does not track static or dynamic neighbors or the remaining time on a prepared restart.
- The receipt runs isolate a foreign nexthop-object alias ahead of an owned row before planning. They do not combine the blocked withdrawal with apply failures or duplicate BGP aliases.
- Each table has one prefix, so a new prefix cannot displace a waiting one under `max_routes`. The model distinguishes no answer from a rejected best path, but not the source or rejection reason. A withdrawal before the worker observes any best path is indistinguishable from a prefix that has not replayed.
- In the main table, a route that stays out because it covers the address of a neighbor or next hop. It takes the same branch of `Diff` as another program's route.
- The preferred source address. A table whose address is missing takes the same branch of `Diff`, also outside the main table. A wrong source on a row read as ours leads to the same replace as another next hop.
- Neighbor failure during the hold: the model does not send link or next-hop loss events; the kernel's own removal of a link-down route appears as a missing row that the hold must not repair without demand.
- Which next hops can be reached, weights, multipath sets and interface scopes. A next hop is one of two values.
- How the kernel orders IPv6 rows and merges them into multipath routes. The rows are kept in the way of IPv4.
- Real time: the 90 seconds of a stop, the pauses between reads and the 500 seconds before unclaimed discards are removed.
- EVPN routes, neighbors and nexthop objects, which have their own workers.
- The delta path has two keys, one per table, a batch of one key, and a notification stream that drops one pending key on a fault. It models the complete dump and uninterrupted notifications as an atomic observation of the touched key; the read-to-write window above remains, and a foreign row, alias, drift or missing owned row seen before a send invalidates delta instead of writing. Unknown or refused replies stop delta and force a full pass. It takes no part while a table is the main table, as in the code. It has no route limit: the code counts the installed, unresolved and rejected rows of a table and leaves a batch that would exceed `max_routes` to a full pass. Within a batch, removals come before additions, and the first failure ends it.
- With recursive resolution, a gateway change or loss changes the desired route just like a BGP update. The model starts at that resolved target, not at the lookup. A notification outside every reserved table and metric cannot change a modeled key, except the removal of a host address: Linux can flush the routes over its interface without naming them, so it also requires the continuity check. A gap, ambiguous message or change inside a reservation still requires the continuity check.
- Protocol numbers: only the default 186 and one custom value 201 are modeled. The allowed range 5..255, configuration and protobuf schema output, status and metric fields, and the real kernel's mixed IPv4/IPv6 row ordering beyond the observed atomic replace and mismatched-delete rejection are outside the model.

`Capacity` uses the two keys as prefixes in one table with `max_routes = 1`.
It stages a new prefix before withdrawing the old one, crashes, and retries
with both receipts. Linux can remove a row, a read can leave out a live one,
and both prefixes can be wanted at once, so that the table is full.
`WithinLimit` checks that the kernel never has two rows. `NoOldRecord` checks
that a full table puts back only a row that this process installed or saw.
Five seeds: an unattempted Add counts as installed; a full table repairs
without a check; two missing rows share one slot; a live row that a read left
out lends its slot; and a record of the process before is put back. The model
does not lower the limit and does not change the next hop of a row.
